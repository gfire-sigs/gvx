// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package virtgpu

import (
	stdcontext "context"
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/usermem"
)

// primeHandleToFD serves DRM_IOCTL_PRIME_HANDLE_TO_FD. It makes a DMA buffer
// file for the resource of a handle and installs it in the descriptor table of
// the caller. The file holds one reference of the resource, so the resource
// stays after the handle closes. The flags are DRM_CLOEXEC, which sets
// close-on-exec on the descriptor, and DRM_RDWR, which opens the file for reading
// and writing. Any other flag gives EINVAL. The device serves the call only for
// a renderer that shares resources, and refuses it with EOPNOTSUPP otherwise.
func (fd *renderFD) primeHandleToFD(ctx context.Context, uio usermem.IO, arg []byte) error {
	var req drmPrimeHandle
	if _, err := binary.Decode(arg, binary.LittleEndian, &req); err != nil {
		return linuxerr.EINVAL
	}
	if req.Flags&^(drmCloexec|drmRdwr) != 0 {
		return linuxerr.EINVAL
	}
	inst, ok := ctx.(fdInstaller)
	if !ok {
		return linuxerr.EINVAL
	}
	fdt := inst.FDTable()
	if fdt == nil {
		return linuxerr.EINVAL
	}

	fd.gemMu.Lock()
	o, ok := fd.gem.lookup(req.Handle)
	if !ok {
		fd.gemMu.Unlock()
		return linuxerr.ENOENT
	}
	r := o.res
	if r == nil {
		fd.gemMu.Unlock()
		return linuxerr.EINVAL
	}
	// The handle holds a reference and a blob owner while gemMu is held, so both
	// counts are above 0 here. A close of the handle cannot drop them first.
	r.ref()
	r.blob.incOwner()
	fd.gemMu.Unlock()

	openFlags := uint32(linux.O_RDONLY)
	if req.Flags&drmRdwr != 0 {
		openFlags = linux.O_RDWR
	}
	file, err := newDMABuf(ctx, fd.dev, r, openFlags)
	if err != nil {
		// No file exists, so no Release runs. Give back what the file would hold.
		r.drop(0)
		r.blob.decOwner()
		return err
	}
	// The descriptor table takes its own reference. When it refuses the file,
	// the last DecRef runs Release, which gives back the two counts.
	defer file.DecRef(ctx)
	n, err := fdt.NewFD(ctx, 0, file, kernel.FDFlags{CloseOnExec: req.Flags&drmCloexec != 0})
	if err != nil {
		return err
	}
	req.FD = n
	_, _ = binary.Encode(arg, binary.LittleEndian, &req)
	return nil
}

// primeFDToHandle serves DRM_IOCTL_PRIME_FD_TO_HANDLE. The descriptor must name
// a DMA buffer file of this device. A file of another device or of another kind
// gives EINVAL, and a descriptor that is not open gives EBADF. The call gives a
// handle of the resource in this file, and a second import of the same resource
// gives the same handle. The flags have no meaning here, and they are ignored.
// The first handle of a context sends RES_ATTACH, so the context can use the
// resource.
func (fd *renderFD) primeFDToHandle(ctx context.Context, uio usermem.IO, arg []byte) error {
	var req drmPrimeHandle
	if _, err := binary.Decode(arg, binary.LittleEndian, &req); err != nil {
		return linuxerr.EINVAL
	}
	inst, ok := ctx.(fdInstaller)
	if !ok {
		return linuxerr.EINVAL
	}
	fdt := inst.FDTable()
	if fdt == nil {
		return linuxerr.EINVAL
	}
	file, _ := fdt.Get(req.FD)
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(ctx)
	df, ok := file.Impl().(*dmaBufFD)
	if !ok || df.dev != fd.dev {
		return linuxerr.EINVAL
	}

	c, err := fd.ensureContext(ctx)
	if err != nil {
		return err
	}
	if fd.dev.lost.Load() || c.lost.Load() {
		return linuxerr.EIO
	}
	// The DMA buffer file stays open until the end of this call. It holds a
	// reference of the resource and an owner of its blob.
	h, err := fd.importResource(ctx, c, df.res)
	if err != nil {
		return err
	}
	req.Handle = h
	_, _ = binary.Encode(arg, binary.LittleEndian, &req)
	return nil
}

// importResource returns the handle of r in fd. It makes the handle, and sends
// RES_ATTACH, when fd has none. The caller holds a reference of r.
//
// The record lock orders the whole call against every other change of r. So two
// imports of one resource in one file make one handle. The requests reach the
// renderer in the order of the changes. The counts of the new handle are taken
// before the handle is visible, so a close of it cannot drop them first.
//
// The record lock stays held during the attach round trip. A close of the
// resource in another file waits for the lock, and an interrupt does not end
// that wait. The wait has a bound. The attach call ends when the renderer
// replies, when the importing task is interrupted, or when the client returns an
// error. The client returns an error within its request timeout (10 s by
// default) after the renderer answered every earlier request. It returns an
// error at once when it loses the renderer. A SUBMIT or TRANSFER ahead of the
// request adds its own timeout (30 s by default). The device keeps the lock.
// A state "attaching" with the lock released needs a second ordering rule for a
// close that runs in the gap.
func (fd *renderFD) importResource(ctx context.Context, c *fileContext, r *sharedResource) (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	fd.gemMu.Lock()
	h, ok := fd.gem.byRes[r]
	fd.gemMu.Unlock()
	if ok {
		return h, nil
	}

	// A count above 0 without a handle in the table is a close that waits for
	// the lock. The renderer still has the resource attached to the context.
	if r.holders[c.id] == 0 {
		err := callRenderer(ctx, func(cc stdcontext.Context) error {
			return fd.dev.sharer.AttachResource(cc, c.id, r.id)
		})
		if err != nil {
			if linuxerr.Equals(linuxerr.ERESTARTSYS, err) {
				// The renderer may have attached the resource. A detach request
				// reaches it after the attach request, and it ends in the state
				// of the device.
				fd.dev.detachResource(c.id, r.id)
			} else if fd.dev.lost.Load() || c.lost.Load() {
				return 0, linuxerr.EIO
			}
			return 0, err
		}
	}

	r.refs.Add(1)
	r.blob.incOwner()
	r.holders[c.id]++
	obj := &gemObject{
		resID: r.id,
		size:  r.size,
		blob:  r.blob,
		res:   r,
	}
	fd.gemMu.Lock()
	h = fd.gem.insert(obj)
	fd.gemMu.Unlock()
	if h == 0 {
		r.holders[c.id]--
		if r.holders[c.id] <= 0 {
			delete(r.holders, c.id)
			fd.dev.detachResource(c.id, r.id)
		}
		r.refs.Add(-1) // the DMA buffer file of the caller still holds a reference
		r.blob.decOwner()
		return 0, linuxerr.ENOMEM
	}
	return h, nil
}
