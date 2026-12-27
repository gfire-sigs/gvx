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
	"bytes"
	"encoding/binary"
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// syncFileFD is a sync file: a descriptor that becomes readable when each of
// its fences signals. It serves SYNC_IOC_FILE_INFO and SYNC_IOC_MERGE, and it
// cannot be read or written.
//
// The file holds references to its fences only. For each fence that was
// active at creation, a callback of the file sits on the queue of the fence
// from newSyncFile until Release. One waiter.Entry can sit on one queue only,
// so each fence gets its own callback, and the file has its own queue.
type syncFileFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	// dev is the device of the fences. It is nil only for a file that a test
	// makes without a device. A merge and an input fence accept only a file
	// of their own device.
	dev *Device
	// name is the name that SYNC_IOC_FILE_INFO gives. Its last byte is 0.
	name [syncNameLen]byte
	// fences holds at least one fence. The slice never changes after
	// newSyncFile.
	fences []*fence
	// waits[i] is the callback of fences[i]. The slice never changes after
	// newSyncFile.
	waits []syncFileWait
	// unsignaled counts the fences whose callback did not run yet. The file
	// is readable when it is 0.
	unsignaled atomicbitops.Int64
	// queue holds the waiters of poll, epoll, and the input fence wait of
	// EXECBUFFER.
	queue waiter.Queue
}

var _ vfs.FileDescriptionImpl = (*syncFileFD)(nil)

// syncFileWait is the callback of one sync file on the queue of one fence.
type syncFileWait struct {
	sf    *syncFileFD
	entry waiter.Entry
	// registered is set when entry sits on the queue of the fence. It is set
	// before the file is published, and it never changes after that.
	registered bool
	// done is set by the first run of fire.
	done atomicbitops.Bool
}

// NotifyEvent implements waiter.EventListener.NotifyEvent. It runs with the
// queue of the fence read-locked.
func (w *syncFileWait) NotifyEvent(waiter.EventMask) {
	w.fire()
}

// fire counts the signal of the fence of w once. The last fence of the file
// wakes the waiters of the file.
func (w *syncFileWait) fire() {
	if w.done.CompareAndSwap(false, true) && w.sf.unsignaled.Add(-1) == 0 {
		w.sf.queue.Notify(waiter.ReadableEvents)
	}
}

// newSyncFile returns a new sync file with one reference. The file holds
// fences, which must not be empty, and d is their device. The file keeps at
// most syncNameLen-1 bytes of name.
func newSyncFile(ctx context.Context, vfsObj *vfs.VirtualFilesystem, d *Device, name string, fences []*fence) (*vfs.FileDescription, error) {
	vd := vfsObj.NewAnonVirtualDentry("sync_file")
	defer vd.DecRef(ctx)

	sf := &syncFileFD{
		dev:    d,
		fences: fences,
		waits:  make([]syncFileWait, len(fences)),
	}
	copy(sf.name[:syncNameLen-1], name)
	sf.unsignaled.Store(int64(len(fences)))
	if err := sf.vfsfd.Init(sf, linux.O_RDONLY, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
	}); err != nil {
		return nil, err
	}

	// Init succeeded, so Release runs once and removes each callback.
	for i, f := range fences {
		w := &sf.waits[i]
		w.sf = sf
		w.entry.Init(w, waiter.ReadableEvents)
		if f.signaled.Load() {
			w.fire()
			continue
		}
		if d != nil && d.syncFileRegisterHook != nil {
			d.syncFileRegisterHook(f)
		}
		f.queue.EventRegister(&w.entry)
		w.registered = true
		// A signal between the first reading and EventRegister did not
		// notify the entry, so read the state again.
		if f.signaled.Load() {
			w.fire()
		}
	}
	return &sf.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release. It removes each callback
// of the file from the queue of its fence. A fence stays in its pending list
// until it signals.
func (sf *syncFileFD) Release(context.Context) {
	for i := range sf.waits {
		if sf.waits[i].registered {
			sf.fences[i].queue.EventUnregister(&sf.waits[i].entry)
		}
	}
}

// Readiness implements waiter.Waitable.Readiness.
func (sf *syncFileFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if sf.unsignaled.Load() == 0 {
		return mask & waiter.ReadableEvents
	}
	return 0
}

// EventRegister implements waiter.Waitable.EventRegister.
func (sf *syncFileFD) EventRegister(e *waiter.Entry) error {
	sf.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (sf *syncFileFD) EventUnregister(e *waiter.Entry) {
	sf.queue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (sf *syncFileFD) Epollable() bool {
	return true
}

// waitSignaled blocks until each fence of sf signals. An interrupt of the task
// ends the wait with ERESTARTSYS.
func (sf *syncFileFD) waitSignaled(ctx context.Context) error {
	if sf.unsignaled.Load() == 0 {
		return nil
	}
	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	sf.queue.EventRegister(&e)
	defer sf.queue.EventUnregister(&e)
	for sf.unsignaled.Load() != 0 {
		if err := ctx.Block(ch); err != nil {
			return linuxerr.ERESTARTSYS
		}
	}
	return nil
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. Every request other than
// SYNC_IOC_FILE_INFO and SYNC_IOC_MERGE gives ENOTTY. That includes
// SYNC_IOC_SET_DEADLINE and the two requests of the old Android interface.
func (sf *syncFileFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	switch args[1].Uint() {
	case cmdSyncFileInfo:
		return 0, sf.fileInfo(ctx, uio, args[2].Pointer())
	case cmdSyncMerge:
		return 0, sf.merge(ctx, uio, args[2].Pointer())
	default:
		return 0, linuxerr.ENOTTY
	}
}

// fenceObjName returns the obj_name of f: its context and its ring. The
// longest name has 20 bytes.
func fenceObjName(f *fence) string {
	return fmt.Sprintf("ctx%d-ring%d", f.ctxID, f.ring)
}

// putName writes name to the name field at the start of b. It writes at most
// syncNameLen-1 bytes, so the field ends with a zero byte.
func putName(b []byte, name string) {
	field := b[:syncNameLen]
	clear(field)
	copy(field[:syncNameLen-1], name)
}

// fileInfo serves SYNC_IOC_FILE_INFO. The reply gives the name, the status of
// the file, and the count of its fences in num_fences. With a nonzero
// num_fences in the request, the call also writes at most num_fences records
// at the address in sync_fence_info. The status of the file is 1 when every
// fence signaled, and 0 otherwise.
func (sf *syncFileFD) fileInfo(ctx context.Context, uio usermem.IO, addr hostarch.Addr) error {
	var info [syncFileInfoSize]byte
	if _, err := uio.CopyIn(ctx, addr, info[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	le := binary.LittleEndian
	if le.Uint32(info[syncFileInfoFlagsOff:]) != 0 || le.Uint32(info[syncFileInfoPadOff:]) != 0 {
		return linuxerr.EINVAL
	}
	count := len(sf.fences)
	records := count
	if want := le.Uint32(info[syncFileInfoNumFencesOff:]); uint64(want) < uint64(count) {
		records = int(want)
	}

	// One reading of each fence gives both the records and the status, so
	// the status of the file agrees with the records.
	status := int32(syncStatusSignaled)
	buf := make([]byte, records*syncFenceInfoSize)
	for i, f := range sf.fences {
		ns, signaled := f.signalTime()
		if !signaled {
			status = syncStatusActive
		}
		if i >= records {
			continue
		}
		rec := buf[i*syncFenceInfoSize : (i+1)*syncFenceInfoSize]
		putName(rec[syncFenceInfoObjNameOff:], fenceObjName(f))
		putName(rec[syncFenceInfoDriverNameOff:], syncDriverName)
		if signaled {
			le.PutUint32(rec[syncFenceInfoStatusOff:], syncStatusSignaled)
			le.PutUint64(rec[syncFenceInfoTimestampOff:], uint64(ns))
		}
	}
	if records > 0 {
		if _, err := uio.CopyOut(ctx, hostarch.Addr(le.Uint64(info[syncFileInfoFencesOff:])), buf, usermem.IOOpts{}); err != nil {
			return linuxerr.EFAULT
		}
	}

	copy(info[syncFileInfoNameOff:syncFileInfoNameOff+syncNameLen], sf.name[:])
	le.PutUint32(info[syncFileInfoStatusOff:], uint32(status))
	le.PutUint32(info[syncFileInfoNumFencesOff:], uint32(count))
	if _, err := uio.CopyOut(ctx, addr, info[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// merge serves SYNC_IOC_MERGE. fd2 must name a sync file of the same device.
// A descriptor that is not open gives EBADF, and a file of another kind or
// device gives EINVAL. The new file holds the fences that mergeFences selects,
// under the name of the request. It gets a new descriptor with close-on-exec,
// and the reply gives that descriptor in fence.
func (sf *syncFileFD) merge(ctx context.Context, uio usermem.IO, addr hostarch.Addr) error {
	var data [syncMergeDataSize]byte
	if _, err := uio.CopyIn(ctx, addr, data[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	le := binary.LittleEndian
	if le.Uint32(data[syncMergeFlagsOff:]) != 0 || le.Uint32(data[syncMergePadOff:]) != 0 {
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
	file, _ := fdt.Get(int32(le.Uint32(data[syncMergeFD2Off:])))
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(ctx)
	other, ok := file.Impl().(*syncFileFD)
	if !ok || sf.dev == nil || other.dev != sf.dev {
		return linuxerr.EINVAL
	}

	fences, err := mergeFences(sf.fences, other.fences)
	if err != nil {
		return err
	}
	name := data[syncMergeNameOff : syncMergeNameOff+syncNameLen]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	merged, err := newSyncFile(ctx, sf.dev.vfs, sf.dev, string(name), fences)
	if err != nil {
		return err
	}
	defer merged.DecRef(ctx)
	n, err := fdt.NewFD(ctx, 0, merged, kernel.FDFlags{CloseOnExec: true})
	if err != nil {
		return err
	}
	le.PutUint32(data[syncMergeFenceOff:], uint32(n))
	if _, err := uio.CopyOut(ctx, addr, data[:], usermem.IOOpts{}); err != nil {
		// The guest cannot learn the descriptor, so the call removes it.
		fdt.RemoveIf(ctx, func(candidate *vfs.FileDescription, _ kernel.FDFlags) bool {
			return candidate == merged
		})
		return linuxerr.EFAULT
	}
	return nil
}

// mergeFences returns the fences of a merge of a and b, in the order of a and
// then b. It drops each fence that signaled. A ring signals in ID order. So of
// the committed fences of one context and ring, it keeps the largest ID. It
// keeps each fence that is not committed yet, because a failed submit can
// signal it before the earlier fences of its ring. When every fence signaled,
// the result holds the fence with the latest signal time. A result above
// maxSyncFileFences gives ENOMEM.
//
// The state of a fence can change during the call. So the call reads the
// state of each distinct fence once, also when a and b both hold it.
func mergeFences(a, b []*fence) ([]*fence, error) {
	m := fenceMerge{
		seen:   make(map[*fence]struct{}, len(a)+len(b)),
		newest: make(map[ringKey]int),
	}
	for _, list := range [2][]*fence{a, b} {
		for _, f := range list {
			m.add(f)
		}
	}
	if len(m.out) == 0 {
		return []*fence{m.latest}, nil
	}
	if len(m.out) > maxSyncFileFences {
		return nil, linuxerr.ENOMEM
	}
	return m.out, nil
}

// ringKey names one ring of one context.
type ringKey struct {
	ctxID uint32
	ring  uint32
}

// fenceMerge is the state of one mergeFences call.
type fenceMerge struct {
	out      []*fence            // the active fences of the result
	seen     map[*fence]struct{} // the fences that add got
	newest   map[ringKey]int     // index in out of the committed fence of a ring
	latest   *fence              // the signaled fence with the latest signal time
	latestNS int64               // the signal time of latest
}

// add puts f into the merge. It reads the state of f only at the first call
// with f.
func (m *fenceMerge) add(f *fence) {
	if _, dup := m.seen[f]; dup {
		return
	}
	m.seen[f] = struct{}{}
	if ns, signaled := f.signalTime(); signaled {
		if m.latest == nil || ns > m.latestNS {
			m.latest, m.latestNS = f, ns
		}
		return
	}
	if !f.committed.Load() {
		m.out = append(m.out, f)
		return
	}
	k := ringKey{ctxID: f.ctxID, ring: f.ring}
	i, ok := m.newest[k]
	if !ok {
		m.newest[k] = len(m.out)
		m.out = append(m.out, f)
		return
	}
	if m.out[i].id < f.id {
		m.out[i] = f
	}
}
