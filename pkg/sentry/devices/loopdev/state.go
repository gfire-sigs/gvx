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

package loopdev

import (
	"io"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

// configFlags holds the flags that Configure accepts.
const configFlags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN | LO_FLAGS_DIRECT_IO

// Backing is the file behind a loop device.
type Backing interface {
	// Size returns the size of the file in bytes.
	Size(ctx context.Context) (uint64, error)
	// ReadAt reads from the file at off.
	ReadAt(ctx context.Context, dst usermem.IOSequence, off int64) (int64, error)
	// WriteAt writes to the file at off.
	WriteAt(ctx context.Context, src usermem.IOSequence, off int64) (int64, error)
	// Writable reports whether the file accepts writes.
	Writable() bool
	// Identity returns the device, inode, and rdev numbers of the file.
	Identity() (dev, ino, rdev uint64)
	// Release drops the reference. The device calls Release exactly once.
	Release(ctx context.Context)
}

// backingRef is one attachment of a backing to a device.
//
// The mu of the device guards refs and detached.
type backingRef struct {
	b Backing
	// writable is the result of Backing.Writable at Configure.
	writable bool
	// refs counts the calls that use the backing.
	refs int
	// detached is true after the device drops the backing.
	detached bool
}

// Device is one loop device.
//
// No method holds mu during a call of the backing.
type Device struct {
	n uint32

	mu sync.Mutex

	// bind is the attached backing. It is nil when the device is unbound.
	bind *backingRef // +checklocks:mu

	// info holds the offset, size limit, file name, and flags of the device.
	// It is zero when the device is unbound.
	info Info // +checklocks:mu

	// blockSize is the block size of the device. It is 512 when the device is unbound.
	blockSize uint32 // +checklocks:mu

	// openers counts the open files of the device.
	openers int // +checklocks:mu

	// mounts counts the live mounts of the device.
	mounts int // +checklocks:mu

	// removed is true after LOOP_CTL_REMOVE took the device out of its registry.
	// A removed device counts no new opener.
	removed bool // +checklocks:mu
}

// NewDevice returns an unbound loop device with device number n.
func NewDevice(n uint32) *Device {
	return &Device{n: n, blockSize: sectorSize}
}

// Configure binds b to d. Configure returns EBUSY when d already holds a backing.
// A block size of zero means 512. The caller keeps b when Configure returns an error.
// A backing that is not writable sets LO_FLAGS_READ_ONLY.
// Configure returns EOVERFLOW when the offset or the size limit is above maxOffset.
// Configure returns ENXIO when d is removed. A removed device has no opener, so only a
// direct call reaches this line. It is a guard.
//
// Configure does not call Backing.Release.
func (d *Device) Configure(ctx context.Context, b Backing, info Info, blockSize uint32) error {
	if blockSize == 0 {
		blockSize = sectorSize
	}
	if !ValidBlockSize(blockSize) {
		return linuxerr.EINVAL
	}
	if info.Flags&^configFlags != 0 {
		return linuxerr.EINVAL
	}
	if info.Offset > maxOffset || info.SizeLimit > maxOffset {
		return linuxerr.EOVERFLOW
	}
	// Query the backing before taking mu. No method holds mu during a call of the backing.
	writable := b.Writable()

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.removed {
		return linuxerr.ENXIO
	}
	if d.bind != nil {
		return linuxerr.EBUSY
	}
	flags := info.Flags
	if !writable {
		flags |= LO_FLAGS_READ_ONLY
	}
	d.bind = &backingRef{b: b, writable: writable}
	d.info = Info{
		Offset:    info.Offset,
		SizeLimit: info.SizeLimit,
		FileName:  info.FileName,
		Flags:     flags,
	}
	d.blockSize = blockSize
	return nil
}

// SetStatus changes the offset, the size limit, and the file name of d.
// SetStatus sets or clears autoclear. It sets partscan but never clears it.
// SetStatus keeps every other flag. It returns ENXIO when d is unbound.
// SetStatus returns EOVERFLOW when the offset or the size limit is above maxOffset, and it changes nothing then.
// SetStatus does not call the backing.
func (d *Device) SetStatus(info Info) error {
	if info.Offset > maxOffset || info.SizeLimit > maxOffset {
		return linuxerr.EOVERFLOW
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return linuxerr.ENXIO
	}
	kept := d.info.Flags &^ (LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN)
	autoclear := info.Flags & LO_FLAGS_AUTOCLEAR
	partscan := (d.info.Flags | info.Flags) & LO_FLAGS_PARTSCAN
	d.info.Offset = info.Offset
	d.info.SizeLimit = info.SizeLimit
	d.info.FileName = info.FileName
	d.info.Flags = kept | autoclear | partscan
	return nil
}

// Status returns the state of d. The identity fields come from the backing.
// The Number field is the device number. Status returns ENXIO when d is unbound.
func (d *Device) Status(ctx context.Context) (Info, error) {
	ref, info := d.acquire()
	if ref == nil {
		return Info{}, linuxerr.ENXIO
	}
	defer d.unref(ctx, ref)
	info.Device, info.Inode, info.RDevice = ref.b.Identity()
	info.Number = d.n
	return info, nil
}

// Clear unbinds d. When another opener or a mount holds d, Clear sets autoclear and returns nil.
// The caller of Clear usually holds one opener. Clear returns ENXIO when d is unbound.
func (d *Device) Clear(ctx context.Context) error {
	d.mu.Lock()
	if d.bind == nil {
		d.mu.Unlock()
		return linuxerr.ENXIO
	}
	if d.openers > 1 || d.mounts > 0 {
		d.info.Flags |= LO_FLAGS_AUTOCLEAR
		d.mu.Unlock()
		return nil
	}
	ref := d.detachLocked()
	d.mu.Unlock()
	if ref != nil {
		ref.b.Release(ctx)
	}
	return nil
}

// Open counts one more opener of d. The file code does not call Open. loopNode.Open
// calls openUnlessRemoved, which returns ENXIO for a removed device. Open ignores
// the removed flag. The state tests use it.
func (d *Device) Open() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.openers++
}

// Close drops one opener of d. The last Close unbinds d when autoclear is on and no mount holds d.
func (d *Device) Close(ctx context.Context) {
	d.mu.Lock()
	if d.openers > 0 {
		d.openers--
	}
	ref := d.detachIfAutoclearLocked()
	d.mu.Unlock()
	if ref != nil {
		ref.b.Release(ctx)
	}
}

// MountRef is one mount of a loop device. A mount keeps the backing bound.
type MountRef struct {
	d *Device

	// released is true after the first call of Release.
	// The mu of the device guards it.
	released bool
}

// Mount adds a mount to d. Mount returns ENXIO when d is unbound.
func (d *Device) Mount(ctx context.Context) (*MountRef, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return nil, linuxerr.ENXIO
	}
	d.mounts++
	return &MountRef{d: d}, nil
}

// Release drops the mount. A second call does nothing.
// The last Release unbinds the device when autoclear is on and no opener holds the device.
func (r *MountRef) Release(ctx context.Context) {
	d := r.d
	d.mu.Lock()
	if r.released {
		d.mu.Unlock()
		return
	}
	r.released = true
	d.mounts--
	ref := d.detachIfAutoclearLocked()
	d.mu.Unlock()
	if ref != nil {
		ref.b.Release(ctx)
	}
}

// ReadAt reads from the backing at off. The read stays inside the capacity of d.
// ReadAt at or past the capacity returns zero bytes and io.EOF. A read across the end is cut.
// ReadAt returns EINVAL when off is negative and ENXIO when d is unbound.
func (d *Device) ReadAt(ctx context.Context, dst usermem.IOSequence, off int64) (int64, error) {
	if off < 0 {
		return 0, linuxerr.EINVAL
	}
	ref, info := d.acquire()
	if ref == nil {
		return 0, linuxerr.ENXIO
	}
	defer d.unref(ctx, ref)
	size, err := ref.b.Size(ctx)
	if err != nil {
		return 0, err
	}
	capacity := Capacity(boundedSize(size), info.Offset, info.SizeLimit)
	if uint64(off) >= capacity {
		return 0, io.EOF
	}
	n := min(uint64(dst.NumBytes()), capacity-uint64(off))
	return ref.b.ReadAt(ctx, dst.TakeFirst64(int64(n)), int64(info.Offset+uint64(off)))
}

// WriteAt writes to the backing at off. The write stays inside the capacity of d.
// WriteAt returns EPERM when d is read only and ENOSPC at or past the capacity.
// A write across the end is cut. WriteAt returns EINVAL when off is negative and ENXIO when d is unbound.
func (d *Device) WriteAt(ctx context.Context, src usermem.IOSequence, off int64) (int64, error) {
	if off < 0 {
		return 0, linuxerr.EINVAL
	}
	ref, info := d.acquire()
	if ref == nil {
		return 0, linuxerr.ENXIO
	}
	defer d.unref(ctx, ref)
	if info.Flags&LO_FLAGS_READ_ONLY != 0 {
		return 0, linuxerr.EPERM
	}
	size, err := ref.b.Size(ctx)
	if err != nil {
		return 0, err
	}
	capacity := Capacity(boundedSize(size), info.Offset, info.SizeLimit)
	if uint64(off) >= capacity {
		return 0, linuxerr.ENOSPC
	}
	n := min(uint64(src.NumBytes()), capacity-uint64(off))
	return ref.b.WriteAt(ctx, src.TakeFirst64(int64(n)), int64(info.Offset+uint64(off)))
}

// Capacity returns the size in bytes that d shows. It returns zero when d is unbound.
func (d *Device) Capacity(ctx context.Context) (uint64, error) {
	ref, info := d.acquire()
	if ref == nil {
		return 0, nil
	}
	defer d.unref(ctx, ref)
	size, err := ref.b.Size(ctx)
	if err != nil {
		return 0, err
	}
	return Capacity(boundedSize(size), info.Offset, info.SizeLimit), nil
}

// boundedSize returns the size that the device uses for a backing of size bytes.
// A size above maxOffset becomes maxOffset, so every int64 position stays non-negative.
func boundedSize(size uint64) uint64 {
	if size > maxOffset {
		return maxOffset
	}
	return size
}

// BlockSize returns the block size of d. It is 512 when d is unbound.
func (d *Device) BlockSize() uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.blockSize
}

// ReadOnly reports whether d is read only.
func (d *Device) ReadOnly() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.info.Flags&LO_FLAGS_READ_ONLY != 0
}

// SetReadOnly sets or clears the read-only flag of d.
// On an unbound device, SetReadOnly returns nil and has no lasting effect.
// SetReadOnly(false) returns EACCES when the backing is not writable.
func (d *Device) SetReadOnly(ro bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return nil
	}
	if !ro {
		if !d.bind.writable {
			return linuxerr.EACCES
		}
		d.info.Flags &^= LO_FLAGS_READ_ONLY
		return nil
	}
	d.info.Flags |= LO_FLAGS_READ_ONLY
	return nil
}

// SetBlockSize sets the block size of d. It returns ENXIO when d is unbound.
// It returns EINVAL when ValidBlockSize rejects n.
func (d *Device) SetBlockSize(n uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return linuxerr.ENXIO
	}
	if !ValidBlockSize(n) {
		return linuxerr.EINVAL
	}
	d.blockSize = n
	return nil
}

// SetDirectIO sets or clears the direct I/O flag of d. It returns ENXIO when d is unbound.
// gvx always does buffered I/O, so the flag changes only the status that LOOP_GET_STATUS64
// reports.
func (d *Device) SetDirectIO(on bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return linuxerr.ENXIO
	}
	if on {
		d.info.Flags |= LO_FLAGS_DIRECT_IO
	} else {
		d.info.Flags &^= LO_FLAGS_DIRECT_IO
	}
	return nil
}

// Bound reports whether a backing is attached to d.
func (d *Device) Bound() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bind != nil
}

// acquire takes a reference to the attached backing and copies the state of d.
// It returns a nil reference when d is unbound. The caller passes a non-nil reference to unref.
func (d *Device) acquire() (*backingRef, Info) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return nil, Info{}
	}
	d.bind.refs++
	return d.bind, d.info
}

// unref drops a reference from acquire. The caller does not hold mu.
// unref releases the backing when d detached it and this was the last reference.
func (d *Device) unref(ctx context.Context, ref *backingRef) {
	d.mu.Lock()
	ref.refs--
	last := ref.refs == 0 && ref.detached
	d.mu.Unlock()
	if last {
		ref.b.Release(ctx)
	}
}

// detachLocked removes the attached backing from d and resets d to unbound.
// It returns the backing when no call uses it. The caller then releases the backing after it unlocks mu.
// Otherwise, the last call that uses the backing releases it in unref.
//
// +checklocks:d.mu
func (d *Device) detachLocked() *backingRef {
	ref := d.bind
	d.bind = nil
	d.info = Info{}
	d.blockSize = sectorSize
	ref.detached = true
	if ref.refs > 0 {
		return nil
	}
	return ref
}

// detachIfAutoclearLocked unbinds d when autoclear is on and no opener or mount holds d.
// It returns the backing to release after the caller unlocks mu, as detachLocked does.
//
// +checklocks:d.mu
func (d *Device) detachIfAutoclearLocked() *backingRef {
	if d.bind == nil || d.info.Flags&LO_FLAGS_AUTOCLEAR == 0 || d.openers > 0 || d.mounts > 0 {
		return nil
	}
	return d.detachLocked()
}
