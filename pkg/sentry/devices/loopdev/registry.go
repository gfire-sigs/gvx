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
	"fmt"
	"sync/atomic"
	"weak"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

const (
	// loopMajor is the block major of the loop devices.
	loopMajor = 7
	// controlMinor is the minor number of /dev/loop-control in the misc major.
	controlMinor = 237
	// maxDevices is the number of loop devices that a Registry holds.
	maxDevices = 256
	// initialDevices is the number of loop devices that Register adds.
	initialDevices = 8
	// devicePerms is the mode of the device nodes of the loop devices.
	devicePerms = 0o660
)

// Registry holds the loop devices of one VFS.
//
// The lock order is the numbered list below. A path takes its locks in ascending order.
//
//  0. Registry.evMu. add, getFree, and remove hold it from before rule 1 until after the
//     event is sent. The events of one registry therefore reach the event sender in the
//     order of the calls, so an add and a remove of one device arrive in order. The open
//     path of a device does not take it. A write to a uevent file of the sys package sends its
//     event without evMu. That event carries no state of the registry, so its place among the
//     add and remove events is not defined. The sys package cannot take evMu, because an import
//     of loopdev by sys forms a cycle with the tests of loopdev.
//  1. Registry.mu. Register, add, getFree, remove, and bind hold it.
//  2. devicesMu of the VFS. RegisterDevice and UnregisterDevice take it for writing.
//     vfs.OpenDeviceSpecialFile takes it for reading and calls Open while it holds it.
//  3. The mu of blockdev.Registry. AddNamed and Remove take it.
//  4. blockFile.offMu, the position lock of one open file. Read, Write, and Seek take it.
//  5. Device.mu. It is a leaf lock: no other lock is taken while it is held. Sysfs calls
//     Device.backingInfo under a sysfs lock. That order is allowed, because Device.mu
//     calls nothing else.
//  6. The locks of a backing file. A path takes them only when no lock of this package is held.
//
// The one exception to rule 6 is blockFile.offMu. Read, Write, and Seek hold it during the
// backing call, as Linux holds the position lock of a file during a read or a write. No
// other lock of this package is held during such a call, and no path takes offMu while it
// holds Device.mu or Registry.mu.
//
// devicesMu may be held when Open runs, so Open takes Device.mu only. No code that runs
// under devicesMu takes Registry.mu. Registry.mu is never held during a call of a backing
// file or during a send of an event.
//
// During a send of an event, this package holds only Registry.evMu. The event sender
// takes its own sequence mutex, and then the multicast table lock of the network
// namespace. Both come after rule 0 and before the locks of the sockets.
type Registry struct {
	// vfs is the VFS of the registry. The VFS holds the registry, so the registry holds
	// the VFS weakly.
	vfs weak.Pointer[vfs.VirtualFilesystem]
	// disks holds the named disks of the VFS. Register sets it before the registry is shared.
	disks *blockdev.Registry

	// evMu is rule 0 of the lock order. It orders the events of the registry.
	evMu sync.Mutex

	mu sync.Mutex
	// devs holds the loop devices by minor number. A nil entry marks a free number.
	devs [maxDevices]*loopDevice // +checklocks:mu
}

// loopDevice is one loop device of a Registry. It holds the state of the device and
// the state that its open files share.
type loopDevice struct {
	reg   *Registry
	minor uint32
	// dev is the state of the device. Its methods take their own locks.
	dev *Device
	// disk is the named disk of the device. Register and add set it before the device is shared.
	disk *blockdev.Device
	// readAhead is the read-ahead value of the device in sectors. BLKRASET sets it.
	readAhead atomic.Uint64
}

// Register adds the control device and the first 8 loop devices to vfsObj. When a step
// fails, Register removes the steps before it, and it returns the error.
func Register(vfsObj *vfs.VirtualFilesystem) (*Registry, error) {
	r := &Registry{vfs: weak.Make(vfsObj), disks: blockdev.Of(vfsObj)}
	if err := vfsObj.RegisterDevice(vfs.CharDevice, linux.MISC_MAJOR, controlMinor, r, &vfs.RegisterDeviceOptions{
		GroupName: "misc",
		Pathname:  "loop-control",
		FilePerms: devicePerms,
	}); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for minor := range uint32(initialDevices) {
		if _, err := r.attachLocked(vfsObj, minor); err != nil {
			for m := range minor {
				r.detachLocked(vfsObj, r.devs[m])
			}
			vfsObj.UnregisterDevice(vfs.CharDevice, linux.MISC_MAJOR, controlMinor, r)
			return nil, err
		}
	}
	return r, nil
}

// Of returns the registry of vfsObj, or nil when Register has not added one to vfsObj.
func Of(vfsObj *vfs.VirtualFilesystem) *Registry {
	if vfsObj == nil {
		return nil
	}
	r, _ := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.MISC_MAJOR, controlMinor).(*Registry)
	return r
}

// Device returns the state of the loop device with the minor number, or nil.
func (r *Registry) Device(minor uint32) *Device {
	if minor >= maxDevices {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if lp := r.devs[minor]; lp != nil {
		return lp.dev
	}
	return nil
}

// attachLocked adds the loop device with the minor number to vfsObj and to the named disks.
// It returns an error when the device number or the name is in use. The caller holds r.mu.
//
// +checklocks:r.mu
func (r *Registry) attachLocked(vfsObj *vfs.VirtualFilesystem, minor uint32) (*loopDevice, error) {
	name := fmt.Sprintf("loop%d", minor)
	lp := &loopDevice{reg: r, minor: minor, dev: NewDevice(minor)}
	if err := vfsObj.RegisterDevice(vfs.BlockDevice, loopMajor, minor, loopNode{lp: lp}, &vfs.RegisterDeviceOptions{
		GroupName: "loop",
		Pathname:  name,
		FilePerms: devicePerms,
	}); err != nil {
		return nil, err
	}
	disk, err := r.disks.AddNamed(blockdev.NamedOptions{
		Name:        name,
		Major:       loopMajor,
		Minor:       minor,
		Order:       int(minor),
		Sectors:     lp.sectors,
		ReadOnly:    lp.dev.ReadOnly,
		Backing:     lp.dev.backingInfo,
		BackingPath: lp.backingPath,
	})
	if err != nil {
		vfsObj.UnregisterDevice(vfs.BlockDevice, loopMajor, minor, loopNode{lp: lp})
		return nil, err
	}
	lp.disk = disk
	r.devs[minor] = lp
	return lp, nil
}

// detachLocked removes lp from vfsObj and from the named disks. The caller holds r.mu.
// The caller verifies that lp is not in use.
//
// +checklocks:r.mu
func (r *Registry) detachLocked(vfsObj *vfs.VirtualFilesystem, lp *loopDevice) {
	vfsObj.UnregisterDevice(vfs.BlockDevice, loopMajor, lp.minor, loopNode{lp: lp})
	r.disks.Remove(lp.disk)
	r.devs[lp.minor] = nil
}

// freeMinorLocked returns the lowest minor number without a device. The caller holds r.mu.
//
// +checklocks:r.mu
func (r *Registry) freeMinorLocked() (uint32, bool) {
	for m := range r.devs {
		if r.devs[m] == nil {
			return uint32(m), true
		}
	}
	return 0, false
}

// deviceLocked returns the loop device with the number n, or nil. The caller holds r.mu.
//
// +checklocks:r.mu
func (r *Registry) deviceLocked(n int32) *loopDevice {
	if n < 0 || n >= maxDevices {
		return nil
	}
	return r.devs[n]
}

// addNumberLocked adds the device that LOOP_CTL_ADD names. A negative n selects the lowest
// free number. The caller holds r.mu.
//
// +checklocks:r.mu
func (r *Registry) addNumberLocked(vfsObj *vfs.VirtualFilesystem, n int32) (*loopDevice, error) {
	switch {
	case n < 0:
		minor, ok := r.freeMinorLocked()
		if !ok {
			return nil, linuxerr.ENOSPC
		}
		return r.attachLocked(vfsObj, minor)
	case n >= maxDevices:
		return nil, linuxerr.ENOSPC
	case r.devs[n] != nil:
		return nil, linuxerr.EEXIST
	default:
		return r.attachLocked(vfsObj, uint32(n))
	}
}

// add adds the loop device that LOOP_CTL_ADD names, and it sends the event "add".
// It returns the number of the device.
func (r *Registry) add(ctx context.Context, n int32) (int32, error) {
	vfsObj := r.vfs.Value()
	if vfsObj == nil {
		return 0, linuxerr.ENODEV
	}
	r.evMu.Lock()
	defer r.evMu.Unlock()
	r.mu.Lock()
	lp, err := r.addNumberLocked(vfsObj, n)
	r.mu.Unlock()
	if err != nil {
		return 0, err
	}
	r.disks.SendEvent(ctx, lp.disk, "add")
	return int32(lp.minor), nil
}

// getFreeLocked returns the lowest unbound device. When every device is bound, it adds a
// device and reports that it did. The caller holds r.mu.
//
// +checklocks:r.mu
func (r *Registry) getFreeLocked(vfsObj *vfs.VirtualFilesystem) (*loopDevice, bool, error) {
	for m := range r.devs {
		if lp := r.devs[m]; lp != nil && !lp.dev.Bound() {
			return lp, false, nil
		}
	}
	minor, ok := r.freeMinorLocked()
	if !ok {
		return nil, false, linuxerr.ENOSPC
	}
	lp, err := r.attachLocked(vfsObj, minor)
	if err != nil {
		return nil, false, err
	}
	return lp, true, nil
}

// getFree returns the number of the lowest unbound loop device. It adds a device, and it
// sends the event "add", when every device is bound.
func (r *Registry) getFree(ctx context.Context) (int32, error) {
	vfsObj := r.vfs.Value()
	if vfsObj == nil {
		return 0, linuxerr.ENODEV
	}
	// The call takes evMu before it knows whether it adds a device, so it takes evMu on
	// every call.
	r.evMu.Lock()
	defer r.evMu.Unlock()
	r.mu.Lock()
	lp, added, err := r.getFreeLocked(vfsObj)
	r.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if added {
		r.disks.SendEvent(ctx, lp.disk, "add")
	}
	return int32(lp.minor), nil
}

// remove removes the loop device that LOOP_CTL_REMOVE names, and it sends the event "remove".
// It returns EBUSY when the device is bound, open, or mounted.
func (r *Registry) remove(ctx context.Context, n int32) error {
	vfsObj := r.vfs.Value()
	if vfsObj == nil {
		return linuxerr.ENODEV
	}
	r.evMu.Lock()
	defer r.evMu.Unlock()
	r.mu.Lock()
	lp := r.deviceLocked(n)
	if lp == nil {
		r.mu.Unlock()
		return linuxerr.ENODEV
	}
	// removeIfIdle marks the device as removed under Device.mu. An open that
	// starts after this point gets ENXIO, so no opener can appear between the
	// idle test and the unregistration.
	if !lp.dev.removeIfIdle() {
		r.mu.Unlock()
		return linuxerr.EBUSY
	}
	r.detachLocked(vfsObj, lp)
	r.mu.Unlock()
	r.disks.SendEvent(ctx, lp.disk, "remove")
	return nil
}

// bind binds the file of b to lp with the information info and the block size blockSize.
// It releases the reference of b when the bind fails. The caller holds no lock.
//
// Registry.mu serializes the binds, so that closesCycle sees a stable chain.
// Configure calls fileBacking.Writable while the lock is held. That method returns a value
// that was stored when the backing was made, and it calls no file. The release runs outside
// Registry.mu, because it can run a loop device.
func (lp *loopDevice) bind(ctx context.Context, b *fileBacking, info Info, blockSize uint32) error {
	r := lp.reg
	r.mu.Lock()
	var err error
	if closesCycle(b.loop, lp.dev) {
		err = linuxerr.EINVAL
	} else {
		err = lp.dev.Configure(ctx, b, info, blockSize)
	}
	r.mu.Unlock()
	if err != nil {
		b.Release(ctx)
	}
	return err
}

// closesCycle reports whether binding the device target to the loop device start closes a
// cycle. A cycle exists when the chain of bindings from start reaches target. The chain
// cannot grow during the walk, because only bind adds a link and bind holds Registry.mu.
// The caller holds Registry.mu.
func closesCycle(start *loopDevice, target *Device) bool {
	cur := start
	for range maxDevices + 1 {
		if cur == nil {
			return false
		}
		if cur.dev == target {
			return true
		}
		cur = cur.dev.boundLoop()
	}
	// A chain longer than the number of devices has a cycle.
	return true
}

// sectors returns the capacity of the device in sectors of 512 bytes. The named disk
// calls it without a context, so the backing gets a background context.
func (lp *loopDevice) sectors() uint64 {
	size, err := lp.dev.Capacity(context.Background())
	if err != nil {
		return 0
	}
	return size / sectorSize
}

// boundLoop returns the loop device of the file that d is bound to. It returns nil when d
// is unbound or when its backing is not a loop device.
func (d *Device) boundLoop() *loopDevice {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return nil
	}
	b, ok := d.bind.b.(*fileBacking)
	if !ok {
		return nil
	}
	return b.loop
}

// removeIfIdle marks d as removed when d is neither bound, open, nor mounted. It returns
// true in that case. Otherwise it changes nothing and returns false. It takes Device.mu only.
func (d *Device) removeIfIdle() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind != nil || d.openers > 0 || d.mounts > 0 {
		return false
	}
	d.removed = true
	return true
}

// openUnlessRemoved counts one more opener of d. It returns ENXIO when d is removed.
// The caller may hold devicesMu of the VFS, so this method takes Device.mu only.
func (d *Device) openUnlessRemoved() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.removed {
		return linuxerr.ENXIO
	}
	d.openers++
	return nil
}
