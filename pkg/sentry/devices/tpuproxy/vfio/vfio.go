// Copyright 2023 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vfio

import (
	"fmt"
	"path"
	"path/filepath"
	"strconv"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/devutil"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

const (
	// VFIO_MINOR is the VFIO minor number from include/linux/miscdevice.h.
	VFIO_MINOR = 196

	tpuDeviceGroupName  = "vfio"
	vfioDeviceGroupName = "vfio"

	// unmappedHostNum marks a restored tpuDevice that has no backing host VFIO
	// group (for example, a device registered by a container that exited before
	// checkpoint). Using a sentinel avoids adding fields to the savable
	// tpuDevice struct.
	unmappedHostNum = ^uint32(0)
)

var (
	// tpuDeviceRegisterMu serializes TPU VFIO device registration so concurrent
	// registrations share the same dynamically allocated char device major.
	tpuDeviceRegisterMu sync.Mutex
)

// +stateify savable
type tpuproxy struct {
	mu      sync.Mutex                           `state:"nosave"`
	openFDs map[vfs.FileDescriptionImpl]struct{} `state:"nosave"`
	// devices maps guest VFIO group numbers to their registered tpuDevice.
	devices map[uint32]*tpuDevice
}

func (t *tpuproxy) trackFD(fd vfs.FileDescriptionImpl) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.openFDs == nil {
		t.openFDs = make(map[vfs.FileDescriptionImpl]struct{})
	}
	t.openFDs[fd] = struct{}{}
}

func (t *tpuproxy) untrackFD(fd vfs.FileDescriptionImpl) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.openFDs != nil {
		delete(t.openFDs, fd)
	}
}

// AnyDevicesOpen returns true if any TPU/VFIO FDs are currently open.
func AnyDevicesOpen(vfsObj *vfs.VirtualFilesystem) bool {
	tpuproxy := tpuproxyFromVFS(vfsObj)
	if tpuproxy == nil {
		return false
	}
	tpuproxy.mu.Lock()
	defer tpuproxy.mu.Unlock()
	return len(tpuproxy.openFDs) != 0
}

// device implements TPU's vfs.Device for /dev/vfio/[0-9]+
//
// +stateify savable
type tpuDevice struct {
	mu sync.Mutex `state:"nosave"`

	// minor is the device minor number.
	minor uint32
	// num is the guest device number in the dev filesystem (e.g. /dev/vfio/0).
	num uint32
	// hostNum is the host VFIO group number backing this device. It starts equal
	// to num and may be remapped across checkpoint/restore.
	hostNum uint32
	// useDevGofer indicates whether to use device gofer to open the TPU device.
	useDevGofer bool
	// tpuproxy is the TPU proxy object.
	tpuproxy *tpuproxy
}

// Open implements vfs.Device.Open.
func (dev *tpuDevice) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	dev.mu.Lock()
	defer dev.mu.Unlock()

	if dev.hostNum == unmappedHostNum {
		return nil, linuxerr.ENODEV
	}
	devPath := filepath.Join("vfio", strconv.Itoa(int(dev.hostNum)))
	hostFD, containerName, err := openHostFD(ctx, devPath, opts.Flags, dev.useDevGofer)
	if err != nil {
		return nil, err
	}

	fd := &tpuFD{
		hostFD:        int32(hostFD),
		containerName: containerName,
		device:        dev,
	}
	if err := fdnotifier.AddFD(int32(hostFD), &fd.queue); err != nil {
		unix.Close(hostFD)
		return nil, err
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, d, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		fdnotifier.RemoveFD(int32(hostFD))
		unix.Close(hostFD)
		return nil, err
	}
	fd.memmapFile.SetFD(hostFD)
	dev.tpuproxy.trackFD(fd)
	return &fd.vfsfd, nil
}

// device implements vfs.Device for /dev/vfio/vfio.
//
// +stateify savable
type vfioDevice struct {
	// useDevGofer indicates whether to use device gofer to open the VFIO device.
	useDevGofer bool
	// tpuproxy is the TPU proxy object.
	tpuproxy *tpuproxy
}

// Open implements vfs.Device.Open.
func (dev *vfioDevice) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	devPath := filepath.Join("vfio", "vfio")
	hostFD, containerName, err := openHostFD(ctx, devPath, opts.Flags, dev.useDevGofer)
	if err != nil {
		return nil, err
	}
	fd := &vfioFD{
		hostFD:        int32(hostFD),
		containerName: containerName,
		device:        dev,
	}
	if err := fdnotifier.AddFD(int32(hostFD), &fd.queue); err != nil {
		unix.Close(hostFD)
		return nil, err
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, d, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		fdnotifier.RemoveFD(int32(hostFD))
		unix.Close(hostFD)
		return nil, err
	}
	fd.memmapFile.SetFD(hostFD)
	dev.tpuproxy.trackFD(fd)
	return &fd.vfsfd, nil
}

// Register registers the VFIO control device and creates the tpuproxy object.
func Register(vfsObj *vfs.VirtualFilesystem, useDevGofer bool) error {
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.MISC_MAJOR, VFIO_MINOR) {
		return nil
	}
	tpuproxy := &tpuproxy{
		openFDs: make(map[vfs.FileDescriptionImpl]struct{}),
		devices: make(map[uint32]*tpuDevice),
	}
	return vfsObj.RegisterDevice(vfs.CharDevice, linux.MISC_MAJOR, VFIO_MINOR, &vfioDevice{
		useDevGofer: useDevGofer,
		tpuproxy:    tpuproxy,
	}, &vfs.RegisterDeviceOptions{
		GroupName: vfioDeviceGroupName,
		Pathname:  path.Join("vfio", "vfio"),
		FilePerms: 0666,
	})
}

// RegisterTPUDevice registers a TPU VFIO device for hostGroupNum in vfsObj, or
// reuses an existing registered device already backed by hostGroupNum.
func RegisterTPUDevice(vfsObj *vfs.VirtualFilesystem, minor, hostGroupNum uint32, useDevGofer bool) error {
	_, _, err := RegisterTPUDeviceWithGuest(vfsObj, minor, hostGroupNum, useDevGofer)
	return err
}

// RegisterTPUDeviceWithGuest registers a TPU VFIO device for hostGroupNum in
// vfsObj, or reuses an existing registered device already backed by
// hostGroupNum (for example, when a subcontainer starts or restarts after a
// remapped restore). It returns the guest VFIO group number and minor number to
// expose in devtmpfs.
func RegisterTPUDeviceWithGuest(vfsObj *vfs.VirtualFilesystem, minor, hostGroupNum uint32, useDevGofer bool) (uint32, uint32, error) {
	tpuDeviceRegisterMu.Lock()
	defer tpuDeviceRegisterMu.Unlock()

	tpuproxy := tpuproxyFromVFS(vfsObj)
	if tpuproxy == nil {
		return 0, 0, fmt.Errorf("vfio.Register must be called before RegisterTPUDevice")
	}
	if guestNum, guestMinor, ok := findTPUDeviceByHostNum(tpuproxy, hostGroupNum); ok {
		return guestNum, guestMinor, nil
	}
	tpuproxy.mu.Lock()
	existing, guestConflict := tpuproxy.devices[hostGroupNum]
	tpuproxy.mu.Unlock()
	if guestConflict {
		existing.mu.Lock()
		if existing.hostNum == unmappedHostNum {
			existing.hostNum = hostGroupNum
			existing.useDevGofer = useDevGofer
			guestNum, guestMinor := existing.num, existing.minor
			existing.mu.Unlock()
			return guestNum, guestMinor, nil
		}
		existing.mu.Unlock()
		return 0, 0, fmt.Errorf("VFIO guest group %d is already registered for a different host group", hostGroupNum)
	}
	major, err := GetTPUDeviceMajor(vfsObj)
	if err != nil {
		return 0, 0, err
	}
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, major, minor) {
		return 0, 0, fmt.Errorf("VFIO minor %d is already registered for a different TPU device", minor)
	}
	dev := &tpuDevice{
		minor:       minor,
		num:         hostGroupNum,
		hostNum:     hostGroupNum,
		useDevGofer: useDevGofer,
		tpuproxy:    tpuproxy,
	}
	if err := vfsObj.RegisterDevice(vfs.CharDevice, major, minor, dev, &vfs.RegisterDeviceOptions{
		GroupName: tpuDeviceGroupName,
		Pathname:  path.Join("vfio", strconv.Itoa(int(hostGroupNum))),
		FilePerms: 0666,
	}); err != nil {
		return 0, 0, err
	}
	tpuproxy.mu.Lock()
	tpuproxy.devices[hostGroupNum] = dev
	tpuproxy.mu.Unlock()
	return hostGroupNum, minor, nil
}

func findTPUDeviceByHostNum(tp *tpuproxy, targetHostNum uint32) (guestNum, minor uint32, ok bool) {
	// tpuDevice.mu is acquired before tpuproxy.mu (see tpuDevice.Open), so
	// collect the devices before locking each of them.
	tp.mu.Lock()
	devs := make([]*tpuDevice, 0, len(tp.devices))
	for _, dev := range tp.devices {
		devs = append(devs, dev)
	}
	tp.mu.Unlock()
	for _, dev := range devs {
		dev.mu.Lock()
		match := dev.hostNum != unmappedHostNum && dev.hostNum == targetHostNum
		gNum, m := dev.num, dev.minor
		dev.mu.Unlock()
		if match {
			return gNum, m, true
		}
	}
	return 0, 0, false
}

// forEachTPUDevice calls fn with the guest and host VFIO group numbers of
// each registered TPU device.
func forEachTPUDevice(vfsObj *vfs.VirtualFilesystem, fn func(guestNum, hostNum uint32)) {
	tpuproxy := tpuproxyFromVFS(vfsObj)
	if tpuproxy == nil {
		return
	}
	// tpuDevice.mu is acquired before tpuproxy.mu (see tpuDevice.Open), so
	// collect the devices before locking each of them.
	tpuproxy.mu.Lock()
	devs := make([]*tpuDevice, 0, len(tpuproxy.devices))
	for _, dev := range tpuproxy.devices {
		devs = append(devs, dev)
	}
	tpuproxy.mu.Unlock()
	for _, dev := range devs {
		dev.mu.Lock()
		guestNum, hostNum := dev.num, dev.hostNum
		dev.mu.Unlock()
		if hostNum == unmappedHostNum {
			continue
		}
		fn(guestNum, hostNum)
	}
}

// GuestGroupByHostGroup returns a map from current host VFIO group numbers to
// their corresponding guest VFIO group numbers.
func GuestGroupByHostGroup(vfsObj *vfs.VirtualFilesystem) map[uint32]uint32 {
	res := make(map[uint32]uint32)
	forEachTPUDevice(vfsObj, func(guestNum, hostNum uint32) { res[hostNum] = guestNum })
	return res
}

// CurrentTPUDeviceRemapping returns the active guest<->host VFIO group
// remapping registered in vfsObj, or nil if no devices are remapped.
func CurrentTPUDeviceRemapping(vfsObj *vfs.VirtualFilesystem) *TPUDeviceRemapping {
	newByOld := make(map[uint32]uint32)
	oldByNew := make(map[uint32]uint32)
	remapped := false
	forEachTPUDevice(vfsObj, func(guestNum, hostNum uint32) {
		newByOld[guestNum] = hostNum
		oldByNew[hostNum] = guestNum
		if guestNum != hostNum {
			remapped = true
		}
	})
	if !remapped {
		return nil
	}
	return &TPUDeviceRemapping{
		NewGroupByOldGroup: newByOld,
		OldGroupByNewGroup: oldByNew,
	}
}

func tpuproxyFromVFS(vfsObj *vfs.VirtualFilesystem) *tpuproxy {
	devAny := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.MISC_MAJOR, VFIO_MINOR)
	if devAny == nil {
		return nil
	}
	dev, ok := devAny.(*vfioDevice)
	if !ok {
		return nil
	}
	return dev.tpuproxy
}

func openHostFD(ctx context.Context, devName string, flags uint32, useDevGofer bool) (int, string, error) {
	if useDevGofer {
		client := devutil.GoferClientFromContext(ctx)
		if client == nil {
			log.Warningf("devutil.CtxDevGoferClient is not set")
			return -1, "", linuxerr.ENOENT
		}
		fd, err := client.OpenAt(ctx, devName, flags)
		return fd, client.ContainerName(), err
	}
	devPath := filepath.Join("/", "dev", devName)
	openFlags := int(flags&unix.O_ACCMODE | unix.O_NOFOLLOW)
	fd, err := unix.Openat(-1, devPath, openFlags, 0)
	return fd, "", err
}

// GetTPUDeviceMajor returns the shared dynamically allocated major number for
// TPU VFIO devices in vfsObj. The allocation is persisted across restore in VFS.
func GetTPUDeviceMajor(vfsObj *vfs.VirtualFilesystem) (uint32, error) {
	return vfsObj.GetSharedDynamicCharDevMajor(vfs.TPUVFIODeviceMajorKey)
}

// IsVFIOFD returns true if the file description implementation is a TPU VFIO FD.
func IsVFIOFD(fd vfs.FileDescriptionImpl) bool {
	switch fd.(type) {
	case *tpuFD, *vfioFD, *pciDeviceFD:
		return true
	}
	return false
}
