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
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestLoopRegisterDevices verifies the device nodes and the named disks that Register adds.
func TestLoopRegisterDevices(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	if got := Of(f.vfsObj); got != reg {
		t.Fatalf("Of = %p, want %p", got, reg)
	}
	if ctl := f.vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.MISC_MAJOR, controlMinor); ctl != reg {
		t.Fatalf("control device = %T, want the registry", ctl)
	}
	disks := blockdev.Of(f.vfsObj)
	for m := range uint32(initialDevices) {
		lpWantRegistered(t, f, reg, disks, m)
	}
	if reg.Device(initialDevices) != nil {
		t.Fatalf("Device(%d) is not nil before LOOP_CTL_ADD", initialDevices)
	}
	if reg.Device(maxDevices) != nil {
		t.Fatalf("Device(%d) is not nil", maxDevices)
	}

	want := map[string]bool{"loop-control": true}
	for m := range uint32(initialDevices) {
		want[fmt.Sprintf("loop%d", m)] = true
	}
	found := map[string]bool{}
	err := f.vfsObj.ForEachDevice(func(pathname string, _ vfs.DeviceKind, _, _ uint32, perms uint16) error {
		if !want[pathname] {
			return nil
		}
		if perms != 0o660 {
			t.Errorf("%s has mode %#o, want 0660", pathname, perms)
		}
		found[pathname] = true
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	for name := range want {
		if !found[name] {
			t.Errorf("device node %s is not registered", name)
		}
	}
}

// lpWantRegistered fails the test unless the loop device of minor m is in reg, in the VFS of f,
// and in disks.
func lpWantRegistered(t *testing.T, f *lpFixture, reg *Registry, disks *blockdev.Registry, m uint32) {
	t.Helper()
	if reg.Device(m) == nil {
		t.Fatalf("Device(%d) = nil", m)
	}
	if !f.vfsObj.IsDeviceRegistered(vfs.BlockDevice, loopMajor, m) {
		t.Fatalf("block device 7:%d is not registered", m)
	}
	d := disks.Find(fmt.Sprintf("loop%d", m))
	if d == nil {
		t.Fatalf("named disk loop%d is missing", m)
	}
	if d.Major != loopMajor || d.Minor != m || !d.Named() {
		t.Fatalf("loop%d = %d:%d named %v, want 7:%d named", m, d.Major, d.Minor, d.Named(), m)
	}
}

// TestLoopRegisterUndo verifies that a failed Register removes the devices that it added.
func TestLoopRegisterUndo(t *testing.T) {
	f := newLpFixture(t)
	// Block 7:3 is taken, so Register fails after it adds 7:0 to 7:2.
	if err := f.vfsObj.RegisterDevice(vfs.BlockDevice, loopMajor, 3, lpDummy{}, &vfs.RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if _, err := Register(f.vfsObj); err == nil {
		t.Fatalf("Register succeeded with block 7:3 taken")
	}
	if Of(f.vfsObj) != nil {
		t.Fatalf("Of is not nil after a failed Register")
	}
	if f.vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.MISC_MAJOR, controlMinor) {
		t.Fatalf("control device is still registered")
	}
	for m := range uint32(3) {
		if f.vfsObj.IsDeviceRegistered(vfs.BlockDevice, loopMajor, m) {
			t.Fatalf("block device 7:%d is still registered", m)
		}
	}
	if blockdev.Of(f.vfsObj).Find("loop0") != nil {
		t.Fatalf("named disk loop0 is still present")
	}

	f.vfsObj.UnregisterDevice(vfs.BlockDevice, loopMajor, 3, lpDummy{})
	lpRegister(t, f)
}

// TestLoopOf verifies that each VFS has its own registry.
func TestLoopOf(t *testing.T) {
	f := newLpFixture(t)
	other := &vfs.VirtualFilesystem{}
	if err := other.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if Of(f.vfsObj) != nil || Of(other) != nil || Of(nil) != nil {
		t.Fatalf("Of is not nil before Register")
	}
	r1 := lpRegister(t, f)
	r2, err := Register(other)
	if err != nil {
		t.Fatalf("Register(other): %v", err)
	}
	if r1 == r2 {
		t.Fatalf("two VFS objects share one registry")
	}
	if Of(f.vfsObj) != r1 || Of(other) != r2 {
		t.Fatalf("Of does not return the registry of its VFS")
	}
	if _, err := Register(f.vfsObj); err == nil {
		t.Fatalf("second Register on one VFS succeeded")
	}
	if Of(f.vfsObj) != r1 {
		t.Fatalf("a failed second Register replaced the registry")
	}
}

// TestLoopControlAddRows verifies the results of LOOP_CTL_ADD.
func TestLoopControlAddRows(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)

	res, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8", err, nil)
	if res != 8 || reg.Device(8) == nil {
		t.Fatalf("ADD 8 = %d, device 8 present %v", res, reg.Device(8) != nil)
	}
	_, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8 again", err, linuxerr.EEXIST)

	res, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(-1))
	lpWant(t, "ADD -1", err, nil)
	if res != 9 {
		t.Fatalf("ADD -1 = %d, want the lowest free number 9", res)
	}
	res, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(255))
	lpWant(t, "ADD 255", err, nil)
	if res != 255 {
		t.Fatalf("ADD 255 = %d", res)
	}
	_, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(256))
	lpWant(t, "ADD 256", err, linuxerr.ENOSPC)
	_, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(1<<20))
	lpWant(t, "ADD 1<<20", err, linuxerr.ENOSPC)
	res, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(-1))
	lpWant(t, "ADD -1 again", err, nil)
	if res != 10 {
		t.Fatalf("ADD -1 = %d, want 10", res)
	}
}

// TestLoopControlRemoveRows verifies the results of LOOP_CTL_REMOVE.
func TestLoopControlRemoveRows(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)

	_, err := w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(300))
	lpWant(t, "REMOVE 300", err, linuxerr.ENODEV)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(-1))
	lpWant(t, "REMOVE -1", err, linuxerr.ENODEV)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(20))
	lpWant(t, "REMOVE absent 20", err, linuxerr.ENODEV)

	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(7))
	lpWant(t, "REMOVE 7 unbound", err, nil)
	if reg.Device(7) != nil || blockdev.Of(f.vfsObj).Find("loop7") != nil {
		t.Fatalf("device 7 is still present after REMOVE")
	}
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(7))
	lpWant(t, "REMOVE 7 again", err, linuxerr.ENODEV)

	// A bound device gives EBUSY, also when no file of it is open.
	back := lpFile(t, f, "/bound", lpPattern())
	bfd := lpInstall(t, w, back)
	blk0 := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE 0", lpConfigure(t, w, blk0, bfd, 0, Info{}), nil)
	f.release(blk0)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(0))
	lpWant(t, "REMOVE bound 0 without an open file", err, linuxerr.EBUSY)
	if reg.Device(0) == nil {
		t.Fatalf("bound device 0 was removed")
	}
	blk0 = lpBlock(t, f, w, 0)
	_, err = w.ioctl(blk0, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD 0", err, nil)
	f.release(blk0)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(0))
	lpWant(t, "REMOVE unbound closed 0", err, nil)

	// An open device gives EBUSY.
	blk1 := lpBlock(t, f, w, 1)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(1))
	lpWant(t, "REMOVE open 1", err, linuxerr.EBUSY)
	f.release(blk1)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(1))
	lpWant(t, "REMOVE closed 1", err, nil)
}

// TestLoopControlGetFree verifies the results of LOOP_CTL_GET_FREE.
func TestLoopControlGetFree(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)

	res, err := w.ioctl(ctl, LOOP_CTL_GET_FREE, 0)
	lpWant(t, "GET_FREE with 8 free", err, nil)
	if res != 0 {
		t.Fatalf("GET_FREE = %d, want 0", res)
	}

	back := lpFile(t, f, "/free", lpPattern())
	bfd := lpInstall(t, w, back)
	for m := range uint32(initialDevices) {
		blk := lpBlock(t, f, w, m)
		lpWant(t, fmt.Sprintf("CONFIGURE %d", m), lpConfigure(t, w, blk, bfd, 0, Info{}), nil)
		if m == 0 {
			res, err = w.ioctl(ctl, LOOP_CTL_GET_FREE, 0)
			lpWant(t, "GET_FREE with 7 free", err, nil)
			if res != 1 {
				t.Fatalf("GET_FREE after binding 0 = %d, want 1", res)
			}
		}
	}
	res, err = w.ioctl(ctl, LOOP_CTL_GET_FREE, 0)
	lpWant(t, "GET_FREE with all bound", err, nil)
	if res != initialDevices || reg.Device(initialDevices) == nil {
		t.Fatalf("GET_FREE with all bound = %d, want a new device 8", res)
	}
	res, err = w.ioctl(ctl, LOOP_CTL_GET_FREE, 0)
	lpWant(t, "GET_FREE with new unbound device", err, nil)
	if res != initialDevices {
		t.Fatalf("GET_FREE = %d, want the unbound device 8", res)
	}
}

// TestLoopControlManyAdds adds devices until the registry is full.
func TestLoopControlManyAdds(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)

	// Register adds 8 devices. The registry holds 256 devices at most, so 248 adds succeed.
	const attempts = 300
	added := 0
	for i := range attempts {
		res, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(-1))
		if err != nil {
			lpWant(t, fmt.Sprintf("ADD -1 number %d", i), err, linuxerr.ENOSPC)
			continue
		}
		if int(res) != initialDevices+added {
			t.Fatalf("ADD -1 = %d, want %d", res, initialDevices+added)
		}
		added++
	}
	if want := maxDevices - initialDevices; added != want {
		t.Fatalf("%d adds succeeded, want %d", added, want)
	}
	for m := range uint32(maxDevices) {
		if reg.Device(m) == nil {
			t.Fatalf("Device(%d) = nil after the adds", m)
		}
	}
	_, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(-1))
	lpWant(t, "ADD -1 when full", err, linuxerr.ENOSPC)
}

// TestLoopControlUnknownIoctl verifies the error of an unknown ioctl on the control device.
func TestLoopControlUnknownIoctl(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)
	_, err := w.ioctl(ctl, 0x1234, 0)
	lpWant(t, "unknown control ioctl", err, linuxerr.ENOSYS)
}

// TestLoopEvents verifies the event names and their order.
func TestLoopEvents(t *testing.T) {
	f := newLpFixture(t)
	w := f.a
	var mu sync.Mutex
	var events []string
	blockdev.Of(f.vfsObj).SetEventSender(func(_ context.Context, d *blockdev.Device, action string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, action+" "+d.Name)
	})
	want := func(step string, expect ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if fmt.Sprint(events) != fmt.Sprint(expect) {
			t.Fatalf("%s: events = %v, want %v", step, events, expect)
		}
	}

	lpRegister(t, f)
	want("Register")

	ctl := lpControl(t, f, w)
	_, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8", err, nil)
	want("ADD 8", "add loop8")

	_, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8 again", err, linuxerr.EEXIST)
	want("ADD 8 again", "add loop8")

	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(8))
	lpWant(t, "REMOVE 8", err, nil)
	want("REMOVE 8", "add loop8", "remove loop8")

	back := lpFile(t, f, "/events", lpPattern())
	bfd := lpInstall(t, w, back)
	for m := range uint32(initialDevices) {
		blk := lpBlock(t, f, w, m)
		lpWant(t, fmt.Sprintf("CONFIGURE %d", m), lpConfigure(t, w, blk, bfd, 0, Info{}), nil)
	}
	want("CONFIGURE", "add loop8", "remove loop8")

	_, err = w.ioctl(ctl, LOOP_CTL_GET_FREE, 0)
	lpWant(t, "GET_FREE with all bound", err, nil)
	want("GET_FREE with all bound", "add loop8", "remove loop8", "add loop8")

	_, err = w.ioctl(ctl, LOOP_CTL_GET_FREE, 0)
	lpWant(t, "GET_FREE with unbound device", err, nil)
	want("GET_FREE with unbound device", "add loop8", "remove loop8", "add loop8")
}
