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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// lpCtlFrom runs a control ioctl on ctl from any goroutine. The control ioctls need no task.
func lpCtlFrom(ctx context.Context, ctl *vfs.FileDescription, cmd uint32, n int32) (uintptr, error) {
	return ctl.Ioctl(ctx, nil, 0, arch.SyscallArguments{{}, {Value: uintptr(cmd)}, {Value: uintptr(n)}})
}

// lpConfigureFrom runs LOOP_CONFIGURE on blk with the descriptor fd of worker w. It returns
// the errors instead of failing the test, so a goroutine other than the test goroutine may
// call it. The worker must be used by one goroutine only.
func lpConfigureFrom(w *lpWorker, blk *vfs.FileDescription, fd int32) error {
	var err error
	w.run(func(task *kernel.Task) {
		_, err = task.CopyOutBytes(w.scratch, lpConfigBytes(fd, 0, Info{}))
	})
	if err != nil {
		return err
	}
	_, err = w.ioctl(blk, LOOP_CONFIGURE, w.scratch)
	return err
}

// lpRunning reports whether stop is still open.
func lpRunning(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return false
	default:
		return true
	}
}

// TestLoopOpenDuringAddRemove runs opens, adds, removes, binds, reads, and clears at the same
// time. The goroutines must finish within 10 seconds, and the backing file must hold no
// reference after the devices are unbound.
func TestLoopOpenDuringAddRemove(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	ctl := lpControl(t, f, f.a)
	ctx := auth.ContextWithCredentials(f.sctx, f.creds)

	// Each binder has its own worker, and the worker has its own descriptor of the backing file.
	back := lpFile(t, f, "/stress", lpPattern())
	binders := []*lpWorker{f.newWorker(t), f.newWorker(t)}
	backFD := make([]int32, len(binders))
	for i, bw := range binders {
		backFD[i] = lpInstall(t, bw, back)
	}
	baseRefs := back.ReadRefs()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	// binds and reads count the successful calls of the binders. The counts are logged only.
	var binds, reads atomic.Int64
	// Four openers open and close loop0 and loop1 through OpenDeviceSpecialFile.
	for g := range 4 {
		minor := uint32(g % 2)
		wg.Go(func() {
			for lpRunning(stop) {
				fd, err := f.vfsObj.OpenDeviceSpecialFile(ctx, f.root.Mount(), f.root.Dentry(), vfs.BlockDevice, loopMajor, minor, &vfs.OpenOptions{Flags: linux.O_RDWR})
				if err != nil {
					t.Errorf("open of loop%d: %v", minor, err)
					return
				}
				fd.DecRef(ctx)
			}
		})
	}
	// Two goroutines add and remove devices 10 and 11.
	for _, n := range []int32{10, 11} {
		wg.Go(func() {
			for lpRunning(stop) {
				if res, err := lpCtlFrom(ctx, ctl, LOOP_CTL_ADD, n); err != nil || int32(res) != n {
					t.Errorf("ADD %d = %d, %v", n, int32(res), err)
					return
				}
				if _, err := lpCtlFrom(ctx, ctl, LOOP_CTL_REMOVE, n); err != nil {
					t.Errorf("REMOVE %d: %v", n, err)
					return
				}
			}
		})
	}
	// Two binders bind loop0 or loop1 to the backing file, read from it, and clear it. Their
	// errors are allowed, because another goroutine may hold the device.
	for i := range binders {
		bw := binders[i]
		fd := backFD[i]
		wg.Go(func() {
			for n := 0; lpRunning(stop); n++ {
				minor := uint32((n + i) % 2)
				blk, err := f.vfsObj.OpenDeviceSpecialFile(ctx, f.root.Mount(), f.root.Dentry(), vfs.BlockDevice, loopMajor, minor, &vfs.OpenOptions{Flags: linux.O_RDWR})
				if err != nil {
					t.Errorf("open of loop%d for a binder: %v", minor, err)
					return
				}
				if lpConfigureFrom(bw, blk, fd) == nil {
					binds.Add(1)
					if _, err := lpPRead(bw, blk, 0, 512); err == nil {
						reads.Add(1)
					}
					_, _ = bw.ioctl(blk, LOOP_CLR_FD, 0)
				}
				blk.DecRef(ctx)
			}
		})
	}

	time.Sleep(2 * time.Second)
	close(stop)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock")
	}

	t.Logf("binders: %d successful binds, %d successful reads", binds.Load(), reads.Load())

	// Unbind both devices. The test holds the last opener of each device, so the clear unbinds it.
	for minor := range uint32(2) {
		blk := lpBlock(t, f, binders[0], minor)
		if _, err := binders[0].ioctl(blk, LOOP_CLR_FD, 0); err != nil && err != linuxerr.ENXIO {
			t.Fatalf("LOOP_CLR_FD of loop%d: %v", minor, err)
		}
		f.release(blk)
		if reg.Device(minor).Bound() {
			t.Fatalf("loop%d is still bound at the end", minor)
		}
	}
	if got := back.ReadRefs(); got != baseRefs {
		t.Fatalf("reference leak: the backing file holds %d references at the end, want %d", got, baseRefs)
	}
}

// TestLoopRemoveAndOpenNode verifies that LOOP_CTL_REMOVE refuses an open device, and that a
// removed device refuses a new open, also through a device object that was kept before the removal.
func TestLoopRemoveAndOpenNode(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)
	ctx := auth.ContextWithCredentials(f.sctx, f.creds)

	_, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8", err, nil)
	node := f.vfsObj.GetRegisteredDevice(vfs.BlockDevice, loopMajor, 8)
	if node == nil {
		t.Fatalf("block device 7:8 is not registered after ADD 8")
	}

	blk := lpBlock(t, f, w, 8)
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(8))
	lpWant(t, "REMOVE of an open device", err, linuxerr.EBUSY)
	f.release(blk)

	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(8))
	lpWant(t, "REMOVE after the last close", err, nil)
	if f.vfsObj.IsDeviceRegistered(vfs.BlockDevice, loopMajor, 8) {
		t.Fatalf("block device 7:8 is still registered after REMOVE")
	}

	// The device object that the test kept refuses a new open.
	_, err = node.Open(ctx, f.root.Mount(), f.root.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	lpWant(t, "Open of a removed device object", err, linuxerr.ENXIO)
	_, err = f.vfsObj.OpenDeviceSpecialFile(ctx, f.root.Mount(), f.root.Dentry(), vfs.BlockDevice, loopMajor, 8, &vfs.OpenOptions{Flags: linux.O_RDWR})
	lpWant(t, "OpenDeviceSpecialFile of a removed minor", err, linuxerr.ENXIO)

	// A new ADD 8 creates a new device. The old device object still refuses opens.
	_, err = w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8 again", err, nil)
	fresh := f.vfsObj.GetRegisteredDevice(vfs.BlockDevice, loopMajor, 8)
	if fresh == nil || fresh == node {
		t.Fatalf("ADD 8 again did not create a new device")
	}
	_, err = node.Open(ctx, f.root.Mount(), f.root.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
	lpWant(t, "Open of the old device object after ADD", err, linuxerr.ENXIO)
	fd, err := f.vfsObj.OpenDeviceSpecialFile(ctx, f.root.Mount(), f.root.Dentry(), vfs.BlockDevice, loopMajor, 8, &vfs.OpenOptions{Flags: linux.O_RDWR})
	lpWant(t, "OpenDeviceSpecialFile of the new device", err, nil)
	fd.DecRef(ctx)
}
