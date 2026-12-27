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
	"bytes"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fakeBacking is an in-memory Backing for the tests.
//
// Each call counts once. A call that arrives after Release counts in afterRelease.
type fakeBacking struct {
	writable       bool
	dev, ino, rdev uint64

	// block, when not nil, holds each ReadAt until the test closes it.
	// Each ReadAt sends one value on entered before it waits on block.
	block   chan struct{}
	entered chan struct{}

	// onRelease, when not nil, runs during Release. No lock is held then.
	onRelease func()

	// size, when not zero, is the size that Size reports instead of len(data).
	size uint64
	// sizeErr, readErr, and writeErr, when not nil, make Size, ReadAt, and WriteAt return that error.
	sizeErr, readErr, writeErr error

	mu           sync.Mutex
	data         []byte
	calls        int
	releases     int
	afterRelease int
	lastOff      int64
	lastLen      int64
}

// newFakeBacking returns a fake backing of size bytes. Byte i holds the value byte(i).
func newFakeBacking(size int, writable bool) *fakeBacking {
	f := &fakeBacking{writable: writable, dev: 11, ino: 22, rdev: 33, data: make([]byte, size)}
	for i := range f.data {
		f.data[i] = byte(i)
	}
	return f
}

// enter counts one call. The caller holds f.mu.
func (f *fakeBacking) enter() {
	f.calls++
	if f.releases > 0 {
		f.afterRelease++
	}
}

// stats returns the number of calls, the number of Release calls, and the number of calls after Release.
func (f *fakeBacking) stats() (calls, releases, afterRelease int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.releases, f.afterRelease
}

// releaseCount returns the number of Release calls.
func (f *fakeBacking) releaseCount() int {
	_, releases, _ := f.stats()
	return releases
}

// Size implements Backing.Size.
func (f *fakeBacking) Size(ctx context.Context) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enter()
	if f.sizeErr != nil {
		return 0, f.sizeErr
	}
	if f.size != 0 {
		return f.size, nil
	}
	return uint64(len(f.data)), nil
}

// ReadAt implements Backing.ReadAt.
func (f *fakeBacking) ReadAt(ctx context.Context, dst usermem.IOSequence, off int64) (int64, error) {
	if f.block != nil {
		f.entered <- struct{}{}
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enter()
	f.lastOff = off
	f.lastLen = int64(dst.NumBytes())
	if f.readErr != nil {
		return 0, f.readErr
	}
	if off < 0 || off > int64(len(f.data)) {
		return 0, linuxerr.EINVAL
	}
	n, err := dst.CopyOut(ctx, f.data[off:])
	return int64(n), err
}

// WriteAt implements Backing.WriteAt.
func (f *fakeBacking) WriteAt(ctx context.Context, src usermem.IOSequence, off int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enter()
	f.lastOff = off
	f.lastLen = int64(src.NumBytes())
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	if off < 0 || off > int64(len(f.data)) {
		return 0, linuxerr.EINVAL
	}
	n, err := src.CopyIn(ctx, f.data[off:])
	return int64(n), err
}

// Writable implements Backing.Writable.
func (f *fakeBacking) Writable() bool {
	return f.writable
}

// Identity implements Backing.Identity.
func (f *fakeBacking) Identity() (dev, ino, rdev uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enter()
	return f.dev, f.ino, f.rdev
}

// Release implements Backing.Release.
func (f *fakeBacking) Release(ctx context.Context) {
	f.mu.Lock()
	f.releases++
	f.mu.Unlock()
	if f.onRelease != nil {
		f.onRelease()
	}
}

// newDeviceWith returns a device that holds a fake backing of size bytes.
// The device calls Device.Bound from each Release, so a Release under the lock of the device blocks.
func newDeviceWith(t *testing.T, size int, writable bool, info Info) (*Device, *fakeBacking) {
	t.Helper()
	d := NewDevice(0)
	f := newFakeBacking(size, writable)
	f.onRelease = func() { d.Bound() }
	if err := d.Configure(context.Background(), f, info, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return d, f
}

// newConfigured returns a device with a writable fake backing of 4096 bytes and the given flags.
func newConfigured(t *testing.T, flags uint32) (*Device, *fakeBacking) {
	t.Helper()
	return newDeviceWith(t, 4096, true, Info{Flags: flags})
}

// receive waits for one value on ch. It fails the test when no value arrives in five seconds.
// A timeout means that a call did not return, for example because it waits for a lock.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		var zero T
		t.Fatalf("%s did not return within 5 seconds; a lock may be held", what)
		return zero
	}
}

// callWithTimeout runs fn on another goroutine and returns the error of fn.
func callWithTimeout(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- fn()
	}()
	return receive[error](t, done, what)
}

// clearWithTimeout runs d.Clear with a timeout.
func clearWithTimeout(t *testing.T, d *Device) error {
	t.Helper()
	return callWithTimeout(t, "Clear", func() error {
		return d.Clear(context.Background())
	})
}

// closeWithTimeout runs d.Close with a timeout.
func closeWithTimeout(t *testing.T, d *Device) {
	t.Helper()
	callWithTimeout(t, "Close", func() error {
		d.Close(context.Background())
		return nil
	})
}

// releaseWithTimeout runs m.Release with a timeout.
func releaseWithTimeout(t *testing.T, m *MountRef) {
	t.Helper()
	callWithTimeout(t, "MountRef.Release", func() error {
		m.Release(context.Background())
		return nil
	})
}

// mountOf mounts d and fails the test on error.
func mountOf(t *testing.T, d *Device) *MountRef {
	t.Helper()
	m, err := d.Mount(context.Background())
	if err != nil {
		t.Fatalf("Mount: %v", err)
	}
	return m
}

// statusOf returns the Status of d and fails the test on error.
func statusOf(t *testing.T, d *Device) Info {
	t.Helper()
	info, err := d.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return info
}

// errIn reports whether err is one of the values in allowed. A nil value in allowed matches a nil err.
func errIn(err error, allowed ...error) bool {
	return slices.Contains(allowed, err)
}

// TestStateUnbound tests the errors and the defaults of a device without a backing.
func TestStateUnbound(t *testing.T) {
	ctx := context.Background()
	d := NewDevice(3)

	if _, err := d.Status(ctx); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("Status = %v, want ENXIO", err)
	}
	if err := d.SetStatus(Info{}); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("SetStatus = %v, want ENXIO", err)
	}
	if err := d.Clear(ctx); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("Clear = %v, want ENXIO", err)
	}
	if _, err := d.Mount(ctx); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("Mount = %v, want ENXIO", err)
	}
	buf := make([]byte, 16)
	if _, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 0); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("ReadAt = %v, want ENXIO", err)
	}
	if _, err := d.WriteAt(ctx, usermem.BytesIOSequence(buf), 0); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("WriteAt = %v, want ENXIO", err)
	}
	if err := d.SetBlockSize(4096); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("SetBlockSize = %v, want ENXIO", err)
	}
	if size, err := d.Capacity(ctx); size != 0 || err != nil {
		t.Errorf("Capacity = %d, %v, want 0, nil", size, err)
	}
	if got := d.BlockSize(); got != 512 {
		t.Errorf("BlockSize = %d, want 512", got)
	}
	if d.ReadOnly() {
		t.Error("ReadOnly = true, want false")
	}
	if err := d.SetReadOnly(true); err != nil {
		t.Errorf("SetReadOnly(true) = %v, want nil", err)
	}
	if d.ReadOnly() {
		t.Error("ReadOnly = true after SetReadOnly on an unbound device, want no lasting effect")
	}
	d.Open()
	closeWithTimeout(t, d)
	if d.Bound() {
		t.Error("Bound = true after Open and Close, want false")
	}
}

// TestStateConfigureRejects tests that a rejected Configure keeps the backing of the caller.
func TestStateConfigureRejects(t *testing.T) {
	ctx := context.Background()

	for _, bs := range []uint32{1, 300, 8192} {
		t.Run(fmt.Sprintf("block size %d", bs), func(t *testing.T) {
			d := NewDevice(0)
			f := newFakeBacking(4096, true)
			if err := d.Configure(ctx, f, Info{}, bs); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("Configure = %v, want EINVAL", err)
			}
			if d.Bound() {
				t.Error("Bound = true after a rejected Configure, want false")
			}
			if n := f.releaseCount(); n != 0 {
				t.Errorf("Release calls = %d, want 0: the caller keeps the backing", n)
			}
		})
	}

	for _, flags := range []uint32{2, 0x100, 1 << 31} {
		t.Run(fmt.Sprintf("flags %#x", flags), func(t *testing.T) {
			d := NewDevice(0)
			f := newFakeBacking(4096, true)
			if err := d.Configure(ctx, f, Info{Flags: flags}, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("Configure = %v, want EINVAL", err)
			}
			if n := f.releaseCount(); n != 0 {
				t.Errorf("Release calls = %d, want 0: the caller keeps the backing", n)
			}
		})
	}

	t.Run("bound device", func(t *testing.T) {
		d, first := newConfigured(t, 0)
		second := newFakeBacking(4096, true)
		if err := d.Configure(ctx, second, Info{}, 0); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Fatalf("Configure on a bound device = %v, want EBUSY", err)
		}
		if n := second.releaseCount(); n != 0 {
			t.Errorf("Release calls on the rejected backing = %d, want 0", n)
		}
		if n := first.releaseCount(); n != 0 {
			t.Errorf("Release calls on the bound backing = %d, want 0", n)
		}
		if !d.Bound() {
			t.Error("Bound = false after EBUSY, want true")
		}
	})
}

// TestStateConfigureDefaults tests the block size and the read-only state that Configure sets.
func TestStateConfigureDefaults(t *testing.T) {
	ctx := context.Background()

	t.Run("block size zero means 512", func(t *testing.T) {
		d := NewDevice(0)
		if err := d.Configure(ctx, newFakeBacking(4096, true), Info{}, 0); err != nil {
			t.Fatalf("Configure: %v", err)
		}
		if got := d.BlockSize(); got != 512 {
			t.Errorf("BlockSize = %d, want 512", got)
		}
	})

	for _, bs := range []uint32{512, 1024, 2048, 4096} {
		t.Run(fmt.Sprintf("block size %d", bs), func(t *testing.T) {
			d := NewDevice(0)
			if err := d.Configure(ctx, newFakeBacking(4096, true), Info{}, bs); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			if got := d.BlockSize(); got != bs {
				t.Errorf("BlockSize = %d, want %d", got, bs)
			}
		})
	}

	t.Run("writable backing is not read only", func(t *testing.T) {
		d, _ := newDeviceWith(t, 4096, true, Info{})
		if d.ReadOnly() {
			t.Error("ReadOnly = true for a writable backing, want false")
		}
	})

	t.Run("backing that is not writable sets read only", func(t *testing.T) {
		d, _ := newDeviceWith(t, 4096, false, Info{})
		if !d.ReadOnly() {
			t.Error("ReadOnly = false for a backing that is not writable, want true")
		}
		if info := statusOf(t, d); info.Flags&LO_FLAGS_READ_ONLY == 0 {
			t.Errorf("Flags = %#x, want LO_FLAGS_READ_ONLY", info.Flags)
		}
	})

	t.Run("read only flag on a writable backing", func(t *testing.T) {
		d, _ := newConfigured(t, LO_FLAGS_READ_ONLY)
		if !d.ReadOnly() {
			t.Error("ReadOnly = false with LO_FLAGS_READ_ONLY, want true")
		}
	})
}

// TestStateStatusFields tests that Status takes the identity from the backing and the rest from the device.
func TestStateStatusFields(t *testing.T) {
	d := NewDevice(7)
	f := newFakeBacking(4096, true)
	name := testFileName("system.img")
	info := Info{
		Device: 99, Inode: 98, RDevice: 97,
		Offset: 512, SizeLimit: 1024, Number: 96,
		Flags: LO_FLAGS_AUTOCLEAR, FileName: name,
	}
	if err := d.Configure(context.Background(), f, info, 4096); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	want := Info{
		Device: 11, Inode: 22, RDevice: 33,
		Offset: 512, SizeLimit: 1024, Number: 7,
		Flags: LO_FLAGS_AUTOCLEAR, FileName: name,
	}
	if got := statusOf(t, d); got != want {
		t.Errorf("Status = %+v, want %+v", got, want)
	}
}

// TestStateSetStatusFlags tests which flags SetStatus sets and clears.
func TestStateSetStatusFlags(t *testing.T) {
	t.Run("autoclear can be set and cleared", func(t *testing.T) {
		d, _ := newConfigured(t, 0)
		if err := d.SetStatus(Info{Flags: LO_FLAGS_AUTOCLEAR}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		if statusOf(t, d).Flags&LO_FLAGS_AUTOCLEAR == 0 {
			t.Error("autoclear is not set after SetStatus with autoclear")
		}
		if err := d.SetStatus(Info{}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		if statusOf(t, d).Flags&LO_FLAGS_AUTOCLEAR != 0 {
			t.Error("autoclear is set after SetStatus without autoclear")
		}
	})

	t.Run("partscan can be set and not cleared", func(t *testing.T) {
		d, _ := newConfigured(t, 0)
		if err := d.SetStatus(Info{Flags: LO_FLAGS_PARTSCAN}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		if statusOf(t, d).Flags&LO_FLAGS_PARTSCAN == 0 {
			t.Error("partscan is not set after SetStatus with partscan")
		}
		if err := d.SetStatus(Info{}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		if statusOf(t, d).Flags&LO_FLAGS_PARTSCAN == 0 {
			t.Error("partscan is cleared by SetStatus, want it to stay set")
		}
	})

	t.Run("read only does not change", func(t *testing.T) {
		d, _ := newConfigured(t, 0)
		if err := d.SetStatus(Info{Flags: LO_FLAGS_READ_ONLY | LO_FLAGS_DIRECT_IO}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		if d.ReadOnly() {
			t.Error("ReadOnly = true after SetStatus, want false")
		}
		if statusOf(t, d).Flags&LO_FLAGS_DIRECT_IO != 0 {
			t.Error("direct I/O is set after SetStatus, want it unchanged")
		}
	})

	t.Run("read only and direct I/O stay", func(t *testing.T) {
		d, _ := newConfigured(t, LO_FLAGS_READ_ONLY|LO_FLAGS_DIRECT_IO)
		if err := d.SetStatus(Info{}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		flags := statusOf(t, d).Flags
		if flags&(LO_FLAGS_READ_ONLY|LO_FLAGS_DIRECT_IO) != LO_FLAGS_READ_ONLY|LO_FLAGS_DIRECT_IO {
			t.Errorf("Flags = %#x after SetStatus, want read only and direct I/O to stay", flags)
		}
		if !d.ReadOnly() {
			t.Error("ReadOnly = false after SetStatus, want true")
		}
	})

	t.Run("offset and file name change without a backing call", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		before, _, _ := f.stats()
		if err := d.SetStatus(Info{Offset: 512, SizeLimit: 1024, FileName: testFileName("new.img")}); err != nil {
			t.Fatalf("SetStatus: %v", err)
		}
		after, _, _ := f.stats()
		if after != before {
			t.Errorf("backing calls = %d after SetStatus, want %d", after, before)
		}
		got := statusOf(t, d)
		if got.Offset != 512 || got.SizeLimit != 1024 || got.FileName != testFileName("new.img") {
			t.Errorf("Status = Offset %d, SizeLimit %d, want 512 and 1024 with the new file name", got.Offset, got.SizeLimit)
		}
	})
}

// TestStateClear tests the unbinding rules of Clear.
func TestStateClear(t *testing.T) {
	t.Run("one opener unbinds", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		d.Open()
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear = %v, want nil", err)
		}
		if d.Bound() {
			t.Error("Bound = true after Clear, want false")
		}
		if n := f.releaseCount(); n != 1 {
			t.Errorf("Release calls = %d, want 1", n)
		}
		closeWithTimeout(t, d)
		if n := f.releaseCount(); n != 1 {
			t.Errorf("Release calls = %d after Close of an unbound device, want 1", n)
		}
	})

	t.Run("no opener unbinds", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear = %v, want nil", err)
		}
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d, want false and 1", d.Bound(), f.releaseCount())
		}
	})

	t.Run("other opener sets autoclear", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		d.Open()
		d.Open()
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear = %v, want nil", err)
		}
		if !d.Bound() || f.releaseCount() != 0 {
			t.Fatalf("Bound = %t, Release calls = %d, want true and 0 with two openers", d.Bound(), f.releaseCount())
		}
		if statusOf(t, d).Flags&LO_FLAGS_AUTOCLEAR == 0 {
			t.Error("autoclear is not set after Clear with two openers")
		}
		closeWithTimeout(t, d)
		if !d.Bound() {
			t.Fatal("Bound = false after the first Close, want true")
		}
		closeWithTimeout(t, d)
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d after the last Close, want false and 1", d.Bound(), f.releaseCount())
		}
	})

	t.Run("mount sets autoclear", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		d.Open()
		m := mountOf(t, d)
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear = %v, want nil", err)
		}
		if !d.Bound() || f.releaseCount() != 0 {
			t.Fatalf("Bound = %t, Release calls = %d, want true and 0 with a mount", d.Bound(), f.releaseCount())
		}
		if statusOf(t, d).Flags&LO_FLAGS_AUTOCLEAR == 0 {
			t.Error("autoclear is not set after Clear with a mount")
		}
		releaseWithTimeout(t, m)
		if !d.Bound() {
			t.Fatal("Bound = false after the mount release, want true: the opener still holds it")
		}
		closeWithTimeout(t, d)
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d after Close, want false and 1", d.Bound(), f.releaseCount())
		}
	})
}

// TestStateAutoclearOpenerAndMount tests that autoclear waits for the last opener and the last mount.
func TestStateAutoclearOpenerAndMount(t *testing.T) {
	t.Run("close first", func(t *testing.T) {
		d, f := newConfigured(t, LO_FLAGS_AUTOCLEAR)
		d.Open()
		m := mountOf(t, d)
		closeWithTimeout(t, d)
		if !d.Bound() || f.releaseCount() != 0 {
			t.Fatalf("Bound = %t, Release calls = %d after Close with a mount, want true and 0", d.Bound(), f.releaseCount())
		}
		releaseWithTimeout(t, m)
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d after the last mount release, want false and 1", d.Bound(), f.releaseCount())
		}
	})

	t.Run("release first", func(t *testing.T) {
		d, f := newConfigured(t, LO_FLAGS_AUTOCLEAR)
		d.Open()
		m := mountOf(t, d)
		releaseWithTimeout(t, m)
		if !d.Bound() || f.releaseCount() != 0 {
			t.Fatalf("Bound = %t, Release calls = %d after release with an opener, want true and 0", d.Bound(), f.releaseCount())
		}
		closeWithTimeout(t, d)
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d after the last Close, want false and 1", d.Bound(), f.releaseCount())
		}
	})
}

// TestStateMountRelease tests Mount and the idempotent MountRef.Release.
func TestStateMountRelease(t *testing.T) {
	t.Run("release is idempotent", func(t *testing.T) {
		d, f := newConfigured(t, LO_FLAGS_AUTOCLEAR)
		d.Open()
		m1 := mountOf(t, d)
		m2 := mountOf(t, d)
		releaseWithTimeout(t, m1)
		releaseWithTimeout(t, m1)
		closeWithTimeout(t, d)
		if !d.Bound() || f.releaseCount() != 0 {
			t.Fatalf("Bound = %t, Release calls = %d: a second Release must not drop the other mount", d.Bound(), f.releaseCount())
		}
		releaseWithTimeout(t, m2)
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d after the last mount release, want false and 1", d.Bound(), f.releaseCount())
		}
	})

	t.Run("last release without autoclear keeps the device", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		m := mountOf(t, d)
		releaseWithTimeout(t, m)
		if !d.Bound() || f.releaseCount() != 0 {
			t.Errorf("Bound = %t, Release calls = %d, want true and 0 without autoclear", d.Bound(), f.releaseCount())
		}
	})

	t.Run("last release with autoclear and no opener unbinds", func(t *testing.T) {
		d, f := newConfigured(t, LO_FLAGS_AUTOCLEAR)
		m := mountOf(t, d)
		releaseWithTimeout(t, m)
		if d.Bound() || f.releaseCount() != 1 {
			t.Errorf("Bound = %t, Release calls = %d, want false and 1", d.Bound(), f.releaseCount())
		}
	})
}

// TestStateReadAt tests the bounds, the cut at the end, and the offset of ReadAt.
func TestStateReadAt(t *testing.T) {
	ctx := context.Background()

	t.Run("negative offset", func(t *testing.T) {
		d, _ := newDeviceWith(t, 1000, true, Info{})
		if _, err := d.ReadAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), -1); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("ReadAt(-1) = %v, want EINVAL", err)
		}
	})

	t.Run("full read inside the capacity", func(t *testing.T) {
		d, f := newDeviceWith(t, 1000, true, Info{})
		buf := make([]byte, 512)
		n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 0)
		if n != 512 || err != nil {
			t.Fatalf("ReadAt = %d, %v, want 512, nil", n, err)
		}
		if !bytes.Equal(buf, f.data[:512]) {
			t.Error("ReadAt returned bytes that differ from the backing")
		}
	})

	t.Run("read across the end is cut to the capacity", func(t *testing.T) {
		d, f := newDeviceWith(t, 1000, true, Info{})
		buf := make([]byte, 500)
		n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 300)
		if n != 212 || err != nil {
			t.Fatalf("ReadAt(300, 500 bytes) = %d, %v, want 212, nil", n, err)
		}
		if !bytes.Equal(buf[:212], f.data[300:512]) {
			t.Error("ReadAt returned bytes that differ from the backing")
		}
	})

	t.Run("read at the capacity gives EOF", func(t *testing.T) {
		d, _ := newDeviceWith(t, 1000, true, Info{})
		for _, off := range []int64{512, 4000} {
			n, err := d.ReadAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), off)
			if n != 0 || err != io.EOF {
				t.Errorf("ReadAt(%d) = %d, %v, want 0, io.EOF", off, n, err)
			}
		}
	})

	t.Run("offset and size limit", func(t *testing.T) {
		d, f := newDeviceWith(t, 4096, true, Info{Offset: 512, SizeLimit: 1024})
		buf := make([]byte, 2048)
		n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 0)
		if n != 1024 || err != nil {
			t.Fatalf("ReadAt = %d, %v, want 1024, nil", n, err)
		}
		if f.lastOff != 512 {
			t.Errorf("backing offset = %d, want 512", f.lastOff)
		}
		if !bytes.Equal(buf[:1024], f.data[512:1536]) {
			t.Error("ReadAt returned bytes that differ from the backing")
		}
		if n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 1024); n != 0 || err != io.EOF {
			t.Errorf("ReadAt(1024) = %d, %v, want 0, io.EOF", n, err)
		}
	})
}

// TestStateWriteAt tests the read-only rule, the bounds, and the cut at the end of WriteAt.
func TestStateWriteAt(t *testing.T) {
	ctx := context.Background()

	t.Run("negative offset", func(t *testing.T) {
		d, _ := newDeviceWith(t, 1000, true, Info{})
		if _, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), -1); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("WriteAt(-1) = %v, want EINVAL", err)
		}
	})

	t.Run("read only gives EPERM", func(t *testing.T) {
		d, f := newDeviceWith(t, 1000, true, Info{Flags: LO_FLAGS_READ_ONLY})
		if _, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Errorf("WriteAt on a read-only device = %v, want EPERM", err)
		}
		if n := f.releaseCount(); n != 0 {
			t.Errorf("Release calls = %d, want 0", n)
		}
	})

	t.Run("full write inside the capacity", func(t *testing.T) {
		d, f := newDeviceWith(t, 1000, true, Info{})
		src := bytes.Repeat([]byte{0xAA}, 512)
		n, err := d.WriteAt(ctx, usermem.BytesIOSequence(src), 0)
		if n != 512 || err != nil {
			t.Fatalf("WriteAt = %d, %v, want 512, nil", n, err)
		}
		if !bytes.Equal(f.data[:512], src) {
			t.Error("the backing does not hold the written bytes")
		}
		if f.data[512] != byte(512%256) {
			t.Error("WriteAt changed a byte beyond the capacity")
		}
	})

	t.Run("write across the end is cut to the capacity", func(t *testing.T) {
		d, f := newDeviceWith(t, 1000, true, Info{})
		src := bytes.Repeat([]byte{0xBB}, 100)
		n, err := d.WriteAt(ctx, usermem.BytesIOSequence(src), 500)
		if n != 12 || err != nil {
			t.Fatalf("WriteAt(500, 100 bytes) = %d, %v, want 12, nil", n, err)
		}
		if !bytes.Equal(f.data[500:512], bytes.Repeat([]byte{0xBB}, 12)) {
			t.Error("the backing does not hold the written bytes")
		}
		if f.data[512] != byte(512%256) {
			t.Error("WriteAt changed a byte beyond the capacity")
		}
	})

	t.Run("write at the capacity gives ENOSPC", func(t *testing.T) {
		d, _ := newDeviceWith(t, 1000, true, Info{})
		if _, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 512); !linuxerr.Equals(linuxerr.ENOSPC, err) {
			t.Errorf("WriteAt(512) = %v, want ENOSPC", err)
		}
	})

	t.Run("offset is added to the backing position", func(t *testing.T) {
		d, f := newDeviceWith(t, 4096, true, Info{Offset: 512})
		if _, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 8); err != nil {
			t.Fatalf("WriteAt: %v", err)
		}
		if f.lastOff != 520 {
			t.Errorf("backing offset = %d, want 520", f.lastOff)
		}
	})
}

// TestStateCapacity tests the capacity that Capacity reports for several layouts.
func TestStateCapacity(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		size int
		info Info
		want uint64
	}{
		{name: "whole file", size: 4096, want: 4096},
		{name: "cut to a multiple of 512", size: 1000, want: 512},
		{name: "offset", size: 4096, info: Info{Offset: 512}, want: 3584},
		{name: "size limit", size: 4096, info: Info{SizeLimit: 1024}, want: 1024},
		{name: "offset beyond the file", size: 4096, info: Info{Offset: 5000}, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := newDeviceWith(t, tc.size, true, tc.info)
			got, err := d.Capacity(ctx)
			if err != nil || got != tc.want {
				t.Errorf("Capacity = %d, %v, want %d, nil", got, err, tc.want)
			}
		})
	}
}

// TestStateSetReadOnly tests SetReadOnly on bound and unbound devices.
func TestStateSetReadOnly(t *testing.T) {
	ctx := context.Background()

	t.Run("unbound call has no lasting effect", func(t *testing.T) {
		d := NewDevice(0)
		if err := d.SetReadOnly(true); err != nil {
			t.Fatalf("SetReadOnly(true) = %v, want nil", err)
		}
		if err := d.Configure(ctx, newFakeBacking(4096, true), Info{}, 0); err != nil {
			t.Fatalf("Configure: %v", err)
		}
		if d.ReadOnly() {
			t.Error("ReadOnly = true after Configure of a writable backing, want false")
		}
	})

	t.Run("false on a backing that is not writable gives EACCES", func(t *testing.T) {
		d, _ := newDeviceWith(t, 4096, false, Info{})
		if err := d.SetReadOnly(false); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Errorf("SetReadOnly(false) = %v, want EACCES", err)
		}
		if !d.ReadOnly() {
			t.Error("ReadOnly = false after a rejected SetReadOnly, want true")
		}
	})

	t.Run("true blocks writes and false allows them again", func(t *testing.T) {
		d, _ := newDeviceWith(t, 1000, true, Info{})
		if err := d.SetReadOnly(true); err != nil {
			t.Fatalf("SetReadOnly(true) = %v, want nil", err)
		}
		if !d.ReadOnly() {
			t.Error("ReadOnly = false after SetReadOnly(true), want true")
		}
		if _, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Errorf("WriteAt after SetReadOnly(true) = %v, want EPERM", err)
		}
		if err := d.SetReadOnly(false); err != nil {
			t.Fatalf("SetReadOnly(false) = %v, want nil", err)
		}
		if n, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0); n != 16 || err != nil {
			t.Errorf("WriteAt after SetReadOnly(false) = %d, %v, want 16, nil", n, err)
		}
	})
}

// TestStateSetBlockSize tests the block size rules of SetBlockSize.
func TestStateSetBlockSize(t *testing.T) {
	t.Run("unbound gives ENXIO", func(t *testing.T) {
		d := NewDevice(0)
		if err := d.SetBlockSize(4096); !linuxerr.Equals(linuxerr.ENXIO, err) {
			t.Errorf("SetBlockSize = %v, want ENXIO", err)
		}
	})

	t.Run("invalid sizes give EINVAL", func(t *testing.T) {
		d, _ := newConfigured(t, 0)
		for _, n := range []uint32{0, 300, 8192} {
			if err := d.SetBlockSize(n); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("SetBlockSize(%d) = %v, want EINVAL", n, err)
			}
		}
		if got := d.BlockSize(); got != 512 {
			t.Errorf("BlockSize = %d after rejected sizes, want 512", got)
		}
	})

	t.Run("valid sizes", func(t *testing.T) {
		d, _ := newConfigured(t, 0)
		for _, n := range []uint32{1024, 2048, 4096} {
			if err := d.SetBlockSize(n); err != nil {
				t.Errorf("SetBlockSize(%d) = %v, want nil", n, err)
			}
			if got := d.BlockSize(); got != n {
				t.Errorf("BlockSize = %d, want %d", got, n)
			}
		}
	})

	t.Run("unbinding resets to 512", func(t *testing.T) {
		d, _ := newConfigured(t, 0)
		if err := d.SetBlockSize(4096); err != nil {
			t.Fatalf("SetBlockSize: %v", err)
		}
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear: %v", err)
		}
		if got := d.BlockSize(); got != 512 {
			t.Errorf("BlockSize = %d after Clear, want 512", got)
		}
	})
}

// TestStateClearDuringBlockedRead tests that Clear does not wait for a read and that the read releases the backing.
func TestStateClearDuringBlockedRead(t *testing.T) {
	ctx := context.Background()
	d, f := newConfigured(t, 0)
	f.block = make(chan struct{})
	f.entered = make(chan struct{}, 1)

	type readResult struct {
		n   int64
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		buf := make([]byte, 512)
		n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 0)
		readDone <- readResult{n: n, err: err}
	}()

	// The read holds its reference and waits on f.block.
	receive[struct{}](t, f.entered, "the start of the read")

	if err := clearWithTimeout(t, d); err != nil {
		t.Fatalf("Clear during the read = %v, want nil", err)
	}
	if d.Bound() {
		t.Error("Bound = true after Clear, want false")
	}
	if n := f.releaseCount(); n != 0 {
		t.Fatalf("Release calls = %d while the read runs, want 0", n)
	}

	close(f.block)
	res := receive[readResult](t, readDone, "the blocked read")
	if res.n != 512 || res.err != nil {
		t.Errorf("blocked ReadAt = %d, %v, want 512, nil", res.n, res.err)
	}
	if n := f.releaseCount(); n != 1 {
		t.Errorf("Release calls after the read = %d, want 1", n)
	}
}

// TestStateExactlyOneRelease tests that each binding releases its backing exactly once.
func TestStateExactlyOneRelease(t *testing.T) {
	ctx := context.Background()

	t.Run("clear", func(t *testing.T) {
		d, f := newConfigured(t, 0)
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear: %v", err)
		}
		if n := f.releaseCount(); n != 1 {
			t.Errorf("Release calls = %d, want 1", n)
		}
	})

	t.Run("close", func(t *testing.T) {
		d, f := newConfigured(t, LO_FLAGS_AUTOCLEAR)
		d.Open()
		closeWithTimeout(t, d)
		if n := f.releaseCount(); n != 1 {
			t.Errorf("Release calls = %d, want 1", n)
		}
	})

	t.Run("last mount release", func(t *testing.T) {
		d, f := newConfigured(t, LO_FLAGS_AUTOCLEAR)
		releaseWithTimeout(t, mountOf(t, d))
		if n := f.releaseCount(); n != 1 {
			t.Errorf("Release calls = %d, want 1", n)
		}
	})

	t.Run("failed Configure keeps the backing for a later Configure", func(t *testing.T) {
		d := NewDevice(0)
		f := newFakeBacking(4096, true)
		f.onRelease = func() { d.Bound() }
		if err := d.Configure(ctx, f, Info{}, 300); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("Configure with block size 300 = %v, want EINVAL", err)
		}
		if n := f.releaseCount(); n != 0 {
			t.Fatalf("Release calls after the failed Configure = %d, want 0", n)
		}
		if err := d.Configure(ctx, f, Info{}, 0); err != nil {
			t.Fatalf("Configure with the same backing = %v, want nil", err)
		}
		if err := clearWithTimeout(t, d); err != nil {
			t.Fatalf("Clear: %v", err)
		}
		if n := f.releaseCount(); n != 1 {
			t.Errorf("Release calls = %d, want 1", n)
		}
	})

	t.Run("reconfigure after unbind", func(t *testing.T) {
		d := NewDevice(0)
		var fakes []*fakeBacking
		for range 3 {
			f := newFakeBacking(4096, true)
			f.onRelease = func() { d.Bound() }
			if err := d.Configure(ctx, f, Info{}, 0); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			fakes = append(fakes, f)
			if err := clearWithTimeout(t, d); err != nil {
				t.Fatalf("Clear: %v", err)
			}
		}
		for i, f := range fakes {
			if n := f.releaseCount(); n != 1 {
				t.Errorf("backing %d: Release calls = %d, want 1", i, n)
			}
		}
	})
}

// TestStateOverflowLimit tests the EOVERFLOW limit on the offset and the size limit.
func TestStateOverflowLimit(t *testing.T) {
	ctx := context.Background()

	t.Run("Configure offset above maxOffset", func(t *testing.T) {
		d := NewDevice(0)
		f := newFakeBacking(4096, true)
		err := d.Configure(ctx, f, Info{Offset: maxOffset + 1}, 0)
		if !linuxerr.Equals(linuxerr.EOVERFLOW, err) {
			t.Fatalf("Configure = %v, want EOVERFLOW", err)
		}
		if d.Bound() {
			t.Error("Bound = true after a rejected Configure, want false")
		}
		if n := f.releaseCount(); n != 0 {
			t.Errorf("Release calls = %d, want 0: the caller keeps the backing", n)
		}
	})

	t.Run("Configure size limit above maxOffset", func(t *testing.T) {
		d := NewDevice(0)
		f := newFakeBacking(4096, true)
		err := d.Configure(ctx, f, Info{SizeLimit: maxOffset + 1}, 0)
		if !linuxerr.Equals(linuxerr.EOVERFLOW, err) {
			t.Fatalf("Configure = %v, want EOVERFLOW", err)
		}
		if d.Bound() {
			t.Error("Bound = true after a rejected Configure, want false")
		}
		if n := f.releaseCount(); n != 0 {
			t.Errorf("Release calls = %d, want 0: the caller keeps the backing", n)
		}
	})

	t.Run("Configure accepts maxOffset", func(t *testing.T) {
		d := NewDevice(0)
		err := d.Configure(ctx, newFakeBacking(4096, true), Info{Offset: maxOffset, SizeLimit: maxOffset}, 0)
		if err != nil {
			t.Fatalf("Configure with maxOffset = %v, want nil", err)
		}
	})

	statusCases := []struct {
		name string
		info Info
	}{
		{name: "SetStatus offset above maxOffset", info: Info{Offset: maxOffset + 1, SizeLimit: 2048}},
		{name: "SetStatus size limit above maxOffset", info: Info{Offset: 0, SizeLimit: maxOffset + 1}},
	}
	for _, tc := range statusCases {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := newDeviceWith(t, 4096, true, Info{Offset: 512, SizeLimit: 1024, FileName: testFileName("a.img")})
			before := statusOf(t, d)
			err := d.SetStatus(Info{Offset: tc.info.Offset, SizeLimit: tc.info.SizeLimit, FileName: testFileName("b.img")})
			if !linuxerr.Equals(linuxerr.EOVERFLOW, err) {
				t.Fatalf("SetStatus = %v, want EOVERFLOW", err)
			}
			if got := statusOf(t, d); got != before {
				t.Errorf("Status after a rejected SetStatus = %+v, want %+v", got, before)
			}
		})
	}
}

// TestStateHugeBackingSize tests a backing whose size is above maxOffset.
// Every position that reaches the backing must stay positive.
func TestStateHugeBackingSize(t *testing.T) {
	ctx := context.Background()

	t.Run("read at offset 0 reaches the backing at the offset with a positive length", func(t *testing.T) {
		d := NewDevice(0)
		f := newFakeBacking(4096, true)
		f.size = math.MaxUint64
		f.onRelease = func() { d.Bound() }
		if err := d.Configure(ctx, f, Info{Offset: 512}, 0); err != nil {
			t.Fatalf("Configure: %v", err)
		}
		buf := make([]byte, 512)
		n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 0)
		if n != 512 || err != nil {
			t.Fatalf("ReadAt = %d, %v, want 512, nil", n, err)
		}
		if f.lastOff != 512 {
			t.Errorf("backing offset = %d, want 512", f.lastOff)
		}
		if f.lastLen != 512 {
			t.Errorf("backing length = %d, want 512", f.lastLen)
		}
	})

	t.Run("write at offset 0 reaches the backing at the offset with a positive length", func(t *testing.T) {
		d := NewDevice(0)
		f := newFakeBacking(4096, true)
		f.size = math.MaxUint64
		f.onRelease = func() { d.Bound() }
		if err := d.Configure(ctx, f, Info{Offset: 512}, 0); err != nil {
			t.Fatalf("Configure: %v", err)
		}
		n, err := d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 512)), 0)
		if n != 512 || err != nil {
			t.Fatalf("WriteAt = %d, %v, want 512, nil", n, err)
		}
		if f.lastOff != 512 {
			t.Errorf("backing offset = %d, want 512", f.lastOff)
		}
		if f.lastLen != 512 {
			t.Errorf("backing length = %d, want 512", f.lastLen)
		}
	})

	t.Run("capacity is the largest multiple of 512 below maxOffset", func(t *testing.T) {
		d := NewDevice(0)
		f := newFakeBacking(4096, true)
		f.size = math.MaxUint64
		f.onRelease = func() { d.Bound() }
		if err := d.Configure(ctx, f, Info{}, 0); err != nil {
			t.Fatalf("Configure: %v", err)
		}
		got, err := d.Capacity(ctx)
		want := uint64(maxOffset) - uint64(maxOffset)%512
		if err != nil || got != want || int64(got) <= 0 {
			t.Errorf("Capacity = %d, %v, want %d, nil with a positive int64", got, err, want)
		}
	})
}

// TestStateBackingErrors tests that an error of the backing reaches the caller unchanged.
// It also tests that the failed call drops its reference, so a later Clear releases the backing at once.
func TestStateBackingErrors(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name   string
		inject func(f *fakeBacking)
		call   func(d *Device) (int64, error)
		want   error
	}{
		{
			name:   "Size error from Capacity",
			inject: func(f *fakeBacking) { f.sizeErr = linuxerr.EIO },
			call: func(d *Device) (int64, error) {
				n, err := d.Capacity(ctx)
				return int64(n), err
			},
			want: linuxerr.EIO,
		},
		{
			name:   "Size error from ReadAt",
			inject: func(f *fakeBacking) { f.sizeErr = linuxerr.EIO },
			call: func(d *Device) (int64, error) {
				return d.ReadAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0)
			},
			want: linuxerr.EIO,
		},
		{
			name:   "Size error from WriteAt",
			inject: func(f *fakeBacking) { f.sizeErr = linuxerr.EIO },
			call: func(d *Device) (int64, error) {
				return d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0)
			},
			want: linuxerr.EIO,
		},
		{
			name:   "read error from ReadAt",
			inject: func(f *fakeBacking) { f.readErr = linuxerr.EFAULT },
			call: func(d *Device) (int64, error) {
				return d.ReadAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0)
			},
			want: linuxerr.EFAULT,
		},
		{
			name:   "write error from WriteAt",
			inject: func(f *fakeBacking) { f.writeErr = linuxerr.ENOMEM },
			call: func(d *Device) (int64, error) {
				return d.WriteAt(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0)
			},
			want: linuxerr.ENOMEM,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDevice(0)
			f := newFakeBacking(4096, true)
			f.onRelease = func() { d.Bound() }
			tc.inject(f)
			if err := d.Configure(ctx, f, Info{}, 0); err != nil {
				t.Fatalf("Configure: %v", err)
			}
			d.Open()

			n, err := tc.call(d)
			if err != tc.want {
				t.Fatalf("call = %d, %v, want error %v", n, err, tc.want)
			}
			if n != 0 {
				t.Errorf("call returned %d bytes with an error, want 0", n)
			}
			if got := f.releaseCount(); got != 0 {
				t.Fatalf("Release calls before Clear = %d, want 0 while the device is bound", got)
			}
			if err := clearWithTimeout(t, d); err != nil {
				t.Fatalf("Clear: %v", err)
			}
			if got := f.releaseCount(); got != 1 {
				t.Errorf("Release calls after Clear = %d, want 1: the failed call must drop its reference", got)
			}
		})
	}
}

// TestStateConfigureDuringBlockedRead tests a Configure that runs while a read on the old backing waits.
func TestStateConfigureDuringBlockedRead(t *testing.T) {
	ctx := context.Background()
	d := NewDevice(0)

	a := newFakeBacking(4096, true)
	a.block = make(chan struct{})
	a.entered = make(chan struct{}, 1)
	a.onRelease = func() { d.Bound() }
	if err := d.Configure(ctx, a, Info{}, 0); err != nil {
		t.Fatalf("Configure of backing A: %v", err)
	}

	type readResult struct {
		n   int64
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		buf := make([]byte, 512)
		n, err := d.ReadAt(ctx, usermem.BytesIOSequence(buf), 0)
		readDone <- readResult{n: n, err: err}
	}()

	// The read holds its reference to A and waits on A.block.
	receive[struct{}](t, a.entered, "the start of the read on backing A")

	if err := clearWithTimeout(t, d); err != nil {
		t.Fatalf("Clear during the read on A = %v, want nil", err)
	}

	b := newFakeBacking(4096, true)
	b.onRelease = func() { d.Bound() }
	if err := callWithTimeout(t, "Configure of backing B", func() error {
		return d.Configure(ctx, b, Info{}, 0)
	}); err != nil {
		t.Fatalf("Configure of backing B during the read on A = %v, want nil", err)
	}
	if !d.Bound() {
		t.Error("Bound = false after Configure of B, want true")
	}
	if n := a.releaseCount(); n != 0 {
		t.Errorf("Release calls on A while its read runs = %d, want 0", n)
	}
	if n := b.releaseCount(); n != 0 {
		t.Errorf("Release calls on B while A is read = %d, want 0", n)
	}

	close(a.block)
	res := receive[readResult](t, readDone, "the blocked read on A")
	if res.n != 512 || res.err != nil {
		t.Errorf("blocked ReadAt on A = %d, %v, want 512, nil", res.n, res.err)
	}
	if n := a.releaseCount(); n != 1 {
		t.Errorf("Release calls on A after the read = %d, want 1", n)
	}
	if n := b.releaseCount(); n != 0 {
		t.Errorf("Release calls on B after the read on A = %d, want 0", n)
	}

	if err := clearWithTimeout(t, d); err != nil {
		t.Fatalf("Clear of backing B = %v, want nil", err)
	}
	if n := b.releaseCount(); n != 1 {
		t.Errorf("Release calls on B after Clear = %d, want 1", n)
	}
	if n := a.releaseCount(); n != 1 {
		t.Errorf("Release calls on A after Clear of B = %d, want 1", n)
	}
}

// randomFlags returns a random set of the flags that Configure accepts.
func randomFlags(rng *rand.Rand) uint32 {
	var flags uint32
	for _, f := range []uint32{LO_FLAGS_READ_ONLY, LO_FLAGS_AUTOCLEAR, LO_FLAGS_PARTSCAN, LO_FLAGS_DIRECT_IO} {
		if rng.IntN(2) == 0 {
			flags |= f
		}
	}
	return flags
}

// stressLog records the backings that the concurrent test passes to Configure.
type stressLog struct {
	mu       sync.Mutex
	bound    []*fakeBacking // Configure returned nil with these backings.
	rejected []*fakeBacking // Configure returned EBUSY with these backings.
}

// add records one backing. ok is true when Configure took it.
func (l *stressLog) add(f *fakeBacking, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ok {
		l.bound = append(l.bound, f)
	} else {
		l.rejected = append(l.rejected, f)
	}
}

// stressStep makes one random call on d. It records each backing that Configure takes or returns.
func stressStep(t *testing.T, d *Device, rng *rand.Rand, log *stressLog) {
	ctx := context.Background()
	switch rng.IntN(10) {
	case 0:
		stressConfigure(t, d, rng, log)
	case 1:
		if err := d.Clear(ctx); !errIn(err, nil, linuxerr.ENXIO) {
			t.Errorf("Clear = %v, want nil or ENXIO", err)
		}
	case 2:
		d.Open()
		d.Close(ctx)
	case 3:
		stressMount(t, d)
	case 4:
		stressRead(t, d, rng)
	case 5:
		stressWrite(t, d, rng)
	case 6:
		info := Info{
			Flags:     randomFlags(rng),
			Offset:    uint64(rng.IntN(4096)),
			SizeLimit: uint64(rng.IntN(4096)),
		}
		if err := d.SetStatus(info); !errIn(err, nil, linuxerr.ENXIO) {
			t.Errorf("SetStatus = %v", err)
		}
	case 7:
		if _, err := d.Status(ctx); !errIn(err, nil, linuxerr.ENXIO) {
			t.Errorf("Status = %v", err)
		}
	case 8:
		if _, err := d.Capacity(ctx); err != nil {
			t.Errorf("Capacity = %v", err)
		}
	case 9:
		stressSetAttribute(t, d, rng)
	}
}

// stressConfigure calls Configure with a new backing and records the backing in log.
func stressConfigure(t *testing.T, d *Device, rng *rand.Rand, log *stressLog) {
	f := newFakeBacking(4096, rng.IntN(4) != 0)
	f.onRelease = func() { d.Bound() }
	info := Info{
		Flags:     randomFlags(rng),
		Offset:    uint64(rng.IntN(2048)),
		SizeLimit: uint64(rng.IntN(2)) * 1024,
	}
	blockSizes := []uint32{0, 512, 1024, 4096}
	switch err := d.Configure(context.Background(), f, info, blockSizes[rng.IntN(len(blockSizes))]); {
	case err == nil:
		log.add(f, true)
	case linuxerr.Equals(linuxerr.EBUSY, err):
		log.add(f, false)
	default:
		t.Errorf("Configure = %v, want nil or EBUSY", err)
	}
}

// stressMount takes a mount reference of d and releases it twice.
func stressMount(t *testing.T, d *Device) {
	ctx := context.Background()
	m, err := d.Mount(ctx)
	if err != nil {
		if !linuxerr.Equals(linuxerr.ENXIO, err) {
			t.Errorf("Mount = %v, want nil or ENXIO", err)
		}
		return
	}
	m.Release(ctx)
	m.Release(ctx)
}

// stressRead reads a random range of d. The range can start before the device.
func stressRead(t *testing.T, d *Device, rng *rand.Rand) {
	buf := make([]byte, 1+rng.IntN(1024))
	n, err := d.ReadAt(context.Background(), usermem.BytesIOSequence(buf), int64(rng.IntN(4096))-16)
	if n < 0 || n > int64(len(buf)) {
		t.Errorf("ReadAt = %d bytes for a buffer of %d", n, len(buf))
	}
	if !errIn(err, nil, io.EOF, linuxerr.ENXIO, linuxerr.EINVAL) {
		t.Errorf("ReadAt = %v", err)
	}
}

// stressWrite writes a random range of d. The range can start before the device.
func stressWrite(t *testing.T, d *Device, rng *rand.Rand) {
	buf := make([]byte, 1+rng.IntN(1024))
	_, err := d.WriteAt(context.Background(), usermem.BytesIOSequence(buf), int64(rng.IntN(4096))-16)
	if !errIn(err, nil, linuxerr.ENXIO, linuxerr.EPERM, linuxerr.ENOSPC, linuxerr.EINVAL) {
		t.Errorf("WriteAt = %v", err)
	}
}

// stressSetAttribute sets the read-only state or the block size of d to a random value.
func stressSetAttribute(t *testing.T, d *Device, rng *rand.Rand) {
	if rng.IntN(2) == 0 {
		if err := d.SetReadOnly(rng.IntN(2) == 0); !errIn(err, nil, linuxerr.EACCES) {
			t.Errorf("SetReadOnly = %v", err)
		}
		return
	}
	sizes := []uint32{0, 300, 512, 4096}
	if err := d.SetBlockSize(sizes[rng.IntN(len(sizes))]); !errIn(err, nil, linuxerr.ENXIO, linuxerr.EINVAL) {
		t.Errorf("SetBlockSize = %v", err)
	}
}

// TestStateConcurrentCalls runs random calls from eight goroutines for two seconds.
// At the end, each backing that Configure took has exactly one Release, and no call reached it after Release.
func TestStateConcurrentCalls(t *testing.T) {
	const (
		workers  = 8
		duration = 2 * time.Second
	)
	d := NewDevice(5)
	log := &stressLog{}

	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(w)+1, 0x9e3779b97f4a7c15))
			for deadline := time.Now().Add(duration); time.Now().Before(deadline); {
				stressStep(t, d, rng, log)
			}
		})
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	receive[struct{}](t, done, "the eight workers")

	if err := clearWithTimeout(t, d); err != nil && !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Fatalf("final Clear = %v", err)
	}
	if d.Bound() {
		t.Error("Bound = true after the final Clear, want false")
	}

	log.mu.Lock()
	defer log.mu.Unlock()
	t.Logf("Configure succeeded %d times and returned EBUSY %d times", len(log.bound), len(log.rejected))
	if len(log.bound) == 0 {
		t.Fatal("no Configure succeeded: the test does not reach the device")
	}
	total := 0
	for i, f := range log.bound {
		_, releases, afterRelease := f.stats()
		if releases != 1 {
			t.Errorf("bound backing %d: Release calls = %d, want 1", i, releases)
		}
		if afterRelease != 0 {
			t.Errorf("bound backing %d: %d calls after Release", i, afterRelease)
		}
		total += releases
	}
	if total != len(log.bound) {
		t.Errorf("Release calls = %d, successful Configure calls = %d, want equal", total, len(log.bound))
	}
	for i, f := range log.rejected {
		if n := f.releaseCount(); n != 0 {
			t.Errorf("rejected backing %d: Release calls = %d, want 0", i, n)
		}
	}
}
