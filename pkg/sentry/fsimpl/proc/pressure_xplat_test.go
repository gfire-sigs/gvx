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

package proc

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// pressureMount mounts procfs on the kernel of f with pxMountProc. It returns
// a context with the PID namespace of the kernel and the root of the mount.
// The procfs constructor reads the Android flag of the kernel when it builds
// the tree.
func pressureMount(t *testing.T, f *pxFixture) (context.Context, vfs.VirtualDentry) {
	t.Helper()
	ctx := context.WithValue(f.sctx, kernel.CtxPIDNamespace, f.k.RootPIDNamespace())
	return ctx, pxMountProc(t, f)
}

// pressureAndroid starts a kernel that runs an Android guest and mounts procfs
// on it.
func pressureAndroid(t *testing.T) (*pxFixture, context.Context, vfs.VirtualDentry) {
	t.Helper()
	f := newPxFixture(t)
	f.k.SetAndroidGuest()
	ctx, root := pressureMount(t, f)
	return f, ctx, root
}

// pressureOpenErr opens path under root for reading and returns the error. When
// the open succeeds, the description is closed at once.
func pressureOpenErr(ctx context.Context, f *pxFixture, root vfs.VirtualDentry, path string) error {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := f.k.VFS().OpenAt(ctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return err
	}
	fd.DecRef(ctx)
	return nil
}

// pressureOpen opens path under root with flags. The description is closed at
// the end of the test.
func pressureOpen(t *testing.T, ctx context.Context, f *pxFixture, root vfs.VirtualDentry, path string, flags uint32) *vfs.FileDescription {
	t.Helper()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := f.k.VFS().OpenAt(ctx, f.creds, pop, &vfs.OpenOptions{Flags: flags})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", path, err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	return fd
}

// pressureWrite writes text to fd and returns the byte count and the error.
func pressureWrite(ctx context.Context, fd *vfs.FileDescription, text string) (int64, error) {
	return fd.Write(ctx, usermem.BytesIOSequence([]byte(text)), vfs.WriteOptions{})
}

// TestPressureFileText checks the text of the three files of an Android guest.
// The file cpu has no full line.
func TestPressureFileText(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	const some = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	const full = "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	want := map[string]string{
		"/pressure/cpu":    some,
		"/pressure/io":     some + full,
		"/pressure/memory": some + full,
	}
	for path, text := range want {
		if got := readProcPath(t, ctx, f.k.VFS(), f.creds, root, path); got != text {
			t.Errorf("%s = %q, want %q", path, got, text)
		}
	}
}

// TestPressureDirectoryOnlyOnAndroidGuest checks that /proc/pressure exists
// only in an Android guest. The flag is set after the first mount, so one
// kernel shows both cases.
func TestPressureDirectoryOnlyOnAndroidGuest(t *testing.T) {
	f := newPxFixture(t)
	ctx, root := pressureMount(t, f)
	for _, path := range []string{"/pressure", "/pressure/cpu"} {
		if err := pressureOpenErr(ctx, f, root, path); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("guest without Android: OpenAt(%s) err = %v, want ENOENT", path, err)
		}
	}

	f.k.SetAndroidGuest()
	ctx, root = pressureMount(t, f)
	for _, path := range []string{"/pressure", "/pressure/cpu", "/pressure/io", "/pressure/memory"} {
		if err := pressureOpenErr(ctx, f, root, path); err != nil {
			t.Errorf("Android guest: OpenAt(%s) err = %v, want nil", path, err)
		}
	}
}

// TestPressureWriteAcceptsTriggers checks the triggers that a pressure file
// accepts, including the limits of the window and the length.
func TestPressureWriteAcceptsTriggers(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	const prefix = "some 1 "
	const suffix = "500000"
	exact32 := prefix + strings.Repeat("0", 32-len(prefix)-len(suffix)) + suffix
	if len(exact32) != 32 {
		t.Fatalf("test text has %d bytes, want 32", len(exact32))
	}
	cases := []struct {
		name, path, text string
	}{
		{"minimal window", "/pressure/cpu", "some 1000 500000"},
		{"maximal window and full", "/pressure/memory", "full 10000000 10000000"},
		{"stall equal to window", "/pressure/io", "some 500000 500000"},
		{"trailing newline", "/pressure/cpu", "some 1000 500000\n"},
		{"trailing zero byte", "/pressure/cpu", "some 1000 500000\x00"},
		{"32 bytes", "/pressure/cpu", exact32},
	}
	for _, c := range cases {
		fd := pressureOpen(t, ctx, f, root, c.path, linux.O_WRONLY)
		n, err := pressureWrite(ctx, fd, c.text)
		if err != nil {
			t.Errorf("%s: write %q: %v", c.name, c.text, err)
			continue
		}
		if n != int64(len(c.text)) {
			t.Errorf("%s: write %q returned %d, want %d", c.name, c.text, n, len(c.text))
		}
	}
}

// TestPressureWriteRejectsBadTriggers checks that each invalid trigger fails
// with EINVAL. Each case uses a new description, so no case sees EBUSY.
func TestPressureWriteRejectsBadTriggers(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	const prefix = "some 1 "
	const suffix = "500000"
	tooLong := prefix + strings.Repeat("0", 33-len(prefix)-len(suffix)) + suffix
	if len(tooLong) != 33 {
		t.Fatalf("test text has %d bytes, want 33", len(tooLong))
	}
	cases := []struct {
		name, path, text string
	}{
		{"full on cpu", "/pressure/cpu", "full 1000 500000"},
		{"unknown kind", "/pressure/memory", "mid 1000 500000"},
		{"missing window", "/pressure/memory", "some 1000"},
		{"extra field", "/pressure/memory", "some 1000 500000 1"},
		{"zero stall", "/pressure/memory", "some 0 500000"},
		{"stall above window", "/pressure/memory", "some 500001 500000"},
		{"window below minimum", "/pressure/memory", "some 1000 499999"},
		{"window above maximum", "/pressure/memory", "some 1000 10000001"},
		{"plus sign", "/pressure/memory", "some +1000 500000"},
		{"minus sign", "/pressure/memory", "some -1000 500000"},
		{"not a number", "/pressure/memory", "some x 500000"},
		{"double space", "/pressure/memory", "some  1000 500000"},
		{"newline and zero byte", "/pressure/memory", "some 1000 500000\n\x00"},
		{"33 bytes", "/pressure/memory", tooLong},
	}
	for _, c := range cases {
		fd := pressureOpen(t, ctx, f, root, c.path, linux.O_WRONLY)
		if _, err := pressureWrite(ctx, fd, c.text); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("%s: write %q err = %v, want EINVAL", c.name, c.text, err)
		}
	}
}

// TestPressureSecondWriteIsBusy checks that a second valid trigger on the same
// description fails with EBUSY. A new description accepts a trigger again.
func TestPressureSecondWriteIsBusy(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	fd := pressureOpen(t, ctx, f, root, "/pressure/io", linux.O_WRONLY)
	if _, err := pressureWrite(ctx, fd, "some 1000 500000"); err != nil {
		t.Fatalf("first write: %v", err)
	}
	for _, text := range []string{"some 1000 500000", "full 1000 500000"} {
		if _, err := pressureWrite(ctx, fd, text); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("second write %q err = %v, want EBUSY", text, err)
		}
	}

	other := pressureOpen(t, ctx, f, root, "/pressure/io", linux.O_WRONLY)
	if _, err := pressureWrite(ctx, other, "some 1000 500000"); err != nil {
		t.Errorf("write on a new description: %v", err)
	}
}

// TestPressurePollBeforeAndAfterTrigger checks the readiness of a pressure
// description before and after a trigger. Reads and writes stay ready.
func TestPressurePollBeforeAndAfterTrigger(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	fd := pressureOpen(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	pri := waiter.EventPri | waiter.EventErr
	rw := waiter.ReadableEvents | waiter.WritableEvents

	if !fd.Epollable() {
		t.Error("Epollable = false, want true")
	}
	if got := fd.Readiness(pri); got != pri {
		t.Errorf("before trigger: Readiness(EventPri|EventErr) = %#x, want %#x", got, pri)
	}
	if got := fd.Readiness(rw); got != rw {
		t.Errorf("before trigger: Readiness(read|write) = %#x, want %#x", got, rw)
	}

	if _, err := pressureWrite(ctx, fd, "some 1000 500000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}
	if got := fd.Readiness(pri); got != 0 {
		t.Errorf("after trigger: Readiness(EventPri|EventErr) = %#x, want 0", got)
	}
	if got := fd.Readiness(rw); got != rw {
		t.Errorf("after trigger: Readiness(read|write) = %#x, want %#x", got, rw)
	}
}

// TestPressureEpollGetsNoEventAfterTrigger checks that a trigger write does not
// notify a waiter. It also checks that a waiter added after the trigger
// write gets no event for EventPri.
func TestPressureEpollGetsNoEventAfterTrigger(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	fd := pressureOpen(t, ctx, f, root, "/pressure/io", linux.O_RDWR)
	pri := waiter.EventPri | waiter.EventErr

	before, beforeCh := waiter.NewChannelEntry(pri)
	if err := fd.EventRegister(&before); err != nil {
		t.Fatalf("EventRegister before the trigger: %v", err)
	}
	defer fd.EventUnregister(&before)

	if _, err := pressureWrite(ctx, fd, "some 1000 500000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}

	after, afterCh := waiter.NewChannelEntry(pri)
	if err := fd.EventRegister(&after); err != nil {
		t.Fatalf("EventRegister after the trigger: %v", err)
	}
	defer fd.EventUnregister(&after)

	select {
	case <-beforeCh:
		t.Error("waiter registered before the trigger write got an event")
	case <-afterCh:
		t.Error("waiter registered after the trigger write got an event")
	default:
	}
}

// TestPressureArmedWriteIsBusyBeforeParse verifies that a write to an armed
// description fails with EBUSY before the text is parsed. The PSI document
// (docs.kernel.org/accounting/psi.html) allows one trigger for each descriptor,
// so a second write gives EBUSY, even when its text is not a valid trigger.
func TestPressureArmedWriteIsBusyBeforeParse(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	fd := pressureOpen(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	if _, err := pressureWrite(ctx, fd, "some 1000 500000"); err != nil {
		t.Fatalf("first write: %v", err)
	}
	for _, text := range []string{"mid 1000 500000", "some x 500000", "some  1000 500000", "some 1000 500000\n\x00"} {
		if _, err := pressureWrite(ctx, fd, text); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("second write %q err = %v, want EBUSY", text, err)
		}
	}
}

// TestPressureWriteRequiresCapSysResource verifies that arming a PSI trigger
// requires CAP_SYS_RESOURCE in the root user namespace.
func TestPressureWriteRequiresCapSysResource(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	fd := pressureOpen(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)

	unprivCreds := auth.NewUserCredentials(1000, 1000, nil, nil, f.creds.UserNamespace)
	unprivCtx := context.WithValue(ctx, auth.CtxCredentials, unprivCreds)
	if _, err := pressureWrite(unprivCtx, fd, "some 1000 500000"); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("unprivileged pressureWrite err = %v, want EPERM", err)
	}
}
