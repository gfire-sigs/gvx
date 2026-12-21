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

package ext4ro

import (
	"bytes"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// exLoopBacking is a loopdev.Backing over a byte slice. It counts the releases.
type exLoopBacking struct {
	data     []byte
	releases atomic.Int64
}

// Size implements loopdev.Backing.Size.
func (b *exLoopBacking) Size(context.Context) (uint64, error) {
	return uint64(len(b.data)), nil
}

// ReadAt implements loopdev.Backing.ReadAt. It returns io.EOF at the end of the data.
func (b *exLoopBacking) ReadAt(ctx context.Context, dst usermem.IOSequence, off int64) (int64, error) {
	if off < 0 || off >= int64(len(b.data)) {
		return 0, io.EOF
	}
	n, err := dst.CopyOut(ctx, b.data[off:])
	return int64(n), err
}

// WriteAt implements loopdev.Backing.WriteAt. The test backing is read only.
func (b *exLoopBacking) WriteAt(context.Context, usermem.IOSequence, int64) (int64, error) {
	return 0, linuxerr.EPERM
}

// Writable implements loopdev.Backing.Writable.
func (b *exLoopBacking) Writable() bool {
	return false
}

// Identity implements loopdev.Backing.Identity.
func (b *exLoopBacking) Identity() (dev, ino, rdev uint64) {
	return 0, 0, 0
}

// Release implements loopdev.Backing.Release.
func (b *exLoopBacking) Release(context.Context) {
	b.releases.Add(1)
}

// exInner is the volume driver of the tests. It counts its calls, and it
// records the InternalData of the last call.
type exInner struct {
	calls    int
	got      any
	releases int
}

// Name implements vfs.FilesystemType.Name.
func (*exInner) Name() string {
	return "ext4ro-inner-test"
}

// Release implements vfs.FilesystemType.Release.
func (s *exInner) Release(context.Context) {
	s.releases++
}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem. It gives ENODEV.
func (s *exInner) GetFilesystem(_ context.Context, _ *vfs.VirtualFilesystem, _ *auth.Credentials, _ string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	s.calls++
	s.got = opts.InternalData
	return nil, nil, linuxerr.ENODEV
}

// exVolumeData is the InternalData of the tests.
type exVolumeData struct{}

// loopRegistry registers the loop devices on the VFS of f.
func (f *exFixture) loopRegistry(t *testing.T) *loopdev.Registry {
	t.Helper()
	reg, err := loopdev.Register(f.vfsObj)
	if err != nil {
		t.Fatalf("loopdev.Register: %v", err)
	}
	return reg
}

// mkBlockDevice creates a block special file at path of the root of f.
func (f *exFixture) mkBlockDevice(t *testing.T, path string, major, minor uint32) {
	t.Helper()
	const mode = linux.ModeBlockDevice | 0o660
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
	if err := f.vfsObj.MknodAt(f.sctx, f.creds, pop, &vfs.MknodOptions{Mode: mode, DevMajor: major, DevMinor: minor}); err != nil {
		t.Fatalf("MknodAt(%s): %v", path, err)
	}
}

// createFile creates an empty regular file at path of the root of f.
func (f *exFixture) createFile(t *testing.T, path string) {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
	fd, err := f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", path, err)
	}
	fd.DecRef(f.sctx)
}

// getFilesystem calls GetFilesystem of fst with source on the task of the
// worker. The task context resolves the source path.
func (f *exFixture) getFilesystem(fst FilesystemType, source string) (*vfs.Filesystem, *vfs.Dentry, error) {
	var fs *vfs.Filesystem
	var root *vfs.Dentry
	var err error
	f.w.run(func(task *kernel.Task) {
		fs, root, err = fst.GetFilesystem(task, f.vfsObj, f.creds, source, vfs.GetFilesystemOptions{})
	})
	return fs, root, err
}

// TestExt4roFstypeMountsLoopDevice mounts the default image through a bound
// loop device and compares the tree with the listing of the image.
func TestExt4roFstypeMountsLoopDevice(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	f.mkBlockDevice(t, "/loop3", 7, 3)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := reg.Device(3).Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	fs, root, err := f.getFilesystem(FilesystemType{}, "/loop3")
	if err != nil {
		t.Fatalf("GetFilesystem(/loop3): %v", err)
	}
	requireDefaultImageTree(t, f.attach(t, fs, root))
}

// requireDefaultImageTree verifies that the tree of the mount m equals the listing of the default image.
func requireDefaultImageTree(t *testing.T, m *exMount) {
	t.Helper()
	requireImageTree(t, m, "default4k")
}

// TestExt4roFstypeRefusesNonLoopBlockDevices verifies that a regular file and a
// block device of major 8 give ENOTBLK. A loop device is bound, so a fault that
// accepts major 8 would mount the image.
func TestExt4roFstypeRefusesNonLoopBlockDevices(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := reg.Device(0).Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	f.createFile(t, "/plain")
	f.mkBlockDevice(t, "/disk8", 8, 0)
	for _, tc := range []struct {
		name, path string
	}{
		{"regular file", "/plain"},
		{"block device of major 8", "/disk8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, root, err := f.getFilesystem(FilesystemType{}, tc.path)
			if err != linuxerr.ENOTBLK {
				t.Fatalf("GetFilesystem(%s): %v, want ENOTBLK", tc.path, err)
			}
			if fs != nil || root != nil {
				t.Fatalf("GetFilesystem(%s) returned a file system with the error", tc.path)
			}
		})
	}
	if got := b.releases.Load(); got != 0 {
		t.Fatalf("the refused mounts released the bound device: %d releases", got)
	}
}

// TestExt4roFstypeAbsentPath verifies that an absent source gives ENOENT.
func TestExt4roFstypeAbsentPath(t *testing.T) {
	f := newExFixture(t)
	f.loopRegistry(t)
	if _, _, err := f.getFilesystem(FilesystemType{}, "/absent"); err != linuxerr.ENOENT {
		t.Fatalf("GetFilesystem(/absent): %v, want ENOENT", err)
	}
}

// TestExt4roFstypeUnboundDevice verifies that a loop device without a backing
// gives ENXIO.
func TestExt4roFstypeUnboundDevice(t *testing.T) {
	f := newExFixture(t)
	f.loopRegistry(t)
	f.mkBlockDevice(t, "/loop4", 7, 4)
	if _, _, err := f.getFilesystem(FilesystemType{}, "/loop4"); err != linuxerr.ENXIO {
		t.Fatalf("GetFilesystem(/loop4): %v, want ENXIO", err)
	}
}

// TestExt4roFstypeMountReleasesMountRef verifies that the unmount drops the mount
// reference of the device once. The device stays bound until LOOP_CLR_FD.
func TestExt4roFstypeMountReleasesMountRef(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	f.mkBlockDevice(t, "/loop3", 7, 3)
	dev := reg.Device(3)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := dev.Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	fs, root, err := f.getFilesystem(FilesystemType{}, "/loop3")
	if err != nil {
		t.Fatalf("GetFilesystem(/loop3): %v", err)
	}
	mnt := f.vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	fs.DecRef(f.sctx)
	root.DecRef(f.sctx)
	mnt.DecRef(f.sctx)

	if got := b.releases.Load(); got != 0 {
		t.Fatalf("releases after the unmount: %d, want 0 while the device is bound", got)
	}
	if !dev.Bound() {
		t.Fatalf("the device is unbound after the unmount, want bound until LOOP_CLR_FD")
	}
	if err := dev.Clear(f.sctx); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if dev.Bound() {
		t.Fatalf("LOOP_CLR_FD left the device bound")
	}
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases after LOOP_CLR_FD: %d, want 1", got)
	}
}

// TestExt4roFstypeInternalDataGoesToInner verifies that a mount with InternalData
// goes to the volume driver, and that Release forwards to it.
func TestExt4roFstypeInternalDataGoesToInner(t *testing.T) {
	f := newExFixture(t)
	inner := &exInner{}
	fst := FilesystemType{Inner: inner}
	if got := fst.Name(); got != "ext4" {
		t.Fatalf("Name() = %q, want ext4", got)
	}

	data := exVolumeData{}
	_, _, err := fst.GetFilesystem(f.sctx, f.vfsObj, f.creds, "", vfs.GetFilesystemOptions{InternalData: data})
	if err != linuxerr.ENODEV {
		t.Fatalf("GetFilesystem with InternalData: %v, want the error of Inner, ENODEV", err)
	}
	if inner.calls != 1 {
		t.Fatalf("Inner calls: %d, want 1", inner.calls)
	}
	if inner.got != data {
		t.Fatalf("Inner got InternalData %v, want %v", inner.got, data)
	}

	fst.Release(f.sctx)
	if inner.releases != 1 {
		t.Fatalf("Inner releases: %d, want 1", inner.releases)
	}
	FilesystemType{}.Release(f.sctx)
}

// TestExt4roFstypeWithoutInternalDataSkipsInner verifies that a mount without
// InternalData does not call Inner.
func TestExt4roFstypeWithoutInternalDataSkipsInner(t *testing.T) {
	f := newExFixture(t)
	f.loopRegistry(t)
	inner := &exInner{}
	if _, _, err := f.getFilesystem(FilesystemType{Inner: inner}, "/absent"); err != linuxerr.ENOENT {
		t.Fatalf("GetFilesystem(/absent): %v, want ENOENT", err)
	}
	if inner.calls != 0 {
		t.Fatalf("Inner calls: %d, want 0", inner.calls)
	}
}

// mkdir creates a directory at path of the root of f.
func (f *exFixture) mkdir(t *testing.T, path string) {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
	if err := f.vfsObj.MkdirAt(f.sctx, f.creds, pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(%s): %v", path, err)
	}
}

// dirAt returns a reference to the directory at path of the root of f.
func (f *exFixture) dirAt(t *testing.T, path string) vfs.VirtualDentry {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
	vd, err := f.vfsObj.GetDentryAt(f.sctx, f.creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(%s): %v", path, err)
	}
	return vd
}

// setWorkingDirectory makes the directory at path the working directory of the task of the worker.
func (f *exFixture) setWorkingDirectory(t *testing.T, path string) {
	t.Helper()
	vd := f.dirAt(t, path)
	f.w.run(func(task *kernel.Task) {
		task.FSContext().SetWorkingDirectory(task, vd)
	})
	vd.DecRef(f.sctx)
}

// setRootDirectory makes the directory at path the root of the task of the worker.
func (f *exFixture) setRootDirectory(t *testing.T, path string) {
	t.Helper()
	vd := f.dirAt(t, path)
	f.w.run(func(task *kernel.Task) {
		task.FSContext().SetRootDirectory(task, vd)
	})
	vd.DecRef(f.sctx)
}

// TestExt4roFstypeRelativeSourceUsesWorkingDirectory verifies that a relative
// source resolves in the working directory of the task. The same name fails
// in the root directory.
func TestExt4roFstypeRelativeSourceUsesWorkingDirectory(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	f.mkdir(t, "/work")
	f.mkBlockDevice(t, "/work/loop3", 7, 3)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := reg.Device(3).Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if _, _, err := f.getFilesystem(FilesystemType{}, "loop3"); err != linuxerr.ENOENT {
		t.Fatalf("GetFilesystem(loop3) in the root directory: %v, want ENOENT", err)
	}
	f.setWorkingDirectory(t, "/work")
	fs, root, err := f.getFilesystem(FilesystemType{}, "loop3")
	if err != nil {
		t.Fatalf("GetFilesystem(loop3) in /work: %v", err)
	}
	requireDefaultImageTree(t, f.attach(t, fs, root))
}

// TestExt4roFstypeChrootResolvesAbsoluteSource verifies that an absolute source
// resolves in the root directory of the task. After a chroot, the path of the
// old root names nothing.
func TestExt4roFstypeChrootResolvesAbsoluteSource(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	f.mkdir(t, "/jail")
	f.mkBlockDevice(t, "/jail/loop3", 7, 3)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := reg.Device(3).Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	f.setRootDirectory(t, "/jail")
	fs, root, err := f.getFilesystem(FilesystemType{}, "/loop3")
	if err != nil {
		t.Fatalf("GetFilesystem(/loop3) after the chroot: %v", err)
	}
	requireDefaultImageTree(t, f.attach(t, fs, root))
	if _, _, err := f.getFilesystem(FilesystemType{}, "/jail/loop3"); err != linuxerr.ENOENT {
		t.Fatalf("GetFilesystem(/jail/loop3) after the chroot: %v, want ENOENT", err)
	}
}

// TestExt4roFstypeInternalDataWithoutInner verifies that a mount with InternalData
// and no volume driver gives ENODEV and does not panic.
func TestExt4roFstypeInternalDataWithoutInner(t *testing.T) {
	f := newExFixture(t)
	_, _, err := FilesystemType{}.GetFilesystem(f.sctx, f.vfsObj, f.creds, "", vfs.GetFilesystemOptions{InternalData: exVolumeData{}})
	if err != linuxerr.ENODEV {
		t.Fatalf("GetFilesystem with InternalData and no Inner: %v, want ENODEV", err)
	}
}

// TestExt4roFilesystemReadOnlyImage verifies that the mounted image has the
// read-only marker that the overlay file system reads.
func TestExt4roFilesystemReadOnlyImage(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	ro, ok := m.mnt.Filesystem().Impl().(interface{ ReadOnlyImage() bool })
	if !ok || !ro.ReadOnlyImage() {
		t.Fatalf("the filesystem of the image has no read-only marker")
	}
}

// TestExt4roMountSourceIsTheSourceArgument verifies that a loop mount shows the
// source string of mount(2) in /proc/mounts. The line names the device, not none.
func TestExt4roMountSourceIsTheSourceArgument(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	f.mkdir(t, "/dev")
	f.mkdir(t, "/dev/block")
	f.mkBlockDevice(t, "/dev/block/loop3", 7, 3)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := reg.Device(3).Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	fs, root, err := f.getFilesystem(FilesystemType{}, "/dev/block/loop3")
	if err != nil {
		t.Fatalf("GetFilesystem(/dev/block/loop3): %v", err)
	}
	m := f.attach(t, fs, root)

	var buf bytes.Buffer
	if err := f.vfsObj.GenerateProcMounts(f.sctx, m.root, &buf); err != nil {
		t.Fatalf("GenerateProcMounts: %v", err)
	}
	t.Logf("/proc/mounts: %s", buf.String())
	if want := "/dev/block/loop3 / ext4 "; !strings.HasPrefix(buf.String(), want) {
		t.Fatalf("/proc/mounts = %q, want a line that starts with %q", buf.String(), want)
	}
}

// TestExt4roMountSourceEscapesInProcMounts verifies that /proc/mounts escapes the
// blank, the tab, and the backslash of a mount source, as Linux does: \040, \011,
// and \134.
func TestExt4roMountSourceEscapesInProcMounts(t *testing.T) {
	f := newExFixture(t)
	reg := f.loopRegistry(t)
	f.mkdir(t, "/dev")
	const source = "/dev/a b\tc\\loop4"
	f.mkBlockDevice(t, source, 7, 4)
	b := &exLoopBacking{data: exLoadImage(t, "default4k")}
	if err := reg.Device(4).Configure(f.sctx, b, loopdev.Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	fs, root, err := f.getFilesystem(FilesystemType{}, source)
	if err != nil {
		t.Fatalf("GetFilesystem(%q): %v", source, err)
	}
	m := f.attach(t, fs, root)

	var buf bytes.Buffer
	if err := f.vfsObj.GenerateProcMounts(f.sctx, m.root, &buf); err != nil {
		t.Fatalf("GenerateProcMounts: %v", err)
	}
	if want := `/dev/a\040b\011c\134loop4 / ext4 `; !strings.HasPrefix(buf.String(), want) {
		t.Fatalf("/proc/mounts = %q, want a line that starts with %q", buf.String(), want)
	}
}

// TestExt4roMountSourceWithoutASource verifies that a file system whose backing
// names no device has the source none in /proc/mounts.
func TestExt4roMountSourceWithoutASource(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})

	var buf bytes.Buffer
	if err := f.vfsObj.GenerateProcMounts(f.sctx, m.root, &buf); err != nil {
		t.Fatalf("GenerateProcMounts: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "none / ") {
		t.Fatalf("/proc/mounts = %q, want a line that starts with %q", buf.String(), "none / ")
	}
}
