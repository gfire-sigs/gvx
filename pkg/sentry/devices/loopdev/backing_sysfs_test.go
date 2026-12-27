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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// lpMkdir creates a directory at path of the root of f.
func lpMkdir(t *testing.T, f *lpFixture, path string) {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
	if err := f.vfsObj.MkdirAt(f.sctx, f.creds, pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(%s): %v", path, err)
	}
}

// lpSetRoot makes the directory at path the root of the task of worker w.
func lpSetRoot(t *testing.T, f *lpFixture, w *lpWorker, path string) {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
	vd, err := f.vfsObj.GetDentryAt(f.sctx, f.creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(%s): %v", path, err)
	}
	w.run(func(task *kernel.Task) {
		task.FSContext().SetRootDirectory(task, vd)
	})
	vd.DecRef(f.sctx)
}

// lpDiskPath returns BackingPath of disk as the task of worker w reads it.
func lpDiskPath(w *lpWorker, disk *blockdev.Device) (path string, err error) {
	w.run(func(task *kernel.Task) {
		path, err = disk.BackingPath(task)
	})
	return path, err
}

// lpMountSysfs mounts sysfs in a new mount namespace of f. It returns the root of the
// mount. The mount runs in the task of worker w, so that the reads of the mount name
// the bound files from the root of that task.
func lpMountSysfs(t *testing.T, f *lpFixture, w *lpWorker) vfs.VirtualDentry {
	t.Helper()
	f.vfsObj.MustRegisterFilesystemType(sys.Name, sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	var mntns *vfs.MountNamespace
	var root vfs.VirtualDentry
	var err error
	w.run(func(task *kernel.Task) {
		mntns, err = f.vfsObj.NewMountNamespace(task, f.creds, "", sys.Name, &vfs.MountOptions{}, f.k)
		if err == nil {
			root = mntns.Root(task)
		}
	})
	if err != nil {
		t.Fatalf("NewMountNamespace(sysfs): %v", err)
	}
	t.Cleanup(func() {
		root.DecRef(f.sctx)
		mntns.DecRef(f.sctx)
	})
	return root
}

// lpSysRead reads the file at path under root, as the task of worker w. The read
// returns the text of the file and the error of the open or the read.
func lpSysRead(t *testing.T, f *lpFixture, w *lpWorker, root vfs.VirtualDentry, path string) (string, error) {
	t.Helper()
	var text string
	var err error
	w.run(func(task *kernel.Task) {
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
		fd, openErr := f.vfsObj.OpenAt(task, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if openErr != nil {
			err = openErr
			return
		}
		defer fd.DecRef(task)
		buf := make([]byte, 4096)
		n, readErr := fd.PRead(task, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
		text, err = string(buf[:n]), readErr
	})
	return text, err
}

// TestBackingDiskReportsTheBinding verifies the state that the sysfs folder of a
// loop disk shows. A bound device reports its window and flags. An unbound
// device reports no binding.
func TestBackingDiskReportsTheBinding(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/window", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	disk := blockdev.Of(f.vfsObj).Find("loop0")
	if disk == nil {
		t.Fatalf("loop0 is not a named disk")
	}
	if _, ok := disk.Backing(); ok {
		t.Fatalf("Backing() of an unbound device = true, want false")
	}

	info := Info{Offset: 512, SizeLimit: 1024, Flags: LO_FLAGS_AUTOCLEAR | LO_FLAGS_DIRECT_IO}
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, info), nil)
	got, ok := disk.Backing()
	want := blockdev.BackingInfo{Offset: 512, SizeLimit: 1024, AutoClear: true, DirectIO: true}
	if !ok || got != want {
		t.Fatalf("Backing() = %+v, %v; want %+v, true", got, ok, want)
	}

	_, err := w.ioctl(blk, LOOP_CLR_FD, 0)
	lpWant(t, "LOOP_CLR_FD", err, nil)
	if _, ok := disk.Backing(); ok {
		t.Fatalf("Backing() after LOOP_CLR_FD = true, want false")
	}
}

// TestBackingDiskPathNamesTheFileFromTheRoot verifies the path of the bound file.
// The path keeps the spaces of the name, and it starts at the root of the reader.
func TestBackingDiskPathNamesTheFileFromTheRoot(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	lpMkdir(t, f, "/a b")
	bfd := lpInstall(t, w, lpFile(t, f, "/a b/c.img", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	disk := blockdev.Of(f.vfsObj).Find("loop0")
	if disk == nil {
		t.Fatalf("loop0 is not a named disk")
	}
	if _, err := lpDiskPath(w, disk); err != linuxerr.ENOENT {
		t.Fatalf("BackingPath of an unbound device: %v, want ENOENT", err)
	}

	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)
	path, err := lpDiskPath(w, disk)
	lpWant(t, "BackingPath", err, nil)
	if path != "/a b/c.img" {
		t.Fatalf("BackingPath = %q, want %q", path, "/a b/c.img")
	}
}

// TestBackingDiskPathOutsideTheRootIsAbsent verifies that a bound file that the
// reader cannot reach from its root has no path.
func TestBackingDiskPathOutsideTheRootIsAbsent(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	lpMkdir(t, f, "/dir")
	lpMkdir(t, f, "/jail")
	bfd := lpInstall(t, w, lpFile(t, f, "/dir/c.img", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)
	lpSetRoot(t, f, w, "/jail")

	disk := blockdev.Of(f.vfsObj).Find("loop0")
	if _, err := lpDiskPath(w, disk); err != linuxerr.ENOENT {
		t.Fatalf("BackingPath from /jail: %v, want ENOENT", err)
	}
}

// TestBackingDiskPathOfAnUnlinkedFileIsMarked verifies that the path of a bound file
// that was unlinked ends with " (deleted)", as the path of an unlinked file does on
// Linux.
func TestBackingDiskPathOfAnUnlinkedFileIsMarked(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/gone.img", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/gone.img")}
	if err := f.vfsObj.UnlinkAt(f.sctx, f.creds, pop); err != nil {
		t.Fatalf("UnlinkAt(/gone.img): %v", err)
	}
	disk := blockdev.Of(f.vfsObj).Find("loop0")
	path, err := lpDiskPath(w, disk)
	lpWant(t, "BackingPath", err, nil)
	if want := "/gone.img (deleted)"; path != want {
		t.Fatalf("BackingPath = %q, want %q", path, want)
	}
}

// TestBackingSysfsRealBinding binds a real loop device through the registry, with an
// offset, autoclear, and partscan. It reads the six files of the loop folder of the
// device through sysfs, and it checks that the folder goes away at the clear.
func TestBackingSysfsRealBinding(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	lpMkdir(t, f, "/a b")
	bfd := lpInstall(t, w, lpFile(t, f, "/a b/c.img", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	root := lpMountSysfs(t, f, w)

	info := Info{Offset: 512, SizeLimit: 1024, Flags: LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN}
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, info), nil)
	want := map[string]string{
		"backing_file": "/a b/c.img\n",
		"offset":       "512\n",
		"sizelimit":    "1024\n",
		"autoclear":    "1\n",
		"partscan":     "1\n",
		"dio":          "0\n",
	}
	for name, text := range want {
		got, err := lpSysRead(t, f, w, root, "block/loop0/loop/"+name)
		lpWant(t, "read "+name, err, nil)
		if got != text {
			t.Errorf("%s = %q, want %q", name, got, text)
		}
	}

	_, err := w.ioctl(blk, LOOP_CLR_FD, 0)
	lpWant(t, "LOOP_CLR_FD", err, nil)
	if _, err := lpSysRead(t, f, w, root, "block/loop0/loop/offset"); err != linuxerr.ENOENT {
		t.Fatalf("read offset after LOOP_CLR_FD: %v, want ENOENT", err)
	}
}
