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

package linux

import (
	"compress/gzip"
	goContext "context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/erofs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// Mount points of the filesystems that need host resources. Each one holds
// mxOvlFiles files f<i> and directories d<i> with one child x, like the
// overlay mount.
const (
	mxHostfs   = "/mx/hostfs"
	mxExt4     = "/mx/ext4lite"
	mxRPCFS    = "/mx/rpcfs"
	mxEROFS    = "/mx/erofs"
	mxEROFSOvl = "/mx/erofs-ovl"
)

// registerOffTaskHostFilesystems registers the filesystem types that need a
// host directory, a host image file, or a host client.
func registerOffTaskHostFilesystems(vfsObj *vfs.VirtualFilesystem) {
	vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserList: true})
	vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	vfsObj.MustRegisterFilesystemType(erofs.Name, erofs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
}

// offTaskHostDir returns a new host directory. The harness removes it after
// it releases the kernel, so no mount holds a handle inside it, and reports
// a removal error.
func offTaskHostDir(h *ioUringTaskHarness, name string) (string, error) {
	dir, err := os.MkdirTemp("", "gvx-offtask-"+name+"-")
	if err != nil {
		return "", err
	}
	h.hostDirs = append(h.hostDirs, dir)
	h.onRelease(func() error { return os.RemoveAll(dir) })
	return dir, nil
}

// populateHostSlots writes the slot files and directories into a host
// directory.
func populateHostSlots(dir string) error {
	for i := 0; i < mxOvlFiles; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d", i)), []byte("host data\n"), 0o666); err != nil {
			return err
		}
		sub := filepath.Join(dir, fmt.Sprintf("d%d", i))
		if err := os.Mkdir(sub, 0o777); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(sub, "x"), []byte("x\n"), 0o666); err != nil {
			return err
		}
	}
	return nil
}

// populateVFSSlots writes the slot files and directories through the VFS.
func populateVFSSlots(task *kernel.Task, dir string) error {
	for i := 0; i < mxOvlFiles; i++ {
		if err := mxWriteFile(task, fmt.Sprintf("%s/f%d", dir, i), []byte("ext4 data\n")); err != nil {
			return err
		}
		if err := mxMkdirAll(task, fmt.Sprintf("%s/d%d", dir, i)); err != nil {
			return err
		}
		if err := mxWriteFile(task, fmt.Sprintf("%s/d%d/x", dir, i), []byte("x\n")); err != nil {
			return err
		}
	}
	return nil
}

// mountOffTaskHostFilesystems mounts hostfs, ext4lite, rpcfs, erofs, and an
// overlay with an erofs lower layer, as the sandbox root uses.
func mountOffTaskHostFilesystems(h *ioUringTaskHarness, task *kernel.Task) error {
	// hostfs over a host directory.
	hostDir, err := offTaskHostDir(h, "hostfs")
	if err != nil {
		return err
	}
	if err := populateHostSlots(hostDir); err != nil {
		return err
	}
	ws, err := hostfs.OpenWorkspace(hostDir, false)
	if err != nil {
		return err
	}
	if err := mxMount(task, hostfs.Name, mxHostfs, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		InternalMount: true,
		InternalData:  hostfs.InternalFilesystemOptions{Workspace: ws},
	}}); err != nil {
		return errors.Join(fmt.Errorf("mount hostfs: %w", err), ws.Close())
	}
	// The mount borrows the workspace; close it after the mount is gone.
	h.onRelease(ws.Close)

	// ext4lite over a new image file.
	imgDir, err := offTaskHostDir(h, "ext4lite")
	if err != nil {
		return err
	}
	img, err := os.OpenFile(filepath.Join(imgDir, "vol.img"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	vol, err := ext4lite.OpenVolume(img, ext4lite.VolumeOptions{})
	if err != nil {
		return fmt.Errorf("open ext4lite volume: %w", err)
	}
	if err := mxMount(task, ext4lite.Name, mxExt4, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		InternalData: ext4lite.InternalFilesystemOptions{Volume: vol, UniqueID: mxExt4},
	}}); err != nil {
		return errors.Join(fmt.Errorf("mount ext4lite: %w", err), vol.Close())
	}
	// The filesystem owns vol and closes it at release.
	if err := populateVFSSlots(task, mxExt4); err != nil {
		return err
	}

	// rpcfs over a client that serves a host directory.
	rpcDir, err := offTaskHostDir(h, "rpcfs")
	if err != nil {
		return err
	}
	if err := populateHostSlots(rpcDir); err != nil {
		return err
	}
	root, err := os.OpenRoot(rpcDir)
	if err != nil {
		return err
	}
	// The client borrows root; close it after the mount is gone.
	h.onRelease(root.Close)
	if err := mountRPCFS(task, &offTaskRPCClient{root: root}, mxRPCFS); err != nil {
		return fmt.Errorf("mount rpcfs: %w", err)
	}

	// erofs from a compiled tar layer, and an overlay over it.
	if err := mountOffTaskEROFS(h, task); err != nil {
		return fmt.Errorf("mount erofs: %w", err)
	}
	for _, d := range []string{mxTmp + "/erofs-upper", mxTmp + "/erofs-work", mxEROFSOvl} {
		if err := mxMkdirAll(task, d); err != nil {
			return err
		}
	}
	if err := mxMount(task, "overlay", mxEROFSOvl, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		Data: fmt.Sprintf("lowerdir=%s,upperdir=%s/erofs-upper,workdir=%s/erofs-work", mxEROFS, mxTmp, mxTmp),
	}}); err != nil {
		return fmt.Errorf("mount overlay over erofs: %w", err)
	}
	return nil
}

// offTaskEROFSFixture holds files f<i> and directories d<i> with one child x
// for i below mxOvlFiles. pkg/sentry/syscalls/linux must not import pkg/oci,
// so TestOffTaskMatrixEROFSFixture in pkg/oci compiles the image with
// oci.CompileTarToEROFS and verifies this copy.
const offTaskEROFSFixture = "testdata/offtask_slots.erofs.gz"

// mountOffTaskEROFS mounts the committed EROFS image at mxEROFS.
func mountOffTaskEROFS(h *ioUringTaskHarness, task *kernel.Task) error {
	dir, err := offTaskHostDir(h, "erofs")
	if err != nil {
		return err
	}
	src, err := os.Open(offTaskEROFSFixture)
	if err != nil {
		return err
	}
	defer src.Close()
	zr, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "layer.erofs")
	img, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := io.Copy(img, zr); err != nil {
		_ = img.Close()
		return err
	}
	if err := img.Close(); err != nil {
		return err
	}
	hh, err := fd.OpenHostPath(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	// The filesystem takes ownership of the raw handle.
	raw, err := hh.Release()
	if err != nil {
		_ = hh.Close()
		return err
	}
	return mxMount(task, erofs.Name, mxEROFS, &vfs.MountOptions{ReadOnly: true, GetFilesystemOptions: vfs.GetFilesystemOptions{
		Data:          fmt.Sprintf("ifd=%d", int(raw)),
		InternalMount: true,
	}})
}

// mountRPCFS mounts an rpcfs filesystem served by client at target.
func mountRPCFS(task *kernel.Task, client rpcfs.Client, target string) error {
	vfsObj := task.Kernel().VFS()
	if err := mxMkdirAll(task, target); err != nil {
		return err
	}
	fs, root, err := rpcfs.NewFilesystem(task, vfsObj, client, "offtask", false)
	if err != nil {
		return err
	}
	mnt := vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	fs.DecRef(task)
	defer mnt.DecRef(task)
	pop, release := mxPathOp(task, target)
	defer release()
	return vfsObj.ConnectMountAt(task, task.Credentials(), mnt, pop)
}

// hostSlotKinds returns a file kind and a directory kind on a mount that
// holds slot files f<i> and directories d<i>.
func hostSlotKinds(name, dir string, fileFlags uint32) []offTaskKind {
	return []offTaskKind{
		{name + "-file", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/f%d", dir, e.slot(name))
			fd, err := mxOpen(task, p, fileFlags, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{name + "-dir", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/d%d", dir, e.slot(name))
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_DIRECTORY, 0)
			return matrixFile{fd: fd, relPath: "x", mutableChild: true, absPath: p}, err
		}},
	}
}

// offTaskHostFilesystemKinds returns the kinds on the host-backed mounts.
func offTaskHostFilesystemKinds() []offTaskKind {
	var kinds []offTaskKind
	kinds = append(kinds, hostSlotKinds("hostfs", mxHostfs, linux.O_RDWR)...)
	kinds = append(kinds, hostSlotKinds("ext4lite", mxExt4, linux.O_RDWR)...)
	kinds = append(kinds, hostSlotKinds("rpcfs", mxRPCFS, linux.O_RDWR)...)
	kinds = append(kinds, hostSlotKinds("erofs", mxEROFS, linux.O_RDONLY)...)
	kinds = append(kinds, hostSlotKinds("overlay-erofs", mxEROFSOvl, linux.O_RDWR)...)
	return kinds
}

// offTaskRPCClient serves an rpcfs filesystem from a host directory.
type offTaskRPCClient struct {
	root *os.Root
}

func rpcErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist):
		return linuxerr.ENOENT
	case errors.Is(err, os.ErrExist):
		return linuxerr.EEXIST
	case errors.Is(err, os.ErrPermission):
		return linuxerr.EACCES
	default:
		return linuxerr.EIO
	}
}

func rpcEntry(name string, fi os.FileInfo) rpcfs.Entry {
	mode := uint32(fi.Mode().Perm())
	switch {
	case fi.IsDir():
		mode |= linux.S_IFDIR
	case fi.Mode()&os.ModeSymlink != 0:
		mode |= linux.S_IFLNK
	default:
		mode |= linux.S_IFREG
	}
	ns := fi.ModTime().UnixNano()
	return rpcfs.Entry{Name: name, Mode: mode, Size: fi.Size(), Nlink: 1, AtimeNS: ns, MtimeNS: ns, CtimeNS: ns}
}

func (c *offTaskRPCClient) Stat(_ goContext.Context, rel string) (rpcfs.Entry, error) {
	fi, err := c.root.Lstat(rel)
	if err != nil {
		return rpcfs.Entry{}, rpcErr(err)
	}
	return rpcEntry(filepath.Base(rel), fi), nil
}

func (c *offTaskRPCClient) Readdir(_ goContext.Context, rel string) ([]rpcfs.Entry, error) {
	f, err := c.root.Open(rel)
	if err != nil {
		return nil, rpcErr(err)
	}
	defer f.Close()
	infos, err := f.Readdir(-1)
	if err != nil {
		return nil, rpcErr(err)
	}
	out := make([]rpcfs.Entry, 0, len(infos))
	for _, fi := range infos {
		out = append(out, rpcEntry(fi.Name(), fi))
	}
	return out, nil
}

func (c *offTaskRPCClient) Read(_ goContext.Context, rel string, offset, length int64) ([]byte, error) {
	f, err := c.root.Open(rel)
	if err != nil {
		return nil, rpcErr(err)
	}
	defer f.Close()
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, rpcErr(err)
	}
	return buf[:n], nil
}

func (c *offTaskRPCClient) Write(_ goContext.Context, rel string, offset int64, data []byte) (int64, error) {
	f, err := c.root.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return 0, rpcErr(err)
	}
	defer f.Close()
	n, err := f.WriteAt(data, offset)
	return int64(n), rpcErr(err)
}

func (c *offTaskRPCClient) Create(_ goContext.Context, rel string, mode, flags uint32) (rpcfs.Entry, error) {
	oflags := os.O_RDWR | os.O_CREATE
	if flags&linux.O_EXCL != 0 {
		oflags |= os.O_EXCL
	} else {
		oflags |= os.O_TRUNC
	}
	f, err := c.root.OpenFile(rel, oflags, os.FileMode(mode&0o777))
	if err != nil {
		return rpcfs.Entry{}, rpcErr(err)
	}
	fi, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return rpcfs.Entry{}, rpcErr(err)
	}
	return rpcEntry(filepath.Base(rel), fi), nil
}

func (c *offTaskRPCClient) Mkdir(_ goContext.Context, rel string, mode uint32) error {
	return rpcErr(c.root.Mkdir(rel, os.FileMode(mode&0o777)))
}

func (c *offTaskRPCClient) Unlink(_ goContext.Context, rel string) error {
	fi, err := c.root.Lstat(rel)
	if err != nil {
		return rpcErr(err)
	}
	if fi.IsDir() {
		return linuxerr.EISDIR
	}
	return rpcErr(c.root.Remove(rel))
}

func (c *offTaskRPCClient) Rmdir(_ goContext.Context, rel string) error {
	fi, err := c.root.Lstat(rel)
	if err != nil {
		return rpcErr(err)
	}
	if !fi.IsDir() {
		return linuxerr.ENOTDIR
	}
	return rpcErr(c.root.Remove(rel))
}

func (c *offTaskRPCClient) Rename(_ goContext.Context, oldRel, newRel string) error {
	return rpcErr(c.root.Rename(oldRel, newRel))
}

func (c *offTaskRPCClient) Truncate(_ goContext.Context, rel string, size int64) error {
	f, err := c.root.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return rpcErr(err)
	}
	err = f.Truncate(size)
	_ = f.Close()
	return rpcErr(err)
}

func (c *offTaskRPCClient) Chmod(_ goContext.Context, rel string, mode uint32) error {
	return rpcErr(c.root.Chmod(rel, os.FileMode(mode&0o777)))
}

func (c *offTaskRPCClient) Utimens(_ goContext.Context, rel string, atimeNS, mtimeNS int64, setAtime, setMtime bool) error {
	var atime, mtime time.Time
	if setAtime {
		atime = time.Unix(0, atimeNS)
	}
	if setMtime {
		mtime = time.Unix(0, mtimeNS)
	}
	return rpcErr(c.root.Chtimes(rel, atime, mtime))
}

func (c *offTaskRPCClient) Readlink(_ goContext.Context, rel string) (string, error) {
	target, err := c.root.Readlink(rel)
	return target, rpcErr(err)
}

func (c *offTaskRPCClient) Symlink(_ goContext.Context, target, linkRel string) error {
	return rpcErr(c.root.Symlink(target, linkRel))
}

func (c *offTaskRPCClient) Close() error {
	return c.root.Close()
}
