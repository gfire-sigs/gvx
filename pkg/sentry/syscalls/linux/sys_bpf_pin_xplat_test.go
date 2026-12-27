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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// bpfPinPathOff is the scratch offset of the path strings of the pin tests. It lies
// after the info buffer that the other BPF tests use.
const bpfPinPathOff = 0x1400

// bpfPinFlockOff is the scratch offset of the flock structure of the lock tests.
const bpfPinFlockOff = 0x1800

// bpfPinHashAttr returns a MAP_CREATE attribute of a hash map with 4-byte keys and
// values, and 8 entries.
func bpfPinHashAttr(name string) []byte {
	return bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, name)
}

// bpfPinPathAddr writes the path p and a zero byte to the scratch memory of w. It
// returns the address of the path.
func bpfPinPathAddr(t *testing.T, w *sxWorker, p string) hostarch.Addr {
	t.Helper()
	addr := w.scratch + bpfPinPathOff
	w.put(t, addr, append([]byte(p), 0))
	return addr
}

// bpfPinAttr returns the attribute of BPF_OBJ_PIN and BPF_OBJ_GET. The path pointer
// is at offset 0, the descriptor at offset 8, and the flags at offset 12.
func bpfPinAttr(path hostarch.Addr, fd int32, flags uint32) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU64(b, 0, uint64(path))
	bpfPutU32(b, 8, uint32(fd))
	bpfPutU32(b, 12, flags)
	return b
}

// bpfTestCallPath runs the command cmd on the path p with descriptor fd and flags.
func bpfTestCallPath(t *testing.T, w *sxWorker, cmd uintptr, p string, fd int32, flags uint32) (uintptr, error) {
	t.Helper()
	return bpfTestRun(t, w, bpfTestLayoutOf(w), cmd, bpfPinAttr(bpfPinPathAddr(t, w, p), fd, flags))
}

// bpfTestPin pins descriptor fd under the path p. It returns the error of BPF_OBJ_PIN.
func bpfTestPin(t *testing.T, w *sxWorker, fd int32, p string) error {
	t.Helper()
	_, err := bpfTestCallPath(t, w, linux.BPF_OBJ_PIN, p, fd, 0)
	return err
}

// bpfTestGet returns a new descriptor of the object pinned under the path p. It
// returns the error of BPF_OBJ_GET.
func bpfTestGet(t *testing.T, w *sxWorker, p string, flags uint32) (int32, error) {
	t.Helper()
	fd, err := bpfTestCallPath(t, w, linux.BPF_OBJ_GET, p, 0, flags)
	return int32(fd), err
}

// bpfPinPop returns the path operation of the path p in the root file system of f.
func bpfPinPop(f *sxFixture, p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(p)}
}

// bpfPinDo runs fn on the task of the root worker of f and returns its error. The
// task is the context of the call, so the mount namespace of the task is in place.
func bpfPinDo(f *sxFixture, fn func(*kernel.Task) error) error {
	var err error
	f.a.run(func(task *kernel.Task) {
		err = fn(task)
	})
	return err
}

// bpfPinStat returns the stat of the path p. It fails the test on error.
func bpfPinStat(t *testing.T, f *sxFixture, p string) linux.Statx {
	t.Helper()
	var st linux.Statx
	err := bpfPinDo(f, func(task *kernel.Task) (err error) {
		st, err = f.vfsObj.StatAt(task, f.creds, bpfPinPop(f, p), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		return err
	})
	if err != nil {
		t.Fatalf("stat %s: %v", p, err)
	}
	return st
}

// bpfPinStatErr returns the error of stat on the path p.
func bpfPinStatErr(f *sxFixture, p string) error {
	return bpfPinDo(f, func(task *kernel.Task) error {
		_, err := f.vfsObj.StatAt(task, f.creds, bpfPinPop(f, p), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		return err
	})
}

// bpfPinMount creates the directory p in the root file system of f and mounts a
// bpffs on it. It fails the test on error.
func bpfPinMount(t *testing.T, f *sxFixture, p string) {
	t.Helper()
	err := bpfPinDo(f, func(task *kernel.Task) error {
		if err := f.vfsObj.MkdirAt(task, f.creds, bpfPinPop(f, p), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return err
		}
		_, err := f.vfsObj.MountAt(task, f.creds, "bpffs", bpfPinPop(f, p), sys.BPFName, &vfs.MountOptions{})
		return err
	})
	if err != nil {
		t.Fatalf("mount bpffs on %s: %v", p, err)
	}
}

// bpfPinTouch creates the regular file p of the root file system of f. It fails the
// test on error.
func bpfPinTouch(t *testing.T, f *sxFixture, p string) {
	t.Helper()
	err := bpfPinDo(f, func(task *kernel.Task) error {
		fd, err := f.vfsObj.OpenAt(task, f.creds, bpfPinPop(f, p), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
		if err != nil {
			return err
		}
		fd.DecRef(task)
		return nil
	})
	if err != nil {
		t.Fatalf("create %s: %v", p, err)
	}
}

// newBPFPinFixture returns a fixture of an Android kernel. The bpffs type is
// registered, and a bpffs is mounted on /bpf.
func newBPFPinFixture(t *testing.T) *sxFixture {
	t.Helper()
	f := newSxFixture(t, true)
	f.vfsObj.MustRegisterFilesystemType(sys.BPFName, sys.BPFFilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	bpfPinMount(t, f, "/bpf")
	return f
}

// bpfTestOFDLock runs F_OFD_SETLK with the lock type typ on the byte at offset id of
// descriptor fd of w. It returns the error of fcntl.
func bpfTestOFDLock(t *testing.T, w *sxWorker, fd int32, typ int16, id uint32) error {
	t.Helper()
	fl := linux.Flock{Type: typ, Whence: linux.SEEK_SET, Start: int64(id), Len: 1}
	addr := w.scratch + bpfPinFlockOff
	var err error
	w.run(func(task *kernel.Task) {
		if _, err = fl.CopyOut(task, addr); err != nil {
			return
		}
		_, _, err = Fcntl(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)}, {Value: uintptr(linux.F_OFD_SETLK)}, {Value: uintptr(addr)},
		})
	})
	return err
}

// TestBPFPinRoundTrip pins a map and a program, and gets each one back. The get gives
// a descriptor of the same object, with the same identifier.
func TestBPFPinRoundTrip(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)

	mapFD := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("pmap"))
	mapID := bpfTestID(t, w, mapFD)
	bpfWantErr(t, "pin map", bpfTestPin(t, w, mapFD, "/bpf/map"), nil)
	getMap, err := bpfTestGet(t, w, "/bpf/map", 0)
	bpfWantErr(t, "get map", err, nil)
	if got := bpfTestID(t, w, getMap); got != mapID {
		t.Fatalf("get map: id = %d, want %d", got, mapID)
	}

	progFD := bpfTestLoad(t, w, lay, 1, "pprog")
	progID := bpfTestID(t, w, progFD)
	bpfWantErr(t, "pin program", bpfTestPin(t, w, progFD, "/bpf/prog"), nil)
	getProg, err := bpfTestGet(t, w, "/bpf/prog", 0)
	bpfWantErr(t, "get program", err, nil)
	if got := bpfTestID(t, w, getProg); got != progID {
		t.Fatalf("get program: id = %d, want %d", got, progID)
	}
}

// TestBPFPinHoldsObject verifies that a pin keeps its object after the creating
// descriptor closes. Unlink and the last close then remove the object.
func TestBPFPinHoldsObject(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)

	fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("hold"))
	id := bpfTestID(t, w, fd)
	bpfWantErr(t, "pin", bpfTestPin(t, w, fd, "/bpf/hold"), nil)
	bpfClose(t, w, fd)
	if _, n := bpfUsage(f); n != 1 {
		t.Fatalf("after close of the creating descriptor: %d objects, want 1 held by the pin", n)
	}
	get, err := bpfTestGet(t, w, "/bpf/hold", 0)
	bpfWantErr(t, "get", err, nil)
	if got := bpfTestID(t, w, get); got != id {
		t.Fatalf("get: id = %d, want %d", got, id)
	}
	bpfClose(t, w, get)
	if _, n := bpfUsage(f); n != 1 {
		t.Fatalf("after close of the get descriptor: %d objects, want 1", n)
	}
	bpfWantErr(t, "unlink", bpfPinDo(f, func(task *kernel.Task) error {
		return f.vfsObj.UnlinkAt(task, f.creds, bpfPinPop(f, "/bpf/hold"))
	}), nil)
	bpfWantEmpty(t, f)
}

// TestBPFPinUnlinkKeepsDescriptor verifies that unlink keeps the object alive for an open
// descriptor. The object goes when the last descriptor closes.
func TestBPFPinUnlinkKeepsDescriptor(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)

	fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("unl"))
	id := bpfTestID(t, w, fd)
	bpfWantErr(t, "pin", bpfTestPin(t, w, fd, "/bpf/u"), nil)
	get, err := bpfTestGet(t, w, "/bpf/u", 0)
	bpfWantErr(t, "get", err, nil)
	bpfClose(t, w, fd)
	bpfWantErr(t, "unlink", bpfPinDo(f, func(task *kernel.Task) error {
		return f.vfsObj.UnlinkAt(task, f.creds, bpfPinPop(f, "/bpf/u"))
	}), nil)
	bpfWantErr(t, "stat after unlink", bpfPinStatErr(f, "/bpf/u"), linuxerr.ENOENT)
	if _, n := bpfUsage(f); n != 1 {
		t.Fatalf("after unlink: %d objects, want 1 held by the open descriptor", n)
	}
	if got := bpfTestID(t, w, get); got != id {
		t.Fatalf("descriptor after unlink: id = %d, want %d", got, id)
	}
	w.put(t, lay.key, bpfLeKey(1))
	w.put(t, lay.value, bpfLeKey(10))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(get, lay.key, lay.value, 0))
	bpfWantErr(t, "update through the descriptor after unlink", err, nil)
	bpfClose(t, w, get)
	bpfWantEmpty(t, f)
}

// TestBPFPinPathRules verifies the path rules of the pin commands. The path must hold
// a name, and the name must not hold a dot. A bad pointer gives EFAULT.
func TestBPFPinPathRules(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("prules"))

	for _, p := range []string{"", "/", "/bpf/", "/bpf/.", "/bpf/.."} {
		bpfWantErr(t, "pin of "+p, bpfTestPin(t, w, fd, p), linuxerr.EINVAL)
	}
	bpfWantErr(t, "pin with a dot in the name", bpfTestPin(t, w, fd, "/bpf/a.b"), linuxerr.EPERM)
	bpfWantErr(t, "pin outside bpffs", bpfTestPin(t, w, fd, "/outside"), linuxerr.EPERM)
	_, err := bpfTestRun(t, w, lay, linux.BPF_OBJ_PIN, bpfPinAttr(bpfTestUnmapped, fd, 0))
	bpfWantErr(t, "pin with an unmapped path", err, linuxerr.EFAULT)
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET, bpfPinAttr(bpfTestUnmapped, 0, 0))
	bpfWantErr(t, "get with an unmapped path", err, linuxerr.EFAULT)
	_, err = bpfTestGet(t, w, "/bpf/missing", 0)
	bpfWantErr(t, "get of a missing name", err, linuxerr.ENOENT)
}

// TestBPFPinFlagRules verifies the descriptor and flag rules of the pin commands.
func TestBPFPinFlagRules(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	mapFD := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("pflag"))
	progFD := bpfTestLoad(t, w, lay, 1, "pflagp")
	bpfWantErr(t, "pin map", bpfTestPin(t, w, mapFD, "/bpf/flagmap"), nil)
	bpfWantErr(t, "pin program", bpfTestPin(t, w, progFD, "/bpf/flagprog"), nil)

	_, err := bpfTestCallPath(t, w, linux.BPF_OBJ_PIN, "/bpf/flagnew", mapFD, 1)
	bpfWantErr(t, "pin with flags 1", err, linuxerr.EINVAL)
	_, err = bpfTestCallPath(t, w, linux.BPF_OBJ_GET, "/bpf/flagmap", 1, 0)
	bpfWantErr(t, "get with a descriptor", err, linuxerr.EINVAL)
	for _, flags := range []uint32{1, bpfmap.FlagRDOnly | bpfmap.FlagWROnly} {
		_, err = bpfTestGet(t, w, "/bpf/flagmap", flags)
		bpfWantErr(t, "get with flags", err, linuxerr.EINVAL)
	}
	_, err = bpfTestGet(t, w, "/bpf/flagprog", bpfmap.FlagRDOnly|bpfmap.FlagWROnly)
	bpfWantErr(t, "get of a program with both access flags", err, linuxerr.EINVAL)
	for _, flags := range []uint32{0, bpfmap.FlagRDOnly, bpfmap.FlagWROnly} {
		_, err = bpfTestGet(t, w, "/bpf/flagprog", flags)
		bpfWantErr(t, "get of a program with an allowed flag", err, nil)
	}
}

// TestBPFPinPermissionRows verifies the refusals of pin and get that depend on the
// permissions of the file, the directory, and the file system.
func TestBPFPinPermissionRows(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	mapFD := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("perm"))
	bpfWantErr(t, "pin private", bpfTestPin(t, w, mapFD, "/bpf/private"), nil)
	bpfWantErr(t, "make a read-only directory", bpfPinDo(f, func(task *kernel.Task) error {
		return f.vfsObj.MkdirAt(task, f.creds, bpfPinPop(f, "/bpf/ro"), &vfs.MkdirOptions{Mode: 0o555})
	}), nil)
	bpfPinTouch(t, f, "/plain")

	u := f.newUserWorker(t, 1000)
	userFD := bpfShareFD(t, w, u, mapFD)
	bpfWantErr(t, "pin into a read-only directory", bpfTestPin(t, u, userFD, "/bpf/ro/x"), linuxerr.EACCES)
	_, err := bpfTestGet(t, u, "/bpf/private", 0)
	bpfWantErr(t, "get without the read permission", err, linuxerr.EACCES)
	_, err = bpfTestGet(t, w, "/plain", 0)
	bpfWantErr(t, "get of a regular file of another file system", err, linuxerr.EACCES)
	_, err = bpfTestGet(t, w, "/bpf/none", 0)
	bpfWantErr(t, "get of a missing name", err, linuxerr.ENOENT)
}

// TestBPFPinGetAccessModes verifies the access mode of a descriptor from BPF_OBJ_GET.
// A read-only descriptor refuses a write, and a write-only descriptor refuses a read.
func TestBPFPinGetAccessModes(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("modes"))
	bpfWantErr(t, "pin", bpfTestPin(t, w, fd, "/bpf/modes"), nil)
	w.put(t, lay.key, bpfLeKey(1))
	w.put(t, lay.value, bpfLeKey(10))

	ro, err := bpfTestGet(t, w, "/bpf/modes", bpfmap.FlagRDOnly)
	bpfWantErr(t, "read-only get", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(ro, lay.key, lay.value, 0))
	bpfWantErr(t, "update through a read-only descriptor", err, linuxerr.EPERM)

	wo, err := bpfTestGet(t, w, "/bpf/modes", bpfmap.FlagWROnly)
	bpfWantErr(t, "write-only get", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(wo, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup through a write-only descriptor", err, linuxerr.EPERM)

	both, err := bpfTestGet(t, w, "/bpf/modes", 0)
	bpfWantErr(t, "get with flags 0", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(both, lay.key, lay.value, 0))
	bpfWantErr(t, "update through a descriptor with flags 0", err, nil)
}

// TestBPFPinNewMountIsEmpty verifies that a second bpffs mount does not show the pins
// of the first mount.
func TestBPFPinNewMountIsEmpty(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("kept"))
	bpfWantErr(t, "pin", bpfTestPin(t, w, fd, "/bpf/kept"), nil)

	bpfPinMount(t, f, "/second")
	bpfWantErr(t, "stat of the pin in the first mount", bpfPinStatErr(f, "/bpf/kept"), nil)
	bpfWantErr(t, "stat of the name in the new mount", bpfPinStatErr(f, "/second/kept"), linuxerr.ENOENT)
	_, err := bpfTestGet(t, w, "/second/kept", 0)
	bpfWantErr(t, "get of the name in the new mount", err, linuxerr.ENOENT)
}

// TestBPFPinRenameLinkChmod verifies rename, replacement, RENAME_NOREPLACE, EXDEV, hard
// links, chmod, chown, and open of a node.
func TestBPFPinRenameLinkChmod(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	for _, name := range []string{"ra", "rb", "rc"} {
		fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr(name))
		bpfWantErr(t, "pin "+name, bpfTestPin(t, w, fd, "/bpf/"+name), nil)
		bpfClose(t, w, fd)
	}
	if _, n := bpfUsage(f); n != 3 {
		t.Fatalf("three pins hold %d objects, want 3", n)
	}
	rename := func(oldPath, newPath string, flags uint32) error {
		return bpfPinDo(f, func(task *kernel.Task) error {
			return f.vfsObj.RenameAt(task, f.creds, bpfPinPop(f, oldPath), bpfPinPop(f, newPath), &vfs.RenameOptions{Flags: flags})
		})
	}

	bpfWantErr(t, "rename without replace onto an existing name", rename("/bpf/ra", "/bpf/rb", linux.RENAME_NOREPLACE), linuxerr.EEXIST)
	bpfWantErr(t, "rename ra to rx", rename("/bpf/ra", "/bpf/rx", 0), nil)
	bpfWantErr(t, "stat of the old name", bpfPinStatErr(f, "/bpf/ra"), linuxerr.ENOENT)
	// The replaced node drops its object, so the table loses that object.
	bpfWantErr(t, "rename rx over rb", rename("/bpf/rx", "/bpf/rb", 0), nil)
	if _, n := bpfUsage(f); n != 2 {
		t.Fatalf("after a replace: %d objects, want 2", n)
	}

	bpfPinMount(t, f, "/bpf/sub")
	bpfWantErr(t, "rename across mounts", rename("/bpf/rb", "/bpf/sub/rb", 0), linuxerr.EXDEV)

	bpfWantErr(t, "hard link", bpfPinDo(f, func(task *kernel.Task) error {
		return f.vfsObj.LinkAt(task, f.creds, bpfPinPop(f, "/bpf/rb"), bpfPinPop(f, "/bpf/rl"))
	}), nil)
	if st := bpfPinStat(t, f, "/bpf/rl"); st.Nlink != 2 {
		t.Errorf("link count after link = %d, want 2", st.Nlink)
	}

	bpfWantErr(t, "chmod and chown", bpfPinDo(f, func(task *kernel.Task) error {
		return f.vfsObj.SetStatAt(task, f.creds, bpfPinPop(f, "/bpf/rb"), &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE | linux.STATX_UID, Mode: 0o640, UID: 1000},
		})
	}), nil)
	st := bpfPinStat(t, f, "/bpf/rb")
	if st.Mode&linux.S_IFMT != linux.S_IFREG || st.Mode&0o7777 != 0o640 || st.UID != 1000 || st.Size != 0 {
		t.Errorf("stat /bpf/rb: mode %#o, uid %d, size %d; want a regular file with mode 0640, uid 1000, size 0", st.Mode, st.UID, st.Size)
	}

	bpfWantErr(t, "open of a node", bpfPinDo(f, func(task *kernel.Task) error {
		fd, err := f.vfsObj.OpenAt(task, f.creds, bpfPinPop(f, "/bpf/rb"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err == nil {
			fd.DecRef(task)
		}
		return err
	}), linuxerr.EIO)
}

// TestBPFPinUmask verifies that the mode of a pin is 0600 with the umask of the task
// removed.
func TestBPFPinUmask(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	rows := []struct {
		name  string
		umask uint
		mode  uint16
	}{
		{"ua", 0o77, 0o600},
		{"ub", 0o22, 0o600},
		{"uc", 0o177, 0o600},
		{"ud", 0o277, 0o400},
	}
	defer w.run(func(task *kernel.Task) { task.FSContext().SwapUmask(0) })
	for _, row := range rows {
		w.run(func(task *kernel.Task) { task.FSContext().SwapUmask(row.umask) })
		fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr(row.name))
		bpfWantErr(t, "pin "+row.name, bpfTestPin(t, w, fd, "/bpf/"+row.name), nil)
		bpfClose(t, w, fd)
		if got := bpfPinStat(t, f, "/bpf/"+row.name).Mode & 0o7777; got != row.mode {
			t.Errorf("pin %s with umask %#o: mode = %#o, want %#o", row.name, row.umask, got, row.mode)
		}
	}
}

// bpfPinLockSteps runs the nine record lock steps on the worker w, with map A and map
// B. Each step verifies one lock result.
func bpfPinLockSteps(t *testing.T, w *sxWorker, lay bpfTestLayout) {
	t.Helper()
	fdA := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("lka"))
	idA := bpfTestID(t, w, fdA)
	fdB := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("lkb"))
	idB := bpfTestID(t, w, fdB)
	bpfWantErr(t, "pin map B", bpfTestPin(t, w, fdB, "/bpf/lockb"), nil)

	// Step 1: write lock on map A.
	bpfWantErr(t, "step 1: write lock on A", bpfTestOFDLock(t, w, fdA, linux.F_WRLCK, idA), nil)
	// Step 2: write lock on map B.
	bpfWantErr(t, "step 2: write lock on B", bpfTestOFDLock(t, w, fdB, linux.F_WRLCK, idB), nil)
	// Step 3: a second write lock on B, through a second descriptor of B, fails.
	fdB2, err := bpfTestGet(t, w, "/bpf/lockb", 0)
	bpfWantErr(t, "get B for step 3", err, nil)
	bpfWantErr(t, "step 3: second write lock on B", bpfTestOFDLock(t, w, fdB2, linux.F_WRLCK, idB), linuxerr.ErrWouldBlock)
	// Step 4: a read-only get of B succeeds.
	fdR, err := bpfTestGet(t, w, "/bpf/lockb", bpfmap.FlagRDOnly)
	bpfWantErr(t, "step 4: read-only get of B", err, nil)
	// Step 5: a read lock on B fails while fdB holds the write lock.
	bpfWantErr(t, "step 5: read lock on B", bpfTestOFDLock(t, w, fdR, linux.F_RDLCK, idB), linuxerr.ErrWouldBlock)
	// Step 6: close the descriptor that holds the write lock.
	bpfClose(t, w, fdB)
	// Step 7: a read lock on B succeeds.
	bpfWantErr(t, "step 7: read lock on B", bpfTestOFDLock(t, w, fdR, linux.F_RDLCK, idB), nil)
	// Step 8: a read-only get of B succeeds.
	_, err = bpfTestGet(t, w, "/bpf/lockb", bpfmap.FlagRDOnly)
	bpfWantErr(t, "step 8: read-only get of B", err, nil)
	// Step 9: a write lock on B fails while fdR holds the read lock.
	bpfWantErr(t, "step 9: write lock on B", bpfTestOFDLock(t, w, fdB2, linux.F_WRLCK, idB), linuxerr.ErrWouldBlock)
}

// TestBPFPinRecordLockSteps runs the nine lock steps of the netd map lock test. Each
// lock uses a byte range at the offset of the map identifier. The descriptors of one
// sandbox share the record locks.
func TestBPFPinRecordLockSteps(t *testing.T) {
	f := newBPFPinFixture(t)
	bpfPinLockSteps(t, f.a, bpfTestLayoutOf(f.a))
}

// bpfTestFcntl runs fcntl with cmd on descriptor fd of w, with the flock fl at the
// scratch offset of the lock tests. It returns the flock that the call writes back,
// and the error of fcntl.
func bpfTestFcntl(t *testing.T, w *sxWorker, fd int32, cmd int, fl linux.Flock) (linux.Flock, error) {
	t.Helper()
	addr := w.scratch + bpfPinFlockOff
	var out linux.Flock
	var err error
	w.run(func(task *kernel.Task) {
		if _, err = fl.CopyOut(task, addr); err != nil {
			return
		}
		if _, _, err = Fcntl(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)}, {Value: uintptr(cmd)}, {Value: uintptr(addr)},
		}); err != nil {
			return
		}
		_, err = out.CopyIn(task, addr)
	})
	return out, err
}

// TestBPFPinLockQueries verifies the query commands and the POSIX lock command on the
// map lock. The write lock of one descriptor conflicts with the queries and with a
// POSIX write lock from another owner. The blocking commands are not run, because
// they would wait for the lock.
func TestBPFPinLockQueries(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fdB := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("lkq"))
	idB := bpfTestID(t, w, fdB)
	bpfWantErr(t, "pin B", bpfTestPin(t, w, fdB, "/bpf/lockq"), nil)
	bpfWantErr(t, "write lock on B", bpfTestOFDLock(t, w, fdB, linux.F_WRLCK, idB), nil)
	fdR, err := bpfTestGet(t, w, "/bpf/lockq", bpfmap.FlagRDOnly)
	bpfWantErr(t, "read-only get of B", err, nil)
	fdRW, err := bpfTestGet(t, w, "/bpf/lockq", 0)
	bpfWantErr(t, "get of B with flags 0", err, nil)

	query := linux.Flock{Type: linux.F_RDLCK, Whence: linux.SEEK_SET, Start: int64(idB), Len: 1}
	got, err := bpfTestFcntl(t, w, fdR, linux.F_OFD_GETLK, query)
	bpfWantErr(t, "F_OFD_GETLK", err, nil)
	if got.Type != linux.F_WRLCK || got.Start != int64(idB) {
		t.Errorf("F_OFD_GETLK: type = %d, start = %d, want F_WRLCK at %d", got.Type, got.Start, idB)
	}

	got, err = bpfTestFcntl(t, w, fdR, linux.F_GETLK, query)
	bpfWantErr(t, "F_GETLK", err, nil)
	if got.Type != linux.F_WRLCK || got.Start != int64(idB) {
		t.Errorf("F_GETLK: type = %d, start = %d, want F_WRLCK at %d", got.Type, got.Start, idB)
	}

	write := linux.Flock{Type: linux.F_WRLCK, Whence: linux.SEEK_SET, Start: int64(idB), Len: 1}
	_, err = bpfTestFcntl(t, w, fdRW, linux.F_SETLK, write)
	bpfWantErr(t, "F_SETLK of another owner", err, linuxerr.ErrWouldBlock)
}
