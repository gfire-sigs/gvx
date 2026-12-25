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
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// bpfTestUnmapped is a user address that the fixture does not map.
const bpfTestUnmapped = hostarch.Addr(0x0000_3000_0000_0000)

// bpfTestTop is an address near the top of the address space. Adding 88 or more
// to it wraps past zero.
const bpfTestTop = hostarch.Addr(0xffff_ffff_ffff_fff0)

// bpfTestLayout holds the guest addresses of one test. They lie in the scratch
// memory of a worker. The offsets in the tests come from the attribute and info constants of sys_bpf_xplat.go,
// so the tests verify the constants of the production code.
type bpfTestLayout struct {
	attr, key, value, next, info hostarch.Addr
}

// bpfTestLayoutOf returns the layout of the scratch memory of w.
func bpfTestLayoutOf(w *sxWorker) bpfTestLayout {
	return bpfTestLayout{
		attr:  w.scratch,
		key:   w.scratch + 0x400,
		value: w.scratch + 0x800,
		next:  w.scratch + 0xc00,
		info:  w.scratch + 0x1000,
	}
}

// bpfTestAttr returns an attribute of n zero bytes.
func bpfTestAttr(n int) []byte {
	return make([]byte, n)
}

// bpfPutU32 writes v as a little endian uint32 at off of b.
func bpfPutU32(b []byte, off int, v uint32) {
	binary.LittleEndian.PutUint32(b[off:], v)
}

// bpfPutU64 writes v as a little endian uint64 at off of b.
func bpfPutU64(b []byte, off int, v uint64) {
	binary.LittleEndian.PutUint64(b[off:], v)
}

// bpfTestKeySize is the key size of the maps that the tests create.
const bpfTestKeySize = 4

// bpfMapCreateAttr returns a MAP_CREATE attribute of BPF_ATTR_SIZE bytes. The keys have
// bpfTestKeySize bytes.
func bpfMapCreateAttr(mapType, valueSize, entries, flags uint32, name string) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, mapType)
	bpfPutU32(b, 4, bpfTestKeySize)
	bpfPutU32(b, 8, valueSize)
	bpfPutU32(b, 12, entries)
	bpfPutU32(b, 16, flags)
	copy(b[28:44], name)
	return b
}

// bpfElemAttr returns the attribute of an element command: the map descriptor,
// the key or value pointer, and the flags.
func bpfElemAttr(fd int32, key, value hostarch.Addr, flags uint64) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, uint32(fd))
	bpfPutU64(b, 8, uint64(key))
	bpfPutU64(b, 16, uint64(value))
	bpfPutU64(b, 24, flags)
	return b
}

// bpfTestFDAttr returns an attribute that holds only a descriptor at offset 0.
func bpfTestFDAttr(fd int32) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, uint32(fd))
	return b
}

// bpfTestInfoAttr returns the OBJ_GET_INFO_BY_FD attribute of fd, with a buffer of
// length bytes at info.
func bpfTestInfoAttr(fd int32, length uint32, info hostarch.Addr) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, uint32(fd))
	bpfPutU32(b, 4, length)
	bpfPutU64(b, 8, uint64(info))
	return b
}

// bpfWantInfoLength fails the test unless the last OBJ_GET_INFO_BY_FD of w wrote the length
// want to its attribute. The string what names that call.
func bpfWantInfoLength(t *testing.T, w *sxWorker, what string, want uint32) {
	t.Helper()
	if n := bpfTestU32(t, w, bpfTestLayoutOf(w).attr+4); n != want {
		t.Errorf("length after %s = %d, want %d", what, n, want)
	}
}

// bpfTestCall runs bpf(2) on the task of w with cmd, the attribute at addr, and size
// bytes. It returns the result and the error.
func bpfTestCall(w *sxWorker, cmd uintptr, addr hostarch.Addr, size uintptr) (uintptr, error) {
	var ret uintptr
	var err error
	w.run(func(task *kernel.Task) {
		ret, _, err = bpfXplat(task, amd64Bpf, arch.SyscallArguments{
			{Value: cmd}, {Value: uintptr(addr)}, {Value: size},
		})
	})
	return ret, err
}

// bpfTestRun copies attr to the attribute area and runs cmd with it. The size of the
// call is the length of attr.
func bpfTestRun(t *testing.T, w *sxWorker, lay bpfTestLayout, cmd uintptr, attr []byte) (uintptr, error) {
	t.Helper()
	w.put(t, lay.attr, attr)
	return bpfTestCall(w, cmd, lay.attr, uintptr(len(attr)))
}

// bpfTestU32 reads a little endian uint32 of guest memory at addr.
func bpfTestU32(t *testing.T, w *sxWorker, addr hostarch.Addr) uint32 {
	t.Helper()
	return binary.LittleEndian.Uint32(w.get(t, addr, 4))
}

// bpfTestCreateMap runs MAP_CREATE with attr and returns the new descriptor. It
// fails the test on error.
func bpfTestCreateMap(t *testing.T, w *sxWorker, lay bpfTestLayout, attr []byte) int32 {
	t.Helper()
	fd, err := bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, attr)
	bpfWantErr(t, "MAP_CREATE", err, nil)
	return int32(fd)
}

// bpfShareFD installs the file of descriptor fd of worker from in the descriptor
// table of worker to. It returns the new descriptor.
func bpfShareFD(t *testing.T, from, to *sxWorker, fd int32) int32 {
	t.Helper()
	file := bpfFile(from, fd)
	if file == nil {
		t.Fatalf("descriptor %d is missing", fd)
	}
	var nfd int32
	var err error
	to.run(func(task *kernel.Task) {
		nfd, err = task.NewFDFrom(0, file, kernel.FDFlags{})
		file.DecRef(task)
	})
	bpfWantErr(t, "share", err, nil)
	return nfd
}

// bpfTestID returns the object identifier of descriptor fd of w. It drops the file
// reference that it takes.
func bpfTestID(t *testing.T, w *sxWorker, fd int32) uint32 {
	t.Helper()
	file := bpfFile(w, fd)
	if file == nil {
		t.Fatalf("descriptor %d is missing", fd)
	}
	defer file.DecRef(w.f.sctx)
	return bpfObjectID(t, file)
}

// bpfWantEmpty fails the test unless the object table of the kernel of f holds no
// bytes and no objects.
func bpfWantEmpty(t *testing.T, f *sxFixture) {
	t.Helper()
	if b, n := bpfUsage(f); b != 0 || n != 0 {
		t.Fatalf("object table holds %d bytes and %d objects, want 0 and 0", b, n)
	}
}

// bpfTestHole unmaps the last page of the scratch memory of w. It returns the address
// of that page, which the call leaves unmapped.
func bpfTestHole(t *testing.T, w *sxWorker) hostarch.Addr {
	t.Helper()
	hole := w.scratch + 3*hostarch.Addr(hostarch.PageSize)
	w.munmap(t, hole, uint64(hostarch.PageSize))
	return hole
}

// bpfTestCreds returns the credentials of a task with uid 1000 and the capabilities
// caps in the user namespace ns. The ambient set keeps the capabilities across the exec
// of /init, and the bounding set allows them.
func bpfTestCreds(ns *auth.UserNamespace, caps auth.CapabilitySet) *auth.Credentials {
	return auth.NewUserCredentials(auth.KUID(1000), auth.KGID(1000), nil, &auth.TaskCapabilities{
		EffectiveCaps: caps,
		PermittedCaps: caps,
		BoundingCaps:  caps,
		AmbientCaps:   caps,
	}, ns)
}

// TestBPFMapCreateAndElements runs each element command on a hash map of an Android
// guest: update, lookup, next key, delete, and lookup and delete.
func TestBPFMapCreateAndElements(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, 0, "tmap"))

	for _, kv := range [][2]uint32{{1, 10}, {2, 20}} {
		w.put(t, lay.key, bpfLeKey(kv[0]))
		w.put(t, lay.value, bpfLeKey(kv[1]))
		_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
		bpfWantErr(t, "update", err, nil)
	}

	w.put(t, lay.key, bpfLeKey(1))
	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup 1", err, nil)
	if got := bpfTestU32(t, w, lay.value); got != 10 {
		t.Fatalf("lookup 1 = %d, want 10", got)
	}

	// A next key of pointer 0 gives the first key. Each key gives the key after it,
	// and the last key gives ENOENT.
	seen := make(map[uint32]bool)
	next := hostarch.Addr(0)
	for {
		_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_GET_NEXT_KEY, bpfElemAttr(fd, next, lay.next, 0))
		if err == linuxerr.ENOENT {
			break
		}
		bpfWantErr(t, "next key", err, nil)
		k := bpfTestU32(t, w, lay.next)
		if seen[k] || len(seen) == 2 {
			t.Fatalf("next key gave key %d again, or a third key", k)
		}
		seen[k] = true
		w.put(t, lay.key, bpfLeKey(k))
		next = lay.key
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("next key gave %v, want keys 1 and 2", seen)
	}

	w.put(t, lay.key, bpfLeKey(1))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_DELETE_ELEM, bpfElemAttr(fd, lay.key, 0, 0))
	bpfWantErr(t, "delete 1", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup 1 after delete", err, linuxerr.ENOENT)

	w.put(t, lay.key, bpfLeKey(2))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup and delete 2", err, nil)
	if got := bpfTestU32(t, w, lay.value); got != 20 {
		t.Fatalf("lookup and delete 2 = %d, want 20", got)
	}
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup 2 after lookup and delete", err, linuxerr.ENOENT)

	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapInfo verifies the map and the program info of OBJ_GET_INFO_BY_FD, and the
// rules for the bytes after the info struct.
func TestBPFMapInfo(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 8, 8, 0, "tmap"))
	id := bpfTestID(t, w, fd)
	sentinel := bytes.Repeat([]byte{0xaa}, 232)

	// The map info has 88 bytes. The length at offset 4 of the attribute gets 88.
	w.put(t, lay.info, sentinel)
	_, err := bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 88, lay.info))
	bpfWantErr(t, "map info", err, nil)
	got := w.get(t, lay.info, 232)
	if v := binary.LittleEndian.Uint32(got[0:]); v != uint32(bpfmap.TypeHash) {
		t.Errorf("map type = %d, want %d", v, bpfmap.TypeHash)
	}
	if v := binary.LittleEndian.Uint32(got[4:]); v != id {
		t.Errorf("map id = %d, want %d", v, id)
	}
	for _, c := range []struct {
		name string
		off  int
		want uint32
	}{
		{"key size", 8, 4},
		{"value size", 12, 8},
		{"max entries", 16, 8},
		{"flags", 20, 0},
	} {
		if v := binary.LittleEndian.Uint32(got[c.off:]); v != c.want {
			t.Errorf("map %s = %d, want %d", c.name, v, c.want)
		}
	}
	if name := string(bytes.TrimRight(got[24:40], "\x00")); name != "tmap" {
		t.Errorf("map name = %q, want %q", name, "tmap")
	}
	bpfWantInfoLength(t, w, "map info", 88)
	if !bytes.Equal(got[88:], sentinel[88:]) {
		t.Errorf("map info wrote past its 88 bytes")
	}

	// A short buffer gets its own length. The bytes after it stay unchanged.
	w.put(t, lay.info, sentinel)
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 40, lay.info))
	bpfWantErr(t, "short map info", err, nil)
	if got := w.get(t, lay.info, 232); !bytes.Equal(got[40:], sentinel[40:]) {
		t.Errorf("short map info wrote past the 40 bytes that the buffer has")
	}
	bpfWantInfoLength(t, w, "short map info", 40)

	// A longer buffer with zero bytes after 88 succeeds.
	w.put(t, lay.info, sentinel)
	w.put(t, lay.info+88, make([]byte, 12))
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 100, lay.info))
	bpfWantErr(t, "map info with zero tail", err, nil)
	bpfWantInfoLength(t, w, "map info with zero tail", 88)

	// A nonzero byte after 88 gives E2BIG.
	w.put(t, lay.info+90, []byte{1})
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 100, lay.info))
	bpfWantErr(t, "map info with nonzero tail", err, linuxerr.E2BIG)

	// The program info has 232 bytes.
	pfd := bpfMustInstall(t, w, bpfProgCreator(2, "prog"))
	pid := bpfTestID(t, w, pfd)
	w.put(t, lay.info, sentinel)
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(pfd, 232, lay.info))
	bpfWantErr(t, "program info", err, nil)
	got = w.get(t, lay.info, 232)
	if v := binary.LittleEndian.Uint32(got[0:]); v != 1 {
		t.Errorf("program type = %d, want 1", v)
	}
	if v := binary.LittleEndian.Uint32(got[4:]); v != pid {
		t.Errorf("program id = %d, want %d", v, pid)
	}
	if !bytes.Equal(got[8:16], make([]byte, 8)) {
		t.Errorf("program tag = %x, want zero", got[8:16])
	}
	if v := binary.LittleEndian.Uint32(got[16:]); v != 16 {
		t.Errorf("jited length = %d, want 16", v)
	}
	if v := binary.LittleEndian.Uint32(got[20:]); v != 16 {
		t.Errorf("translated length = %d, want 16", v)
	}
	if name := string(bytes.TrimRight(got[64:80], "\x00")); name != "prog" {
		t.Errorf("program name = %q, want %q", name, "prog")
	}
	bpfWantInfoLength(t, w, "program info", 232)

	bpfClose(t, w, pfd)
	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapInfoLength verifies that a buffer above one page gives E2BIG. The buffer
// holds zero bytes after the info struct, so the length alone decides the result.
func TestBPFMapInfoLength(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, ""))
	pfd := bpfMustInstall(t, w, bpfProgCreator(2, "prog"))
	page := int(hostarch.PageSize)

	w.put(t, lay.info, make([]byte, page+1))
	_, err := bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, uint32(page), lay.info))
	bpfWantErr(t, "map info of one page", err, nil)
	if n := bpfTestU32(t, w, lay.attr+4); n != 88 {
		t.Errorf("length after map info of one page = %d, want 88", n)
	}
	for _, d := range []int32{fd, pfd} {
		_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(d, uint32(page)+1, lay.info))
		bpfWantErr(t, "info above one page", err, linuxerr.E2BIG)
	}

	bpfClose(t, w, pfd)
	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapFreeze verifies that a frozen map refuses writes, and that lookups still
// work. It also verifies that a second freeze gives EBUSY.
func TestBPFMapFreeze(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, ""))
	w.put(t, lay.key, bpfLeKey(1))
	w.put(t, lay.value, bpfLeKey(10))
	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "update before freeze", err, nil)

	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_FREEZE, bpfTestFDAttr(fd))
	bpfWantErr(t, "freeze", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_FREEZE, bpfTestFDAttr(fd))
	bpfWantErr(t, "second freeze", err, linuxerr.EBUSY)

	w.put(t, lay.value, bpfLeKey(11))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "update after freeze", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_DELETE_ELEM, bpfElemAttr(fd, lay.key, 0, 0))
	bpfWantErr(t, "delete after freeze", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup and delete after freeze", err, linuxerr.EPERM)

	// The lookup still works, and the value is the one from before the freeze.
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup after freeze", err, nil)
	if got := bpfTestU32(t, w, lay.value); got != 10 {
		t.Errorf("lookup after freeze = %d, want 10", got)
	}
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_GET_NEXT_KEY, bpfElemAttr(fd, 0, lay.next, 0))
	bpfWantErr(t, "next key after freeze", err, nil)

	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapFreezeCapabilities verifies that MAP_FREEZE needs CAP_SYS_ADMIN or CAP_BPF
// in the root user namespace. The map belongs to the root worker. Each row freezes the
// map through a worker with the capabilities of that row.
func TestBPFMapFreezeCapabilities(t *testing.T) {
	f := newSxFixture(t, true)
	root := f.a
	rlay := bpfTestLayoutOf(root)
	hash := uint32(bpfmap.TypeHash)
	for _, c := range []struct {
		name string
		caps auth.CapabilitySet
		want error
	}{
		{"no capability", 0, linuxerr.EPERM},
		{"CAP_NET_ADMIN", auth.CapabilitySetOf(linux.CAP_NET_ADMIN), linuxerr.EPERM},
		{"CAP_BPF", auth.CapabilitySetOf(linux.CAP_BPF), nil},
		{"CAP_SYS_ADMIN", auth.CapabilitySetOf(linux.CAP_SYS_ADMIN), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			rfd := bpfTestCreateMap(t, root, rlay, bpfMapCreateAttr(hash, 4, 8, 0, ""))
			w := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, c.caps))
			wfd := bpfShareFD(t, root, w, rfd)
			_, err := bpfTestRun(t, w, bpfTestLayoutOf(w), linux.BPF_MAP_FREEZE, bpfTestFDAttr(wfd))
			bpfWantErr(t, "freeze", err, c.want)
			bpfClose(t, w, wfd)
			bpfClose(t, root, rfd)
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFMapFreezeWriteAccess verifies that MAP_FREEZE needs a descriptor with write
// access. The root worker has every capability, so only the access decides.
func TestBPFMapFreezeWriteAccess(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	ro := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, bpfmap.FlagRDOnly, ""))
	wo := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, bpfmap.FlagWROnly, ""))

	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_FREEZE, bpfTestFDAttr(ro))
	bpfWantErr(t, "freeze through a read-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_FREEZE, bpfTestFDAttr(wo))
	bpfWantErr(t, "freeze through a write-only descriptor", err, nil)

	bpfClose(t, w, ro)
	bpfClose(t, w, wo)
	bpfWantEmpty(t, f)
}

// TestBPFMapChildNamespace verifies that CAP_SYS_ADMIN in a child user namespace does not
// give the root capability. MAP_CREATE and MAP_FREEZE give EPERM.
func TestBPFMapChildNamespace(t *testing.T) {
	f := newSxFixture(t, true)
	root := f.a
	rlay := bpfTestLayoutOf(root)
	hash := uint32(bpfmap.TypeHash)
	child, err := f.creds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	w := f.startWorker(t, bpfTestCreds(child, auth.CapabilitySetOf(linux.CAP_SYS_ADMIN)))
	clay := bpfTestLayoutOf(w)

	_, err = bpfTestRun(t, w, clay, linux.BPF_MAP_CREATE, bpfMapCreateAttr(hash, 4, 8, 0, ""))
	bpfWantErr(t, "MAP_CREATE in a child namespace", err, linuxerr.EPERM)

	rfd := bpfTestCreateMap(t, root, rlay, bpfMapCreateAttr(hash, 4, 8, 0, ""))
	wfd := bpfShareFD(t, root, w, rfd)
	_, err = bpfTestRun(t, w, clay, linux.BPF_MAP_FREEZE, bpfTestFDAttr(wfd))
	bpfWantErr(t, "MAP_FREEZE in a child namespace", err, linuxerr.EPERM)

	bpfClose(t, w, wfd)
	bpfClose(t, root, rfd)
	bpfWantEmpty(t, f)
}

// TestBPFMapAccessModes verifies the access mode that MAP_CREATE gives to a descriptor.
func TestBPFMapAccessModes(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	w.put(t, lay.key, bpfLeKey(1))
	w.put(t, lay.value, bpfLeKey(10))

	// A read-only descriptor reads and refuses each write with EPERM. A lookup of an
	// empty map gives ENOENT, which shows that the read was allowed.
	ro := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, bpfmap.FlagRDOnly, ""))
	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(ro, lay.key, lay.value, 0))
	bpfWantErr(t, "update through a read-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_DELETE_ELEM, bpfElemAttr(ro, lay.key, 0, 0))
	bpfWantErr(t, "delete through a read-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(ro, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup and delete through a read-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(ro, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup through a read-only descriptor", err, linuxerr.ENOENT)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_GET_NEXT_KEY, bpfElemAttr(ro, 0, lay.next, 0))
	bpfWantErr(t, "next key through a read-only descriptor", err, linuxerr.ENOENT)

	// A write-only descriptor writes. Each read gives EPERM.
	wo := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, bpfmap.FlagWROnly, ""))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(wo, lay.key, lay.value, 0))
	bpfWantErr(t, "update through a write-only descriptor", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(wo, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup through a write-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_GET_NEXT_KEY, bpfElemAttr(wo, 0, lay.next, 0))
	bpfWantErr(t, "next key through a write-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(wo, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup and delete through a write-only descriptor", err, linuxerr.EPERM)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_DELETE_ELEM, bpfElemAttr(wo, lay.key, 0, 0))
	bpfWantErr(t, "delete through a write-only descriptor", err, nil)

	// A descriptor with both modes runs every command.
	rw := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, 0, ""))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(rw, lay.key, lay.value, 0))
	bpfWantErr(t, "update through a read and write descriptor", err, nil)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(rw, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup and delete through a read and write descriptor", err, nil)

	bpfClose(t, w, ro)
	bpfClose(t, w, wo)
	bpfClose(t, w, rw)
	bpfWantEmpty(t, f)
}

// TestBPFMapErrors verifies the errors of the map commands and of the info command.
func TestBPFMapErrors(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	mapFD := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, 0, "tmap"))
	progFD := bpfMustInstall(t, w, bpfProgCreator(2, "prog"))
	fileFD := bpfMustInstall(t, w, func(*kernel.Task) (*vfs.FileDescription, error) {
		pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/init")}
		return f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	})
	const badFD = 1 << 20

	cases := []struct {
		name string
		cmd  uintptr
		attr []byte
		want error
	}{
		{"MAP_CREATE with type 0", linux.BPF_MAP_CREATE, bpfMapCreateAttr(0, 4, 8, 0, ""), linuxerr.EINVAL},
		{"MAP_CREATE with an unknown flag", linux.BPF_MAP_CREATE, bpfMapCreateAttr(hash, 4, 8, 1<<20, ""), linuxerr.EINVAL},
		{"MAP_CREATE with read and write only", linux.BPF_MAP_CREATE, bpfMapCreateAttr(hash, 4, 8, bpfmap.FlagRDOnly|bpfmap.FlagWROnly, ""), linuxerr.EINVAL},
		{"lookup with flags", linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(mapFD, lay.key, lay.value, 1), linuxerr.EINVAL},
		{"lookup and delete with flags", linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(mapFD, lay.key, lay.value, 1), linuxerr.EINVAL},
		{"lookup on a program", linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(progFD, lay.key, lay.value, 0), linuxerr.EINVAL},
		{"update on a program", linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(progFD, lay.key, lay.value, 0), linuxerr.EINVAL},
		{"lookup on a regular file", linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fileFD, lay.key, lay.value, 0), linuxerr.EINVAL},
		{"lookup on a bad descriptor", linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(badFD, lay.key, lay.value, 0), linuxerr.EBADF},
		{"freeze a program", linux.BPF_MAP_FREEZE, bpfTestFDAttr(progFD), linuxerr.EINVAL},
		{"freeze a bad descriptor", linux.BPF_MAP_FREEZE, bpfTestFDAttr(badFD), linuxerr.EBADF},
		{"info of a regular file", linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fileFD, 88, lay.info), linuxerr.EINVAL},
		{"info of a bad descriptor", linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(badFD, 88, lay.info), linuxerr.EBADF},
		// The pin commands copy the path first. The zero attribute has a
		// null path, so each pin command gives EFAULT. The program commands
		// give EINVAL for this zero attribute. PROG_LOAD has type 0. The other program
		// commands name descriptor 0, which is the map of this test and not a cgroup
		// directory.
		{"PROG_LOAD of type 0", linux.BPF_PROG_LOAD, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EINVAL},
		{"OBJ_PIN with a null path", linux.BPF_OBJ_PIN, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EFAULT},
		{"OBJ_GET with a null path", linux.BPF_OBJ_GET, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EFAULT},
		{"PROG_ATTACH with a map as the target", linux.BPF_PROG_ATTACH, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EINVAL},
		{"PROG_DETACH with a map as the target", linux.BPF_PROG_DETACH, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EINVAL},
		{"PROG_QUERY with a map as the target", linux.BPF_PROG_QUERY, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EINVAL},
		{"unknown command", 99, bpfTestAttr(linux.BPF_ATTR_SIZE), linuxerr.EINVAL},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := bpfTestRun(t, w, lay, c.cmd, c.attr)
			bpfWantErr(t, c.name, err, c.want)
		})
	}

	// A name with a byte outside the allowed set, or with a byte after the zero byte,
	// gives EINVAL. The name rule of length is in TestBPFMapNameLength.
	for _, name := range []string{"bad name", "a-b", "a\x00b", "\xc3\xa9"} {
		t.Run("name "+name, func(t *testing.T) {
			_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, bpfMapCreateAttr(hash, 4, 8, 0, name))
			bpfWantErr(t, "name", err, linuxerr.EINVAL)
		})
	}

	bpfClose(t, w, mapFD)
	bpfClose(t, w, progFD)
	bpfClose(t, w, fileFD)
	bpfWantEmpty(t, f)
}

// TestBPFMapNameLength verifies the name rule of maps and programs. A name holds at most
// 15 bytes. A zero byte must end the name within the 16-byte field.
func TestBPFMapNameLength(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	for _, c := range []struct {
		label string
		name  string
		want  error
	}{
		{"empty", "", nil},
		{"15 letters", "abcdefghijklmno", nil},
		{"16 letters", "abcdefghijklmnop", linuxerr.EINVAL},
		{"zero byte at 1", "a\x00bcdefghijklmn", linuxerr.EINVAL},
		{"zero byte at 14", "abcdefghijklmn\x00p", linuxerr.EINVAL},
	} {
		t.Run("map "+c.label, func(t *testing.T) {
			fd, err := bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, bpfMapCreateAttr(hash, 4, 8, 0, c.name))
			bpfWantErr(t, "map name", err, c.want)
			if err == nil {
				bpfClose(t, w, int32(fd))
			}
		})
		t.Run("program "+c.label, func(t *testing.T) {
			fd, err := bpfInstall(w, bpfProgCreator(1, c.name))
			bpfWantErr(t, "program name", err, c.want)
			if err == nil {
				bpfClose(t, w, fd)
			}
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFMapCapabilities verifies that MAP_CREATE needs CAP_SYS_ADMIN, CAP_BPF, or
// CAP_NET_ADMIN in the root user namespace.
func TestBPFMapCapabilities(t *testing.T) {
	f := newSxFixture(t, true)
	for _, c := range []struct {
		name string
		caps auth.CapabilitySet
		want error
	}{
		{"no capability", 0, linuxerr.EPERM},
		{"CAP_SYS_ADMIN", auth.CapabilitySetOf(linux.CAP_SYS_ADMIN), nil},
		{"CAP_BPF", auth.CapabilitySetOf(linux.CAP_BPF), nil},
		{"CAP_NET_ADMIN", auth.CapabilitySetOf(linux.CAP_NET_ADMIN), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, c.caps))
			lay := bpfTestLayoutOf(w)
			fd, err := bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, ""))
			bpfWantErr(t, "MAP_CREATE", err, c.want)
			if err == nil {
				bpfClose(t, w, int32(fd))
			}
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFMapElementsNeedNoCapability shares a map with a task that has no capability,
// and verifies that the element commands work for that task.
func TestBPFMapElementsNeedNoCapability(t *testing.T) {
	f := newSxFixture(t, true)
	root := f.a
	user := f.newUserWorker(t, 1000)
	rlay := bpfTestLayoutOf(root)
	ulay := bpfTestLayoutOf(user)
	fd := bpfTestCreateMap(t, root, rlay, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, ""))
	ufd := bpfShareFD(t, root, user, fd)

	user.put(t, ulay.key, bpfLeKey(1))
	user.put(t, ulay.value, bpfLeKey(10))
	_, err := bpfTestRun(t, user, ulay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(ufd, ulay.key, ulay.value, 0))
	bpfWantErr(t, "update without capability", err, nil)
	_, err = bpfTestRun(t, user, ulay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(ufd, ulay.key, ulay.value, 0))
	bpfWantErr(t, "lookup without capability", err, nil)
	_, err = bpfTestRun(t, user, ulay, linux.BPF_MAP_DELETE_ELEM, bpfElemAttr(ufd, ulay.key, 0, 0))
	bpfWantErr(t, "delete without capability", err, nil)

	bpfClose(t, user, ufd)
	bpfClose(t, root, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapAttrSize verifies the size of the attribute: a size above one page, a
// nonzero byte after BPF_ATTR_SIZE, and a short attribute whose missing bytes are zero.
func TestBPFMapAttrSize(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	attr := bpfMapCreateAttr(hash, 4, 8, 0, "")
	// The commands read their fields without bounds validation, so the attribute must
	// cover the last field of the map commands.
	if linux.BPF_ATTR_SIZE < bpfAttrMapName+linux.BPF_OBJ_NAME_LEN {
		t.Fatalf("BPF_ATTR_SIZE = %d, want at least %d", linux.BPF_ATTR_SIZE, bpfAttrMapName+linux.BPF_OBJ_NAME_LEN)
	}

	_, err := bpfTestCall(w, linux.BPF_MAP_CREATE, lay.attr, uintptr(hostarch.PageSize)+1)
	bpfWantErr(t, "size above a page", err, linuxerr.E2BIG)
	_, err = bpfTestCall(w, linux.BPF_MAP_CREATE, lay.attr, 0)
	bpfWantErr(t, "size 0", err, linuxerr.EINVAL)

	big := make([]byte, linux.BPF_ATTR_SIZE+16)
	copy(big, attr)
	big[linux.BPF_ATTR_SIZE+3] = 1
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, big)
	bpfWantErr(t, "nonzero byte after BPF_ATTR_SIZE", err, linuxerr.E2BIG)
	big[linux.BPF_ATTR_SIZE+3] = 0
	fd, err := bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, big)
	bpfWantErr(t, "zero bytes after BPF_ATTR_SIZE", err, nil)
	bpfClose(t, w, int32(fd))

	// A short attribute of 16 bytes has zero flags and a zero name. Max entries is the
	// last field of 12 bytes, so 12 bytes give max entries zero, which gives EINVAL.
	fd, err = bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, attr[:16])
	bpfWantErr(t, "short attribute of 16 bytes", err, nil)
	bpfClose(t, w, int32(fd))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, attr[:12])
	bpfWantErr(t, "short attribute of 12 bytes", err, linuxerr.EINVAL)

	bpfWantEmpty(t, f)
}

// TestBPFMapPointerFaults verifies that a bad pointer in each pointer field gives EFAULT.
func TestBPFMapPointerFaults(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, 0, ""))
	for _, k := range []uint32{1, 2} {
		w.put(t, lay.key, bpfLeKey(k))
		w.put(t, lay.value, bpfLeKey(k*10))
		_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
		bpfWantErr(t, "update", err, nil)
	}
	// The key area holds key 1, which has key 2 after it. So the next key row finds a
	// next key and copies it out.
	w.put(t, lay.key, bpfLeKey(1))
	bad := bpfTestUnmapped

	// The attribute pointer is bad in the first row. The other rows give a bad pointer
	// in one field of a valid attribute.
	t.Run("attribute", func(t *testing.T) {
		_, err := bpfTestCall(w, linux.BPF_MAP_CREATE, bad, uintptr(linux.BPF_ATTR_SIZE))
		bpfWantErr(t, "attribute", err, linuxerr.EFAULT)
	})

	cases := []struct {
		name string
		cmd  uintptr
		attr []byte
	}{
		{"update key", linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, bad, lay.value, 0)},
		{"update value", linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, lay.key, bad, 0)},
		{"lookup key", linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, bad, lay.value, 0)},
		{"lookup value", linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, lay.key, bad, 0)},
		{"delete key", linux.BPF_MAP_DELETE_ELEM, bpfElemAttr(fd, bad, 0, 0)},
		{"next key key", linux.BPF_MAP_GET_NEXT_KEY, bpfElemAttr(fd, bad, lay.next, 0)},
		{"next key next", linux.BPF_MAP_GET_NEXT_KEY, bpfElemAttr(fd, lay.key, bad, 0)},
		{"lookup and delete key", linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(fd, bad, lay.value, 0)},
		{"info", linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 88, bad)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := bpfTestRun(t, w, lay, c.cmd, c.attr)
			bpfWantErr(t, c.name, err, linuxerr.EFAULT)
		})
	}

	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapTailFaults verifies that a tail on an unmapped page gives EFAULT. It covers
// the tail of the attribute, the tail of the info buffer, and the value pointer of
// lookup and delete. The lookup and delete removes its element before the copy fails.
func TestBPFMapTailFaults(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	hash := uint32(bpfmap.TypeHash)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(hash, 4, 8, 0, ""))
	w.put(t, lay.key, bpfLeKey(1))
	w.put(t, lay.value, bpfLeKey(10))
	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "update", err, nil)
	hole := bpfTestHole(t, w)

	// The info struct fits before the hole, and its tail starts on the hole.
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 100, hole-88))
	bpfWantErr(t, "info tail on an unmapped page", err, linuxerr.EFAULT)

	// The attribute fits before the hole, and its tail starts on the hole.
	ap := hole - hostarch.Addr(linux.BPF_ATTR_SIZE)
	w.put(t, ap, bpfMapCreateAttr(hash, 4, 8, 0, ""))
	_, err = bpfTestCall(w, linux.BPF_MAP_CREATE, ap, uintptr(linux.BPF_ATTR_SIZE+16))
	bpfWantErr(t, "attribute tail on an unmapped page", err, linuxerr.EFAULT)

	// The value pointer lies on the hole. The map removes the element before the copy fails.
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM, bpfElemAttr(fd, lay.key, hole, 0))
	bpfWantErr(t, "lookup and delete into an unmapped page", err, linuxerr.EFAULT)
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(fd, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup after lookup and delete into an unmapped page", err, linuxerr.ENOENT)

	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapAddrWrap verifies that a range that wraps past the top of the address space
// gives EFAULT. The helper gives the rule, and the calls give the same result.
func TestBPFMapAddrWrap(t *testing.T) {
	if _, err := bpfAddr(bpfTestTop, 88); err != linuxerr.EFAULT {
		t.Fatalf("bpfAddr(top, 88): err = %v, want %v", err, linuxerr.EFAULT)
	}
	if got, err := bpfAddr(bpfTestTop, 0); err != nil || got != bpfTestTop {
		t.Fatalf("bpfAddr(top, 0) = %#x, %v, want top and nil", got, err)
	}
	if got, err := bpfAddr(0x1000, 88); err != nil || got != 0x1058 {
		t.Fatalf("bpfAddr(0x1000, 88) = %#x, %v, want 0x1058 and nil", got, err)
	}

	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, ""))
	_, err := bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 100, bpfTestTop))
	bpfWantErr(t, "info tail that wraps", err, linuxerr.EFAULT)
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 88, bpfTestTop))
	bpfWantErr(t, "info buffer that wraps", err, linuxerr.EFAULT)
	_, err = bpfTestCall(w, linux.BPF_MAP_CREATE, bpfTestTop, uintptr(linux.BPF_ATTR_SIZE+16))
	bpfWantErr(t, "attribute tail that wraps", err, linuxerr.EFAULT)

	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}

// TestBPFMapPerCPU verifies the value size of the per-CPU types with four application
// CPUs, and a round trip of a per-CPU value of 32 bytes.
func TestBPFMapPerCPU(t *testing.T) {
	f := newSxFixtureCores(t, true, 4)
	w := f.a
	lay := bpfTestLayoutOf(w)
	if got := f.k.ApplicationCores(); got != 4 {
		t.Fatalf("ApplicationCores() = %d, want 4", got)
	}
	// A value of 8 bytes takes 8 bytes for each CPU, so 32 bytes in all.
	const want = 32

	array := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(uint32(bpfmap.TypePerCPUArray), 8, 2, 0, ""))
	if got := bpfMapOf(t, w, array).ValueBytes(); got != want {
		t.Fatalf("per-CPU array ValueBytes = %d, want %d", got, want)
	}

	hash := bpfTestCreateMap(t, w, lay, bpfMapCreateAttr(uint32(bpfmap.TypePerCPUHash), 8, 4, 0, ""))
	if got := bpfMapOf(t, w, hash).ValueBytes(); got != want {
		t.Fatalf("per-CPU hash ValueBytes = %d, want %d", got, want)
	}
	value := make([]byte, want)
	for i := range value {
		value[i] = byte(i + 1)
	}
	w.put(t, lay.key, bpfLeKey(3))
	w.put(t, lay.value, value)
	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_UPDATE_ELEM, bpfElemAttr(hash, lay.key, lay.value, 0))
	bpfWantErr(t, "update per-CPU hash", err, nil)
	w.put(t, lay.value, make([]byte, want))
	_, err = bpfTestRun(t, w, lay, linux.BPF_MAP_LOOKUP_ELEM, bpfElemAttr(hash, lay.key, lay.value, 0))
	bpfWantErr(t, "lookup per-CPU hash", err, nil)
	if got := w.get(t, lay.value, want); !bytes.Equal(got, value) {
		t.Errorf("per-CPU value = %x, want %x", got, value)
	}

	bpfClose(t, w, array)
	bpfClose(t, w, hash)
	bpfWantEmpty(t, f)
}

// TestBPFMapOtherGuest verifies that a guest that is not an Android guest keeps the
// upstream behavior: MAP_CREATE gives EINVAL, and a CGROUP_DEVICE program loads.
func TestBPFMapOtherGuest(t *testing.T) {
	f := newSxFixture(t, false)
	w := f.a
	lay := bpfTestLayoutOf(w)

	_, err := bpfTestRun(t, w, lay, linux.BPF_MAP_CREATE, bpfMapCreateAttr(uint32(bpfmap.TypeHash), 4, 8, 0, ""))
	bpfWantErr(t, "MAP_CREATE in another guest", err, linuxerr.EINVAL)

	// One instruction, EXIT, at the key area. The upstream loader reads the count and
	// the type only.
	insn := make([]byte, 8)
	insn[0] = 0x95
	w.put(t, lay.key, insn)
	attr := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(attr, 0, uint32(linux.BPF_PROG_TYPE_CGROUP_DEVICE))
	bpfPutU32(attr, 4, 1)
	bpfPutU64(attr, 8, uint64(lay.key))
	_, err = bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, attr)
	bpfWantErr(t, "CGROUP_DEVICE load in another guest", err, nil)
}
