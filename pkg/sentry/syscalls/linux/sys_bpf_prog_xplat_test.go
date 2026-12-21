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
	"crypto/sha1"
	"encoding/binary"
	"runtime"
	"strconv"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// bpfProgExit returns one EXIT instruction.
func bpfProgExit() []byte {
	b := make([]byte, bpfInsnBytes)
	b[0] = 0x95
	return b
}

// bpfProgLoadAttr returns a PROG_LOAD attribute of BPF_ATTR_SIZE bytes. It sets the
// program type, the instruction count, the instruction and license pointers, and the
// name.
func bpfProgLoadAttr(progType, count uint32, insns, license hostarch.Addr, name string) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, progType)
	bpfPutU32(b, 4, count)
	bpfPutU64(b, 8, uint64(insns))
	bpfPutU64(b, 16, uint64(license))
	copy(b[48:64], name)
	return b
}

// bpfTestLoadErr runs PROG_LOAD of one EXIT instruction, with the license at lay.value.
// It returns the descriptor and the error.
func bpfTestLoadErr(t *testing.T, w *sxWorker, lay bpfTestLayout, progType uint32, name string) (int32, error) {
	t.Helper()
	w.put(t, lay.key, bpfProgExit())
	w.put(t, lay.value, []byte("GPL\x00"))
	fd, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(progType, 1, lay.key, lay.value, name))
	return int32(fd), err
}

// bpfTestLoad is bpfTestLoadErr, and it fails the test on error.
func bpfTestLoad(t *testing.T, w *sxWorker, lay bpfTestLayout, progType uint32, name string) int32 {
	t.Helper()
	fd, err := bpfTestLoadErr(t, w, lay, progType, name)
	bpfWantErr(t, "PROG_LOAD", err, nil)
	return fd
}

// bpfTestAttachAttr returns the attribute of PROG_ATTACH and PROG_DETACH: the target, the
// program, the attach type, and the flags.
func bpfTestAttachAttr(target, prog int32, attachType, flags uint32) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, uint32(target))
	bpfPutU32(b, 4, uint32(prog))
	bpfPutU32(b, 8, attachType)
	bpfPutU32(b, 12, flags)
	return b
}

// bpfTestQueryAttr returns the attribute of PROG_QUERY. The ids pointer is the guest
// address of the identifier array, or zero.
func bpfTestQueryAttr(target int32, attachType uint32, ids hostarch.Addr, count uint32) []byte {
	b := bpfTestAttr(linux.BPF_ATTR_SIZE)
	bpfPutU32(b, 0, uint32(target))
	bpfPutU32(b, 4, attachType)
	bpfPutU64(b, 16, uint64(ids))
	bpfPutU32(b, 24, count)
	return b
}

// bpfTestQuery runs PROG_QUERY with the attribute of bpfTestQueryAttr. It returns the
// attach flags and the total count that the attribute holds after the call, and the
// error.
func bpfTestQuery(t *testing.T, w *sxWorker, target int32, attachType, count uint32, ids hostarch.Addr) (uint32, uint32, error) {
	t.Helper()
	lay := bpfTestLayoutOf(w)
	_, err := bpfTestRun(t, w, lay, linux.BPF_PROG_QUERY, bpfTestQueryAttr(target, attachType, ids, count))
	return bpfTestU32(t, w, lay.attr+12), bpfTestU32(t, w, lay.attr+24), err
}

// bpfTestQueryFlags runs PROG_QUERY of attach type 0 with the query flags at offset 8 of
// the attribute. The count and the ids pointer are zero. It returns the error.
func bpfTestQueryFlags(t *testing.T, w *sxWorker, target int32, qflags uint32) error {
	t.Helper()
	attr := bpfTestQueryAttr(target, 0, 0, 0)
	bpfPutU32(attr, 8, qflags)
	_, err := bpfTestRun(t, w, bpfTestLayoutOf(w), linux.BPF_PROG_QUERY, attr)
	return err
}

// bpfTestIDs reads n identifiers of 4 bytes each at addr.
func bpfTestIDs(t *testing.T, w *sxWorker, addr hostarch.Addr, n int) []uint32 {
	t.Helper()
	b := w.get(t, addr, 4*n)
	ids := make([]uint32, n)
	for i := range ids {
		ids[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return ids
}

// bpfTestSentinel fills n bytes at addr with 0xaa. A test uses it to see whether a call
// writes a byte.
func bpfTestSentinel(t *testing.T, w *sxWorker, addr hostarch.Addr, n int) {
	t.Helper()
	w.put(t, addr, bytes.Repeat([]byte{0xaa}, n))
}

// bpfWantSentinel fails the test unless the n bytes at addr still hold 0xaa.
func bpfWantSentinel(t *testing.T, w *sxWorker, addr hostarch.Addr, n int, what string) {
	t.Helper()
	if got := w.get(t, addr, n); !bytes.Equal(got, bytes.Repeat([]byte{0xaa}, n)) {
		t.Errorf("%s: bytes changed to %x", what, got)
	}
}

// bpfWantObjects fails the test unless the object table of the kernel of f holds n
// objects.
func bpfWantObjects(t *testing.T, f *sxFixture, n int) {
	t.Helper()
	if _, got := bpfUsage(f); got != n {
		t.Fatalf("object table holds %d objects, want %d", got, n)
	}
}

// bpfMountCgroup2 mounts a cgroup v2 file system at /cgroup of the fixture.
func bpfMountCgroup2(t *testing.T, f *sxFixture) {
	t.Helper()
	f.vfsObj.MustRegisterFilesystemType("cgroup2", cgroup2fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mk := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/cgroup")}
	if err := f.vfsObj.MkdirAt(f.sctx, f.creds, mk, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(/cgroup): %v", err)
	}
	mt := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/cgroup")}
	if _, err := f.vfsObj.MountAt(f.sctx, f.creds, "", mt, "cgroup2", &vfs.MountOptions{}); err != nil {
		t.Fatalf("MountAt(/cgroup): %v", err)
	}
}

// bpfCgroupFD creates the child cgroup /cgroup/<name> and installs a descriptor of its
// directory in the table of w. It returns the descriptor.
func bpfCgroupFD(t *testing.T, f *sxFixture, w *sxWorker, name string) int32 {
	t.Helper()
	mk := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/cgroup/" + name)}
	if err := f.vfsObj.MkdirAt(f.sctx, f.creds, mk, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(/cgroup/%s): %v", name, err)
	}
	return bpfMustInstall(t, w, func(*kernel.Task) (*vfs.FileDescription, error) {
		pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/cgroup/" + name)}
		return f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	})
}

// bpfTestAttach runs PROG_ATTACH and returns the error.
func bpfTestAttach(t *testing.T, w *sxWorker, target, prog int32, attachType, flags uint32) error {
	t.Helper()
	_, err := bpfTestRun(t, w, bpfTestLayoutOf(w), linux.BPF_PROG_ATTACH, bpfTestAttachAttr(target, prog, attachType, flags))
	return err
}

// bpfTestDetach runs PROG_DETACH and returns the error.
func bpfTestDetach(t *testing.T, w *sxWorker, target, prog int32, attachType, flags uint32) error {
	t.Helper()
	_, err := bpfTestRun(t, w, bpfTestLayoutOf(w), linux.BPF_PROG_DETACH, bpfTestAttachAttr(target, prog, attachType, flags))
	return err
}

// bpfMapFD installs a hash map in the table of w and returns its descriptor.
func bpfMapFD(t *testing.T, w *sxWorker) int32 {
	t.Helper()
	return bpfMustInstall(t, w, bpfMapCreator(bpfmap.Spec{Type: bpfmap.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 8}))
}

// bpfFileFD installs a descriptor of the regular file /init in the table of w.
func bpfFileFD(t *testing.T, f *sxFixture, w *sxWorker) int32 {
	t.Helper()
	return bpfMustInstall(t, w, func(*kernel.Task) (*vfs.FileDescription, error) {
		pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/init")}
		return f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	})
}

// TestBPFProgLoadInertTypes loads one inert program of each allowed type. Each program
// adds its instructions and its name to the byte count. The other types give EINVAL.
func TestBPFProgLoadInertTypes(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	for _, pt := range []uint32{1, 2, 3, 4, 5, 8, 9, 18, 25} {
		t.Run("type "+strconv.Itoa(int(pt)), func(t *testing.T) {
			before, _ := bpfUsage(f)
			fd, err := bpfTestLoadErr(t, w, lay, pt, "p")
			bpfWantErr(t, "PROG_LOAD", err, nil)
			after, n := bpfUsage(f)
			if after-before != 8+2 {
				t.Errorf("bytes grew by %d, want 10 (8 instruction bytes and the name)", after-before)
			}
			if n != 1 {
				t.Errorf("objects = %d, want 1", n)
			}
			bpfClose(t, w, fd)
		})
	}
	for _, pt := range []uint32{0, 6, 7, 16, 17, 99} {
		t.Run("refused type "+strconv.Itoa(int(pt)), func(t *testing.T) {
			_, err := bpfTestLoadErr(t, w, lay, pt, "")
			bpfWantErr(t, "PROG_LOAD", err, linuxerr.EINVAL)
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadCount verifies the instruction count rule. Zero and a count above
// 1000000 give E2BIG. A count of 1000000 passes the rule, and the copy then gives EFAULT.
func TestBPFProgLoadCount(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	for _, c := range []struct {
		name  string
		count uint32
		insns hostarch.Addr
		want  error
	}{
		{"count 0", 0, lay.key, linuxerr.E2BIG},
		{"count 1000001", 1000001, lay.key, linuxerr.E2BIG},
		{"count 1000000 passes the rule", 1000000, bpfTestUnmapped, linuxerr.EFAULT},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, c.count, c.insns, lay.value, ""))
			bpfWantErr(t, c.name, err, c.want)
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadCapabilities verifies that PROG_LOAD needs one of CAP_SYS_ADMIN,
// CAP_BPF, or CAP_NET_ADMIN in the root user namespace.
func TestBPFProgLoadCapabilities(t *testing.T) {
	f := newSxFixture(t, true)
	for _, c := range []struct {
		name string
		caps auth.CapabilitySet
		want error
	}{
		{"no capability", 0, linuxerr.EPERM},
		{"CAP_BPF", auth.CapabilitySetOf(linux.CAP_BPF), nil},
		{"CAP_SYS_ADMIN", auth.CapabilitySetOf(linux.CAP_SYS_ADMIN), nil},
		{"CAP_NET_ADMIN", auth.CapabilitySetOf(linux.CAP_NET_ADMIN), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, c.caps))
			lay := bpfTestLayoutOf(w)
			fd, err := bpfTestLoadErr(t, w, lay, 8, "")
			bpfWantErr(t, "PROG_LOAD", err, c.want)
			if err == nil {
				bpfClose(t, w, fd)
			}
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadFaults verifies that a bad instruction or license pointer gives EFAULT,
// including a range that wraps past the top of the address space.
func TestBPFProgLoadFaults(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	for _, c := range []struct {
		name    string
		count   uint32
		insns   hostarch.Addr
		license hostarch.Addr
	}{
		{"instructions unmapped", 1, bpfTestUnmapped, lay.value},
		{"instructions wrap", 2, bpfTestTop, lay.value},
		{"license unmapped", 1, lay.key, bpfTestUnmapped},
		{"license wraps", 1, lay.key, bpfTestTop},
	} {
		t.Run(c.name, func(t *testing.T) {
			w.put(t, lay.key, bpfProgExit())
			w.put(t, lay.value, []byte("GPL\x00"))
			_, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, c.count, c.insns, c.license, ""))
			bpfWantErr(t, c.name, err, linuxerr.EFAULT)
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadLicense verifies the license rule. The loader reads at most 127 bytes of
// the license string. A zero byte inside those bytes ends the string. A string with no
// zero byte in those bytes loads, because the loader cuts it at 127 bytes. A string that
// ends near the end of a page loads, because each read stays inside one page.
func TestBPFProgLoadLicense(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	w.put(t, lay.key, bpfProgExit())

	w.put(t, lay.value, append(bytes.Repeat([]byte("A"), 126), 0))
	fd, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 1, lay.key, lay.value, ""))
	bpfWantErr(t, "license with a zero byte at 126", err, nil)
	bpfClose(t, w, int32(fd))

	w.put(t, lay.value, bytes.Repeat([]byte("A"), 127))
	fd, err = bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 1, lay.key, lay.value, ""))
	bpfWantErr(t, "license of 127 bytes without a zero byte", err, nil)
	bpfClose(t, w, int32(fd))

	w.put(t, lay.value, bytes.Repeat([]byte("A"), 300))
	fd, err = bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 1, lay.key, lay.value, ""))
	bpfWantErr(t, "license of 300 bytes without a zero byte", err, nil)
	bpfClose(t, w, int32(fd))

	end := w.scratch + 3*hostarch.Addr(hostarch.PageSize) + 0xffc
	w.put(t, end, []byte("GPL\x00"))
	fd, err = bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 1, lay.key, end, ""))
	bpfWantErr(t, "license at the end of a page", err, nil)
	bpfClose(t, w, int32(fd))
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadLicenseStopsAtZero verifies that the license read stops at the first zero
// byte. The zero byte is the last byte of a mapped page, and the next page is unmapped. A
// read that went on would fault, so PROG_LOAD succeeds only when the read stops there.
func TestBPFProgLoadLicenseStopsAtZero(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	w.put(t, lay.key, bpfProgExit())
	// bpfTestHole unmaps the last page of the scratch memory. The license ends at the last
	// byte of the page before it.
	hole := bpfTestHole(t, w)
	license := hole - 4
	w.put(t, license, []byte("GPL\x00"))
	fd, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 1, lay.key, license, ""))
	bpfWantErr(t, "license ending at the last byte of a mapped page", err, nil)
	bpfClose(t, w, int32(fd))
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadName verifies the name rule of a program, which is the same as the rule
// of a map.
func TestBPFProgLoadName(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	for _, c := range []struct {
		name string
		want error
	}{
		{"", nil},
		{"prog.1_x", nil},
		{"a-b", linuxerr.EINVAL},
		{"abcdefghijklmnop", linuxerr.EINVAL},
		{"a\x00b", linuxerr.EINVAL},
	} {
		t.Run(strconv.Quote(c.name), func(t *testing.T) {
			fd, err := bpfTestLoadErr(t, w, lay, 8, c.name)
			bpfWantErr(t, "name", err, c.want)
			if err == nil {
				bpfClose(t, w, fd)
			}
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadTag verifies that the tag of a loaded program is the first 8 bytes of
// the SHA-1 hash of its instructions. The tag shows in the program info.
func TestBPFProgLoadTag(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	insns := append(bpfProgExit(), bpfProgExit()...)
	w.put(t, lay.key, insns)
	w.put(t, lay.value, []byte("GPL\x00"))
	fd, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 2, lay.key, lay.value, ""))
	bpfWantErr(t, "PROG_LOAD", err, nil)

	sum := sha1.Sum(insns)
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(int32(fd), 232, lay.info))
	bpfWantErr(t, "program info", err, nil)
	got := w.get(t, lay.info, 232)
	if !bytes.Equal(got[8:16], sum[:8]) {
		t.Errorf("program tag = %x, want %x", got[8:16], sum[:8])
	}
	bpfClose(t, w, int32(fd))
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadIgnoredFields verifies that the program flags, the kernel version, the
// log fields, the interface index, and the BTF fields do not change the load. A log
// buffer receives no byte.
func TestBPFProgLoadIgnoredFields(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	w.put(t, lay.key, bpfProgExit())
	w.put(t, lay.value, []byte("GPL\x00"))
	bpfTestSentinel(t, w, lay.next, 64)

	a := linux.BPFAttrProgLoad{
		ProgType:           8,
		InstructionCount:   1,
		Instructions:       uint64(lay.key),
		License:            uint64(lay.value),
		LogLevel:           1,
		LogSize:            64,
		LogBuf:             uint64(lay.next),
		KernVersion:        0x50000,
		ProgFlags:          4,
		ProgInterfaceIndex: 3,
		ProgBTFFD:          7,
		AttachFD:           9,
	}
	copy(a.ProgName[:], "ign")
	attr := bpfTestAttr(linux.BPF_ATTR_SIZE)
	a.MarshalBytes(attr)
	fd, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, attr)
	bpfWantErr(t, "PROG_LOAD with ignored fields", err, nil)
	bpfWantSentinel(t, w, lay.next, 64, "log buffer")
	bpfClose(t, w, int32(fd))
	bpfWantEmpty(t, f)
}

// TestBPFProgLoadCgroupDeviceUpstream verifies that a program of type CGROUP_DEVICE goes to
// the upstream loader. The program is not counted in the object table.
func TestBPFProgLoadCgroupDeviceUpstream(t *testing.T) {
	f := newSxFixture(t, true)
	lay := bpfTestLayoutOf(f.a)
	nocap := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, 0))
	_, err := bpfTestLoadErr(t, nocap, bpfTestLayoutOf(nocap), uint32(linux.BPF_PROG_TYPE_CGROUP_DEVICE), "")
	bpfWantErr(t, "CGROUP_DEVICE load without a capability", err, linuxerr.EPERM)

	fd, err := bpfTestLoadErr(t, f.a, lay, uint32(linux.BPF_PROG_TYPE_CGROUP_DEVICE), "")
	bpfWantErr(t, "CGROUP_DEVICE load", err, nil)
	bpfWantObjects(t, f, 0)
	bpfClose(t, f.a, fd)
}

// TestBPFProgAttachTypeTable verifies each row of the table of program types and attach
// types. A pair that fits attaches. A pair that does not fit gives EINVAL. The attach
// types that are not stored give EINVAL, and attach type 6 goes to the upstream attacher.
func TestBPFProgAttachTypeTable(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "table")

	fits := []struct{ prog, attach uint32 }{
		{8, 0},
		{8, 1},
		{9, 2},
		{9, 12},
		{9, 13},
		{9, 34},
		{18, 8},
		{18, 9},
		{18, 10},
		{18, 11},
		{18, 14},
		{18, 15},
		{18, 19},
		{18, 20},
		{25, 21},
		{25, 22},
	}
	for _, c := range fits {
		t.Run("fits "+strconv.Itoa(int(c.prog))+" "+strconv.Itoa(int(c.attach)), func(t *testing.T) {
			prog := bpfTestLoad(t, w, lay, c.prog, "")
			bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, prog, c.attach, 0), nil)
			bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, prog, c.attach, 0), nil)
			bpfClose(t, w, prog)
		})
	}

	doesNotFit := []struct{ prog, attach uint32 }{
		{8, 2},
		{8, 8},
		{9, 0},
		{9, 21},
		{18, 0},
		{18, 21},
		{25, 0},
		{25, 8},
		{1, 0},
		{2, 0},
		{3, 0},
		{4, 0},
		{5, 0},
		{8, 10},
		{9, 14},
	}
	for _, c := range doesNotFit {
		t.Run("does not fit "+strconv.Itoa(int(c.prog))+" "+strconv.Itoa(int(c.attach)), func(t *testing.T) {
			prog := bpfTestLoad(t, w, lay, c.prog, "")
			bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, prog, c.attach, 0), linuxerr.EINVAL)
			bpfClose(t, w, prog)
		})
	}

	prog := bpfTestLoad(t, w, lay, 8, "")
	for _, at := range []uint32{3, 4, 5, 7, 16, 17, 18, 23, 24, 26, 27, 28, 29, 30, 31, 32, 33} {
		t.Run("not stored "+strconv.Itoa(int(at)), func(t *testing.T) {
			bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, prog, at, 0), linuxerr.EINVAL)
		})
	}
	// The inert program is not an eBPF program of the upstream kind, so the upstream
	// attacher gives EINVAL.
	t.Run("attach type 6 with an inert program", func(t *testing.T) {
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, prog, 6, 0), linuxerr.EINVAL)
	})
	bpfClose(t, w, prog)
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachFlags verifies the attach flags. Flags 0, 1, and 2 are allowed. Other
// values give EINVAL.
func TestBPFProgAttachFlags(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	for _, flags := range []uint32{0, 1, 2} {
		t.Run("flags "+strconv.Itoa(int(flags)), func(t *testing.T) {
			cg := bpfCgroupFD(t, f, w, "flags"+strconv.Itoa(int(flags)))
			prog := bpfTestLoad(t, w, lay, 8, "")
			bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, prog, 0, flags), nil)
			bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, prog, 0, flags), nil)
			bpfClose(t, w, prog)
		})
	}
	cg := bpfCgroupFD(t, f, w, "badflags")
	prog := bpfTestLoad(t, w, lay, 8, "")
	for _, flags := range []uint32{3, 4, 1 << 31} {
		t.Run("bad flags "+strconv.Itoa(int(flags)), func(t *testing.T) {
			bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, prog, 0, flags), linuxerr.EINVAL)
		})
	}
	bpfClose(t, w, prog)
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachReplace verifies that an attach without flag 2 replaces the program of
// the slot. The replaced program loses its attachment reference, so closing its
// descriptor frees it.
func TestBPFProgAttachReplace(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "rep")

	p1 := bpfTestLoad(t, w, lay, 8, "")
	p2 := bpfTestLoad(t, w, lay, 8, "")
	id2 := bpfTestID(t, w, p2)
	bpfWantErr(t, "attach p1", bpfTestAttach(t, w, cg, p1, 0, 0), nil)
	bpfWantErr(t, "replace with p2", bpfTestAttach(t, w, cg, p2, 0, 0), nil)
	bpfClose(t, w, p1)
	bpfWantObjects(t, f, 1)

	flags, total, err := bpfTestQuery(t, w, cg, 0, 1, lay.next)
	bpfWantErr(t, "query", err, nil)
	if total != 1 || flags != 0 {
		t.Fatalf("after replace: total = %d, flags = %d, want 1 and 0", total, flags)
	}
	if got := bpfTestIDs(t, w, lay.next, 1)[0]; got != id2 {
		t.Errorf("attached identifier = %d, want %d", got, id2)
	}

	// The override flag differs from the flags of the slot, so the attach gives EPERM and
	// the slot keeps p2.
	p3 := bpfTestLoad(t, w, lay, 8, "")
	bpfWantErr(t, "override flag on a flag-0 slot", bpfTestAttach(t, w, cg, p3, 0, 1), linuxerr.EPERM)
	flags, total, err = bpfTestQuery(t, w, cg, 0, 1, lay.next)
	bpfWantErr(t, "query", err, nil)
	if total != 1 || flags != 0 {
		t.Fatalf("after refused attach: total = %d, flags = %d, want 1 and 0", total, flags)
	}
	if got := bpfTestIDs(t, w, lay.next, 1)[0]; got != id2 {
		t.Errorf("attached identifier after refused attach = %d, want %d", got, id2)
	}

	// Once the slot is empty, the override flag is accepted.
	bpfWantErr(t, "detach p2", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
	bpfWantErr(t, "attach p3 with the override flag", bpfTestAttach(t, w, cg, p3, 0, 1), nil)
	flags, total, err = bpfTestQuery(t, w, cg, 0, 0, 0)
	bpfWantErr(t, "query", err, nil)
	if total != 1 || flags != 1 {
		t.Fatalf("after override attach: total = %d, flags = %d, want 1 and 1", total, flags)
	}
	bpfClose(t, w, p2)
	bpfWantObjects(t, f, 1)

	bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
	bpfClose(t, w, p3)
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachMulti verifies flag 2. The slot holds at most 64 programs. A program
// that is already attached gives EEXIST, and a 65th program gives E2BIG.
func TestBPFProgAttachMulti(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "multi")

	var progs []int32
	var ids []uint32
	for range 65 {
		p := bpfTestLoad(t, w, lay, 8, "")
		progs = append(progs, p)
		ids = append(ids, bpfTestID(t, w, p))
	}

	bpfWantErr(t, "attach p0", bpfTestAttach(t, w, cg, progs[0], 0, 2), nil)
	bpfWantErr(t, "attach p0 again", bpfTestAttach(t, w, cg, progs[0], 0, 2), linuxerr.EEXIST)
	for _, p := range progs[1:64] {
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 2), nil)
	}
	bpfWantErr(t, "attach the 65th", bpfTestAttach(t, w, cg, progs[64], 0, 2), linuxerr.E2BIG)

	flags, total, err := bpfTestQuery(t, w, cg, 0, 64, lay.next)
	bpfWantErr(t, "query", err, nil)
	if total != 64 || flags != 2 {
		t.Fatalf("query: total = %d, flags = %d, want 64 and 2", total, flags)
	}
	got := bpfTestIDs(t, w, lay.next, 64)
	for i, id := range got {
		if id != ids[i] {
			t.Fatalf("identifier %d = %d, want %d", i, id, ids[i])
		}
	}

	// A detach frees a place for the 65th program.
	bpfWantErr(t, "detach p5", bpfTestDetach(t, w, cg, progs[5], 0, 2), nil)
	bpfWantErr(t, "attach the 65th again", bpfTestAttach(t, w, cg, progs[64], 0, 2), nil)

	// A flag-0 attach differs from the flags of the multi slot, so it gives EPERM.
	bpfWantErr(t, "flag 0 on a multi slot", bpfTestAttach(t, w, cg, progs[1], 0, 0), linuxerr.EPERM)
	_, total, err = bpfTestQuery(t, w, cg, 0, 0, 0)
	bpfWantErr(t, "query after refused attach", err, nil)
	if total != 64 {
		t.Errorf("total after refused attach = %d, want 64", total)
	}

	// Detach every attached program. Then the slot accepts flag 0 again.
	for i, p := range progs {
		if i == 5 {
			continue
		}
		bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, p, 0, 2), nil)
	}
	bpfWantErr(t, "flag 0 on the empty slot", bpfTestAttach(t, w, cg, progs[1], 0, 0), nil)
	bpfWantErr(t, "detach the replacement", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
	for _, p := range progs {
		bpfClose(t, w, p)
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachTarget verifies the target rule. A bad descriptor gives EBADF. A
// descriptor of another file, such as a regular file or a map, gives EINVAL.
func TestBPFProgAttachTarget(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	prog := bpfTestLoad(t, w, lay, 8, "")
	file := bpfFileFD(t, f, w)
	m := bpfMapFD(t, w)

	for _, c := range []struct {
		name   string
		target int32
		want   error
	}{
		{"bad descriptor", 900, linuxerr.EBADF},
		{"negative descriptor", -1, linuxerr.EBADF},
		{"regular file", file, linuxerr.EINVAL},
		{"map", m, linuxerr.EINVAL},
	} {
		t.Run(c.name, func(t *testing.T) {
			bpfWantErr(t, "attach", bpfTestAttach(t, w, c.target, prog, 0, 0), c.want)
		})
	}
	t.Run("bad program descriptor", func(t *testing.T) {
		cg := bpfCgroupFD(t, f, w, "badprog")
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, 900, 0, 0), linuxerr.EBADF)
		bpfWantErr(t, "attach a map as the program", bpfTestAttach(t, w, cg, m, 0, 0), linuxerr.EINVAL)
	})
	bpfClose(t, w, prog)
	bpfClose(t, w, file)
	bpfClose(t, w, m)
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachCapabilities verifies that attach and detach need CAP_NET_ADMIN or
// CAP_SYS_ADMIN, and that CAP_BPF alone is not enough.
func TestBPFProgAttachCapabilities(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "caps")
	prog := bpfTestLoad(t, w, lay, 8, "")
	for _, c := range []struct {
		name string
		caps auth.CapabilitySet
		want error
	}{
		{"no capability", 0, linuxerr.EPERM},
		{"CAP_BPF", auth.CapabilitySetOf(linux.CAP_BPF), linuxerr.EPERM},
		{"CAP_NET_ADMIN", auth.CapabilitySetOf(linux.CAP_NET_ADMIN), nil},
		{"CAP_SYS_ADMIN", auth.CapabilitySetOf(linux.CAP_SYS_ADMIN), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			tw := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, c.caps))
			tcg := bpfShareFD(t, f.a, tw, cg)
			tprog := bpfShareFD(t, f.a, tw, prog)
			bpfWantErr(t, "attach", bpfTestAttach(t, tw, tcg, tprog, 0, 0), c.want)
			bpfWantErr(t, "detach", bpfTestDetach(t, tw, tcg, tprog, 0, 0), c.want)
			bpfClose(t, tw, tprog)
			bpfClose(t, tw, tcg)
		})
	}
	bpfClose(t, w, prog)
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachUpstreamDevice verifies that a CGROUP_DEVICE program and attach type 6
// go to the upstream code. The object table does not count them, and PROG_DETACH of type 6
// gives ENOENT.
func TestBPFProgAttachUpstreamDevice(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "dev")
	dev, err := bpfTestLoadErr(t, w, lay, uint32(linux.BPF_PROG_TYPE_CGROUP_DEVICE), "")
	bpfWantErr(t, "CGROUP_DEVICE load", err, nil)
	bpfWantErr(t, "attach type 6", bpfTestAttach(t, w, cg, dev, 6, 0), nil)

	_, total, err := bpfTestQuery(t, w, cg, 6, 0, 0)
	bpfWantErr(t, "query type 6", err, nil)
	if total != 1 {
		t.Errorf("upstream total = %d, want 1", total)
	}
	bpfWantErr(t, "detach type 6", bpfTestDetach(t, w, cg, dev, 6, 0), linuxerr.ENOENT)
	bpfWantObjects(t, f, 0)
	bpfClose(t, w, dev)
}

// TestBPFProgDetach verifies PROG_DETACH. Without flag 2, detach removes the attached
// program. With flag 2, detach removes the program of the descriptor. ENOENT means that
// nothing matches. Type 6 always gives ENOENT.
func TestBPFProgDetach(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "det")

	t.Run("nothing attached", func(t *testing.T) {
		p := bpfTestLoad(t, w, lay, 8, "")
		bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, p, 0, 0), linuxerr.ENOENT)
		bpfClose(t, w, p)
	})

	t.Run("replace slot", func(t *testing.T) {
		p := bpfTestLoad(t, w, lay, 8, "")
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 0), nil)
		// Without flag 2 the program of the descriptor does not matter.
		bpfWantErr(t, "detach with a bad descriptor", bpfTestDetach(t, w, cg, 900, 0, 0), nil)
		_, total, err := bpfTestQuery(t, w, cg, 0, 0, 0)
		bpfWantErr(t, "query", err, nil)
		if total != 0 {
			t.Errorf("total after detach = %d, want 0", total)
		}
		bpfWantErr(t, "second detach", bpfTestDetach(t, w, cg, p, 0, 0), linuxerr.ENOENT)
		bpfClose(t, w, p)
		bpfWantObjects(t, f, 0)
	})

	t.Run("type 6 always gives ENOENT", func(t *testing.T) {
		file := bpfFileFD(t, f, w)
		bpfWantErr(t, "detach type 6 of a regular file", bpfTestDetach(t, w, file, 900, 6, 0), linuxerr.ENOENT)
		bpfWantErr(t, "detach type 6 of a bad descriptor", bpfTestDetach(t, w, 900, 900, 6, 0), linuxerr.ENOENT)
		bpfClose(t, w, file)
	})

	t.Run("multi slot", func(t *testing.T) {
		p1 := bpfTestLoad(t, w, lay, 8, "")
		p2 := bpfTestLoad(t, w, lay, 8, "")
		p3 := bpfTestLoad(t, w, lay, 8, "")
		m := bpfMapFD(t, w)
		bpfWantErr(t, "attach p1", bpfTestAttach(t, w, cg, p1, 0, 2), nil)
		bpfWantErr(t, "attach p2", bpfTestAttach(t, w, cg, p2, 0, 2), nil)
		bpfWantErr(t, "detach p3, not attached", bpfTestDetach(t, w, cg, p3, 0, 2), linuxerr.ENOENT)
		bpfWantErr(t, "detach with a map", bpfTestDetach(t, w, cg, m, 0, 2), linuxerr.EINVAL)
		bpfWantErr(t, "detach with a bad descriptor", bpfTestDetach(t, w, cg, 900, 0, 2), linuxerr.EBADF)
		bpfWantErr(t, "detach p1", bpfTestDetach(t, w, cg, p1, 0, 2), nil)
		bpfWantErr(t, "detach p1 again", bpfTestDetach(t, w, cg, p1, 0, 2), linuxerr.ENOENT)
		bpfWantErr(t, "detach p2", bpfTestDetach(t, w, cg, p2, 0, 2), nil)
		bpfWantErr(t, "detach p2 from an empty slot", bpfTestDetach(t, w, cg, p2, 0, 2), linuxerr.ENOENT)
		for _, p := range []int32{p1, p2, p3} {
			bpfClose(t, w, p)
		}
		bpfClose(t, w, m)
		bpfWantEmpty(t, f)
	})

	t.Run("capability", func(t *testing.T) {
		p := bpfTestLoad(t, w, lay, 8, "")
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 0), nil)
		nocap := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, 0))
		ncg := bpfShareFD(t, w, nocap, cg)
		np := bpfShareFD(t, w, nocap, p)
		bpfWantErr(t, "detach without a capability", bpfTestDetach(t, nocap, ncg, np, 0, 0), linuxerr.EPERM)
		bpfClose(t, nocap, np)
		bpfClose(t, nocap, ncg)
		bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, p, 0, 0), nil)
		bpfClose(t, w, p)
		bpfWantEmpty(t, f)
	})
}

// TestBPFProgQuery verifies PROG_QUERY. A count of zero with a null pointer gives the
// total. A count below the total gives ENOSPC, and the identifiers that fit are written.
// A count at or above the total gives every identifier.
func TestBPFProgQuery(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "q")

	var progs []int32
	var ids []uint32
	for range 3 {
		p := bpfTestLoad(t, w, lay, 8, "")
		progs = append(progs, p)
		ids = append(ids, bpfTestID(t, w, p))
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 2), nil)
	}

	flags, total, err := bpfTestQuery(t, w, cg, 0, 0, 0)
	bpfWantErr(t, "count 0 with a null pointer", err, nil)
	if flags != 2 || total != 3 {
		t.Errorf("count 0: flags = %d, total = %d, want 2 and 3", flags, total)
	}

	bpfTestSentinel(t, w, lay.next, 16)
	flags, total, err = bpfTestQuery(t, w, cg, 0, 2, lay.next)
	bpfWantErr(t, "count 2", err, linuxerr.ENOSPC)
	if flags != 2 || total != 3 {
		t.Errorf("count 2: flags = %d, total = %d, want 2 and 3", flags, total)
	}
	got := bpfTestIDs(t, w, lay.next, 2)
	if got[0] != ids[0] || got[1] != ids[1] {
		t.Errorf("count 2: identifiers = %v, want %v", got, ids[:2])
	}
	bpfWantSentinel(t, w, lay.next+8, 8, "third identifier")

	for _, count := range []uint32{3, 5} {
		bpfTestSentinel(t, w, lay.next, 16)
		flags, total, err = bpfTestQuery(t, w, cg, 0, count, lay.next)
		bpfWantErr(t, "count "+strconv.Itoa(int(count)), err, nil)
		if flags != 2 || total != 3 {
			t.Errorf("count %d: flags = %d, total = %d, want 2 and 3", count, flags, total)
		}
		got = bpfTestIDs(t, w, lay.next, 3)
		for i := range ids {
			if got[i] != ids[i] {
				t.Errorf("count %d: identifiers = %v, want %v", count, got, ids)
				break
			}
		}
	}

	t.Run("cgroup without attachments", func(t *testing.T) {
		empty := bpfCgroupFD(t, f, w, "empty")
		flags, total, err := bpfTestQuery(t, w, empty, 0, 0, 0)
		bpfWantErr(t, "query", err, nil)
		if flags != 0 || total != 0 {
			t.Errorf("empty cgroup: flags = %d, total = %d, want 0 and 0", flags, total)
		}
	})
	t.Run("not stored attach type", func(t *testing.T) {
		_, _, err := bpfTestQuery(t, w, cg, 3, 0, 0)
		bpfWantErr(t, "query", err, linuxerr.EINVAL)
	})
	t.Run("capability", func(t *testing.T) {
		nocap := f.startWorker(t, bpfTestCreds(f.creds.UserNamespace, 0))
		ncg := bpfShareFD(t, w, nocap, cg)
		_, _, err := bpfTestQuery(t, nocap, ncg, 0, 0, 0)
		bpfWantErr(t, "query without a capability", err, linuxerr.EPERM)
	})
	t.Run("upstream type 6", func(t *testing.T) {
		_, total, err := bpfTestQuery(t, w, cg, 6, 0, 0)
		bpfWantErr(t, "query", err, nil)
		if total != 0 {
			t.Errorf("type 6 total = %d, want 0", total)
		}
	})

	for _, p := range progs {
		bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, p, 0, 2), nil)
		bpfClose(t, w, p)
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgCloseKeepsAttachment verifies that closing the descriptor of an attached
// program keeps the program. The query still lists it, and a detach frees it.
func TestBPFProgCloseKeepsAttachment(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "keep")
	p := bpfTestLoad(t, w, lay, 8, "")
	id := bpfTestID(t, w, p)
	bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 0), nil)
	bpfClose(t, w, p)
	bpfWantObjects(t, f, 1)

	_, total, err := bpfTestQuery(t, w, cg, 0, 0, 0)
	bpfWantErr(t, "query", err, nil)
	if total != 1 {
		t.Fatalf("total after close = %d, want 1", total)
	}
	_, _, err = bpfTestQuery(t, w, cg, 0, 1, lay.next)
	bpfWantErr(t, "query with an identifier", err, nil)
	if got := bpfTestIDs(t, w, lay.next, 1)[0]; got != id {
		t.Errorf("identifier after close = %d, want %d", got, id)
	}

	// The replace path removes the program without its descriptor.
	bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
	bpfWantEmpty(t, f)
}

// TestBPFProgCollectedCgroup2BPFReleasesTable verifies that the table of a Cgroup2BPF
// releases its references when the garbage collector frees the Cgroup2BPF. The table
// holds one reference for each attached program. Its cleanup drops those references, so
// the object table frees the programs. The test drops the only pointer to the Cgroup2BPF,
// because the cgroup2fs fixture keeps a removed cgroup reachable.
func TestBPFProgCollectedCgroup2BPFReleasesTable(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	p := bpfTestLoad(t, w, lay, 8, "")
	var o *bpfObject
	var err error
	w.run(func(task *kernel.Task) {
		o, err = getBPFObject(task, p, bpfKindProg)
	})
	bpfWantErr(t, "getBPFObject", err, nil)
	// The descriptor goes. The reference of getBPFObject goes to the table below.
	bpfClose(t, w, p)
	func() {
		bpf := &kernel.Cgroup2BPF{}
		bpfWantErr(t, "attach to a table", bpfAttachLocked(bpf, 0, 0, o), nil)
	}()
	bpfWantObjects(t, f, 1)

	deadline := time.Now().Add(10 * time.Second)
	for {
		runtime.GC()
		if _, n := bpfUsage(f); n == 0 {
			break
		}
		if time.Now().After(deadline) {
			_, n := bpfUsage(f)
			t.Fatalf("object table holds %d objects after the cgroup is collected, want 0", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestBPFProgLoadTagLongProgram verifies the tag of a program that holds more instruction
// bytes than one hash chunk. Each chunk counts toward the tag.
func TestBPFProgLoadTagLongProgram(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	insns := make([]byte, 1000*bpfInsnBytes)
	for i := range insns {
		insns[i] = byte(i*7 + i/251)
	}
	w.put(t, lay.key, insns)
	license := w.scratch + 0x3000
	w.put(t, license, []byte("GPL\x00"))
	fd, err := bpfTestRun(t, w, lay, linux.BPF_PROG_LOAD, bpfProgLoadAttr(8, 1000, lay.key, license, ""))
	bpfWantErr(t, "PROG_LOAD", err, nil)

	sum := sha1.Sum(insns)
	_, err = bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(int32(fd), 232, lay.info))
	bpfWantErr(t, "program info", err, nil)
	if got := w.get(t, lay.info, 232); !bytes.Equal(got[8:16], sum[:8]) {
		t.Errorf("program tag = %x, want %x", got[8:16], sum[:8])
	}
	bpfClose(t, w, int32(fd))
	bpfWantEmpty(t, f)
}

// TestBPFProgAttachMixedFlags verifies that an attach with other flags than the slot gives
// EPERM. The slot keeps its program.
func TestBPFProgAttachMixedFlags(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	for i, c := range []struct{ first, second uint32 }{
		{2, 0}, {0, 2}, {1, 0}, {0, 1}, {1, 2}, {2, 1},
	} {
		t.Run("flags "+strconv.Itoa(int(c.first))+" then "+strconv.Itoa(int(c.second)), func(t *testing.T) {
			cg := bpfCgroupFD(t, f, w, "mixed"+strconv.Itoa(i))
			p1 := bpfTestLoad(t, w, lay, 8, "")
			id1 := bpfTestID(t, w, p1)
			p2 := bpfTestLoad(t, w, lay, 8, "")
			bpfWantErr(t, "attach the first program", bpfTestAttach(t, w, cg, p1, 0, c.first), nil)
			bpfWantErr(t, "attach with other flags", bpfTestAttach(t, w, cg, p2, 0, c.second), linuxerr.EPERM)
			flags, total, err := bpfTestQuery(t, w, cg, 0, 1, lay.next)
			bpfWantErr(t, "query", err, nil)
			if flags != c.first || total != 1 {
				t.Errorf("after refused attach: flags = %d, total = %d, want %d and 1", flags, total, c.first)
			}
			if got := bpfTestIDs(t, w, lay.next, 1)[0]; got != id1 {
				t.Errorf("attached identifier = %d, want %d", got, id1)
			}
			bpfWantErr(t, "detach the first program", bpfTestDetach(t, w, cg, p1, 0, c.first), nil)
			bpfClose(t, w, p1)
			bpfClose(t, w, p2)
			bpfWantEmpty(t, f)
		})
	}
}

// TestBPFProgAttachSameFlags verifies that an attach with the flags of the slot replaces
// the program for flags 0 and 1, and that it adds the program for flag 2.
func TestBPFProgAttachSameFlags(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	for _, flags := range []uint32{0, 1, 2} {
		t.Run("flags "+strconv.Itoa(int(flags)), func(t *testing.T) {
			cg := bpfCgroupFD(t, f, w, "same"+strconv.Itoa(int(flags)))
			p1 := bpfTestLoad(t, w, lay, 8, "")
			id1 := bpfTestID(t, w, p1)
			p2 := bpfTestLoad(t, w, lay, 8, "")
			id2 := bpfTestID(t, w, p2)
			bpfWantErr(t, "attach p1", bpfTestAttach(t, w, cg, p1, 0, flags), nil)
			bpfWantErr(t, "attach p2 with the same flags", bpfTestAttach(t, w, cg, p2, 0, flags), nil)
			if flags == linux.BPF_F_ALLOW_MULTI {
				gotFlags, total, err := bpfTestQuery(t, w, cg, 0, 2, lay.next)
				bpfWantErr(t, "query", err, nil)
				if gotFlags != 2 || total != 2 {
					t.Errorf("flag 2: flags = %d, total = %d, want 2 and 2", gotFlags, total)
				}
				if got := bpfTestIDs(t, w, lay.next, 2); got[0] != id1 || got[1] != id2 {
					t.Errorf("flag 2: identifiers = %v, want [%d %d]", got, id1, id2)
				}
				bpfWantErr(t, "detach p1", bpfTestDetach(t, w, cg, p1, 0, 2), nil)
				bpfWantErr(t, "detach p2", bpfTestDetach(t, w, cg, p2, 0, 2), nil)
			} else {
				gotFlags, total, err := bpfTestQuery(t, w, cg, 0, 1, lay.next)
				bpfWantErr(t, "query", err, nil)
				if gotFlags != flags || total != 1 {
					t.Errorf("flags %d: flags = %d, total = %d, want %d and 1", flags, gotFlags, total, flags)
				}
				if got := bpfTestIDs(t, w, lay.next, 1)[0]; got != id2 {
					t.Errorf("flags %d: identifier = %d, want the replacement %d", flags, got, id2)
				}
				bpfWantErr(t, "detach the replacement", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
			}
			bpfClose(t, w, p1)
			bpfClose(t, w, p2)
			bpfWantEmpty(t, f)
		})
	}
}

// TestBPFProgSlotFlagsResetWhenEmpty verifies that a slot forgets its flags when its last
// program goes. Attach type 0 keeps the table alive, so only the slot of attach type 1
// resets.
func TestBPFProgSlotFlagsResetWhenEmpty(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "reset")
	keep := bpfTestLoad(t, w, lay, 8, "")
	p1 := bpfTestLoad(t, w, lay, 8, "")
	p2 := bpfTestLoad(t, w, lay, 8, "")
	p3 := bpfTestLoad(t, w, lay, 8, "")

	bpfWantErr(t, "attach keep at type 0", bpfTestAttach(t, w, cg, keep, 0, 0), nil)
	bpfWantErr(t, "attach p1 at type 1 with flag 2", bpfTestAttach(t, w, cg, p1, 1, 2), nil)
	bpfWantErr(t, "detach p1", bpfTestDetach(t, w, cg, p1, 1, 2), nil)
	// The empty slot reports zero flags and no program.
	emptyFlags, emptyTotal, err := bpfTestQuery(t, w, cg, 1, 0, 0)
	bpfWantErr(t, "query of the empty slot", err, nil)
	if emptyFlags != 0 || emptyTotal != 0 {
		t.Errorf("empty slot: flags = %d, total = %d, want 0 and 0", emptyFlags, emptyTotal)
	}
	bpfWantErr(t, "attach p2 at type 1 with flag 0", bpfTestAttach(t, w, cg, p2, 1, 0), nil)
	flags, total, err := bpfTestQuery(t, w, cg, 1, 0, 0)
	bpfWantErr(t, "query", err, nil)
	if flags != 0 || total != 1 {
		t.Errorf("after reset: flags = %d, total = %d, want 0 and 1", flags, total)
	}
	bpfWantErr(t, "detach p2", bpfTestDetach(t, w, cg, 0, 1, 0), nil)
	bpfWantErr(t, "attach p3 at type 1 with flag 1", bpfTestAttach(t, w, cg, p3, 1, 1), nil)
	bpfWantErr(t, "detach p3", bpfTestDetach(t, w, cg, 0, 1, 0), nil)
	bpfWantErr(t, "detach keep", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
	for _, p := range []int32{keep, p1, p2, p3} {
		bpfClose(t, w, p)
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgTableLeavesWeakMap verifies that the table of a cgroup leaves the weak map
// when its last program goes. The test reads the weak map with the Cgroup2BPF of the
// cgroup, which it gets from WriteBPF.
func TestBPFProgTableLeavesWeakMap(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "weak")

	var node kernel.Cgroup2
	var err error
	w.run(func(task *kernel.Task) {
		node, err = task.GetCgroup2NodeFromFD(uint64(cg))
	})
	bpfWantErr(t, "GetCgroup2NodeFromFD", err, nil)
	var bpf *kernel.Cgroup2BPF
	bpfWantErr(t, "WriteBPF", node.WriteBPF(func(b *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
		bpf = b
		return nil
	}), nil)

	p1 := bpfTestLoad(t, w, lay, 8, "")
	p2 := bpfTestLoad(t, w, lay, 8, "")
	bpfWantErr(t, "attach p1", bpfTestAttach(t, w, cg, p1, 0, 2), nil)
	bpfWantErr(t, "attach p2", bpfTestAttach(t, w, cg, p2, 0, 2), nil)
	if _, ok := attachTables.Load(bpf); !ok {
		t.Fatal("table is not in the weak map while it holds programs")
	}
	bpfWantErr(t, "detach p1", bpfTestDetach(t, w, cg, p1, 0, 2), nil)
	if _, ok := attachTables.Load(bpf); !ok {
		t.Fatal("table leaves the weak map while p2 is attached")
	}
	bpfWantErr(t, "detach p2", bpfTestDetach(t, w, cg, p2, 0, 2), nil)
	if _, ok := attachTables.Load(bpf); ok {
		t.Error("table stays in the weak map after its last program goes")
	}

	p3 := bpfTestLoad(t, w, lay, 8, "")
	bpfWantErr(t, "attach p3 with flag 0", bpfTestAttach(t, w, cg, p3, 0, 0), nil)
	if _, ok := attachTables.Load(bpf); !ok {
		t.Fatal("table is not in the weak map after an attach")
	}
	bpfWantErr(t, "detach p3", bpfTestDetach(t, w, cg, 0, 0, 0), nil)
	if _, ok := attachTables.Load(bpf); ok {
		t.Error("table stays in the weak map after a replace-style detach")
	}
	for _, p := range []int32{p1, p2, p3} {
		bpfClose(t, w, p)
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgQueryCountGates verifies when PROG_QUERY gives ENOSPC. A count of zero with a
// non-null pointer, and a null pointer with any count, give no ENOSPC. The total count is
// written in both cases.
func TestBPFProgQueryCountGates(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "gates")
	var progs []int32
	for range 3 {
		p := bpfTestLoad(t, w, lay, 8, "")
		progs = append(progs, p)
		bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 2), nil)
	}
	t.Run("count 0 with a non-null pointer", func(t *testing.T) {
		bpfTestSentinel(t, w, lay.next, 12)
		flags, total, err := bpfTestQuery(t, w, cg, 0, 0, lay.next)
		bpfWantErr(t, "query", err, nil)
		if flags != 2 || total != 3 {
			t.Errorf("flags = %d, total = %d, want 2 and 3", flags, total)
		}
		bpfWantSentinel(t, w, lay.next, 12, "identifiers")
	})
	t.Run("count 2 with a null pointer", func(t *testing.T) {
		flags, total, err := bpfTestQuery(t, w, cg, 0, 2, 0)
		bpfWantErr(t, "query", err, nil)
		if flags != 2 || total != 3 {
			t.Errorf("flags = %d, total = %d, want 2 and 3", flags, total)
		}
	})
	for _, p := range progs {
		bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, p, 0, 2), nil)
		bpfClose(t, w, p)
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgQueryFlags verifies the query flags. Flags 0 and BPF_F_QUERY_EFFECTIVE (1) are
// allowed, and other values give EINVAL.
func TestBPFProgQueryFlags(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "qflags")
	for _, c := range []struct {
		name  string
		flags uint32
		want  error
	}{
		{"flags 0", 0, nil},
		{"flags 1, effective", 1, nil},
		{"flags 2", 2, linuxerr.EINVAL},
		{"flags 3", 3, linuxerr.EINVAL},
		{"the high bit", 1 << 31, linuxerr.EINVAL},
	} {
		t.Run(c.name, func(t *testing.T) {
			bpfWantErr(t, "query", bpfTestQueryFlags(t, w, cg, c.flags), c.want)
		})
	}
	bpfWantEmpty(t, f)
}

// TestBPFProgQueryAttributeSize verifies that PROG_QUERY writes only inside the size that
// the guest passes. The attribute is 16 bytes and ends at the start of an unmapped page.
// A write to offset 24 would fault, so the call must succeed and write only offset 12.
func TestBPFProgQueryAttributeSize(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	lay := bpfTestLayoutOf(w)
	bpfMountCgroup2(t, f)
	cg := bpfCgroupFD(t, f, w, "size")
	p := bpfTestLoad(t, w, lay, 8, "")
	bpfWantErr(t, "attach", bpfTestAttach(t, w, cg, p, 0, 2), nil)

	hole := bpfTestHole(t, w)
	at := hole - 16
	w.put(t, at, bpfTestQueryAttr(cg, 0, 0, 0)[:16])
	_, err := bpfTestCall(w, linux.BPF_PROG_QUERY, at, 16)
	bpfWantErr(t, "query with a 16-byte attribute", err, nil)
	if got := bpfTestU32(t, w, at+12); got != 2 {
		t.Errorf("attach flags in the 16-byte attribute = %d, want 2", got)
	}
	bpfWantErr(t, "detach", bpfTestDetach(t, w, cg, p, 0, 2), nil)
	bpfClose(t, w, p)
	bpfWantEmpty(t, f)
}

// TestBPFProgTwoSandboxes verifies that two sandboxes keep their programs and attachments
// apart. An attachment of one sandbox is not visible in the other, and closing everything
// in one sandbox leaves the other unchanged.
func TestBPFProgTwoSandboxes(t *testing.T) {
	f1 := newSxFixture(t, true)
	f2 := newSxFixture(t, true)
	w1, w2 := f1.a, f2.a
	lay1, lay2 := bpfTestLayoutOf(w1), bpfTestLayoutOf(w2)
	bpfMountCgroup2(t, f1)
	bpfMountCgroup2(t, f2)
	cg1 := bpfCgroupFD(t, f1, w1, "x")
	cg2 := bpfCgroupFD(t, f2, w2, "x")

	p1 := bpfTestLoad(t, w1, lay1, 8, "")
	id1 := bpfTestID(t, w1, p1)
	bpfWantErr(t, "attach in the first sandbox", bpfTestAttach(t, w1, cg1, p1, 0, 2), nil)

	// The attachment of the first sandbox is not visible in the second one.
	_, total, err := bpfTestQuery(t, w2, cg2, 0, 0, 0)
	bpfWantErr(t, "query in the second sandbox", err, nil)
	if total != 0 {
		t.Errorf("total in the second sandbox = %d, want 0", total)
	}
	bpfWantObjects(t, f2, 0)
	bpfWantObjects(t, f1, 1)

	p2 := bpfTestLoad(t, w2, lay2, 8, "")
	id2 := bpfTestID(t, w2, p2)
	bpfWantErr(t, "attach in the second sandbox", bpfTestAttach(t, w2, cg2, p2, 0, 2), nil)

	// Each sandbox answers with its own program.
	flags, total, err := bpfTestQuery(t, w1, cg1, 0, 1, lay1.next)
	bpfWantErr(t, "query in the first sandbox", err, nil)
	if flags != 2 || total != 1 || bpfTestIDs(t, w1, lay1.next, 1)[0] != id1 {
		t.Errorf("first sandbox: flags = %d, total = %d, want 2 and 1 with identifier %d", flags, total, id1)
	}
	flags, total, err = bpfTestQuery(t, w2, cg2, 0, 1, lay2.next)
	bpfWantErr(t, "query in the second sandbox", err, nil)
	if flags != 2 || total != 1 || bpfTestIDs(t, w2, lay2.next, 1)[0] != id2 {
		t.Errorf("second sandbox: flags = %d, total = %d, want 2 and 1 with identifier %d", flags, total, id2)
	}
	bytes2, objects2 := bpfUsage(f2)

	// Close everything in the first sandbox. The second sandbox does not change.
	bpfWantErr(t, "detach in the first sandbox", bpfTestDetach(t, w1, cg1, p1, 0, 2), nil)
	bpfClose(t, w1, p1)
	bpfWantEmpty(t, f1)
	flags, total, err = bpfTestQuery(t, w2, cg2, 0, 1, lay2.next)
	bpfWantErr(t, "query in the second sandbox", err, nil)
	if flags != 2 || total != 1 || bpfTestIDs(t, w2, lay2.next, 1)[0] != id2 {
		t.Errorf("second sandbox after the first closed: flags = %d, total = %d", flags, total)
	}
	if b, n := bpfUsage(f2); b != bytes2 || n != objects2 {
		t.Errorf("second sandbox usage = %d bytes and %d objects, want %d and %d", b, n, bytes2, objects2)
	}

	bpfWantErr(t, "detach in the second sandbox", bpfTestDetach(t, w2, cg2, p2, 0, 2), nil)
	bpfClose(t, w2, p2)
	bpfWantEmpty(t, f2)
}

// TestBPFProgOtherGuest verifies that a guest that is not an Android guest keeps the
// upstream behavior. PROG_LOAD of an inert type gives EINVAL, and PROG_DETACH reaches the
// upstream default, which gives EINVAL for a caller with CAP_SYS_ADMIN.
func TestBPFProgOtherGuest(t *testing.T) {
	f := newSxFixture(t, false)
	w := f.a
	lay := bpfTestLayoutOf(w)

	_, err := bpfTestLoadErr(t, w, lay, 1, "")
	bpfWantErr(t, "PROG_LOAD of an inert type in another guest", err, linuxerr.EINVAL)

	_, err = bpfTestRun(t, w, lay, linux.BPF_PROG_DETACH, bpfTestAttr(linux.BPF_ATTR_SIZE))
	bpfWantErr(t, "PROG_DETACH in another guest", err, linuxerr.EINVAL)

	fd, err := bpfTestLoadErr(t, w, lay, uint32(linux.BPF_PROG_TYPE_CGROUP_DEVICE), "")
	bpfWantErr(t, "CGROUP_DEVICE load through the upstream route", err, nil)
	bpfClose(t, w, fd)
	bpfWantEmpty(t, f)
}
