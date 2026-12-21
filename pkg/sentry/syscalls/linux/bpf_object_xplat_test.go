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
	"encoding/binary"
	"math"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/lock"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// bpfTestMiB is one mebibyte, for the byte limit of the table in the tests.
const bpfTestMiB = 1 << 20

// bpfBigArraySpec returns the spec of an array of 64 MiB.
func bpfBigArraySpec() bpfmap.Spec {
	return bpfmap.Spec{Type: bpfmap.TypeArray, KeySize: 4, ValueSize: 1020, MaxEntries: 65536}
}

// bpfSmallHashSpec returns the spec of a hash map with room for one entry.
func bpfSmallHashSpec() bpfmap.Spec {
	return bpfmap.Spec{Type: bpfmap.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1}
}

// bpfLeKey returns v as a four byte little endian key.
func bpfLeKey(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// bpfMapCreator returns a creator that makes a map of s with read and write access.
func bpfMapCreator(s bpfmap.Spec) func(*kernel.Task) (*vfs.FileDescription, error) {
	return func(task *kernel.Task) (*vfs.FileDescription, error) {
		return bpfCreateMap(task, s, linux.O_RDWR)
	}
}

// bpfProgCreator returns a creator that makes a socket filter program with read and write
// access.
func bpfProgCreator(insns uint32, name string) func(*kernel.Task) (*vfs.FileDescription, error) {
	const progType = uint32(linux.BPF_PROG_TYPE_SOCKET_FILTER)
	return func(task *kernel.Task) (*vfs.FileDescription, error) {
		return bpfCreateProg(task, progType, insns, name, linux.O_RDWR)
	}
}

// bpfInstall runs create on the task of w and installs its result in the
// descriptor table of w. The table takes the reference of create, and the
// function returns the new descriptor.
func bpfInstall(w *sxWorker, create func(*kernel.Task) (*vfs.FileDescription, error)) (int32, error) {
	var fd int32
	var err error
	w.run(func(task *kernel.Task) {
		var file *vfs.FileDescription
		file, err = create(task)
		if err != nil {
			return
		}
		fd, err = task.NewFDFrom(0, file, kernel.FDFlags{})
		file.DecRef(task)
	})
	return fd, err
}

// bpfMustInstall is bpfInstall, and it fails the test on error.
func bpfMustInstall(t *testing.T, w *sxWorker, create func(*kernel.Task) (*vfs.FileDescription, error)) int32 {
	t.Helper()
	fd, err := bpfInstall(w, create)
	if err != nil {
		t.Fatalf("create: err = %v, want nil", err)
	}
	return fd
}

// bpfClose removes descriptor fd from the table of w and drops its reference.
func bpfClose(t *testing.T, w *sxWorker, fd int32) {
	t.Helper()
	var err error
	w.run(func(task *kernel.Task) {
		file := task.FDTable().Remove(task, fd)
		if file == nil {
			err = linuxerr.EBADF
			return
		}
		file.DecRef(task)
	})
	if err != nil {
		t.Fatalf("close(%d): err = %v, want nil", fd, err)
	}
}

// bpfFile returns the file description of fd with one more reference. The
// caller drops the reference. It returns nil for a bad descriptor.
func bpfFile(w *sxWorker, fd int32) *vfs.FileDescription {
	var file *vfs.FileDescription
	w.run(func(task *kernel.Task) {
		file = task.GetFile(fd)
	})
	return file
}

// bpfMapOf returns the map of descriptor fd of w. The descriptor keeps the
// object alive, so the helper drops its own file reference at once.
func bpfMapOf(t *testing.T, w *sxWorker, fd int32) bpfmap.Map {
	t.Helper()
	file := bpfFile(w, fd)
	if file == nil {
		t.Fatalf("descriptor %d is missing", fd)
	}
	defer file.DecRef(w.f.sctx)
	return file.Impl().(*bpfFD).obj.m
}

// bpfDup duplicates fd of w into the lowest free descriptor.
func bpfDup(t *testing.T, w *sxWorker, fd int32) int32 {
	t.Helper()
	var newFD int32
	var err error
	w.run(func(task *kernel.Task) {
		file := task.GetFile(fd)
		if file == nil {
			err = linuxerr.EBADF
			return
		}
		defer file.DecRef(task)
		newFD, err = task.NewFDFrom(0, file, kernel.FDFlags{})
	})
	if err != nil {
		t.Fatalf("dup(%d): err = %v, want nil", fd, err)
	}
	return newFD
}

// bpfUsage returns the bytes that the object table of the kernel of f accounts
// for, and the number of live objects in that table.
func bpfUsage(f *sxFixture) (int64, int) {
	tbl := bpfTableOf(f.k)
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	return tbl.bytes.Load(), len(tbl.objects)
}

// bpfTableState returns the last identifier of tbl and the number of its pending
// slots.
func bpfTableState(tbl *bpfTable) (uint32, int) {
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	return tbl.nextID, tbl.pending
}

// bpfSetNextID sets the last identifier of tbl.
func bpfSetNextID(tbl *bpfTable, id uint32) {
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	tbl.nextID = id
}

// bpfRaiseFileLimit raises the descriptor limit of the process of w. The default
// limit is 1024, and some tests hold more descriptors than that.
func bpfRaiseFileLimit(w *sxWorker) {
	w.run(func(task *kernel.Task) {
		task.ThreadGroup().Limits().SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 8192, Max: 8192})
	})
}

// bpfObjectID returns the identifier of the object of file, which must be a
// descriptor of this package.
func bpfObjectID(t *testing.T, file *vfs.FileDescription) uint32 {
	t.Helper()
	bfd, ok := file.Impl().(*bpfFD)
	if !ok {
		t.Fatalf("file is %T, want *bpfFD", file.Impl())
	}
	return bfd.obj.id
}

// bpfWantErr fails the test when got is not want.
func bpfWantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: err = %v, want %v", what, got, want)
	}
}

// bpfCycleOnce creates a hash map, installs it, fills it, empties it, and closes it.
// It runs on a task and returns the first error. It fails no test.
func bpfCycleOnce(task *kernel.Task) error {
	spec := bpfmap.Spec{Type: bpfmap.TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 64}
	file, err := bpfCreateMap(task, spec, linux.O_RDWR)
	if err != nil {
		return err
	}
	m := file.Impl().(*bpfFD).obj.m
	fd, err := task.NewFDFrom(0, file, kernel.FDFlags{})
	file.DecRef(task)
	if err != nil {
		return err
	}
	for i := range 32 {
		if err := m.Update(bpfLeKey(uint32(i)), bpfLeKey(uint32(i)), bpfmap.UpdateAny); err != nil {
			return err
		}
	}
	for i := range 32 {
		if err := m.Delete(bpfLeKey(uint32(i))); err != nil {
			return err
		}
	}
	file = task.FDTable().Remove(task, fd)
	if file == nil {
		return linuxerr.EBADF
	}
	file.DecRef(task)
	return nil
}

// bpfCycle runs bpfCycleOnce rounds times on the task of w. It fails no test, so it
// can run on any goroutine.
func bpfCycle(w *sxWorker, rounds int) error {
	for range rounds {
		var err error
		w.run(func(task *kernel.Task) {
			err = bpfCycleOnce(task)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// TestBPFObjectIdentifiersFromOne verifies that identifiers rise from 1 within a
// kernel. Maps and programs share one counter. A failed create takes no identifier.
// A second kernel starts at 1 as well.
func TestBPFObjectIdentifiersFromOne(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	var fds []int32
	for range 2 {
		fds = append(fds, bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec())))
	}
	fds = append(fds, bpfMustInstall(t, w, bpfProgCreator(2, "prog")))
	// An invalid spec fails before the create takes an identifier.
	_, err := bpfInstall(w, func(task *kernel.Task) (*vfs.FileDescription, error) {
		return bpfCreateMap(task, bpfmap.Spec{Type: 0}, linux.O_RDWR)
	})
	bpfWantErr(t, "create of a bad map type", err, linuxerr.EINVAL)
	fds = append(fds, bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec())))

	want := []uint32{1, 2, 3, 4}
	for i, fd := range fds {
		file := bpfFile(w, fd)
		if file == nil {
			t.Fatalf("descriptor %d is missing", fd)
		}
		if got := bpfObjectID(t, file); got != want[i] {
			t.Fatalf("object %d has identifier %d, want %d", i, got, want[i])
		}
		file.DecRef(f.sctx)
	}

	g := newSxFixture(t, true)
	fd := bpfMustInstall(t, g.a, bpfMapCreator(bpfSmallHashSpec()))
	file := bpfFile(g.a, fd)
	if file == nil {
		t.Fatalf("descriptor %d of the second kernel is missing", fd)
	}
	defer file.DecRef(g.sctx)
	if got := bpfObjectID(t, file); got != 1 {
		t.Fatalf("first object of the second kernel has identifier %d, want 1", got)
	}
}

// TestBPFObjectIdentifierGuard verifies the identifier limit. The last identifier,
// MaxUint32, is still given. After it, every create gives ENOSPC, and no identifier
// wraps to zero.
func TestBPFObjectIdentifierGuard(t *testing.T) {
	t.Run("last identifier", func(t *testing.T) {
		f := newSxFixture(t, true)
		w := f.a
		tbl := bpfTableOf(f.k)
		bpfSetNextID(tbl, math.MaxUint32-1)
		fd := bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec()))
		file := f.track(bpfFile(w, fd))
		if got := bpfObjectID(t, file); got != math.MaxUint32 {
			t.Fatalf("identifier = %d, want %d", got, uint32(math.MaxUint32))
		}
		_, err := bpfInstall(w, bpfMapCreator(bpfSmallHashSpec()))
		bpfWantErr(t, "map create after MaxUint32", err, linuxerr.ENOSPC)
		if next, pending := bpfTableState(tbl); next != math.MaxUint32 || pending != 0 {
			t.Fatalf("nextID = %d and pending = %d after a refused create, want %d and 0", next, pending, uint32(math.MaxUint32))
		}
	})
	t.Run("exhausted", func(t *testing.T) {
		f := newSxFixture(t, true)
		w := f.a
		tbl := bpfTableOf(f.k)
		bpfSetNextID(tbl, math.MaxUint32)
		for range 2 {
			_, err := bpfInstall(w, bpfMapCreator(bpfSmallHashSpec()))
			bpfWantErr(t, "map create", err, linuxerr.ENOSPC)
			_, err = bpfInstall(w, bpfProgCreator(2, "prog"))
			bpfWantErr(t, "program create", err, linuxerr.ENOSPC)
		}
		if next, pending := bpfTableState(tbl); next != math.MaxUint32 || pending != 0 {
			t.Fatalf("nextID = %d and pending = %d after refused creates, want %d and 0", next, pending, uint32(math.MaxUint32))
		}
		if got, objs := bpfUsage(f); got != 0 || objs != 0 {
			t.Fatalf("bytes = %d, objects = %d after refused creates, want 0 and 0", got, objs)
		}
	})
}

// TestBPFObjectByteLimitArrays verifies that four arrays of 64 MiB fill the 256 MiB
// limit. The fifth array gives ENOMEM. Closing every descriptor leaves no bytes.
func TestBPFObjectByteLimitArrays(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	var fds []int32
	for range 4 {
		fds = append(fds, bpfMustInstall(t, w, bpfMapCreator(bpfBigArraySpec())))
	}
	if got, _ := bpfUsage(f); got != 256*bpfTestMiB {
		t.Fatalf("bytes after four arrays = %d, want %d", got, 256*bpfTestMiB)
	}
	_, err := bpfInstall(w, bpfMapCreator(bpfBigArraySpec()))
	bpfWantErr(t, "fifth array of 64 MiB", err, linuxerr.ENOMEM)
	if got, objs := bpfUsage(f); got != 256*bpfTestMiB || objs != 4 {
		t.Fatalf("after the refused array: bytes = %d, objects = %d, want %d and 4", got, objs, 256*bpfTestMiB)
	}

	for _, fd := range fds {
		bpfClose(t, w, fd)
	}
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after closing every descriptor: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectByteLimitHash verifies that the inserts of hash maps share the table
// limit. The first map fills its own limit. An insert into a second map then gives
// ENOMEM, because the table limit is reached. Closing the first map frees its bytes
// for the second. Closing every descriptor leaves no bytes.
func TestBPFObjectByteLimitHash(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	var arrays []int32
	for range 3 {
		arrays = append(arrays, bpfMustInstall(t, w, bpfMapCreator(bpfBigArraySpec())))
	}
	hashSpec := bpfmap.Spec{Type: bpfmap.TypeHash, KeySize: 4, ValueSize: 65536, MaxEntries: 2000}
	fdA := bpfMustInstall(t, w, bpfMapCreator(hashSpec))
	mapA := bpfMapOf(t, w, fdA)

	// The first insert shows the bytes of one entry. Then 1020 more inserts fill the
	// 64 MiB limit of one map.
	value := make([]byte, 65536)
	bpfWantErr(t, "first insert", mapA.Update(bpfLeKey(0), value, bpfmap.UpdateAny), nil)
	perEntry := mapA.Bytes()
	const entriesA = 1021
	for i := 1; i < entriesA; i++ {
		bpfWantErr(t, "insert into the first map", mapA.Update(bpfLeKey(uint32(i)), value, bpfmap.UpdateAny), nil)
	}
	wantUsed := 3*64*bpfTestMiB + entriesA*perEntry
	if got, _ := bpfUsage(f); got != wantUsed {
		t.Fatalf("bytes after the inserts = %d, want %d", got, wantUsed)
	}

	fdB := bpfMustInstall(t, w, bpfMapCreator(hashSpec))
	mapB := bpfMapOf(t, w, fdB)
	bpfWantErr(t, "insert that passes 256 MiB in total", mapB.Update(bpfLeKey(0), value, bpfmap.UpdateAny), linuxerr.ENOMEM)
	if got := mapB.Bytes(); got != 0 {
		t.Fatalf("Bytes() of the refused map = %d, want 0", got)
	}
	if got, _ := bpfUsage(f); got != wantUsed {
		t.Fatalf("bytes after the refused insert = %d, want %d", got, wantUsed)
	}

	bpfClose(t, w, fdA)
	bpfWantErr(t, "insert after the first map is closed", mapB.Update(bpfLeKey(0), value, bpfmap.UpdateAny), nil)
	bpfClose(t, w, fdB)
	for _, fd := range arrays {
		bpfClose(t, w, fd)
	}
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after closing every descriptor: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectObjectLimit verifies that 4096 objects fit, that the next create gives
// ENOMEM, and that closing one object makes room for one more.
func TestBPFObjectObjectLimit(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	bpfRaiseFileLimit(w)
	fds := make([]int32, 0, 4096)
	for i := range 4096 {
		fd, err := bpfInstall(w, bpfMapCreator(bpfSmallHashSpec()))
		if err != nil {
			t.Fatalf("create %d: err = %v, want nil", i, err)
		}
		fds = append(fds, fd)
	}
	_, err := bpfInstall(w, bpfMapCreator(bpfSmallHashSpec()))
	bpfWantErr(t, "create of object 4097", err, linuxerr.ENOMEM)

	bpfClose(t, w, fds[0])
	fd, err := bpfInstall(w, bpfMapCreator(bpfSmallHashSpec()))
	bpfWantErr(t, "create after one close", err, nil)
	fds = append(fds[1:], fd)
	for _, fd := range fds {
		bpfClose(t, w, fd)
	}
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after closing every descriptor: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectArrayRefusedAtObjectLimit verifies that an array refused by the object
// limit charges no bytes. The limit refuses the array before the table charges its size.
func TestBPFObjectArrayRefusedAtObjectLimit(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	bpfRaiseFileLimit(w)
	bpfMustInstall(t, w, bpfMapCreator(bpfBigArraySpec()))
	for range 4095 {
		bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec()))
	}
	before, objs := bpfUsage(f)
	if before != 64*bpfTestMiB || objs != 4096 {
		t.Fatalf("before the refused array: bytes = %d, objects = %d, want %d and 4096", before, objs, 64*bpfTestMiB)
	}
	_, err := bpfInstall(w, bpfMapCreator(bpfBigArraySpec()))
	bpfWantErr(t, "array at the object limit", err, linuxerr.ENOMEM)
	if got, n := bpfUsage(f); got != before || n != objs {
		t.Fatalf("after the refused array: bytes = %d, objects = %d, want %d and %d", got, n, before, objs)
	}
}

// TestBPFObjectLastDescriptorFreesBytes verifies that a dup and a fork keep the
// object. The object leaves the table, and its bytes return, only when the last
// descriptor closes.
func TestBPFObjectLastDescriptorFreesBytes(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	fd1 := bpfMustInstall(t, w, bpfMapCreator(bpfBigArraySpec()))
	fd2 := bpfDup(t, w, fd1)

	var forked *kernel.FDTable
	w.run(func(task *kernel.Task) {
		forked = task.FDTable().Fork(task, kernel.MaxFdLimit)
	})

	bpfClose(t, w, fd1)
	if got, objs := bpfUsage(f); got != 64*bpfTestMiB || objs != 1 {
		t.Fatalf("after closing the original: bytes = %d, objects = %d, want %d and 1", got, objs, 64*bpfTestMiB)
	}
	bpfClose(t, w, fd2)
	if got, objs := bpfUsage(f); got != 64*bpfTestMiB || objs != 1 {
		t.Fatalf("after closing the dup: bytes = %d, objects = %d, want %d and 1, the fork holds it", got, objs, 64*bpfTestMiB)
	}
	w.run(func(task *kernel.Task) {
		forked.DecRef(task)
	})
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after the last descriptor: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectProgramBytes verifies the bytes of a program. The program accounts for
// its instructions, at eight bytes each, and for its name and the zero byte that ends
// the name.
func TestBPFObjectProgramBytes(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	fd := bpfMustInstall(t, w, bpfProgCreator(1000, "prog"))
	file := bpfFile(w, fd)
	obj := file.Impl().(*bpfFD).obj
	file.DecRef(f.sctx)

	const want = int64(1000*8 + len("prog") + 1)
	if got := obj.bytes(); got != want {
		t.Fatalf("bytes() = %d, want %d", got, want)
	}
	if got, objs := bpfUsage(f); got != want || objs != 1 {
		t.Fatalf("after the create: bytes = %d, objects = %d, want %d and 1", got, objs, want)
	}
	bpfClose(t, w, fd)
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after the close: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectProgramTooLarge verifies the byte limit for programs. A program of
// maxInsns instructions named "big" uses the whole limit. A program with one more
// instruction gives ENOMEM, and so does any other program that does not fit.
func TestBPFObjectProgramTooLarge(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	// The name "big" takes four bytes, with its zero byte, and each instruction takes
	// eight bytes. So maxInsns is the largest count that fits 256 MiB.
	const maxInsns = (256*bpfTestMiB - 4) / 8
	_, err := bpfInstall(w, bpfProgCreator(maxInsns+1, "big"))
	bpfWantErr(t, "program over the byte limit", err, linuxerr.ENOMEM)
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after the refused program: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}

	fd := bpfMustInstall(t, w, bpfProgCreator(maxInsns, "big"))
	const wantUsed = 8*maxInsns + 4
	if got, objs := bpfUsage(f); got != wantUsed || objs != 1 {
		t.Fatalf("after the largest program: bytes = %d, objects = %d, want %d and 1", got, objs, wantUsed)
	}
	_, err = bpfInstall(w, bpfProgCreator(1, "big"))
	bpfWantErr(t, "program after the limit is reached", err, linuxerr.ENOMEM)
	bpfClose(t, w, fd)
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after closing the largest program: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectProgramName verifies the name of a program. A name holds at most 15
// bytes. A zero byte must end it within the 16-byte field, and only zero bytes may
// follow that zero byte.
func TestBPFObjectProgramName(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	// A name of 16 bytes has no zero byte in its field, and a byte after a zero byte
	// breaks the rule. Both give EINVAL.
	for _, name := range []string{"abcdefghijklmnop", "ab\x00cd"} {
		var err error
		w.run(func(task *kernel.Task) {
			_, err = bpfCreateProg(task, 1, 1, name, linux.O_RDWR)
		})
		bpfWantErr(t, "name "+name, err, linuxerr.EINVAL)
	}
	for _, c := range []struct {
		name string
		want string
	}{
		{"abcdefghijklmno", "abcdefghijklmno"},
		{"ab\x00\x00", "ab"},
		{"short", "short"},
	} {
		fd := bpfMustInstall(t, w, bpfProgCreator(1, c.name))
		file := bpfFile(w, fd)
		obj := file.Impl().(*bpfFD).obj
		file.DecRef(f.sctx)
		if obj.name != c.want {
			t.Fatalf("name %q is kept as %q, want %q", c.name, obj.name, c.want)
		}
		if got, want := obj.bytes(), int64(8+len(c.want)+1); got != want {
			t.Fatalf("bytes() of %q = %d, want %d", c.name, got, want)
		}
		bpfClose(t, w, fd)
	}
}

// TestBPFObjectRecordLocks verifies that the descriptors of one sandbox share record
// locks. A write lock at offset 5 through map A conflicts with a write lock at offset 5
// through map B. A lock at offset 6 does not conflict.
func TestBPFObjectRecordLocks(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	fileA := f.track(bpfFile(w, bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec()))))
	fileB := f.track(bpfFile(w, bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec()))))
	lockAt := func(file *vfs.FileDescription, owner string, pid int32, offset uint64) error {
		r := lock.LockRange{Start: offset, End: offset + 1}
		return file.LockPOSIX(f.sctx, owner, pid, lock.WriteLock, r, false)
	}
	if err := lockAt(fileA, "owner A", 1, 5); err != nil {
		t.Fatalf("lock of map A at offset 5: err = %v, want nil", err)
	}
	bpfWantErr(t, "lock of map B at offset 5", lockAt(fileB, "owner B", 2, 5), linuxerr.ErrWouldBlock)
	if err := lockAt(fileB, "owner B", 2, 6); err != nil {
		t.Fatalf("lock of map B at offset 6: err = %v, want nil", err)
	}
}

// TestBPFObjectConcurrentSandbox verifies that eight processes of one sandbox can
// create, fill, empty, and close maps at the same time. The byte counter and the
// object count return to zero.
func TestBPFObjectConcurrentSandbox(t *testing.T) {
	f := newSxFixture(t, true)
	const procs = 8
	const rounds = 40
	workers := make([]*sxWorker, procs)
	for i := range workers {
		workers[i] = f.newWorker(t)
	}
	errs := make([]error, procs)
	var wg sync.WaitGroup
	for i := range procs {
		wg.Go(func() {
			errs[i] = bpfCycle(workers[i], rounds)
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("process %d: err = %v, want nil", i, err)
		}
	}
	if got, objs := bpfUsage(f); got != 0 || objs != 0 {
		t.Fatalf("after every process closed its maps: bytes = %d, objects = %d, want 0 and 0", got, objs)
	}
}

// TestBPFObjectTwoKernels verifies that two kernels have their own limits. The first
// kernel fills its byte limit. The second kernel still takes an array.
func TestBPFObjectTwoKernels(t *testing.T) {
	f := newSxFixture(t, true)
	g := newSxFixture(t, true)
	for range 4 {
		bpfMustInstall(t, f.a, bpfMapCreator(bpfBigArraySpec()))
	}
	_, err := bpfInstall(f.a, bpfMapCreator(bpfBigArraySpec()))
	bpfWantErr(t, "fifth array of the first kernel", err, linuxerr.ENOMEM)

	fd := bpfMustInstall(t, g.a, bpfMapCreator(bpfBigArraySpec()))
	if got, _ := bpfUsage(g); got != 64*bpfTestMiB {
		t.Fatalf("bytes of the second kernel = %d, want %d", got, 64*bpfTestMiB)
	}
	if got, _ := bpfUsage(f); got != 256*bpfTestMiB {
		t.Fatalf("bytes of the first kernel = %d, want %d", got, 256*bpfTestMiB)
	}
	file := bpfFile(g.a, fd)
	if got := bpfObjectID(t, file); got != 1 {
		t.Fatalf("first object of the second kernel has identifier %d, want 1", got)
	}
	file.DecRef(g.sctx)
}

// TestBPFObjectGetBPFObject verifies the kind and the descriptor rules of
// getBPFObject. A map asked as a program gives EINVAL, a regular file gives EINVAL,
// and a bad descriptor gives EBADF. A matching kind takes a reference.
func TestBPFObjectGetBPFObject(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	mapFD := bpfMustInstall(t, w, bpfMapCreator(bpfSmallHashSpec()))
	progFD := bpfMustInstall(t, w, bpfProgCreator(2, "prog"))
	fileFD := bpfMustInstall(t, w, func(*kernel.Task) (*vfs.FileDescription, error) {
		pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/init")}
		return f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	})

	var obj *bpfObject
	var err error
	w.run(func(task *kernel.Task) {
		obj, err = getBPFObject(task, mapFD, bpfKindMap)
	})
	bpfWantErr(t, "map descriptor as a map", err, nil)
	if got := obj.refs.Load(); got != 2 {
		t.Fatalf("references after getBPFObject = %d, want 2", got)
	}
	obj.put()
	if got := obj.refs.Load(); got != 1 {
		t.Fatalf("references after put = %d, want 1", got)
	}

	cases := []struct {
		name string
		fd   int32
		kind bpfObjectKind
		want error
	}{
		{"map descriptor as a program", mapFD, bpfKindProg, linuxerr.EINVAL},
		{"program descriptor as a map", progFD, bpfKindMap, linuxerr.EINVAL},
		{"regular file", fileFD, bpfKindMap, linuxerr.EINVAL},
		{"bad descriptor", 1 << 20, bpfKindMap, linuxerr.EBADF},
	}
	for _, c := range cases {
		var got *bpfObject
		var gotErr error
		w.run(func(task *kernel.Task) {
			got, gotErr = getBPFObject(task, c.fd, c.kind)
		})
		bpfWantErr(t, c.name, gotErr, c.want)
		if got != nil {
			t.Fatalf("%s: got an object, want nil", c.name)
		}
	}
}

// TestBPFObjectReadWriteMmap verifies that a map and a program refuse read, write,
// and mmap with EINVAL, EINVAL, and ENODEV.
func TestBPFObjectReadWriteMmap(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	for _, c := range []struct {
		name   string
		create func(*kernel.Task) (*vfs.FileDescription, error)
	}{
		{"map", bpfMapCreator(bpfSmallHashSpec())},
		{"program", bpfProgCreator(2, "prog")},
	} {
		t.Run(c.name, func(t *testing.T) {
			fd := bpfMustInstall(t, w, c.create)
			file := f.track(bpfFile(w, fd))

			var rerr, werr error
			w.run(func(task *kernel.Task) {
				_, rerr = file.Read(task, usermem.BytesIOSequence(make([]byte, 8)), vfs.ReadOptions{})
				_, werr = file.Write(task, usermem.BytesIOSequence(make([]byte, 8)), vfs.WriteOptions{})
			})
			bpfWantErr(t, "read", rerr, linuxerr.EINVAL)
			bpfWantErr(t, "write", werr, linuxerr.EINVAL)
			_, merr := w.mmap(file, uint64(hostarch.PageSize), hostarch.Read, true)
			bpfWantErr(t, "mmap", merr, linuxerr.ENODEV)
		})
	}
}

// TestBPFObjectAccessMode verifies that the open flags set the access mode of a
// descriptor, and that a descriptor supports record locks.
func TestBPFObjectAccessMode(t *testing.T) {
	f := newSxFixture(t, true)
	w := f.a
	for _, c := range []struct {
		name          string
		flags         uint32
		readable, wrt bool
	}{
		{"read only", linux.O_RDONLY, true, false},
		{"write only", linux.O_WRONLY, false, true},
		{"read and write", linux.O_RDWR, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var fd int32
			var err error
			w.run(func(task *kernel.Task) {
				var file *vfs.FileDescription
				file, err = bpfCreateMap(task, bpfSmallHashSpec(), c.flags)
				if err != nil {
					return
				}
				fd, err = task.NewFDFrom(0, file, kernel.FDFlags{})
				file.DecRef(task)
			})
			bpfWantErr(t, "create", err, nil)
			file := f.track(bpfFile(w, fd))
			if file.IsReadable() != c.readable || file.IsWritable() != c.wrt {
				t.Fatalf("readable = %t, writable = %t, want %t and %t", file.IsReadable(), file.IsWritable(), c.readable, c.wrt)
			}
			if !file.SupportsLocks() {
				t.Fatalf("SupportsLocks() = false, want true")
			}
		})
	}
}
