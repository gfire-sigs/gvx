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
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func getUserStatx(task *kernel.Task, addr hostarch.Addr) (linux.Statx, error) {
	var st linux.Statx
	if _, err := st.CopyIn(task, addr); err != nil {
		return linux.Statx{}, err
	}
	return st, nil
}

func submitBatchAndWait(r *taskRingHelper, sqes []rawIOUringSQE, wantCQEs int) ([]linux.IOUringCqe, error) {
	for _, sqe := range sqes {
		slot := r.sqTail & (r.params.SqEntries - 1)
		raw := sqe.marshal()
		if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return nil, err
		}
		r.sqTail++
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return nil, err
	}
	n, err := ioUringEnterBounded(r.task, r.ringFD, uint32(len(sqes)), uint32(wantCQEs), 0)
	if err != nil {
		return nil, fmt.Errorf("io_uring_enter(%d,%d): %w", len(sqes), wantCQEs, err)
	}
	if int(n) != len(sqes) {
		return nil, fmt.Errorf("submitted = %d, want %d", n, len(sqes))
	}
	cqes := make([]linux.IOUringCqe, wantCQEs)
	for i := range wantCQEs {
		cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
		if err != nil {
			return nil, err
		}
		r.cqHead++
		cqes[i] = cqe
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead); err != nil {
		return nil, err
	}
	return cqes, nil
}

func registerSparseFiles(task *kernel.Task, ringFD int32, scratch hostarch.Addr, nr uint32) error {
	reg := linux.IOUringRsrcRegister{
		Nr:    nr,
		Flags: linux.IORING_RSRC_REGISTER_SPARSE,
	}
	var buf [32]byte
	reg.MarshalBytes(buf[:])
	if _, err := task.CopyOutBytes(scratch, buf[:]); err != nil {
		return err
	}
	err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, scratch, uint32(len(buf)))
	return err
}

func makeTmpfsFIFO(task *kernel.Task, path string) error {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	return task.Kernel().VFS().MknodAt(task, task.Credentials(), pop, &vfs.MknodOptions{
		Mode: linux.ModeNamedPipe | 0o666,
	})
}

func openatSQE(path uint64, flags uint32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_OPENAT, fd: linux.AT_FDCWD, addr: path, opFlags: flags}
}

// directOpenatSQE returns a read-only OPENAT into the fixed slot that fileIndex
// selects, or into a free slot if fileIndex is -1 (IORING_FILE_INDEX_ALLOC).
func directOpenatSQE(path uint64, fileIndex int32) rawIOUringSQE {
	sqe := openatSQE(path, linux.O_RDONLY)
	sqe.spliceFD = fileIndex
	return sqe
}

func openat2SQE(dirFD int32, path, how uint64) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_OPENAT2, fd: dirFD, addr: path, off: how, length: linux.OPEN_HOW_SIZE_LATEST}
}

func statxSQE(dirFD int32, path, buf uint64, flags uint32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_STATX, fd: dirFD, addr: path, off: buf, length: linux.STATX_BASIC_STATS, opFlags: flags}
}

func mkdiratSQE(path uint64) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_MKDIRAT, fd: linux.AT_FDCWD, addr: path, length: 0o755}
}

func TestIOUringPathOpUnusedFieldAndFlagValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-val")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 64, linux.IORING_SETUP_SUBMIT_ALL)
		if err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		steps := pathValidationSteps(arena)
		if arena.err != nil {
			return arena.err
		}
		if err := ring.expectSteps(steps); err != nil {
			return err
		}
		return openHowValidation(ring, arena)
	})
}

// pathValidationSteps returns requests with one invalid field each.
func pathValidationSteps(arena *userArena) []ringStep {
	const cwd = linux.AT_FDCWD
	var (
		path    = arena.str("/val-a")
		path2   = arena.str("/val-b")
		empty   = arena.str("")
		how     = arena.openHow(linux.OpenHow{Flags: linux.O_RDONLY})
		st      = arena.reserve(linux.SizeOfStatx)
		cwdArg  = int32(cwd)
		newDir  = uint32(cwdArg)
		einval  = errRes(linuxerr.EINVAL)
		ebadf   = errRes(linuxerr.EBADF)
		efault  = errRes(linuxerr.EFAULT)
		pageLen = uint32(hostarch.PageSize)
	)
	const (
		openat    = linux.IORING_OP_OPENAT
		openat2   = linux.IORING_OP_OPENAT2
		statx     = linux.IORING_OP_STATX
		renameat  = linux.IORING_OP_RENAMEAT
		unlinkat  = linux.IORING_OP_UNLINKAT
		mkdirat   = linux.IORING_OP_MKDIRAT
		symlinkat = linux.IORING_OP_SYMLINKAT
		linkat    = linux.IORING_OP_LINKAT
		fixed     = linux.IOSQE_FIXED_FILE
	)
	return []ringStep{
		{"openat fixed flag", rawIOUringSQE{opcode: openat, flags: fixed, fd: cwd, addr: path}, ebadf},
		{"openat direct with O_CLOEXEC", rawIOUringSQE{opcode: openat, fd: cwd, addr: path, opFlags: linux.O_CLOEXEC, spliceFD: 1}, einval},
		{"openat null path", rawIOUringSQE{opcode: openat, fd: cwd}, efault},

		{"openat2 fixed flag", rawIOUringSQE{opcode: openat2, flags: fixed, fd: cwd, addr: path, off: how, length: 24}, ebadf},
		{"openat2 short how size", rawIOUringSQE{opcode: openat2, fd: cwd, addr: path, off: how, length: 16}, einval},
		{"openat2 huge how size", rawIOUringSQE{opcode: openat2, fd: cwd, addr: path, off: how, length: pageLen + 8}, errRes(linuxerr.E2BIG)},
		{"openat2 null how", rawIOUringSQE{opcode: openat2, fd: cwd, addr: path, length: 24}, efault},

		{"statx fixed flag", rawIOUringSQE{opcode: statx, flags: fixed, fd: cwd, addr: path, off: st}, ebadf},
		{"statx nonzero buf_index", rawIOUringSQE{opcode: statx, fd: cwd, addr: path, off: st, bufIndex: 1}, einval},
		{"statx reserved mask", rawIOUringSQE{opcode: statx, fd: cwd, addr: path, off: st, length: linux.STATX__RESERVED}, einval},
		{"statx bad flags", rawIOUringSQE{opcode: statx, fd: cwd, addr: path, off: st, opFlags: 0x80000}, einval},
		{"statx conflicting sync flags", rawIOUringSQE{opcode: statx, fd: cwd, addr: path, off: st, opFlags: linux.AT_STATX_FORCE_SYNC | linux.AT_STATX_DONT_SYNC}, einval},

		{"renameat fixed flag", rawIOUringSQE{opcode: renameat, flags: fixed, fd: cwd, addr: path, off: path2, length: newDir}, ebadf},

		{"unlinkat fixed flag", rawIOUringSQE{opcode: unlinkat, flags: fixed, fd: cwd, addr: path}, ebadf},
		{"unlinkat bad flags", rawIOUringSQE{opcode: unlinkat, fd: cwd, addr: path, opFlags: 1}, einval},
		{"unlinkat nonzero len", rawIOUringSQE{opcode: unlinkat, fd: cwd, addr: path, length: 1}, einval},

		{"mkdirat fixed flag", rawIOUringSQE{opcode: mkdirat, flags: fixed, fd: cwd, addr: path, length: 0o755}, ebadf},
		{"mkdirat nonzero opFlags", rawIOUringSQE{opcode: mkdirat, fd: cwd, addr: path, length: 0o755, opFlags: 1}, einval},

		{"symlinkat fixed flag", rawIOUringSQE{opcode: symlinkat, flags: fixed, fd: cwd, addr: path, off: path2}, ebadf},
		{"symlinkat empty target", rawIOUringSQE{opcode: symlinkat, fd: cwd, addr: empty, off: path2}, errRes(linuxerr.ENOENT)},
		{"symlinkat nonzero len", rawIOUringSQE{opcode: symlinkat, fd: cwd, addr: path, off: path2, length: 1}, einval},

		{"linkat fixed flag", rawIOUringSQE{opcode: linkat, flags: fixed, fd: cwd, addr: path, off: path2, length: newDir}, ebadf},
		{"linkat bad flags", rawIOUringSQE{opcode: linkat, fd: cwd, addr: path, off: path2, length: newDir, opFlags: 1}, einval},
	}
}

// openHowValidation submits OPENAT2 with invalid open_how values.
func openHowValidation(ring *taskRingHelper, arena *userArena) error {
	einval, eagain := errRes(linuxerr.EINVAL), errRes(linuxerr.EAGAIN)
	path := arena.str("/val-a")
	howAddr := arena.reserve(32)
	for i, tc := range []struct {
		name string
		how  linux.OpenHow
		slot int32
		want int32
	}{
		{"unknown resolve flag", linux.OpenHow{Flags: linux.O_RDONLY, Resolve: 1 << 20}, 0, einval},
		{"beneath and in_root", linux.OpenHow{Flags: linux.O_RDONLY, Resolve: linux.RESOLVE_BENEATH | linux.RESOLVE_IN_ROOT}, 0, einval},
		{"unknown open flag", linux.OpenHow{Flags: 1 << 40}, 0, einval},
		{"directory and creat", linux.OpenHow{Flags: linux.O_DIRECTORY | linux.O_CREAT, Mode: 0o600}, 0, einval},
		{"opath with O_RDWR", linux.OpenHow{Flags: linux.O_PATH | linux.O_RDWR}, 0, einval},
		{"nonzero mode without creat", linux.OpenHow{Flags: linux.O_RDONLY, Mode: 0o644}, 0, einval},
		{"invalid mode bits", linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o100644}, 0, einval},
		{"direct with O_CLOEXEC", linux.OpenHow{Flags: linux.O_RDONLY | linux.O_CLOEXEC}, 1, einval},
		{"resolve_cached with O_CREAT", linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644, Resolve: linux.RESOLVE_CACHED}, 0, eagain},
		{"resolve_cached with O_TRUNC", linux.OpenHow{Flags: linux.O_WRONLY | linux.O_TRUNC, Resolve: linux.RESOLVE_CACHED}, 0, eagain},
	} {
		arena.overwrite(howAddr, marshalOpenHow(tc.how))
		if arena.err != nil {
			return arena.err
		}
		sqe := openat2SQE(linux.AT_FDCWD, path, howAddr)
		sqe.spliceFD = tc.slot
		sqe.userData = uint64(300 + i)
		if err := ring.expect("openat2 "+tc.name, sqe, tc.want); err != nil {
			return err
		}
	}

	// A nonzero byte after the known fields returns E2BIG.
	ext := append(marshalOpenHow(linux.OpenHow{Flags: linux.O_RDONLY}), 0, 0, 0, 0, 1, 0, 0, 0)
	arena.overwrite(howAddr, ext)
	if arena.err != nil {
		return arena.err
	}
	sqe := openat2SQE(linux.AT_FDCWD, path, howAddr)
	sqe.length = uint32(len(ext))
	return ring.expect("openat2 nonzero trailing bytes", sqe, errRes(linuxerr.E2BIG))
}

func TestIOUringPathOpenatOpenat2AndDirectDescriptors(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-open")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		// Umask 0o027 makes O_CREAT with 0o666 create 0o640.
		oldMask := task.FSContext().SwapUmask(0o027)
		defer task.FSContext().SwapUmask(oldMask)

		arena := newUserArena(task, h.scratch)
		created := arena.str("/created.txt")
		for _, phase := range []func() error{
			func() error { return openatCreate(ring, arena, created) },
			func() error { return openatDirect(ring, arena, created) },
			func() error { return openat2Resolve(ring, arena) },
			func() error { return openatFIFONonblock(ring, arena) },
		} {
			if err := phase(); err != nil {
				return err
			}
		}
		return nil
	})
}

// openatCreate verifies O_CREAT, O_EXCL, O_CLOEXEC, and the captured umask.
func openatCreate(ring *taskRingHelper, arena *userArena, path uint64) error {
	if arena.err != nil {
		return arena.err
	}
	create := openatSQE(path, linux.O_CREAT|linux.O_RDWR|linux.O_EXCL|linux.O_CLOEXEC)
	create.length = 0o666
	fd, err := ring.expectFD("OPENAT create", create)
	if err != nil {
		return err
	}
	if err := expectCloseOnExec(ring.task, fd, true); err != nil {
		return err
	}
	if err := expectFileMode(ring.task, fd, 0o640); err != nil {
		return err
	}
	if err := writeTaskFile(ring.task, fd, []byte("hello-openat")); err != nil {
		return err
	}
	return ring.expect("OPENAT O_EXCL on an existing file", create, errRes(linuxerr.EEXIST))
}

// openatDirect verifies the slot that a direct OPENAT selects.
func openatDirect(ring *taskRingHelper, arena *userArena, path uint64) error {
	reg := arena.reserve(32)
	rng := make([]byte, 16)
	(&linux.IOUringFileIndexRange{Off: 1, Len: 2}).MarshalBytes(rng)
	rngAddr := arena.put(rng)
	if arena.err != nil {
		return arena.err
	}
	if err := ring.expect("OPENAT direct without a table", directOpenatSQE(path, 1), errRes(linuxerr.ENXIO)); err != nil {
		return err
	}
	if err := registerSparseFiles(ring.task, ring.ringFD, hostarch.Addr(reg), 4); err != nil {
		return fmt.Errorf("registerSparseFiles: %w", err)
	}
	if err := registerIOUringOp(ring.task, ring.ringFD, linux.IORING_REGISTER_FILE_ALLOC_RANGE, hostarch.Addr(rngAddr), 0); err != nil {
		return fmt.Errorf("REGISTER_FILE_ALLOC_RANGE: %w", err)
	}
	return ring.expectSteps([]ringStep{
		{"OPENAT direct alloc 1", directOpenatSQE(path, -1), 1},
		{"OPENAT direct alloc 2", directOpenatSQE(path, -1), 2},
		{"OPENAT direct alloc in a full range", directOpenatSQE(path, -1), errRes(linuxerr.ENFILE)},
		{"OPENAT direct slot 0", directOpenatSQE(path, 1), 0},
		{"OPENAT direct slot out of range", directOpenatSQE(path, 10), errRes(linuxerr.EINVAL)},
	})
}

// openat2Resolve verifies the RESOLVE flags of OPENAT2, and that the request
// uses the path and the open_how as they were at submission.
func openat2Resolve(ring *taskRingHelper, arena *userArena) error {
	var (
		dir     = arena.str("/sub")
		path    = arena.str("inner.txt")
		create  = arena.openHow(linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644, Resolve: linux.RESOLVE_BENEATH})
		escape  = arena.str("../created.txt")
		beneath = arena.openHow(linux.OpenHow{Flags: linux.O_RDONLY, Resolve: linux.RESOLVE_BENEATH})
		rooted  = arena.str("/inner.txt")
		inRoot  = arena.openHow(linux.OpenHow{Flags: linux.O_RDONLY, Resolve: linux.RESOLVE_IN_ROOT | linux.RESOLVE_CACHED})
	)
	if arena.err != nil {
		return arena.err
	}
	if err := ring.expect("MKDIRAT /sub", mkdiratSQE(dir), 0); err != nil {
		return err
	}
	subFD, err := ring.expectFD("OPENAT /sub", openatSQE(dir, linux.O_RDONLY|linux.O_DIRECTORY))
	if err != nil {
		return err
	}

	if err := ring.submitOnly(openat2SQE(subFD, path, create)); err != nil {
		return err
	}
	arena.overwrite(path, append([]byte("/clobbered/invalid"), 0))
	arena.overwrite(create, marshalOpenHow(linux.OpenHow{Flags: 1 << 40}))
	if arena.err != nil {
		return arena.err
	}
	cqe, err := ring.waitOne()
	if err != nil {
		return err
	}
	if cqe.Res < 0 {
		return fmt.Errorf("OPENAT2 RESOLVE_BENEATH with clobbered arguments: CQE = %+v, want a descriptor", cqe)
	}

	direct := openat2SQE(subFD, rooted, inRoot)
	direct.spliceFD = 4 // Slot 3.
	return ring.expectSteps([]ringStep{
		{"OPENAT2 RESOLVE_BENEATH escape", openat2SQE(subFD, escape, beneath), errRes(linuxerr.EXDEV)},
		{"OPENAT2 RESOLVE_IN_ROOT|RESOLVE_CACHED direct", direct, 0},
	})
}

// openatFIFONonblock opens a FIFO that has no peer with O_NONBLOCK.
func openatFIFONonblock(ring *taskRingHelper, arena *userArena) error {
	path := arena.str("/test.fifo")
	if arena.err != nil {
		return arena.err
	}
	if err := makeTmpfsFIFO(ring.task, "/test.fifo"); err != nil {
		return err
	}
	if err := ring.expect("FIFO O_WRONLY|O_NONBLOCK", openatSQE(path, linux.O_WRONLY|linux.O_NONBLOCK), errRes(linuxerr.ENXIO)); err != nil {
		return err
	}
	_, err := ring.expectFD("FIFO O_RDONLY|O_NONBLOCK", openatSQE(path, linux.O_RDONLY|linux.O_NONBLOCK))
	return err
}

// pathFSTest holds the ring and the directories of the namespace tests.
type pathFSTest struct {
	ring  *taskRingHelper
	arena *userArena
	// d1 and d2 are descriptors of /d1 and /d2.
	d1, d2 int32
	// orig is the inode of /d1/orig.txt.
	orig uint64
}

func TestIOUringPathStatxRenameUnlinkMkdirSymlinkLink(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-fs")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		fs := &pathFSTest{ring: ring, arena: newUserArena(task, h.scratch)}
		for _, phase := range []func() error{fs.mkdir, fs.statx, fs.symlinkAndLink, fs.renameAndUnlink} {
			if err := phase(); err != nil {
				return err
			}
		}
		return nil
	})
}

func (f *pathFSTest) mkdir() error {
	d1, d2 := f.arena.str("/d1"), f.arena.str("/d2")
	if f.arena.err != nil {
		return f.arena.err
	}
	if err := f.ring.expectSteps([]ringStep{
		{"MKDIRAT /d1", mkdiratSQE(d1), 0},
		{"MKDIRAT /d2", mkdiratSQE(d2), 0},
		{"duplicate MKDIRAT", mkdiratSQE(d1), errRes(linuxerr.EEXIST)},
	}); err != nil {
		return err
	}
	var err error
	if f.d1, err = openTmpfsFileFD(f.ring.task, "/d1", linux.O_RDONLY|linux.O_DIRECTORY); err != nil {
		return err
	}
	f.d2, err = openTmpfsFileFD(f.ring.task, "/d2", linux.O_RDONLY|linux.O_DIRECTORY)
	return err
}

func (f *pathFSTest) statx() error {
	const content = "payload-12345"
	fd, err := createTaskRegularFD(f.ring.task, "/d1/orig.txt", []byte(content))
	if err != nil {
		return err
	}
	name, empty, buf := f.arena.str("orig.txt"), f.arena.str(""), f.arena.reserve(linux.SizeOfStatx)
	if f.arena.err != nil {
		return f.arena.err
	}
	st, err := f.ring.expectStatx("STATX orig.txt", statxSQE(f.d1, name, buf, 0))
	if err != nil {
		return err
	}
	if st.Size != uint64(len(content)) || st.Mode&linux.S_IFMT != linux.S_IFREG {
		return fmt.Errorf("STATX orig.txt: size %d mode %#o, want size %d and S_IFREG", st.Size, st.Mode, len(content))
	}
	f.orig = st.Ino

	st, err = f.ring.expectStatx("STATX AT_EMPTY_PATH", statxSQE(fd, empty, buf, linux.AT_EMPTY_PATH))
	if err != nil {
		return err
	}
	if st.Ino != f.orig || st.Size != uint64(len(content)) {
		return fmt.Errorf("STATX AT_EMPTY_PATH: ino %d size %d, want ino %d size %d", st.Ino, st.Size, f.orig, len(content))
	}
	return f.ring.expectSteps([]ringStep{
		{"STATX empty path without AT_EMPTY_PATH", statxSQE(fd, empty, buf, 0), errRes(linuxerr.ENOENT)},
		{"STATX null buffer", statxSQE(f.d1, name, 0, 0), errRes(linuxerr.EFAULT)},
	})
}

func (f *pathFSTest) symlinkAndLink() error {
	var (
		target = f.arena.str("/d1/orig.txt")
		orig   = f.arena.str("orig.txt")
		sym    = f.arena.str("sym")
		hard   = f.arena.str("hard.txt")
		follow = f.arena.str("hard-follow.txt")
		buf    = f.arena.reserve(linux.SizeOfStatx)
	)
	if f.arena.err != nil {
		return f.arena.err
	}
	if err := f.ring.expectSteps([]ringStep{
		{"SYMLINKAT /d2/sym", rawIOUringSQE{opcode: linux.IORING_OP_SYMLINKAT, fd: f.d2, addr: target, off: sym}, 0},
		{"LINKAT /d2/hard.txt", rawIOUringSQE{opcode: linux.IORING_OP_LINKAT, fd: f.d1, addr: orig, length: uint32(f.d2), off: hard}, 0},
	}); err != nil {
		return err
	}
	st, err := f.ring.expectStatx("STATX symlink AT_SYMLINK_NOFOLLOW", statxSQE(f.d2, sym, buf, linux.AT_SYMLINK_NOFOLLOW))
	if err != nil {
		return err
	}
	if st.Mode&linux.S_IFMT != linux.S_IFLNK {
		return fmt.Errorf("STATX symlink AT_SYMLINK_NOFOLLOW: mode %#o, want S_IFLNK", st.Mode)
	}
	if err := f.expectOrig("STATX hard.txt", hard, buf, 2); err != nil {
		return err
	}

	// AT_SYMLINK_FOLLOW links the target of the symlink rather than the symlink.
	if err := f.ring.expect("LINKAT AT_SYMLINK_FOLLOW", rawIOUringSQE{
		opcode: linux.IORING_OP_LINKAT, fd: f.d2, addr: sym, length: uint32(f.d2), off: follow, opFlags: linux.AT_SYMLINK_FOLLOW,
	}, 0); err != nil {
		return err
	}
	return f.expectOrig("STATX hard-follow.txt", follow, buf, 3)
}

// expectOrig reports a name in /d2 that is not a link to orig.txt.
func (f *pathFSTest) expectOrig(step string, name, buf uint64, nlink uint32) error {
	st, err := f.ring.expectStatx(step, statxSQE(f.d2, name, buf, linux.AT_SYMLINK_NOFOLLOW))
	if err != nil {
		return err
	}
	if st.Ino != f.orig || st.Nlink != nlink {
		return fmt.Errorf("%s: ino %d nlink %d, want ino %d nlink %d", step, st.Ino, st.Nlink, f.orig, nlink)
	}
	return nil
}

func (f *pathFSTest) renameAndUnlink() error {
	var (
		orig  = f.arena.str("orig.txt")
		hard  = f.arena.str("hard.txt")
		moved = f.arena.str("moved.txt")
		d1    = f.arena.str("/d1")
		d2    = f.arena.str("/d2")
	)
	if f.arena.err != nil {
		return f.arena.err
	}
	rename := rawIOUringSQE{opcode: linux.IORING_OP_RENAMEAT, fd: f.d1, addr: orig, length: uint32(f.d2), off: moved}
	noReplace := rename
	noReplace.off = hard
	noReplace.opFlags = linux.RENAME_NOREPLACE
	unlink := func(dirFD int32, path uint64, flags uint32) rawIOUringSQE {
		return rawIOUringSQE{opcode: linux.IORING_OP_UNLINKAT, fd: dirFD, addr: path, opFlags: flags}
	}
	return f.ring.expectSteps([]ringStep{
		{"RENAMEAT RENAME_NOREPLACE onto hard.txt", noReplace, errRes(linuxerr.EEXIST)},
		{"RENAMEAT orig.txt to /d2/moved.txt", rename, 0},
		{"UNLINKAT directory without AT_REMOVEDIR", unlink(linux.AT_FDCWD, d1, 0), errRes(linuxerr.EISDIR)},
		{"UNLINKAT AT_REMOVEDIR /d1", unlink(linux.AT_FDCWD, d1, linux.AT_REMOVEDIR), 0},
		{"UNLINKAT AT_REMOVEDIR non-empty /d2", unlink(linux.AT_FDCWD, d2, linux.AT_REMOVEDIR), errRes(linuxerr.ENOTEMPTY)},
		{"UNLINKAT /d2/moved.txt", unlink(f.d2, moved, 0), 0},
	})
}

// openReadCloseChain links a direct OPENAT of path into slot, a READ of n bytes
// from the slot, and a CLOSE of the slot. Its user data are base+1 to base+3.
func openReadCloseChain(path, buf uint64, n uint32, slot int32, flags uint8, base uint64) []rawIOUringSQE {
	open := directOpenatSQE(path, slot+1)
	open.flags = linux.IOSQE_IO_LINK | flags
	open.userData = base + 1
	return []rawIOUringSQE{
		open,
		{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK | flags, fd: slot, addr: buf, length: n, userData: base + 2},
		{opcode: linux.IORING_OP_CLOSE, spliceFD: slot + 1, userData: base + 3},
	}
}

func TestIOUringPathLinkedDirectOpenReadCloseAndCQESkip(t *testing.T) {
	const payload = "linked-direct-descriptor-data"
	const n = int32(len(payload))
	h := bootIOUringTestTask(t, "iouring-linked-direct")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		if ring.params.Features&linux.IORING_FEAT_LINKED_FILE == 0 {
			return fmt.Errorf("params.Features = %#x, missing IORING_FEAT_LINKED_FILE", ring.params.Features)
		}
		if _, err := createTaskRegularFD(task, "/linked.txt", []byte(payload)); err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		reg, path, missing := arena.reserve(32), arena.str("/linked.txt"), arena.str("/does-not-exist")
		buf, skipBuf := arena.reserve(len(payload)), arena.reserve(len(payload))
		if arena.err != nil {
			return arena.err
		}
		if err := registerSparseFiles(task, ring.ringFD, hostarch.Addr(reg), 4); err != nil {
			return err
		}

		if err := ring.expectBatch("chain", openReadCloseChain(path, buf, uint32(n), 0, 0, 100), map[uint64]int32{101: 0, 102: n, 103: 0}); err != nil {
			return err
		}
		if err := expectUserBytes(task, "chain", buf, payload); err != nil {
			return err
		}
		if err := ring.expect("READ of the closed slot", rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, addr: buf, length: 4}, errRes(linuxerr.EBADF)); err != nil {
			return err
		}

		// With IOSQE_CQE_SKIP_SUCCESS on OPENAT and READ, only CLOSE posts a CQE.
		if err := ring.expectBatch("skip chain", openReadCloseChain(path, skipBuf, uint32(n), 1, linux.IOSQE_CQE_SKIP_SUCCESS, 200), map[uint64]int32{203: 0}); err != nil {
			return err
		}
		if err := expectUserBytes(task, "skip chain", skipBuf, payload); err != nil {
			return err
		}

		// A failed OPENAT breaks the chain and cancels READ and CLOSE.
		ecanceled := errRes(linuxerr.ECANCELED)
		return ring.expectBatch("broken chain", openReadCloseChain(missing, buf, 8, 0, 0, 300), map[uint64]int32{301: errRes(linuxerr.ENOENT), 302: ecanceled, 303: ecanceled})
	})
}
