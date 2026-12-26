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
	"errors"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

// TestIOUringFDLinuxFidelity checks CLOSE, FIXED_FD_INSTALL, and fixed file
// table results against Linux v6.18 io_uring/openclose.c, rsrc.c, and
// filetable.c.
func TestIOUringFDLinuxFidelity(t *testing.T) {
	cases := []struct {
		name string
		run  func(*fdFidelity) error
	}{
		{"close-refusals", (*fdFidelity).closeRefusals},
		{"fixed-fd-install-refusals", (*fdFidelity).installRefusals},
		{"files-update-errors", (*fdFidelity).updateErrors},
		{"files-update-tags", (*fdFidelity).updateTags},
		{"files-update-op-offset", (*fdFidelity).updateOpOffset},
		{"files-update-alloc-hint", (*fdFidelity).allocHint},
		{"alloc-range-without-table", (*fdFidelity).allocRangeWithoutTable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-fd-"+tc.name)
			h.run(t, func(task *kernel.Task) error {
				ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
				if err != nil {
					return err
				}
				fd, err := createTaskRegularFD(task, "/f", []byte("fidelity"))
				if err != nil {
					return err
				}
				return tc.run(&fdFidelity{taskRingHelper: ring, arena: newUserArena(task, h.scratch), fd: fd})
			})
		})
	}
}

// fdFidelity is the state of one TestIOUringFDLinuxFidelity case. fd is a
// regular file.
type fdFidelity struct {
	*taskRingHelper
	arena *userArena
	fd    int32
}

// fds places a descriptor array.
func (f *fdFidelity) fds(vals ...int32) hostarch.Addr {
	addr := hostarch.Addr(f.arena.reserve(4 * len(vals)))
	if f.arena.err == nil {
		f.arena.err = putInt32Slice(f.task, addr, vals)
	}
	return addr
}

// sparse registers a table of nr empty slots.
func (f *fdFidelity) sparse(nr uint32) error {
	reg := f.arena.reserve(32)
	if f.arena.err != nil {
		return f.arena.err
	}
	return registerSparseFiles(f.task, f.ringFD, hostarch.Addr(reg), nr)
}

func (f *fdFidelity) opath() (int32, error) {
	return openTmpfsFileFD(f.task, "/f", linux.O_PATH)
}

// update returns a REGISTER_FILES_UPDATE of nr entries at offset.
func (f *fdFidelity) update(name string, offset uint32, fds hostarch.Addr, nr uint32, want error) registerStep {
	var b [16]byte
	(&linux.IOUringFilesUpdate{Offset: offset, Fds: uint64(fds)}).MarshalBytes(b[:])
	return registerStep{name, linux.IORING_REGISTER_FILES_UPDATE, hostarch.Addr(f.arena.put(b[:])), nr, want}
}

func filesUpdateSQE(offset uint64, fds hostarch.Addr) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FILES_UPDATE, fd: -1, off: offset, addr: uint64(fds), length: 1}
}

// fsyncSlotSQE returns a request that fails with EBADF if slot is empty.
func fsyncSlotSQE(slot int32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FSYNC, flags: linux.IOSQE_FIXED_FILE, fd: slot}
}

func (f *fdFidelity) closeRefusals() error {
	const op = linux.IORING_OP_CLOSE
	einval, ebadf := errRes(linuxerr.EINVAL), errRes(linuxerr.EBADF)
	return f.expectSteps([]ringStep{
		{"CLOSE nonzero off", rawIOUringSQE{opcode: op, fd: f.fd, off: 1}, einval},
		{"CLOSE nonzero addr", rawIOUringSQE{opcode: op, fd: f.fd, addr: 1}, einval},
		{"CLOSE nonzero len", rawIOUringSQE{opcode: op, fd: f.fd, length: 1}, einval},
		{"CLOSE nonzero op flags", rawIOUringSQE{opcode: op, fd: f.fd, opFlags: 1}, einval},
		{"CLOSE nonzero buf_index", rawIOUringSQE{opcode: op, fd: f.fd, bufIndex: 1}, einval},
		{"CLOSE of a descriptor and a slot", rawIOUringSQE{opcode: op, fd: f.fd, spliceFD: 1}, einval},
		{"CLOSE fixed file", rawIOUringSQE{opcode: op, flags: linux.IOSQE_FIXED_FILE, fd: f.fd}, ebadf},
		{"CLOSE of the ring", rawIOUringSQE{opcode: op, fd: f.ringFD}, ebadf},
		{"CLOSE of a bad descriptor", rawIOUringSQE{opcode: op, fd: 9999}, ebadf},
		{"CLOSE", rawIOUringSQE{opcode: op, fd: f.fd}, 0},
		{"CLOSE of a closed descriptor", rawIOUringSQE{opcode: op, fd: f.fd}, ebadf},
	})
}

func (f *fdFidelity) installRefusals() (err error) {
	fds := f.fds(f.fd)
	if f.arena.err != nil {
		return f.arena.err
	}
	if err := registerIOUringOp(f.task, f.ringFD, linux.IORING_REGISTER_FILES, fds, 1); err != nil {
		return err
	}
	old, err := f.task.Limits().Set(limits.NumberOfFiles, limits.Limit{Cur: 2, Max: 1024}, true)
	if err != nil {
		return err
	}
	defer func() {
		_, rerr := f.task.Limits().Set(limits.NumberOfFiles, old, true)
		err = errors.Join(err, rerr)
	}()
	const op = linux.IORING_OP_FIXED_FD_INSTALL
	fixed := rawIOUringSQE{opcode: op, flags: linux.IOSQE_FIXED_FILE}
	badFlags := fixed
	badFlags.opFlags = 2
	return f.expectSteps([]ringStep{
		{"FIXED_FD_INSTALL without IOSQE_FIXED_FILE", rawIOUringSQE{opcode: op, fd: f.fd}, errRes(linuxerr.EBADF)},
		{"FIXED_FD_INSTALL unknown flag", badFlags, errRes(linuxerr.EINVAL)},
		{"FIXED_FD_INSTALL at RLIMIT_NOFILE", fixed, errRes(linuxerr.EMFILE)},
	})
}

// updateErrors verifies the errors of a files update. A descriptor that cannot
// be registered clears its slot (__io_sqe_files_update).
func (f *fdFidelity) updateErrors() error {
	opath, err := f.opath()
	if err != nil {
		return err
	}
	if err := f.sparse(2); err != nil {
		return err
	}
	both, file := f.fds(f.fd, f.fd), f.fds(f.fd)
	badFD, opathFD := f.fds(9999), f.fds(opath)
	fill := f.update("fill both slots", 0, both, 2, nil)
	steps := []registerStep{
		fill,
		f.update("null descriptor array", 0, 0, 1, linuxerr.EFAULT),
		f.update("offset overflow", 0xffffffff, file, 1, linuxerr.EOVERFLOW),
		f.update("range past the table", 1, both, 2, linuxerr.EINVAL),
		f.update("bad descriptor", 0, badFD, 1, linuxerr.EBADF),
	}
	opathStep := f.update("O_PATH descriptor", 1, opathFD, 1, linuxerr.EBADF)
	if f.arena.err != nil {
		return f.arena.err
	}
	ebadf := errRes(linuxerr.EBADF)
	if err := f.expectRegisters(steps); err != nil {
		return err
	}
	if err := f.expectSteps([]ringStep{
		{"FSYNC of the slot that the bad descriptor cleared", fsyncSlotSQE(0), ebadf},
		{"FSYNC of the other slot", fsyncSlotSQE(1), 0},
	}); err != nil {
		return err
	}
	if err := f.expectRegisters([]registerStep{opathStep}); err != nil {
		return err
	}
	return f.expectSteps([]ringStep{
		{"FSYNC of the slot that the O_PATH descriptor cleared", fsyncSlotSQE(1), ebadf},
		{"FILES_UPDATE alloc of an O_PATH descriptor", filesUpdateSQE(linux.IORING_FILE_INDEX_ALLOC, opathFD), ebadf},
		{"FILES_UPDATE alloc of descriptor -1", filesUpdateSQE(linux.IORING_FILE_INDEX_ALLOC, f.fds(-1)), ebadf},
	})
}

// updateTags verifies that a skipped or cleared entry refuses a tag, and that
// REGISTER_FILES refuses an O_PATH descriptor.
func (f *fdFidelity) updateTags() error {
	opath, err := f.opath()
	if err != nil {
		return err
	}
	opathFDs := f.fds(opath)
	if err := f.expectRegisters([]registerStep{
		{"REGISTER_FILES of an O_PATH descriptor", linux.IORING_REGISTER_FILES, opathFDs, 1, linuxerr.EBADF},
	}); err != nil {
		return err
	}
	if err := f.sparse(1); err != nil {
		return err
	}
	tags := f.arena.reserve(8)
	if err := putUint64Slice(f.task, hostarch.Addr(tags), []uint64{7}); err != nil {
		return err
	}
	tagged := func(name string, fd int32, want error) registerStep {
		b := make([]byte, 32)
		(&linux.IOUringRsrcUpdate2{Data: uint64(f.fds(fd)), Tags: tags, Nr: 1}).MarshalBytes(b)
		return registerStep{name, linux.IORING_REGISTER_FILES_UPDATE2, hostarch.Addr(f.arena.put(b)), 32, want}
	}
	steps := []registerStep{
		tagged("skipped entry with a tag", linux.IORING_REGISTER_FILES_SKIP, linuxerr.EINVAL),
		tagged("cleared entry with a tag", -1, linuxerr.EINVAL),
		tagged("file with a tag", f.fd, nil),
		tagged("bad descriptor over the tagged file", 9999, linuxerr.EBADF),
	}
	if f.arena.err != nil {
		return f.arena.err
	}
	if err := f.expectRegisters(steps); err != nil {
		return err
	}
	// The failed update released the tagged file.
	cqe, err := f.waitOne()
	if err != nil {
		return err
	}
	if cqe.UserData != 7 || cqe.Res != 0 {
		return fmt.Errorf("tag CQE = %+v, want user_data 7 and res 0", cqe)
	}
	return nil
}

// allocHint verifies which slot an allocation takes. Clearing a slot moves the
// hint back to it, and ALLOC_RANGE moves the hint to the start of the range.
func (f *fdFidelity) allocHint() error {
	if err := f.sparse(6); err != nil {
		return err
	}
	clearSlot := f.update("clear slot 0", 0, f.fds(-1), 1, nil)
	high, all := f.allocRange("ALLOC_RANGE [4,6)", 4, 2, nil), f.allocRange("ALLOC_RANGE [0,6)", 0, 6, nil)
	out := f.fds(-1)
	if f.arena.err != nil {
		return f.arena.err
	}
	for _, s := range []struct {
		before []registerStep
		want   int32
	}{
		{nil, 0},
		{nil, 1},
		{[]registerStep{clearSlot}, 0},
		{[]registerStep{high}, 4},
		{[]registerStep{all}, 2},
	} {
		if err := f.expectRegisters(s.before); err != nil {
			return err
		}
		if err := f.expectAlloc(out, s.want); err != nil {
			return err
		}
	}
	return nil
}

// expectAlloc allocates a slot for f.fd through the entry at addr and verifies
// its index.
func (f *fdFidelity) expectAlloc(addr hostarch.Addr, want int32) error {
	if err := putInt32Slice(f.task, addr, []int32{f.fd}); err != nil {
		return err
	}
	if err := f.expect("FILES_UPDATE alloc", filesUpdateSQE(linux.IORING_FILE_INDEX_ALLOC, addr), 1); err != nil {
		return err
	}
	got, err := getInt32Slice(f.task, addr, 1)
	if err != nil {
		return err
	}
	if got[0] != want {
		return fmt.Errorf("allocated slot = %d, want %d", got[0], want)
	}
	return nil
}

// allocRange returns a REGISTER_FILE_ALLOC_RANGE of n slots at off.
func (f *fdFidelity) allocRange(name string, off, n uint32, want error) registerStep {
	b := make([]byte, 16)
	(&linux.IOUringFileIndexRange{Off: off, Len: n}).MarshalBytes(b)
	return registerStep{name, linux.IORING_REGISTER_FILE_ALLOC_RANGE, hostarch.Addr(f.arena.put(b)), 0, want}
}

// updateOpOffset verifies that FILES_UPDATE uses the low 32 bits of off.
func (f *fdFidelity) updateOpOffset() error {
	if err := f.sparse(2); err != nil {
		return err
	}
	slot, alloc := f.fds(f.fd), f.fds(f.fd)
	if f.arena.err != nil {
		return f.arena.err
	}
	const high = 1 << 32
	return f.expectSteps([]ringStep{
		{"FILES_UPDATE of slot 1", filesUpdateSQE(high|1, slot), 1},
		{"FSYNC of slot 1", fsyncSlotSQE(1), 0},
		{"FILES_UPDATE alloc", filesUpdateSQE(high|0xffffffff, alloc), 1},
		{"FSYNC of slot 0", fsyncSlotSQE(0), 0},
	})
}

func (f *fdFidelity) allocRangeWithoutTable() error {
	step := f.allocRange("ALLOC_RANGE without a table", 0, 2, linuxerr.EINVAL)
	if f.arena.err != nil {
		return f.arena.err
	}
	return f.expectRegisters([]registerStep{step})
}
