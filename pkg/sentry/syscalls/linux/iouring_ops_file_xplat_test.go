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
	"fmt"
	"testing"
	"time"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/usermem"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type rawIOUringSQE struct {
	opcode      uint8
	flags       uint8
	ioPrio      uint16
	fd          int32
	off         uint64
	addr        uint64
	length      uint32
	opFlags     uint32
	userData    uint64
	bufIndex    uint16
	personality uint16
	spliceFD    int32
	addr3       uint64
	pad2        uint64
}

func (s rawIOUringSQE) marshal() [64]byte {
	var b [64]byte
	b[0] = s.opcode
	b[1] = s.flags
	hostarch.ByteOrder.PutUint16(b[2:4], s.ioPrio)
	hostarch.ByteOrder.PutUint32(b[4:8], uint32(s.fd))
	hostarch.ByteOrder.PutUint64(b[8:16], s.off)
	hostarch.ByteOrder.PutUint64(b[16:24], s.addr)
	hostarch.ByteOrder.PutUint32(b[24:28], s.length)
	hostarch.ByteOrder.PutUint32(b[28:32], s.opFlags)
	hostarch.ByteOrder.PutUint64(b[32:40], s.userData)
	hostarch.ByteOrder.PutUint16(b[40:42], s.bufIndex)
	hostarch.ByteOrder.PutUint16(b[42:44], s.personality)
	hostarch.ByteOrder.PutUint32(b[44:48], uint32(s.spliceFD))
	hostarch.ByteOrder.PutUint64(b[48:56], s.addr3)
	hostarch.ByteOrder.PutUint64(b[56:64], s.pad2)
	return b
}

type taskRingHelper struct {
	task      *kernel.Task
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

func newTaskRingHelper(task *kernel.Task, scratch hostarch.Addr, entries uint32, flags uint32) (*taskRingHelper, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, entries, flags|linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return nil, err
	}
	return &taskRingHelper{
		task:      task,
		ringFD:    ringFD,
		params:    params,
		ringsAddr: ringsAddr,
		sqesAddr:  sqesAddr,
	}, nil
}

func (r *taskRingHelper) submitAndWait(sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	if err := r.submitOnly(sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	return r.waitOne()
}

func (r *taskRingHelper) submitOnly(sqe rawIOUringSQE) error {
	slot := r.sqTail & (r.params.SqEntries - 1)
	raw := sqe.marshal()
	if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
		return err
	}
	r.sqTail++
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	n, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1},
	})
	if err != nil || n != 1 {
		return fmt.Errorf("io_uring_enter(1,0,0) = (%d, %w), want (1, nil)", n, err)
	}
	return nil
}

func (r *taskRingHelper) waitOne() (linux.IOUringCqe, error) {
	if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, 1, 0); err != nil {
		return linux.IOUringCqe{}, fmt.Errorf("io_uring_enter(GETEVENTS): %w", err)
	}
	cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	r.cqHead++
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

func (r *taskRingHelper) cqTail() (uint32, error) {
	var buf [4]byte
	if _, err := r.task.CopyInBytes(r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail), buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func openTmpfsFileFD(task *kernel.Task, name string, openFlags uint32) (int32, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
	file, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{
		Flags: openFlags,
		Mode:  0o644,
	})
	if err != nil {
		return -1, err
	}
	defer file.DecRef(task)
	return task.NewFDFrom(0, file, kernel.FDFlags{})
}

func makeFileOpsPipeFDs(task *kernel.Task, scratch hostarch.Addr) (int32, int32, error) {
	return makeTaskPipeFDs(task, scratch, 0)
}

// makeFileOpsPipeFDsFlags is makeFileOpsPipeFDs with pipe2 flags.
func makeFileOpsPipeFDsFlags(task *kernel.Task, scratch hostarch.Addr, flags int32) (int32, int32, error) {
	if err := pipe2(task, scratch, flags); err != nil {
		return -1, -1, err
	}
	var fds [2]int32
	if _, err := primitive.CopyInt32SliceIn(task, scratch, fds[:]); err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

func fileSizeOfFD(task *kernel.Task, fd int32) (uint64, error) {
	f := task.GetFile(fd)
	if f == nil {
		return 0, linuxerr.EBADF
	}
	defer f.DecRef(task)
	st, err := f.Stat(task, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		return 0, err
	}
	return st.Size, nil
}

func TestIOUringFileOpUnusedFieldValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-file-unused-fields")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, linux.IORING_SETUP_SUBMIT_ALL)
		if err != nil {
			return err
		}
		fd, err := openTmpfsFileFD(task, "/val.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}

		wantEINVAL := -int32(linuxerr.EINVAL.Errno())
		cases := []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{"sync_file_range nonzero addr", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd, addr: 1}},
			{"sync_file_range nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd, bufIndex: 1}},
			{"sync_file_range nonzero splice_fd", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd, spliceFD: 1}},
			{"sync_file_range bad flags", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd, opFlags: 0x80}},
			{"sync_file_range negative offset", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd, off: ^uint64(0)}},

			{"fallocate nonzero opflags", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, fd: fd, addr: 64, opFlags: 1}},
			{"fallocate nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, fd: fd, addr: 64, bufIndex: 1}},
			{"fallocate nonzero splice_fd", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, fd: fd, addr: 64, spliceFD: 1}},

			{"ftruncate nonzero addr", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, addr: 1}},
			{"ftruncate nonzero len", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, length: 1}},
			{"ftruncate nonzero opflags", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, opFlags: 1}},
			{"ftruncate nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, bufIndex: 1}},
			{"ftruncate nonzero splice_fd", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, spliceFD: 1}},
			{"ftruncate nonzero addr3", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, addr3: 1}},

			{"fadvise nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_FADVISE, fd: fd, bufIndex: 1}},
			{"fadvise nonzero splice_fd", rawIOUringSQE{opcode: linux.IORING_OP_FADVISE, fd: fd, spliceFD: 1}},
			{"fadvise both addr and len", rawIOUringSQE{opcode: linux.IORING_OP_FADVISE, fd: fd, addr: 64, length: 64}},

			{"madvise nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_MADVISE, fd: -1, bufIndex: 1}},
			{"madvise nonzero splice_fd", rawIOUringSQE{opcode: linux.IORING_OP_MADVISE, fd: -1, spliceFD: 1}},
			{"madvise both off and len", rawIOUringSQE{opcode: linux.IORING_OP_MADVISE, fd: -1, off: 4096, length: 4096}},

			{"splice unknown flag", rawIOUringSQE{opcode: linux.IORING_OP_SPLICE, fd: fd, opFlags: 0x100}},

			{"tee nonzero off", rawIOUringSQE{opcode: linux.IORING_OP_TEE, fd: fd, off: 1}},
			{"tee nonzero splice_off_in", rawIOUringSQE{opcode: linux.IORING_OP_TEE, fd: fd, addr: 1}},

			{"pipe nonzero fd", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, fd: 1, addr: uint64(h.scratch + 256)}},
			{"pipe nonzero off", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, off: 1, addr: uint64(h.scratch + 256)}},
			{"pipe nonzero len", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, length: 1, addr: uint64(h.scratch + 256)}},
			{"pipe nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, bufIndex: 1, addr: uint64(h.scratch + 256)}},
			{"pipe nonzero addr3", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, addr3: 1, addr: uint64(h.scratch + 256)}},
			{"pipe bad flags", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, opFlags: 0x1, addr: uint64(h.scratch + 256)}},
		}

		for i, tc := range cases {
			tc.sqe.userData = uint64(100 + i)
			cqe, err := ring.submitAndWait(tc.sqe)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if cqe.Res != wantEINVAL {
				return fmt.Errorf("%s: cqe.Res = %d, want %d (EINVAL)", tc.name, cqe.Res, wantEINVAL)
			}
		}
		return nil
	})
}

func TestIOUringFallocateFtruncateAndRLimitFSize(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-falloc-ftrunc-fsize")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		fd, err := openTmpfsFileFD(task, "/size.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		roFD, err := openTmpfsFileFD(task, "/size.dat", linux.O_RDONLY)
		if err != nil {
			return err
		}

		// FALLOCATE grows file to 4096 bytes.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FALLOCATE, fd: fd, off: 0, addr: 4096, userData: 1,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("fallocate(4096) = (%+v, %v), want Res=0", cqe, err)
		}
		if sz, err := fileSizeOfFD(task, fd); err != nil || sz != 4096 {
			return fmt.Errorf("size after fallocate = (%d, %v), want 4096", sz, err)
		}

		// FALLOCATE on read-only fd returns -EBADF.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FALLOCATE, fd: roFD, off: 0, addr: 64, userData: 2,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("fallocate(ro) = (%+v, %v), want -EBADF", cqe, err)
		}

		// FTRUNCATE shrinks to 128 bytes, then grows to 512 bytes via worker (IOSQE_ASYNC).
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FTRUNCATE, fd: fd, off: 128, userData: 3,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("ftruncate(128) = (%+v, %v), want Res=0", cqe, err)
		}
		if sz, err := fileSizeOfFD(task, fd); err != nil || sz != 128 {
			return fmt.Errorf("size after ftruncate(128) = (%d, %v), want 128", sz, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FTRUNCATE, flags: linux.IOSQE_ASYNC, fd: fd, off: 512, userData: 4,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("ftruncate(512, ASYNC) = (%+v, %v), want Res=0", cqe, err)
		}
		if sz, err := fileSizeOfFD(task, fd); err != nil || sz != 512 {
			return fmt.Errorf("size after ftruncate(512) = (%d, %v), want 512", sz, err)
		}

		// FTRUNCATE on read-only fd returns -EINVAL.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FTRUNCATE, fd: roFD, off: 64, userData: 5,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("ftruncate(ro) = (%+v, %v), want -EINVAL", cqe, err)
		}

		// Enforce RLIMIT_FSIZE=1024 across all three Linux v6.12 SIGXFSZ cases:
		// (b) FALLOCATE and FTRUNCATE force async (REQ_F_FORCE_ASYNC in
		// sync.c:95 and truncate.c:33) so neither delivers SIGXFSZ even without
		// IOSQE_ASYNC; (c) IOSQE_ASYNC WRITE and SQPOLL WRITE run on
		// PF_IO_WORKER threads (fork.c:2215-2219, sqpoll.c:488) and suppress
		// SIGXFSZ; (a) inline WRITE on the submitter delivers SIGXFSZ.
		task.Limits().SetUnchecked(limits.FileSize, limits.Limit{Cur: 1024, Max: limits.Infinity})

		// Case (b): FALLOCATE and FTRUNCATE without and with IOSQE_ASYNC.
		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{"fallocate", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, fd: fd, off: 0, addr: 2048, userData: 6}},
			{"fallocate-async", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, flags: linux.IOSQE_ASYNC, fd: fd, off: 0, addr: 2048, userData: 7}},
			{"ftruncate", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, off: 2048, userData: 8}},
			{"ftruncate-async", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, flags: linux.IOSQE_ASYNC, fd: fd, off: 2048, userData: 9}},
		} {
			cqe, err = ring.submitAndWait(tc.sqe)
			if err != nil || cqe.Res != -int32(linuxerr.EFBIG.Errno()) {
				return fmt.Errorf("%s > RLIMIT_FSIZE = (%+v, %v), want -EFBIG", tc.name, cqe, err)
			}
			if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) != 0 {
				return fmt.Errorf("SIGXFSZ unexpectedly pending after %s EFBIG", tc.name)
			}
		}

		// Case (c): IOSQE_ASYNC WRITE and SQPOLL WRITE suppress SIGXFSZ.
		bufAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(bufAddr, []byte("0123456789abcdef")); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_WRITE, flags: linux.IOSQE_ASYNC, fd: fd, off: 1024, addr: uint64(bufAddr), length: 16, userData: 10,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFBIG.Errno()) {
			return fmt.Errorf("async write > RLIMIT_FSIZE = (%+v, %v), want -EFBIG", cqe, err)
		}
		if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) != 0 {
			return fmt.Errorf("SIGXFSZ unexpectedly pending after IOSQE_ASYNC WRITE EFBIG")
		}

		sqRing, err := newTaskRingHelper(task, h.scratch+1024, 8, linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		cqe, err = sqRing.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_WRITE, fd: fd, off: 1024, addr: uint64(bufAddr), length: 16, userData: 11,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFBIG.Errno()) {
			return fmt.Errorf("sqpoll write > RLIMIT_FSIZE = (%+v, %v), want -EFBIG", cqe, err)
		}
		if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) != 0 {
			return fmt.Errorf("SIGXFSZ unexpectedly pending after SQPOLL WRITE EFBIG")
		}

		// Case (a): Inline WRITE on submitter delivers SIGXFSZ and returns -EFBIG.
		task.SetSignalMask(linux.SignalSetOf(linux.SIGXFSZ))
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_WRITE, fd: fd, off: 1024, addr: uint64(bufAddr), length: 16, userData: 12,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFBIG.Errno()) {
			return fmt.Errorf("inline write > RLIMIT_FSIZE = (%+v, %v), want -EFBIG", cqe, err)
		}
		if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) == 0 {
			return fmt.Errorf("SIGXFSZ not pending after inline WRITE EFBIG")
		}

		// Linked WRITE successor after an async TIMEOUT (completed on a timer
		// goroutine) at RLIMIT_FSIZE also delivers SIGXFSZ via owner task work.
		if _, err := task.Sigtimedwait(linux.SignalSetOf(linux.SIGXFSZ), 0); err != nil {
			return fmt.Errorf("clear SIGXFSZ before linked write: %w", err)
		}
		if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) != 0 {
			return fmt.Errorf("SIGXFSZ still pending after Sigtimedwait")
		}
		tsAddr := h.scratch + 640
		ts := linux.DurationToTimespec(2 * time.Millisecond)
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_TIMEOUT,
				flags:    linux.IOSQE_IO_HARDLINK,
				fd:       -1,
				addr:     uint64(tsAddr),
				length:   1,
				userData: 13,
			},
			{
				opcode:   linux.IORING_OP_WRITE,
				fd:       fd,
				off:      1024,
				addr:     uint64(bufAddr),
				length:   16,
				userData: 14,
			},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(2)
		if err != nil {
			return err
		}
		var sawWriteEFBIG bool
		for _, c := range cqes {
			if c.UserData == 14 {
				if c.Res != -int32(linuxerr.EFBIG.Errno()) {
					return fmt.Errorf("linked write > RLIMIT_FSIZE = %+v, want -EFBIG", c)
				}
				sawWriteEFBIG = true
			}
		}
		if !sawWriteEFBIG {
			return fmt.Errorf("missing linked write CQE in %+v", cqes)
		}
		if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) == 0 {
			return fmt.Errorf("SIGXFSZ not pending after linked WRITE EFBIG")
		}
		return nil
	})
}

func TestIOUringFadviseAndSyncFileRange(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fadvise-sfr")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		fd, err := openTmpfsFileFD(task, "/adv.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		pr, _, err := makeFileOpsPipeFDs(task, h.scratch+256)
		if err != nil {
			return err
		}

		// Valid FADVISE with 32-bit len and 64-bit len (in addr).
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FADVISE, fd: fd, off: 0, length: 4096, opFlags: linux.POSIX_FADV_WILLNEED, userData: 1,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("fadvise(WILLNEED) = (%+v, %v), want 0", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FADVISE, fd: fd, off: 0, addr: 8192, opFlags: linux.POSIX_FADV_SEQUENTIAL, userData: 2,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("fadvise64(SEQUENTIAL) = (%+v, %v), want 0", cqe, err)
		}
		// FADVISE on pipe returns -ESPIPE.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FADVISE, fd: pr, length: 64, opFlags: linux.POSIX_FADV_NORMAL, userData: 3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ESPIPE.Errno()) {
			return fmt.Errorf("fadvise(pipe) = (%+v, %v), want -ESPIPE", cqe, err)
		}
		// FADVISE with invalid advice returns -EINVAL.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_FADVISE, fd: fd, length: 64, opFlags: 99, userData: 4,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("fadvise(bad advice) = (%+v, %v), want -EINVAL", cqe, err)
		}

		// SYNC_FILE_RANGE WRITE|WAIT_AFTER succeeds; WAIT_BEFORE alone returns -ENOSYS.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SYNC_FILE_RANGE,
			fd:       fd,
			off:      0,
			length:   4096,
			opFlags:  linux.SYNC_FILE_RANGE_WRITE | linux.SYNC_FILE_RANGE_WAIT_AFTER,
			userData: 5,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("sync_file_range(WRITE|WAIT_AFTER) = (%+v, %v), want 0", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SYNC_FILE_RANGE,
			fd:       fd,
			off:      0,
			length:   4096,
			opFlags:  linux.SYNC_FILE_RANGE_WAIT_BEFORE,
			userData: 6,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENOSYS.Errno()) {
			return fmt.Errorf("sync_file_range(WAIT_BEFORE) = (%+v, %v), want -ENOSYS", cqe, err)
		}
		return nil
	})
}

func TestIOUringMadviseAndActiveMMGuard(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-madvise-mm")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}

		pageSize := uint64(hostarch.PageSize)
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			return fmt.Errorf("MMap: %w", err)
		}
		defer task.MemoryManager().MUnmap(task, addr, pageSize)

		// Write non-zero bytes, then run IORING_OP_MADVISE(MADV_DONTNEED) and
		// verify the private anonymous page reads back as zeroes.
		fill := bytes.Repeat([]byte{0x5a}, 64)
		if _, err := task.CopyOutBytes(addr, fill); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_MADVISE,
			fd:       -1,
			addr:     uint64(addr),
			length:   uint32(pageSize),
			opFlags:  linux.MADV_DONTNEED,
			userData: 1,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("madvise(MADV_DONTNEED) = (%+v, %v), want 0", cqe, err)
		}
		got := make([]byte, 64)
		if _, err := task.CopyInBytes(addr, got); err != nil {
			return err
		}
		if !bytes.Equal(got, make([]byte, 64)) {
			return fmt.Errorf("page bytes after MADV_DONTNEED = %x, want zeroes", got[:8])
		}

		// Verify IOSQE_ASYNC MADVISE also decommits via the captured MM.
		if _, err := task.CopyOutBytes(addr, fill); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_MADVISE,
			flags:    linux.IOSQE_ASYNC,
			fd:       -1,
			addr:     uint64(addr),
			off:      pageSize,
			opFlags:  linux.MADV_DONTNEED,
			userData: 2,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("madvise(ASYNC, MADV_DONTNEED) = (%+v, %v), want 0", cqe, err)
		}
		if _, err := task.CopyInBytes(addr, got); err != nil {
			return err
		}
		if !bytes.Equal(got, make([]byte, 64)) {
			return fmt.Errorf("page bytes after ASYNC MADV_DONTNEED = %x, want zeroes", got[:8])
		}

		// Verify MADV_REMOVE returns -ENOSYS, MADV_HWPOISON returns -EPERM, unknown returns -EINVAL.
		for _, tc := range []struct {
			advice uint32
			want   int32
		}{
			{linux.MADV_REMOVE, -int32(linuxerr.ENOSYS.Errno())},
			{linux.MADV_HWPOISON, -int32(linuxerr.EPERM.Errno())},
			{0x7fff, -int32(linuxerr.EINVAL.Errno())},
		} {
			cqe, err := ring.submitAndWait(rawIOUringSQE{
				opcode: linux.IORING_OP_MADVISE, fd: -1, addr: uint64(addr), length: uint32(pageSize), opFlags: tc.advice, userData: 3,
			})
			if err != nil || cqe.Res != tc.want {
				return fmt.Errorf("madvise(advice=%d) = (%+v, %v), want %d", tc.advice, cqe, err, tc.want)
			}
		}

		// Prove ActiveMM rejects a request after the submitting task switches
		// to a new MemoryManager (execve) without touching the new MM.
		otherMM, err := mm.NewMemoryManager(h.k, h.k.MemoryFile())
		if err != nil {
			return fmt.Errorf("NewMemoryManager: %w", err)
		}
		defer otherMM.DecUsers(task)

		// Capture a request whose owner task's MM is replaced before Issue runs.
		if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 1}); err != nil {
			return err
		}
		// Submit an IOSQE_ASYNC MADVISE on a detached MM by swapping and
		// restoring task's MM is not possible directly from package linux, so
		// exercise the real issueIOUringMadvise path with an empty Request (nil MM).
		var req iouring.Request
		req.SetArgs(&madviseArgs{Addr: addr, Length: pageSize, Advice: linux.MADV_DONTNEED})
		res := issueIOUringMadvise(&iouring.IssueContext{Ctx: task}, &req)
		if !linuxerr.Equals(linuxerr.ECANCELED, res.Err) {
			return fmt.Errorf("issueIOUringMadvise(nil MM) = %+v, want ECANCELED", res)
		}
		return nil
	})
}

func TestIOUringSpliceAndTeeAndPipeWaitTargets(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-splice-tee-pipe")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		fIn, err := openTmpfsFileFD(task, "/splice_in.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		fOut, err := openTmpfsFileFD(task, "/splice_out.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		srcFile := task.GetFile(fIn)
		if _, err := srcFile.Write(task, usermem.BytesIOSequence([]byte("0123456789abcdef")), vfs.WriteOptions{}); err != nil {
			srcFile.DecRef(task)
			return err
		}
		if _, err := srcFile.Seek(task, 0, linux.SEEK_SET); err != nil {
			srcFile.DecRef(task)
			return err
		}
		srcFile.DecRef(task)

		p1r, p1w, err := makeFileOpsPipeFDs(task, h.scratch+256)
		if err != nil {
			return err
		}
		p2r, p2w, err := makeFileOpsPipeFDs(task, h.scratch+288)
		if err != nil {
			return err
		}

		// 1. Offset != -1 on a pipe returns -ESPIPE.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: p1w, off: 0, addr: 0, length: 4, spliceFD: fIn, userData: 1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ESPIPE.Errno()) {
			return fmt.Errorf("splice(pipe off=0) = (%+v, %v), want -ESPIPE", cqe, err)
		}

		// 2. SPLICE regular file (explicit offIn=4) to pipe (offOut=-1) leaves file offset at 0.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: p1w, off: ^uint64(0), addr: 4, length: 6, spliceFD: fIn, userData: 2,
		})
		if err != nil || cqe.Res != 6 {
			return fmt.Errorf("splice(file->pipe) = (%+v, %v), want Res=6", cqe, err)
		}
		srcFile = task.GetFile(fIn)
		pos, _ := srcFile.Seek(task, 0, linux.SEEK_CUR)
		srcFile.DecRef(task)
		if pos != 0 {
			return fmt.Errorf("file offset after explicit-offset splice = %d, want 0", pos)
		}

		// 3. TEE p1r to p2w copies 6 bytes while preserving p1r data.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_TEE, fd: p2w, length: 6, spliceFD: p1r, userData: 3,
		})
		if err != nil || cqe.Res != 6 {
			return fmt.Errorf("tee(p1->p2) = (%+v, %v), want Res=6", cqe, err)
		}

		// 4. SPLICE p1r to fOut (offOut=2) writes "456789" at offset 2, proving TEE preserved p1r.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: fOut, off: 2, addr: ^uint64(0), length: 6, spliceFD: p1r, userData: 4,
		})
		if err != nil || cqe.Res != 6 {
			return fmt.Errorf("splice(p1->fOut) = (%+v, %v), want Res=6", cqe, err)
		}
		dstFile := task.GetFile(fOut)
		got := make([]byte, 6)
		_, _ = dstFile.PRead(task, usermem.BytesIOSequence(got), 2, vfs.ReadOptions{})
		dstFile.DecRef(task)
		if string(got) != "456789" {
			return fmt.Errorf("fOut[2:8] = %q, want %q", got, "456789")
		}

		// 5. Armed SPLICE from empty p1r to p2w wakes when a writer feeds p1w.
		// First drain p2r so p2w has space.
		p2rFile := task.GetFile(p2r)
		drain := make([]byte, 6)
		if n, err := p2rFile.Read(task, usermem.BytesIOSequence(drain), vfs.ReadOptions{}); err != nil || n != 6 || string(drain) != "456789" {
			p2rFile.DecRef(task)
			return fmt.Errorf("drain p2r = (%d, %q, %v), want (6, 456789, nil)", n, drain, err)
		}
		p2rFile.DecRef(task)

		if err := ring.submitOnly(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: p2w, off: ^uint64(0), addr: ^uint64(0), length: 5, spliceFD: p1r, userData: 5,
		}); err != nil {
			return err
		}
		if tail, err := ring.cqTail(); err != nil || tail != ring.cqHead {
			return fmt.Errorf("armed splice completed prematurely: cqTail=%d cqHead=%d", tail, ring.cqHead)
		}
		p1wFile := task.GetFile(p1w)
		sctx := h.k.SupervisorContext()
		go func() {
			time.Sleep(10 * time.Millisecond)
			_, _ = p1wFile.Write(sctx, usermem.BytesIOSequence([]byte("hello")), vfs.WriteOptions{})
			p1wFile.DecRef(sctx)
		}()
		cqe, err = ring.waitOne()
		if err != nil || cqe.UserData != 5 || cqe.Res != 5 {
			return fmt.Errorf("armed splice cqe = (%+v, %v), want UserData=5 Res=5", cqe, err)
		}

		// 6. SPLICE_F_NONBLOCK on now-empty p1r returns -EAGAIN immediately.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			fd:       p2w,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   4,
			opFlags:  linux.SPLICE_F_NONBLOCK,
			spliceFD: p1r,
			userData: 6,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("splice(NONBLOCK empty) = (%+v, %v), want -EAGAIN", cqe, err)
		}

		// 7. Armed target switch: fill p2 completely while p1 is empty, submit
		// SPLICE(p1r to p2w), drain p2r (switches armed waiter from p2w to p1r),
		// then write p1w and confirm SPLICE completes with the written bytes.
		p2wFile := task.GetFile(p2w)
		chunk := make([]byte, 4096)
		for {
			_, werr := p2wFile.Write(task, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, werr) {
				break
			}
			if werr != nil {
				p2wFile.DecRef(task)
				return fmt.Errorf("fill p2w: %w", werr)
			}
		}
		p2wFile.DecRef(task)

		if err := ring.submitOnly(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: p2w, off: ^uint64(0), addr: ^uint64(0), length: 4, spliceFD: p1r, userData: 7,
		}); err != nil {
			return err
		}
		p2rFile2 := task.GetFile(p2r)
		p1wFile2 := task.GetFile(p1w)
		go func() {
			time.Sleep(10 * time.Millisecond)
			buf := make([]byte, 65536)
			for {
				n, rerr := p2rFile2.Read(sctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
				if n == 0 || rerr != nil {
					break
				}
			}
			p2rFile2.DecRef(sctx)
			time.Sleep(10 * time.Millisecond)
			_, _ = p1wFile2.Write(sctx, usermem.BytesIOSequence([]byte("swch")), vfs.WriteOptions{})
			p1wFile2.DecRef(sctx)
		}()
		cqe, err = ring.waitOne()
		if err != nil || cqe.UserData != 7 || cqe.Res != 4 {
			return fmt.Errorf("target-switch splice cqe = (%+v, %v), want UserData=7 Res=4", cqe, err)
		}

		// 8. IORING_OP_PIPE (normal and IOSQE_ASYNC) installs working FDs with flags.
		pipeAddr := h.scratch + 512
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			flags:    linux.IOSQE_ASYNC,
			addr:     uint64(pipeAddr),
			opFlags:  linux.O_CLOEXEC | linux.O_NONBLOCK,
			userData: 8,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("pipe(ASYNC) = (%+v, %v), want 0", cqe, err)
		}
		var outFDs [2]int32
		if _, err := primitive.CopyInt32SliceIn(task, pipeAddr, outFDs[:]); err != nil {
			return err
		}
		rFile, rFlags := task.FDTable().Get(outFDs[0])
		wFile, wFlags := task.FDTable().Get(outFDs[1])
		if rFile == nil || wFile == nil {
			return fmt.Errorf("IORING_OP_PIPE returned invalid fds %v", outFDs)
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)
		if !rFlags.CloseOnExec || !wFlags.CloseOnExec {
			return fmt.Errorf("O_CLOEXEC not set on pipe fds: r=%+v w=%+v", rFlags, wFlags)
		}
		if rFile.StatusFlags()&linux.O_NONBLOCK == 0 || wFile.StatusFlags()&linux.O_NONBLOCK == 0 {
			return fmt.Errorf("O_NONBLOCK not set on pipe fds")
		}
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("ok")), vfs.WriteOptions{}); err != nil {
			return err
		}
		pbuf := make([]byte, 2)
		if n, err := rFile.Read(task, usermem.BytesIOSequence(pbuf), vfs.ReadOptions{}); err != nil || n != 2 || string(pbuf) != "ok" {
			return fmt.Errorf("read from IORING_OP_PIPE = (%d, %q, %v), want (2, ok, nil)", n, pbuf, err)
		}

		// 9. SPLICE to a broken pipe (read end closed) returns -EPIPE.
		bpr, bpw, err := makeFileOpsPipeFDs(task, h.scratch+544)
		if err != nil {
			return err
		}
		if removed := task.FDTable().Remove(task, bpr); removed != nil {
			removed.DecRef(task)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: bpw, off: ^uint64(0), addr: 0, length: 4, spliceFD: fIn, userData: 9,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EPIPE.Errno()) {
			return fmt.Errorf("splice(broken pipe) = (%+v, %v), want -EPIPE", cqe, err)
		}

		// 10. SPLICE exceeding RLIMIT_FSIZE returns -EFBIG and posts SIGXFSZ.
		p3r, p3w, err := makeFileOpsPipeFDs(task, h.scratch+576)
		if err != nil {
			return err
		}
		p3wFile := task.GetFile(p3w)
		_, _ = p3wFile.Write(task, usermem.BytesIOSequence([]byte("0123456789abcdef")), vfs.WriteOptions{})
		p3wFile.DecRef(task)

		task.SetSignalMask(linux.SignalSetOf(linux.SIGXFSZ))
		task.Limits().SetUnchecked(limits.FileSize, limits.Limit{Cur: 4, Max: limits.Infinity})
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode: linux.IORING_OP_SPLICE, fd: fOut, off: 8, addr: ^uint64(0), length: 8, spliceFD: p3r, userData: 10,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFBIG.Errno()) {
			return fmt.Errorf("splice(>RLIMIT_FSIZE) = (%+v, %v), want -EFBIG", cqe, err)
		}
		// Linux v6.12 io_uring/splice.c:37,97 sets REQ_F_FORCE_ASYNC on
		// io_splice_prep so splice executes on a PF_IO_WORKER thread where
		// SIGXFSZ is blocked (kernel/fork.c:2215-2219).
		if task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) != 0 {
			return fmt.Errorf("SIGXFSZ unexpectedly pending after SPLICE EFBIG")
		}
		return nil
	})
}

type blockingSyncFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	started chan struct{}
	release chan struct{}
}

func (f *blockingSyncFD) Release(context.Context) {}

func (f *blockingSyncFD) Sync(ctx context.Context, _ vfs.SyncOptions) error {
	close(f.started)
	return ctx.Block(f.release)
}

func TestIOUringMadviseAfterSubmitterExitReturnsECANCELED(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-madvise-after-exit")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 1}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	var (
		ringFile *vfs.FileDescription
		ring     *taskRingHelper
		started  = make(chan struct{})
		release  = make(chan struct{})
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ring, err = newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ring.ringFD)

		// Occupy the single worker slot with a blocking FSYNC on an anon file.
		vd := h.k.VFS().NewAnonVirtualDentry("[test-sync]")
		defer vd.DecRef(task)
		bfd := &blockingSyncFD{started: started, release: release}
		if err := bfd.vfsfd.Init(bfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
			UseDentryMetadata: true,
		}); err != nil {
			return err
		}
		defer bfd.vfsfd.DecRef(task)
		bfdNum, err := task.NewFDFrom(0, &bfd.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		return ring.submitOnly(rawIOUringSQE{
			opcode: linux.IORING_OP_FSYNC, fd: bfdNum, userData: 101,
		})
	})
	defer ringFile.DecRef(h.k.SupervisorContext())

	// Wait until the blocking FSYNC occupies the sole worker goroutine.
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking FSYNC worker did not start")
	}

	// Create a second real process sharing ringFile, submit an IOSQE_ASYNC
	// MADVISE (queued behind the busy worker), then kill the submitter process
	// so its MemoryManager detaches before the worker runs MADVISE.
	sctx := h.k.SupervisorContext()
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	fdt2 := h.k.NewFDTable()
	fds2, err := fdt2.NewFDs(sctx, 0, []*vfs.FileDescription{ringFile}, kernel.FDFlags{})
	if err != nil {
		fdt2.DecRef(sctx)
		t.Fatalf("fdt2.NewFDs: %v", err)
	}
	ringFD2 := fds2[0]
	mntns := h.task.MountNamespace()
	mntns.IncRef()
	tg2, tid2, err := h.k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          h.task.Credentials(),
		FDTable:              fdt2,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         h.k.RootUTSNamespace(),
		IPCNamespace:         h.k.RootIPCNamespace(),
		PIDNamespace:         h.k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdt2.DecRef(sctx)
	if err != nil {
		t.Fatalf("CreateProcess(2): %v", err)
	}
	task2 := tg2.Leader()
	task2.Start(tid2)
	plat := h.k.Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	pctx2 := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()

	h2 := &ioUringTaskHarness{k: h.k, task: task2, pctx: pctx2}
	var madvAddr hostarch.Addr
	pageSize := uint64(hostarch.PageSize)
	h2.run(t, func(task *kernel.Task) error {
		var merr error
		madvAddr, merr = task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if merr != nil {
			return merr
		}
		// Write SQE into the ring via task1's mapping? Use task2's own mmap of ringFD2.
		rf := task.GetFile(ringFD2)
		if rf == nil {
			return linuxerr.EBADF
		}
		defer rf.DecRef(task)
		sqesLen, _ := hostarch.Addr(uint64(ring.params.SqEntries) * 64).RoundUp()
		sqesOpts := memmap.MMapOpts{
			Length: uint64(sqesLen), Offset: linux.IORING_OFF_SQES,
			Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite,
		}
		if err := rf.ConfigureMMap(task, &sqesOpts); err != nil {
			return err
		}
		sqes2, err := task.MemoryManager().MMap(task, sqesOpts)
		if sqesOpts.MappingIdentity != nil {
			sqesOpts.MappingIdentity.DecRef(task)
		}
		if err != nil {
			return err
		}
		ringsEnd := uint64(ring.params.CqOff.Cqes) + uint64(ring.params.CqEntries)*16
		ringsLen, _ := hostarch.Addr(ringsEnd).RoundUp()
		ringsOpts := memmap.MMapOpts{
			Length: uint64(ringsLen), Offset: linux.IORING_OFF_SQ_RING,
			Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite,
		}
		if err := rf.ConfigureMMap(task, &ringsOpts); err != nil {
			return err
		}
		rings2, err := task.MemoryManager().MMap(task, ringsOpts)
		if ringsOpts.MappingIdentity != nil {
			ringsOpts.MappingIdentity.DecRef(task)
		}
		if err != nil {
			return err
		}

		// Queue IOSQE_ASYNC MADVISE from task2 behind the busy worker.
		raw := (rawIOUringSQE{
			opcode:   linux.IORING_OP_MADVISE,
			flags:    linux.IOSQE_ASYNC,
			fd:       -1,
			addr:     uint64(madvAddr),
			length:   uint32(pageSize),
			opFlags:  linux.MADV_DONTNEED,
			userData: 202,
		}).marshal()
		if _, err := task.CopyOutBytes(sqes2+64, raw[:]); err != nil {
			return err
		}
		if err := putUserU32(task, rings2+hostarch.Addr(ring.params.SqOff.Tail), 2); err != nil {
			return err
		}
		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD2)}, {Value: 1},
		})
		if err != nil || n != 1 {
			return fmt.Errorf("task2 enter = (%d, %v), want (1, nil)", n, err)
		}
		return nil
	})

	// Terminate task2 and wait until task2 releases its MemoryManager.
	if err := h.k.SendExternalSignalThreadGroup(tg2, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL tg2: %v", err)
	}
	pctx2.Interrupt()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var cur *mm.MemoryManager
		task2.WithMuLocked(func(tk *kernel.Task) {
			cur = tk.MemoryManager()
		})
		if cur == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("task2 did not release its MemoryManager after SIGKILL")
		}
		time.Sleep(time.Millisecond)
	}

	// Release the blocker worker and collect both CQEs from task1.
	close(release)
	h.run(t, func(task *kernel.Task) error {
		got := make(map[uint64]int32)
		for range 2 {
			cqe, err := ring.waitOne()
			if err != nil {
				return err
			}
			got[cqe.UserData] = cqe.Res
		}
		if got[101] != 0 {
			return fmt.Errorf("blocker FSYNC cqe.Res = %d, want 0", got[101])
		}
		if want := -int32(linuxerr.ECANCELED.Errno()); got[202] != want {
			return fmt.Errorf("post-exit MADVISE cqe.Res = %d, want %d (ECANCELED)", got[202], want)
		}
		return nil
	})
}
