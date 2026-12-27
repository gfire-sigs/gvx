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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

// TestIOUringFileOpUnusedFieldValidation verifies that every file opcode
// refuses the SQE fields that Linux v6.18 reserves, and that it does so in
// Prep.
func TestIOUringFileOpUnusedFieldValidation(t *testing.T) {
	runRingTest(t, "iouring-file-unused-fields", 0, func(r *ringRig) error {
		fd, err := openTmpfsFileFD(r.task, "/val.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		einval := errRes(linuxerr.EINVAL)
		var valid, steps []ringStep
		for _, group := range []struct {
			name string
			base rawIOUringSQE
			// fields lists the reserved fields of the opcode.
			fields []string
			// valid is the result of base.
			valid int32
		}{
			{"SYNC_FILE_RANGE", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd}, []string{"addr", "buf_index", "splice_fd"}, 0},
			{"FALLOCATE", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, fd: fd, addr: 64}, []string{"op_flags", "buf_index", "splice_fd"}, 0},
			{"FTRUNCATE", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd}, []string{"addr", "len", "op_flags", "buf_index", "splice_fd", "addr3"}, 0},
			{"FADVISE", rawIOUringSQE{opcode: linux.IORING_OP_FADVISE, fd: fd}, []string{"buf_index", "splice_fd"}, 0},
			{"MADVISE", rawIOUringSQE{opcode: linux.IORING_OP_MADVISE, fd: -1}, []string{"buf_index", "splice_fd"}, 0},
			{"TEE", rawIOUringSQE{opcode: linux.IORING_OP_TEE, fd: fd, spliceFD: fd}, []string{"off", "addr"}, 0},
			{"PIPE", rawIOUringSQE{opcode: linux.IORING_OP_PIPE}, []string{"fd", "off", "addr3"}, errRes(linuxerr.EFAULT)},
		} {
			valid = append(valid, ringStep{group.name, group.base, group.valid})
			for _, field := range group.fields {
				steps = append(steps, ringStep{group.name + " " + field, setSQEField(group.base, field), einval})
			}
		}
		steps = append(steps,
			ringStep{"SPLICE unknown flag", rawIOUringSQE{opcode: linux.IORING_OP_SPLICE, fd: fd, opFlags: 0x100}, einval},
			ringStep{"PIPE unknown flag", rawIOUringSQE{opcode: linux.IORING_OP_PIPE, opFlags: 0x1}, einval},
		)
		if err := r.expectSteps(valid); err != nil {
			return err
		}
		return r.expectStages(true, steps)
	})
}

// setSQEField returns sqe with 1 in the field of that name.
func setSQEField(sqe rawIOUringSQE, field string) rawIOUringSQE {
	switch field {
	case "fd":
		sqe.fd = 1
	case "off":
		sqe.off = 1
	case "addr":
		sqe.addr = 1
	case "len":
		sqe.length = 1
	case "op_flags":
		sqe.opFlags = 1
	case "buf_index":
		sqe.bufIndex = 1
	case "splice_fd":
		sqe.spliceFD = 1
	case "addr3":
		sqe.addr3 = 1
	default:
		panic("unknown SQE field " + field)
	}
	return sqe
}

// TestIOUringSyncFileRange verifies the results of SYNC_FILE_RANGE, and that
// bad flags and ranges fail in Issue as in Linux v6.18 io_sync_file_range.
func TestIOUringSyncFileRange(t *testing.T) {
	runRingTest(t, "iouring-sync-file-range", 0, func(r *ringRig) error {
		fd, err := openTmpfsFileFD(r.task, "/sfr.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		dirFD, err := openTmpfsFileFD(r.task, "/", linux.O_RDONLY|linux.O_DIRECTORY)
		if err != nil {
			return err
		}
		pathFD, err := openTmpfsFileFD(r.task, "/sfr.dat", linux.O_PATH)
		if err != nil {
			return err
		}
		rfd, _, err := r.pipe(0)
		if err != nil {
			return err
		}
		sqe := func(fd int32, off uint64, flags uint32) rawIOUringSQE {
			return rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, fd: fd, off: off, length: 4096, opFlags: flags}
		}
		return r.expectStages(false, []ringStep{
			{"WRITE and WAIT_AFTER", sqe(fd, 0, linux.SYNC_FILE_RANGE_WRITE|linux.SYNC_FILE_RANGE_WAIT_AFTER), 0},
			{"WRITE", sqe(fd, 0, linux.SYNC_FILE_RANGE_WRITE), 0},
			{"directory", sqe(dirFD, 0, 0), 0},
			{"WAIT_BEFORE alone", sqe(fd, 0, linux.SYNC_FILE_RANGE_WAIT_BEFORE), errRes(linuxerr.ENOSYS)},
			{"unknown flag", sqe(fd, 0, 0x80), errRes(linuxerr.EINVAL)},
			{"negative offset", sqe(fd, noOffset, 0), errRes(linuxerr.EINVAL)},
			{"range past the largest offset", sqe(fd, 1<<63-1, 0), errRes(linuxerr.EINVAL)},
			{"pipe", sqe(rfd, 0, 0), errRes(linuxerr.ESPIPE)},
			{"bad flag before the file type", sqe(rfd, 0, 0x80), errRes(linuxerr.EINVAL)},
			{"O_PATH", sqe(pathFD, 0, 0), errRes(linuxerr.EBADF)},
		})
	})
}

// TestIOUringFallocateAndFtruncate verifies the file sizes and the errno
// precedence of FALLOCATE and FTRUNCATE.
func TestIOUringFallocateAndFtruncate(t *testing.T) {
	runRingTest(t, "iouring-falloc-ftrunc", 0, func(r *ringRig) error {
		fd, err := openTmpfsFileFD(r.task, "/size.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		for _, s := range []struct {
			name string
			sqe  rawIOUringSQE
			size uint64
		}{
			{"FALLOCATE 4096", fallocateSQE(fd, 0, 4096, 0), 4096},
			{"FTRUNCATE 128", ftruncateSQE(fd, 128), 128},
			{"FTRUNCATE 512 on a worker", withAsync(ftruncateSQE(fd, 512)), 512},
		} {
			if err := r.expect(s.name, s.sqe, 0); err != nil {
				return err
			}
			if err := expectFileSize(r.task, s.name, fd, s.size); err != nil {
				return err
			}
		}
		return fallocateFtruncateErrors(r, fd)
	})
}

func fallocateSQE(fd int32, off, length uint64, mode uint32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, fd: fd, off: off, addr: length, length: mode}
}

func ftruncateSQE(fd int32, size uint64) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, fd: fd, off: size}
}

// withAsync adds IOSQE_ASYNC to sqe.
func withAsync(sqe rawIOUringSQE) rawIOUringSQE {
	sqe.flags |= linux.IOSQE_ASYNC
	return sqe
}

func fallocateFtruncateErrors(r *ringRig, fd int32) error {
	roFD, err := openTmpfsFileFD(r.task, "/size.dat", linux.O_RDONLY)
	if err != nil {
		return err
	}
	pathFD, err := openTmpfsFileFD(r.task, "/size.dat", linux.O_PATH)
	if err != nil {
		return err
	}
	_, wfd, err := r.pipe(0)
	if err != nil {
		return err
	}
	sv, err := unixStreamPair(r)
	if err != nil {
		return err
	}
	const (
		badMode  = 0x8000
		keepSize = linux.FALLOC_FL_KEEP_SIZE
	)
	eopnotsupp := errRes(linuxerr.EOPNOTSUPP)
	return r.expectStages(false, []ringStep{
		{"FALLOCATE read-only", fallocateSQE(roFD, 0, 64, 0), errRes(linuxerr.EBADF)},
		{"FALLOCATE length 0", fallocateSQE(fd, 0, 0, 0), errRes(linuxerr.EINVAL)},
		{"FALLOCATE negative offset", fallocateSQE(fd, noOffset, 64, 0), errRes(linuxerr.EINVAL)},
		{"FALLOCATE range before mode", fallocateSQE(roFD, 0, 0, badMode), errRes(linuxerr.EINVAL)},
		{"FALLOCATE mode before file mode", fallocateSQE(roFD, 0, 64, badMode), eopnotsupp},
		{"FALLOCATE PUNCH_HOLE without KEEP_SIZE before file mode", fallocateSQE(roFD, 0, 64, linux.FALLOC_FL_PUNCH_HOLE), eopnotsupp},
		{"FALLOCATE COLLAPSE_RANGE with KEEP_SIZE before file mode", fallocateSQE(roFD, 0, 64, linux.FALLOC_FL_COLLAPSE_RANGE|keepSize), eopnotsupp},
		{"FALLOCATE two operations before file mode", fallocateSQE(roFD, 0, 64, linux.FALLOC_FL_ZERO_RANGE|linux.FALLOC_FL_INSERT_RANGE), eopnotsupp},
		{"FALLOCATE PUNCH_HOLE read-only", fallocateSQE(roFD, 0, 64, linux.FALLOC_FL_PUNCH_HOLE|keepSize), errRes(linuxerr.EBADF)},
		{"FALLOCATE WRITE_ZEROES read-only", fallocateSQE(roFD, 0, 64, fallocFlWriteZeroes), errRes(linuxerr.EBADF)},
		{"FALLOCATE PUNCH_HOLE pipe", fallocateSQE(wfd, 0, 64, linux.FALLOC_FL_PUNCH_HOLE|keepSize), errRes(linuxerr.ESPIPE)},
		{"FALLOCATE PUNCH_HOLE socket", fallocateSQE(sv[0], 0, 64, linux.FALLOC_FL_PUNCH_HOLE|keepSize), errRes(linuxerr.ENODEV)},
		{"FALLOCATE pipe before the end of the range", fallocateSQE(wfd, 1<<63-1, 64, 0), errRes(linuxerr.ESPIPE)},
		{"FALLOCATE ZERO_RANGE past the largest offset", fallocateSQE(fd, 1<<63-1, 64, linux.FALLOC_FL_ZERO_RANGE), errRes(linuxerr.EFBIG)},
		{"FALLOCATE past the largest offset", fallocateSQE(fd, 1<<63-1, 64, 0), errRes(linuxerr.EFBIG)},
		{"FALLOCATE pipe", fallocateSQE(wfd, 0, 64, 0), errRes(linuxerr.ESPIPE)},
		{"FALLOCATE O_PATH", fallocateSQE(pathFD, 0, 64, 0), errRes(linuxerr.EBADF)},
		{"FTRUNCATE read-only", ftruncateSQE(roFD, 64), errRes(linuxerr.EINVAL)},
		{"FTRUNCATE negative size", ftruncateSQE(fd, noOffset), errRes(linuxerr.EINVAL)},
		{"FTRUNCATE pipe", ftruncateSQE(wfd, 0), errRes(linuxerr.EINVAL)},
		{"FTRUNCATE O_PATH", ftruncateSQE(pathFD, 0), errRes(linuxerr.EBADF)},
	})
}

// TestIOUringFileSizeLimitSignal verifies where a request past RLIMIT_FSIZE
// sends SIGXFSZ. Linux v6.18 forces FALLOCATE and FTRUNCATE to io-wq, whose
// worker threads block the signal, so only an inline WRITE sends it.
func TestIOUringFileSizeLimitSignal(t *testing.T) {
	runRingTest(t, "iouring-fsize-signal", 0, func(r *ringRig) error {
		fd, err := openTmpfsFileFD(r.task, "/limit.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		buf := r.arena.put([]byte("0123456789abcdef"))
		write := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, off: 1024, addr: buf, length: 16}

		r.task.Limits().SetUnchecked(limits.FileSize, limits.Limit{Cur: 1024, Max: limits.Infinity})
		r.task.SetSignalMask(linux.SignalSetOf(linux.SIGXFSZ))
		efbig := errRes(linuxerr.EFBIG)
		for _, s := range []ringStep{
			{"FALLOCATE", fallocateSQE(fd, 0, 2048, 0), efbig},
			{"FALLOCATE on a worker", withAsync(fallocateSQE(fd, 0, 2048, 0)), efbig},
			{"FTRUNCATE", ftruncateSQE(fd, 2048), efbig},
			{"FTRUNCATE on a worker", withAsync(ftruncateSQE(fd, 2048)), efbig},
			{"WRITE on a worker", withAsync(write), efbig},
		} {
			if err := r.expect(s.name, s.sqe, s.want); err != nil {
				return err
			}
			if err := expectSIGXFSZ(r.task, s.name, false); err != nil {
				return err
			}
		}
		if err := sqpollWriteAtLimit(r, write); err != nil {
			return err
		}
		if err := r.expect("inline WRITE", write, efbig); err != nil {
			return err
		}
		if err := expectSIGXFSZ(r.task, "inline WRITE", true); err != nil {
			return err
		}
		return linkedWriteAtLimit(r, write)
	})
}

// expectSIGXFSZ reports a pending state of SIGXFSZ other than want.
func expectSIGXFSZ(task *kernel.Task, step string, want bool) error {
	if got := task.PendingSignals()&linux.SignalSetOf(linux.SIGXFSZ) != 0; got != want {
		return fmt.Errorf("%s: SIGXFSZ pending = %v, want %v", step, got, want)
	}
	return nil
}

// sqpollWriteAtLimit writes from the SQPOLL thread, which sends no signal.
func sqpollWriteAtLimit(r *ringRig, write rawIOUringSQE) error {
	ring, err := newTaskRingHelper(r.task, r.h.scratch+hostarch.Addr(hostarch.PageSize), 8, linux.IORING_SETUP_SQPOLL)
	if err != nil {
		return err
	}
	if err := ring.expect("SQPOLL WRITE", write, errRes(linuxerr.EFBIG)); err != nil {
		return err
	}
	return expectSIGXFSZ(r.task, "SQPOLL WRITE", false)
}

// linkedWriteAtLimit writes from the task work of the owner, after a timer
// completed the head of the chain. That context sends the signal.
func linkedWriteAtLimit(r *ringRig, write rawIOUringSQE) error {
	if _, err := r.task.Sigtimedwait(linux.SignalSetOf(linux.SIGXFSZ), 0); err != nil {
		return fmt.Errorf("clear SIGXFSZ: %w", err)
	}
	if err := expectSIGXFSZ(r.task, "after Sigtimedwait", false); err != nil {
		return err
	}
	write.userData = 2
	if err := r.submitBatch([]rawIOUringSQE{
		timeoutSQE(r, 2*time.Millisecond, linux.IOSQE_IO_HARDLINK, 1),
		write,
	}); err != nil {
		return err
	}
	if err := r.expectAll("WRITE after TIMEOUT", map[uint64]int32{1: errRes(linuxerr.ETIME), 2: errRes(linuxerr.EFBIG)}); err != nil {
		return err
	}
	return expectSIGXFSZ(r.task, "WRITE after TIMEOUT", true)
}

// timeoutSQE returns a TIMEOUT that expires after d.
func timeoutSQE(r *ringRig, d time.Duration, flags uint8, userData uint64) rawIOUringSQE {
	ts := linux.DurationToTimespec(d)
	addr := r.arena.reserve(ts.SizeBytes())
	if _, err := ts.CopyOut(r.task, hostarch.Addr(addr)); err != nil && r.arena.err == nil {
		r.arena.err = err
	}
	return rawIOUringSQE{opcode: linux.IORING_OP_TIMEOUT, flags: flags, fd: -1, addr: addr, length: 1, userData: userData}
}

// TestIOUringFadvise verifies the length fields and the errors of FADVISE. A
// nonzero sqe.addr is a 64-bit length that wins over sqe.len.
func TestIOUringFadvise(t *testing.T) {
	runRingTest(t, "iouring-fadvise", 0, func(r *ringRig) error {
		fd, err := openTmpfsFileFD(r.task, "/adv.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		pathFD, err := openTmpfsFileFD(r.task, "/adv.dat", linux.O_PATH)
		if err != nil {
			return err
		}
		rfd, _, err := r.pipe(0)
		if err != nil {
			return err
		}
		sqe := func(fd int32, long uint64, short, advice uint32) rawIOUringSQE {
			return rawIOUringSQE{opcode: linux.IORING_OP_FADVISE, fd: fd, addr: long, length: short, opFlags: advice}
		}
		return r.expectStages(false, []ringStep{
			{"32-bit length", sqe(fd, 0, 4096, linux.POSIX_FADV_WILLNEED), 0},
			{"64-bit length", sqe(fd, 8192, 0, linux.POSIX_FADV_SEQUENTIAL), 0},
			{"both lengths", sqe(fd, 64, 64, linux.POSIX_FADV_NORMAL), 0},
			{"negative 64-bit length wins", sqe(fd, 1<<63, 64, linux.POSIX_FADV_NORMAL), errRes(linuxerr.EINVAL)},
			{"unknown advice", sqe(fd, 0, 64, 99), errRes(linuxerr.EINVAL)},
			{"pipe", sqe(rfd, 0, 64, linux.POSIX_FADV_NORMAL), errRes(linuxerr.ESPIPE)},
			{"pipe before a negative length", sqe(rfd, 1<<63, 0, linux.POSIX_FADV_NORMAL), errRes(linuxerr.ESPIPE)},
			{"O_PATH", sqe(pathFD, 0, 64, linux.POSIX_FADV_NORMAL), errRes(linuxerr.EBADF)},
		})
	})
}
