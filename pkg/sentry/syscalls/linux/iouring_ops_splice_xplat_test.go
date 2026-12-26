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
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// spliceSQE returns a SPLICE of n bytes that uses both file positions.
func spliceSQE(in, out int32, n uint32) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_SPLICE, fd: out, off: noOffset, addr: noOffset, length: n, spliceFD: in,
	}
}

// spliceAtSQE is spliceSQE with explicit offsets.
func spliceAtSQE(in int32, offIn uint64, out int32, offOut uint64, n uint32) rawIOUringSQE {
	sqe := spliceSQE(in, out, n)
	sqe.addr, sqe.off = offIn, offOut
	return sqe
}

func teeSQE(in, out int32, n uint32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_TEE, fd: out, length: n, spliceFD: in}
}

// withOpFlags sets the opcode flags of sqe.
func withOpFlags(sqe rawIOUringSQE, flags uint32) rawIOUringSQE {
	sqe.opFlags = flags
	return sqe
}

// withUserData sets the user data of sqe.
func withUserData(sqe rawIOUringSQE, userData uint64) rawIOUringSQE {
	sqe.userData = userData
	return sqe
}

// TestIOUringSpliceAndTee verifies the data, the file positions, and the wait
// targets of SPLICE and TEE.
func TestIOUringSpliceAndTee(t *testing.T) {
	runRingTest(t, "iouring-splice-tee", 0, func(r *ringRig) error {
		in, err := createTaskRegularFD(r.task, "/in.dat", []byte("0123456789abcdef"))
		if err != nil {
			return err
		}
		out, err := createTaskRegularFD(r.task, "/out.dat", []byte("__"))
		if err != nil {
			return err
		}
		r1, w1, err := r.pipe(0)
		if err != nil {
			return err
		}
		r2, w2, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := r.expectSteps([]ringStep{
			{"file to pipe at offset 4", spliceAtSQE(in, 4, w1, noOffset, 6), 6},
			{"TEE keeps the input", teeSQE(r1, w2, 6), 6},
			{"pipe to file at offset 2", spliceAtSQE(r1, noOffset, out, 2, 6), 6},
			{"empty pipe with SPLICE_F_NONBLOCK", withOpFlags(spliceSQE(r1, w2, 4), linux.SPLICE_F_NONBLOCK), errRes(linuxerr.EAGAIN)},
			{"empty TEE with SPLICE_F_NONBLOCK", withOpFlags(teeSQE(r1, w2, 4), linux.SPLICE_F_NONBLOCK), errRes(linuxerr.EAGAIN)},
		}); err != nil {
			return err
		}
		for _, w := range []struct {
			name string
			fd   int32
			want string
		}{
			{"TEE output", r2, "456789"},
			{"SPLICE output", out, "__456789"},
			{"input position is still 0", in, "0123456789abcdef"},
		} {
			if err := expectFDData(r.task, w.name, w.fd, w.want); err != nil {
				return err
			}
		}
		return spliceWakesOnEachEnd(r, [2]int32{r1, w1}, [2]int32{r2, w2})
	})
}

// spliceWakesOnEachEnd arms a SPLICE from the empty pipe p1 to the full pipe
// p2. The drain of p2 moves the wait to p1, and a write to p1 completes it.
func spliceWakesOnEachEnd(r *ringRig, p1, p2 [2]int32) error {
	if err := r.submitOnly(withUserData(spliceSQE(p1[0], p2[1], 5), 5)); err != nil {
		return err
	}
	if err := r.expectPending("SPLICE from an empty pipe"); err != nil {
		return err
	}
	if err := writeTaskFD(r.task, p1[1], "hello"); err != nil {
		return err
	}
	if err := r.expectNext("SPLICE after a write", 5, cqeWant{res: 5}); err != nil {
		return err
	}
	full, err := fillPipe(r.task, p2[1])
	if err != nil {
		return err
	}
	if err := r.submitOnly(withUserData(spliceSQE(p1[0], p2[1], 4), 6)); err != nil {
		return err
	}
	if err := drainPipe(r.task, p2[0], full+5); err != nil {
		return err
	}
	if err := r.expectPending("SPLICE to a drained pipe"); err != nil {
		return err
	}
	if err := writeTaskFD(r.task, p1[1], "swch"); err != nil {
		return err
	}
	if err := r.expectNext("SPLICE after the target changed", 6, cqeWant{res: 4}); err != nil {
		return err
	}
	return expectFDData(r.task, "data after the target changed", p2[0], "swch")
}

// fillPipe writes to fd until it has no room, and returns the byte count.
func fillPipe(task *kernel.Task, fd int32) (int, error) {
	f := task.GetFile(fd)
	if f == nil {
		return 0, linuxerr.EBADF
	}
	defer f.DecRef(task)
	chunk := make([]byte, hostarch.PageSize)
	total := 0
	for {
		n, err := f.Write(task, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
		total += int(n)
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return total, nil
		}
		if err != nil {
			return total, fmt.Errorf("fill descriptor %d: %w", fd, err)
		}
	}
}

// drainPipe reads n bytes from fd.
func drainPipe(task *kernel.Task, fd int32, n int) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	buf := make([]byte, n)
	for n > 0 {
		got, err := f.Read(task, usermem.BytesIOSequence(buf[:n]), vfs.ReadOptions{})
		if err != nil {
			return fmt.Errorf("drain descriptor %d: %w", fd, err)
		}
		n -= int(got)
	}
	return nil
}

// TestIOUringSpliceErrors verifies the errors of SPLICE and TEE in the order of
// Linux v6.18 io_splice and do_splice. None of them stops a submission.
func TestIOUringSpliceErrors(t *testing.T) {
	runRingTest(t, "iouring-splice-errors", 0, func(r *ringRig) error {
		file, err := createTaskRegularFD(r.task, "/in.dat", []byte("0123456789abcdef"))
		if err != nil {
			return err
		}
		appendFD, err := openTmpfsFileFD(r.task, "/in.dat", linux.O_WRONLY|linux.O_APPEND)
		if err != nil {
			return err
		}
		pathFD, err := openTmpfsFileFD(r.task, "/in.dat", linux.O_PATH)
		if err != nil {
			return err
		}
		if err := registerSparseFiles(r.task, r.ringFD, hostarch.Addr(r.arena.reserve(32)), 1); err != nil {
			return fmt.Errorf("REGISTER_FILES2 sparse: %w", err)
		}
		pathAddr := r.arena.reserve(16)
		if _, err := r.task.CopyOutBytes(hostarch.Addr(pathAddr), []byte("/in.dat\x00")); err != nil {
			return err
		}
		openPath := directOpenatSQE(pathAddr, 1)
		openPath.opFlags = linux.O_PATH
		if err := r.expectCQE("direct OPENAT(O_PATH)", openPath, cqeWant{res: 0}); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "data"); err != nil {
			return err
		}
		brokenR, brokenW, err := r.pipe(0)
		if err != nil {
			return err
		}
		if f := r.task.FDTable().Remove(r.task, brokenR); f != nil {
			f.DecRef(r.task)
		}
		const lastOffset = 1<<63 - 1
		einval := errRes(linuxerr.EINVAL)
		return r.expectStages(false, []ringStep{
			{"length 0 skips the file checks", spliceSQE(wfd, rfd, 0), 0},
			{"TEE length 0 skips the file checks", teeSQE(wfd, rfd, 0), 0},
			{"length 0 needs an input file", spliceSQE(-1, wfd, 0), errRes(linuxerr.EBADF)},
			{"length 0 O_PATH input", spliceSQE(pathFD, wfd, 0), errRes(linuxerr.EBADF)},
			{"TEE length 0 O_PATH input", teeSQE(pathFD, wfd, 0), errRes(linuxerr.EBADF)},
			{"length 0 fixed O_PATH input", withOpFlags(spliceSQE(0, wfd, 0), linux.SPLICE_F_FD_IN_FIXED), errRes(linuxerr.EBADF)},
			{"TEE length 0 fixed O_PATH input", withOpFlags(teeSQE(0, wfd, 0), linux.SPLICE_F_FD_IN_FIXED), errRes(linuxerr.EBADF)},
			{"length 0 O_PATH output", spliceSQE(rfd, pathFD, 0), errRes(linuxerr.EBADF)},
			{"TEE length 0 O_PATH output", teeSQE(rfd, pathFD, 0), errRes(linuxerr.EBADF)},
			{"input not readable", spliceSQE(wfd, wfd, 4), errRes(linuxerr.EBADF)},
			{"output not writable", spliceSQE(rfd, rfd, 4), errRes(linuxerr.EBADF)},
			{"no pipe", spliceSQE(file, file, 4), einval},
			{"TEE without an input pipe", teeSQE(file, wfd, 4), einval},
			{"output offset on a pipe", spliceAtSQE(file, 0, wfd, 0, 4), errRes(linuxerr.ESPIPE)},
			{"input offset on a pipe", spliceAtSQE(rfd, 0, file, 0, 4), errRes(linuxerr.ESPIPE)},
			{"negative offset", spliceAtSQE(file, 1<<63, wfd, noOffset, 4), einval},
			{"input range past the largest offset", spliceAtSQE(file, lastOffset, wfd, noOffset, 4), einval},
			{"output range past the largest offset", spliceAtSQE(rfd, noOffset, file, lastOffset, 4), einval},
			{"O_APPEND output", spliceSQE(rfd, appendFD, 4), einval},
			{"broken pipe", spliceAtSQE(file, 0, brokenW, noOffset, 4), errRes(linuxerr.EPIPE)},
		})
	})
}

// TestIOUringSpliceNonblockEnd verifies which O_NONBLOCK flag turns a wait into
// EAGAIN. Between a pipe and another file only the flag of the pipe counts for
// a wait on the pipe; between two pipes either flag does.
func TestIOUringSpliceNonblockEnd(t *testing.T) {
	runRingTest(t, "iouring-splice-nonblock", 0, func(r *ringRig) error {
		out, err := openTmpfsFileFD(r.task, "/out.dat", linux.O_CREAT|linux.O_RDWR|linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		nonblockR, nonblockW, err := r.pipe(linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		if err := r.expectSteps([]ringStep{
			{"nonblocking input pipe", spliceSQE(nonblockR, out, 4), errRes(linuxerr.EAGAIN)},
			{"nonblocking output of two pipes", spliceSQE(rfd, nonblockW, 4), errRes(linuxerr.EAGAIN)},
		}); err != nil {
			return err
		}
		if err := r.submitOnly(withUserData(spliceSQE(rfd, out, 4), 9)); err != nil {
			return err
		}
		if err := r.expectPending("SPLICE from a blocking pipe to an O_NONBLOCK file"); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "data"); err != nil {
			return err
		}
		return r.expectNext("SPLICE to an O_NONBLOCK file", 9, cqeWant{res: 4})
	})
}

// TestIOUringSpliceFileSizeLimit verifies that a SPLICE past RLIMIT_FSIZE fails
// with EFBIG and sends no SIGXFSZ, because Linux v6.18 runs it on io-wq.
func TestIOUringSpliceFileSizeLimit(t *testing.T) {
	runRingTest(t, "iouring-splice-fsize", 0, func(r *ringRig) error {
		out, err := openTmpfsFileFD(r.task, "/out.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "0123456789abcdef"); err != nil {
			return err
		}
		r.task.SetSignalMask(linux.SignalSetOf(linux.SIGXFSZ))
		r.task.Limits().SetUnchecked(limits.FileSize, limits.Limit{Cur: 4, Max: limits.Infinity})
		if err := r.expect("SPLICE", spliceAtSQE(rfd, noOffset, out, 8, 8), errRes(linuxerr.EFBIG)); err != nil {
			return err
		}
		return expectSIGXFSZ(r.task, "SPLICE", false)
	})
}

// TestIOUringSpliceWaitsOnBlockingNonPipeEnd verifies that SPLICE between a
// pipe and another pollable file waits for the end that is not ready.
func TestIOUringSpliceWaitsOnBlockingNonPipeEnd(t *testing.T) {
	t.Run("eventfd to pipe", func(t *testing.T) {
		runRingTest(t, "iouring-splice-eventfd", 0, func(r *ringRig) error {
			event, err := eventfd.New(r.task, r.task.Kernel().VFS(), 0, false, linux.O_RDWR)
			if err != nil {
				return err
			}
			defer event.DecRef(r.task)
			eventFD, err := r.task.NewFDFrom(0, event, kernel.FDFlags{})
			if err != nil {
				return err
			}
			rfd, wfd, err := r.pipe(0)
			if err != nil {
				return err
			}
			if err := r.submitOnly(withUserData(spliceSQE(eventFD, wfd, 8), 1)); err != nil {
				return err
			}
			if err := r.expectPending("SPLICE from an empty eventfd"); err != nil {
				return err
			}
			const one = "\x01\x00\x00\x00\x00\x00\x00\x00"
			if err := writeTaskFD(r.task, eventFD, one); err != nil {
				return err
			}
			if err := r.expectNext("SPLICE from the eventfd", 1, cqeWant{res: 8}); err != nil {
				return err
			}
			return expectFDData(r.task, "eventfd counter", rfd, one)
		})
	})
	t.Run("pipe to socket", func(t *testing.T) {
		runRingTest(t, "iouring-splice-socket", 0, func(r *ringRig) error {
			sv, err := unixStreamPair(r)
			if err != nil {
				return err
			}
			full, err := fillPipe(r.task, sv[0])
			if err != nil {
				return err
			}
			rfd, wfd, err := r.pipe(0)
			if err != nil {
				return err
			}
			if err := writeTaskFD(r.task, wfd, "sock-ok!"); err != nil {
				return err
			}
			if err := r.submitOnly(withUserData(spliceSQE(rfd, sv[0], 8), 1)); err != nil {
				return err
			}
			if err := r.expectPending("SPLICE to a full socket"); err != nil {
				return err
			}
			if err := drainPipe(r.task, sv[1], full); err != nil {
				return err
			}
			if err := r.expectNext("SPLICE to the socket", 1, cqeWant{res: 8}); err != nil {
				return err
			}
			return expectFDData(r.task, "socket data", sv[1], "sock-ok!")
		})
	})
}

// unixStreamPair returns two connected blocking AF_UNIX stream sockets.
func unixStreamPair(r *ringRig) ([]int32, error) {
	addr := hostarch.Addr(r.arena.reserve(8))
	if _, _, err := SocketPair(r.task, 0, arch.SyscallArguments{
		{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0}, {Value: uintptr(addr)},
	}); err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	return getInt32Slice(r.task, addr, 2)
}

// gatedFD is a file without a poll method whose reads and writes wait for
// release, like a file on a slow host or a guest daemon.
type gatedFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	started chan struct{}
	release chan struct{}
}

func (*gatedFD) Release(context.Context) {}

func (f *gatedFD) wait(ctx context.Context) error {
	close(f.started)
	return ctx.Block(f.release)
}

func (f *gatedFD) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if err := f.wait(ctx); err != nil {
		return 0, err
	}
	n, err := dst.CopyOut(ctx, []byte("gate"))
	return int64(n), err
}

func (f *gatedFD) Write(ctx context.Context, src usermem.IOSequence, _ vfs.WriteOptions) (int64, error) {
	if err := f.wait(ctx); err != nil {
		return 0, err
	}
	return src.NumBytes(), nil
}

// newGatedFD installs a gatedFD on task.
func newGatedFD(task *kernel.Task) (*gatedFD, int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[gated]")
	defer vd.DecRef(task)
	f := &gatedFD{started: make(chan struct{}), release: make(chan struct{})}
	if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		return nil, -1, err
	}
	defer f.vfsfd.DecRef(task)
	fd, err := task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
	return f, fd, err
}

// awaitStart runs the task work of the owner until a goroutine reads or writes
// f.
func (f *gatedFD) awaitStart(r *ringRig) error {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		select {
		case <-f.started:
			return nil
		default:
		}
		if _, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(r.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("io_uring_enter(GETEVENTS): %w", err)
		}
	}
	return fmt.Errorf("SPLICE did not reach the file within 5s")
}

// TestIOUringSpliceFileDoesNotBlockSubmitter verifies that a SPLICE whose file
// end can wait for storage runs on a worker. The submitter, or the SQPOLL
// thread, completes a NOP while the file still holds the SPLICE.
func TestIOUringSpliceFileDoesNotBlockSubmitter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
		// submit starts the SPLICE of 4 bytes with user data 1.
		submit func(r *ringRig, gate int32) error
		want   map[uint64]int32
	}{
		{"file to pipe", 0, submitGatedRead, map[uint64]int32{1: 4}},
		{"file to pipe by SQPOLL", linux.IORING_SETUP_SQPOLL, submitGatedRead, map[uint64]int32{1: 4}},
		{"file to pipe after a link", 0, submitGatedLink, map[uint64]int32{1: 4, 3: 0}},
		{"pipe to file after a wake", 0, submitGatedWrite, map[uint64]int32{1: 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runRingTest(t, "iouring-splice-gate", tc.flags, func(r *ringRig) error {
				gate, fd, err := newGatedFD(r.task)
				if err != nil {
					return err
				}
				// A regression blocks the task in the file; let it end.
				timer := time.AfterFunc(3*time.Second, func() { close(gate.release) })
				defer timer.Stop()
				if err := tc.submit(r, fd); err != nil {
					return err
				}
				nop := rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 2}
				if err := r.submitOnly(nop); err != nil {
					return err
				}
				if err := gate.awaitStart(r); err != nil {
					return err
				}
				if err := expectBeforeRelease(r, len(tc.want)); err != nil {
					return err
				}
				if !timer.Stop() {
					return fmt.Errorf("the submitter waited for the file")
				}
				close(gate.release)
				return r.expectNext("SPLICE after the release", 1, cqeWant{res: tc.want[1]})
			})
		})
	}
}

// expectBeforeRelease waits for the n CQEs that do not depend on the gate: the
// NOP and the head of a link.
func expectBeforeRelease(r *ringRig, n int) error {
	cqes, err := r.waitN(n)
	if err != nil {
		return err
	}
	for _, cqe := range cqes {
		if cqe.UserData == 1 || cqe.Res != 0 {
			return fmt.Errorf("CQE before the release = %+v, want a NOP", cqe)
		}
	}
	return nil
}

func submitGatedRead(r *ringRig, gate int32) error {
	_, wfd, err := r.pipe(0)
	if err != nil {
		return err
	}
	return r.submitOnly(withUserData(spliceSQE(gate, wfd, 4), 1))
}

func submitGatedLink(r *ringRig, gate int32) error {
	_, wfd, err := r.pipe(0)
	if err != nil {
		return err
	}
	return r.submitBatch([]rawIOUringSQE{
		{opcode: linux.IORING_OP_NOP, flags: linux.IOSQE_IO_LINK | linux.IOSQE_ASYNC, userData: 3},
		withUserData(spliceSQE(gate, wfd, 4), 1),
	})
}

func submitGatedWrite(r *ringRig, gate int32) error {
	rfd, wfd, err := r.pipe(0)
	if err != nil {
		return err
	}
	if err := r.submitOnly(withUserData(spliceSQE(rfd, gate, 4), 1)); err != nil {
		return err
	}
	if err := r.expectPending("SPLICE from an empty pipe"); err != nil {
		return err
	}
	return writeTaskFD(r.task, wfd, "gate")
}
