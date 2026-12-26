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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestIOUringReadMultishotErrors verifies the checks of READ_MULTISHOT, split
// between Prep and Issue as in Linux v6.18 rw.c.
func TestIOUringReadMultishotErrors(t *testing.T) {
	runRingTest(t, "iouring-mshot-errors", 0, func(r *ringRig) error {
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		file, err := createTaskRegularFD(r.task, "/mshot.dat", []byte("abc"))
		if err != nil {
			return err
		}
		data := r.arena.reserve(64)
		if err := r.expect("PROVIDE_BUFFERS", provideSQE(data, 8, 8, 1, 0), 0); err != nil {
			return err
		}
		valid := readMultishotSQE(rfd, 1)
		noSelect, badPrio := valid, valid
		noSelect.flags, badPrio.ioPrio = 0, 0xffff
		einval := errRes(linuxerr.EINVAL)
		if err := r.expectStages(true, []ringStep{
			{"no IOSQE_BUFFER_SELECT", noSelect, einval},
			{"bad ioprio", badPrio, einval},
			{"address", setSQEField(valid, "addr"), einval},
			{"length", setSQEField(valid, "len"), einval},
		}); err != nil {
			return err
		}
		const badFlag = 1 << 30
		return r.expectStages(false, []ringStep{
			{"file that cannot poll", readMultishotSQE(file, 1), errRes(linuxerr.EBADFD)},
			{"write-only file", readMultishotSQE(wfd, 1), errRes(linuxerr.EBADF)},
			{"unknown RWF flag", withOpFlags(valid, badFlag), errRes(linuxerr.EOPNOTSUPP)},
			{"RWF_NOWAIT without data", withOpFlags(valid, rwfNowait), errRes(linuxerr.EAGAIN)},
			{"empty group", readMultishotSQE(rfd, 2), errRes(linuxerr.ENOBUFS)},
		})
	})
}

// TestIOUringReadMultishotUntilNoBuffers verifies the CQE of every chunk, and
// the final ENOBUFS without IORING_CQE_F_MORE.
func TestIOUringReadMultishotUntilNoBuffers(t *testing.T) {
	runRingTest(t, "iouring-mshot-nobufs", 0, func(r *ringRig) error {
		b, err := newBufRing(r, 2, 4)
		if err != nil {
			return err
		}
		if err := b.publish(3, 8, 50); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := r.submitOnly(withUserData(readMultishotSQE(rfd, 2), 1)); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "0123456789abcdefghij"); err != nil {
			return err
		}
		for i, want := range []string{"01234567", "89abcdef", "ghij"} {
			step := fmt.Sprintf("chunk %d", i)
			if err := r.expectNext(step, 1, bufferCQE(int32(len(want)), uint16(50+i)).withMore()); err != nil {
				return err
			}
			if err := expectUserBytes(r.task, step, b.addr(i), want); err != nil {
				return err
			}
		}
		if err := writeTaskFD(r.task, wfd, "more"); err != nil {
			return err
		}
		if err := r.expectNext("no buffer left", 1, cqeWant{res: errRes(linuxerr.ENOBUFS)}); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "after"); err != nil {
			return err
		}
		return r.expectPending("write after the final CQE")
	})
}

// TestIOUringReadMultishotSkipSuccess verifies that READ_MULTISHOT accepts
// IOSQE_CQE_SKIP_SUCCESS, which Linux v6.18 refuses only for other opcodes.
// The flag drops the final CQE of a success, not the CQEs before it.
func TestIOUringReadMultishotSkipSuccess(t *testing.T) {
	runRingTest(t, "iouring-mshot-skip", 0, func(r *ringRig) error {
		data := r.arena.reserve(64)
		if err := r.expect("PROVIDE_BUFFERS", provideSQE(data, 8, 8, 1, 0), 0); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "skip"); err != nil {
			return err
		}
		sqe := readMultishotSQE(rfd, 1)
		sqe.flags |= linux.IOSQE_CQE_SKIP_SUCCESS
		if err := r.expectCQE("first chunk", sqe, bufferCQE(4, 0).withMore()); err != nil {
			return err
		}
		if f := r.task.FDTable().Remove(r.task, wfd); f != nil {
			f.DecRef(r.task)
		}
		if err := r.expectCQE("NOP after the end of the pipe", rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 9}, cqeWant{}); err != nil {
			return err
		}
		return r.expectPending("end of the pipe")
	})
}

// TestIOUringReadMultishotOffset verifies that READ_MULTISHOT reads a pollable
// file with positions from sqe.off, and advances the offset with every chunk.
func TestIOUringReadMultishotOffset(t *testing.T) {
	runRingTest(t, "iouring-mshot-offset", 0, func(r *ringRig) error {
		data := r.arena.reserve(64)
		if err := r.expect("PROVIDE_BUFFERS", provideSQE(data, 4, 8, 1, 0), 0); err != nil {
			return err
		}
		fd, err := newPollableFile(r.task, "0123456789")
		if err != nil {
			return err
		}
		if err := r.submitOnly(atOffset(readMultishotSQE(fd, 1), 3)); err != nil {
			return err
		}
		for _, w := range []cqeWant{bufferCQE(4, 0).withMore(), bufferCQE(3, 1).withMore(), {}} {
			if err := r.expectNext("chunk", 0, w); err != nil {
				return err
			}
		}
		return expectUserBytes(r.task, "chunks", data, "3456789")
	})
}

// TestIOUringReadMultishotStopsOnFullCQ verifies that a full CQ ends the
// request with a CQE that keeps its data and has no IORING_CQE_F_MORE.
func TestIOUringReadMultishotStopsOnFullCQ(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-cqfull")
	h.run(t, func(task *kernel.Task) error {
		r, err := newSmallCQRig(h, task, 4)
		if err != nil {
			return err
		}
		b, err := newBufRing(r, 3, 8)
		if err != nil {
			return err
		}
		if err := b.publish(8, 4, 0); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := r.submitOnly(withUserData(readMultishotSQE(rfd, 3), 1)); err != nil {
			return err
		}
		if err := writeTaskFD(task, wfd, "AAAABBBBCCCCDDDDEEEEFFFF"); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, r.ringFD, 0, 4, 0); err != nil {
			return err
		}
		for i, want := range []string{"AAAA", "BBBB", "CCCC", "DDDD", "EEEE"} {
			cqe := bufferCQE(4, uint16(i))
			if i < 4 {
				cqe = cqe.withMore()
			}
			if err := r.expectNext(want, 1, cqe); err != nil {
				return err
			}
			if err := expectUserBytes(task, "chunk", b.addr(i), want); err != nil {
				return err
			}
		}
		if err := r.expectPending("after the final CQE"); err != nil {
			return err
		}
		return expectFDData(task, "rest of the pipe", rfd, "FFFF")
	})
}

// newSmallCQRig creates a ring whose SQ and CQ have the given entries.
func newSmallCQRig(h *ioUringTaskHarness, task *kernel.Task, entries uint32) (*ringRig, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
		task, h.scratch, entries, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, entries)
	if err != nil {
		return nil, err
	}
	ring := &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	return &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}, nil
}

// TestIOUringReadMultishotCancelRace races a pipe write against ASYNC_CANCEL.
// Every request posts exactly one CQE without IORING_CQE_F_MORE, which reports
// ECANCELED.
func TestIOUringReadMultishotCancelRace(t *testing.T) {
	runRingTest(t, "iouring-mshot-cancel", 0, func(r *ringRig) error {
		b, err := newBufRing(r, 3, 32)
		if err != nil {
			return err
		}
		if err := b.publish(32, 4, 0); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		w := r.task.GetFile(wfd)
		if w == nil {
			return linuxerr.EBADF
		}
		defer w.DecRef(r.task)
		for round := range uint64(10) {
			if err := cancelRaceRound(r, rfd, w, round*2+1); err != nil {
				return fmt.Errorf("round %d: %w", round, err)
			}
		}
		return nil
	})
}

// cancelRaceRound runs one race with the user data id for the read and id+1
// for the cancel.
func cancelRaceRound(r *ringRig, rfd int32, w *vfs.FileDescription, id uint64) error {
	if err := r.submitOnly(withUserData(readMultishotSQE(rfd, 3), id)); err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = w.Write(r.h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("xy")), vfs.WriteOptions{})
	})
	err := r.submitOnly(rawIOUringSQE{opcode: linux.IORING_OP_ASYNC_CANCEL, addr: id, userData: id + 1})
	wg.Wait()
	if err != nil {
		return err
	}
	final, cancelled := false, false
	for !final || !cancelled {
		cqe, err := r.waitOne()
		if err != nil {
			return err
		}
		switch {
		case cqe.UserData == id+1:
			cancelled = true
		case cqe.UserData != id || final:
			return fmt.Errorf("unexpected CQE %+v", cqe)
		default:
			final = cqe.Flags&linux.IORING_CQE_F_MORE == 0
			if final && cqe.Res != errRes(linuxerr.ECANCELED) {
				return fmt.Errorf("final CQE %+v, want ECANCELED", cqe)
			}
		}
	}
	return r.expectPending("after the final CQE")
}

// TestIOUringProvidedBufferLinks verifies provided buffers in links and
// hardlinks, with a fixed file.
func TestIOUringProvidedBufferLinks(t *testing.T) {
	runRingTest(t, "iouring-pbuf-links", 0, func(r *ringRig) error {
		wfd, err := registerPipeReader(r)
		if err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "linked-pbuf"); err != nil {
			return err
		}
		data := r.arena.reserve(32)
		link := func(sqe rawIOUringSQE, flag uint8, userData uint64) rawIOUringSQE {
			sqe.flags |= flag
			sqe.userData = userData
			return sqe
		}
		read := selectReadSQE(0, noOffset, 11, 7)
		read.flags |= linux.IOSQE_FIXED_FILE
		nop := rawIOUringSQE{opcode: linux.IORING_OP_NOP}
		if err := r.expectBatch("PROVIDE_BUFFERS, READ, NOP", []rawIOUringSQE{
			link(provideSQE(data, 32, 1, 7, 42), linux.IOSQE_IO_LINK, 1),
			link(read, linux.IOSQE_IO_LINK, 2),
			link(nop, 0, 3),
		}, map[uint64]int32{1: 0, 2: 11, 3: 0}); err != nil {
			return err
		}
		if err := expectUserBytes(r.task, "linked READ", data, "linked-pbuf"); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "x"); err != nil {
			return err
		}
		enobufs := errRes(linuxerr.ENOBUFS)
		return r.expectBatch("ENOBUFS in a link and a hardlink", []rawIOUringSQE{
			link(read, linux.IOSQE_IO_LINK, 1),
			link(nop, 0, 2),
			link(read, linux.IOSQE_IO_HARDLINK, 3),
			link(nop, 0, 4),
		}, map[uint64]int32{1: enobufs, 2: errRes(linuxerr.ECANCELED), 3: enobufs, 4: 0})
	})
}

// registerPipeReader registers the read end of a pipe as fixed file 0 and
// returns the write end.
func registerPipeReader(r *ringRig) (int32, error) {
	rfd, wfd, err := r.pipe(linux.O_NONBLOCK)
	if err != nil {
		return -1, err
	}
	return wfd, r.registerFiles(rfd)
}

// TestIOUringReadMultishotFixedFileEnds verifies three ways to end a
// READ_MULTISHOT on a fixed file: a cancel by descriptor and opcode, a
// LINK_TIMEOUT, and the end of the pipe.
func TestIOUringReadMultishotFixedFileEnds(t *testing.T) {
	runRingTest(t, "iouring-mshot-ends", 0, func(r *ringRig) error {
		wfd, err := registerPipeReader(r)
		if err != nil {
			return err
		}
		b, err := newBufRing(r, 9, 8)
		if err != nil {
			return err
		}
		if err := b.publish(6, 64, 100); err != nil {
			return err
		}
		read := withUserData(readMultishotSQE(0, 9), 1)
		read.flags |= linux.IOSQE_FIXED_FILE
		if err := writeTaskFD(r.task, wfd, "x"); err != nil {
			return err
		}
		if err := r.expectCQE("first chunk", read, bufferCQE(1, 100).withMore()); err != nil {
			return err
		}
		if err := r.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			length:   linux.IORING_OP_READ_MULTISHOT,
			opFlags:  linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED | linux.IORING_ASYNC_CANCEL_OP,
			userData: 2,
		}); err != nil {
			return err
		}
		ecanceled := errRes(linuxerr.ECANCELED)
		if err := r.expectAll("cancel by fixed file and opcode", map[uint64]int32{1: ecanceled, 2: 0}); err != nil {
			return err
		}
		if err := b.expectHead("after the cancel", 1); err != nil {
			return err
		}
		linked := read
		linked.flags |= linux.IOSQE_IO_LINK
		timeout := timeoutSQE(r, 20*time.Millisecond, 0, 2)
		timeout.opcode = linux.IORING_OP_LINK_TIMEOUT
		if err := r.expectBatch("LINK_TIMEOUT", []rawIOUringSQE{linked, timeout},
			map[uint64]int32{1: ecanceled, 2: errRes(linuxerr.ETIME)}); err != nil {
			return err
		}
		return multishotEndOfPipe(r, linked, wfd)
	})
}

// multishotEndOfPipe closes the write end under a linked READ_MULTISHOT. The
// final CQE has result 0, and the successor runs.
func multishotEndOfPipe(r *ringRig, linked rawIOUringSQE, wfd int32) error {
	if err := writeTaskFD(r.task, wfd, "eof-chunk"); err != nil {
		return err
	}
	if err := r.submitBatch([]rawIOUringSQE{linked, {opcode: linux.IORING_OP_NOP, userData: 2}}); err != nil {
		return err
	}
	if err := r.expectNext("chunk before the end", 1, bufferCQE(9, 101).withMore()); err != nil {
		return err
	}
	if f := r.task.FDTable().Remove(r.task, wfd); f != nil {
		f.DecRef(r.task)
	}
	return r.expectAll("end of the pipe", map[uint64]int32{1: 0, 2: 0})
}
