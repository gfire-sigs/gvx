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
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// fixedSQE returns a READ_FIXED or WRITE_FIXED of n bytes at the file position.
func fixedSQE(op uint8, fd int32, addr uint64, n uint32, buf uint16) rawIOUringSQE {
	return rawIOUringSQE{opcode: op, fd: fd, off: noOffset, addr: addr, length: n, bufIndex: buf}
}

// atOffset sets the file offset of sqe.
func atOffset(sqe rawIOUringSQE, off uint64) rawIOUringSQE {
	sqe.off = off
	return sqe
}

// registerBuffers registers iovs as the fixed buffers of the ring.
func (r *ringRig) registerBuffers(iovs ...[2]uint64) error {
	addr := hostarch.Addr(r.iovecs(iovs...))
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_BUFFERS, addr, uint32(len(iovs))); err != nil {
		return fmt.Errorf("REGISTER_BUFFERS: %w", err)
	}
	return nil
}

// updateBuffer replaces the fixed buffer in slot 0. A nonzero tag is the user
// data of the CQE that reports the release of the new buffer.
func (r *ringRig) updateBuffer(iov [2]uint64, tag uint64) error {
	update := linux.IOUringRsrcUpdate2{Data: r.iovecs(iov), Nr: 1}
	update.Tags = r.arena.put(hostarch.ByteOrder.AppendUint64(nil, tag))
	buf := make([]byte, update.SizeBytes())
	update.MarshalBytes(buf)
	n, err := registerIOUringOpN(r.task, r.ringFD, linux.IORING_REGISTER_BUFFERS_UPDATE, hostarch.Addr(r.arena.put(buf)), uint32(len(buf)))
	if err != nil {
		return fmt.Errorf("REGISTER_BUFFERS_UPDATE: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("REGISTER_BUFFERS_UPDATE = %d, want 1", n)
	}
	return nil
}

// registerSparseBuffers registers a table of n empty fixed buffers.
func (r *ringRig) registerSparseBuffers(n uint32) error {
	reg := linux.IOUringRsrcRegister{Nr: n, Flags: linux.IORING_RSRC_REGISTER_SPARSE}
	buf := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(buf)
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_BUFFERS2, hostarch.Addr(r.arena.put(buf)), uint32(len(buf))); err != nil {
		return fmt.Errorf("REGISTER_BUFFERS2: %w", err)
	}
	return nil
}

// pageIovec returns the iovec of page i after base.
func pageIovec(base hostarch.Addr, i uint64) [2]uint64 {
	size := uint64(hostarch.PageSize)
	return [2]uint64{uint64(base) + i*size, size}
}

// TestIOUringRegisterBuffersValidation verifies the errors of REGISTER_BUFFERS
// and UNREGISTER_BUFFERS, as Linux v6.18 io_buffer_validate reports them.
func TestIOUringRegisterBuffersValidation(t *testing.T) {
	runRingTest(t, "iouring-fixedbuf-register", 0, func(r *ringRig) error {
		if r.params.Features&linux.IORING_FEAT_RSRC_TAGS == 0 {
			return fmt.Errorf("features = %#x, want IORING_FEAT_RSRC_TAGS", r.params.Features)
		}
		page, err := r.pages(1)
		if err != nil {
			return err
		}
		readOnly, err := r.task.MemoryManager().MMap(r.task, memmap.MMapOpts{
			Length: uint64(hostarch.PageSize), Private: true, Perms: hostarch.Read, MaxPerms: hostarch.Read,
		})
		if err != nil {
			return err
		}
		iov := func(addr, length uint64) hostarch.Addr { return hostarch.Addr(r.iovecs([2]uint64{addr, length})) }
		const register, unregister = linux.IORING_REGISTER_BUFFERS, linux.IORING_UNREGISTER_BUFFERS
		valid := iov(uint64(page), uint64(hostarch.PageSize))
		return r.expectRegisters([]registerStep{
			{"unregister without a table", unregister, 0, 0, linuxerr.ENXIO},
			{"unregister with an argument", unregister, 1, 0, linuxerr.EINVAL},
			{"no iovecs", register, valid, 0, linuxerr.EINVAL},
			{"empty iovec with a base", register, iov(uint64(page), 0), 1, linuxerr.EINVAL},
			{"iovec without a base", register, iov(0, 64), 1, linuxerr.EFAULT},
			{"read-only page", register, iov(uint64(readOnly), 64), 1, linuxerr.EFAULT},
			{"valid", register, valid, 1, nil},
			{"second table", register, valid, 1, linuxerr.EBUSY},
			{"unregister", unregister, 0, 0, nil},
		})
	})
}

// TestIOUringFixedRW verifies the data of the four fixed-buffer opcodes, on
// the submitter, on a worker, and with a fixed file.
func TestIOUringFixedRW(t *testing.T) {
	runRingTest(t, "iouring-fixedbuf-rw", 0, func(r *ringRig) error {
		pages, err := r.pages(2)
		if err != nil {
			return err
		}
		if err := r.registerBuffers(pageIovec(pages, 0), [2]uint64{}, pageIovec(pages, 1)); err != nil {
			return err
		}
		fd, err := createTaskRegularFD(r.task, "/fixed.dat", nil)
		if err != nil {
			return err
		}
		if err := r.registerFiles(fd); err != nil {
			return err
		}
		b0, _ := pageAddrs(pages)
		b2 := pageIovec(pages, 1)[0]
		const text = "hello-fixed-buffer"
		r.arena.overwrite(b0+16, []byte(text))
		r.arena.overwrite(b0+128, []byte("ABCDWXYZ"))
		write := withAsync(atOffset(fixedSQE(linux.IORING_OP_WRITE_FIXED, 0, b0+16, uint32(len(text)), 0), 0))
		write.flags |= linux.IOSQE_FIXED_FILE
		gather := r.iovecs([2]uint64{b0 + 128, 4}, [2]uint64{b0 + 132, 4})
		scatter := r.iovecs([2]uint64{b2 + 100, 3}, [2]uint64{b2 + 200, 5})
		if err := r.expectSteps([]ringStep{
			{"WRITE_FIXED on a worker", write, int32(len(text))},
			{"READ_FIXED at an offset", atOffset(fixedSQE(linux.IORING_OP_READ_FIXED, fd, b2+32, 12, 2), 6), 12},
			{"empty READ_FIXED at the end", atOffset(fixedSQE(linux.IORING_OP_READ_FIXED, fd, b0+uint64(hostarch.PageSize), 0, 0), 0), 0},
			{"WRITEV_FIXED", atOffset(fixedSQE(linux.IORING_OP_WRITEV_FIXED, fd, gather, 2, 0), 0), 8},
			{"READV_FIXED", atOffset(fixedSQE(linux.IORING_OP_READV_FIXED, fd, scatter, 2, 2), 0), 8},
		}); err != nil {
			return err
		}
		for _, w := range []struct {
			step string
			addr uint64
			want string
		}{
			{"READ_FIXED data", b2 + 32, "fixed-buffer"},
			{"READV_FIXED first part", b2 + 100, "ABC"},
			{"READV_FIXED second part", b2 + 200, "DWXYZ"},
		} {
			if err := expectUserBytes(r.task, w.step, w.addr, w.want); err != nil {
				return err
			}
		}
		return nil
	})
}

// pageAddrs returns the addresses of the first two pages after base.
func pageAddrs(base hostarch.Addr) (first, second uint64) {
	return uint64(base), uint64(base) + uint64(hostarch.PageSize)
}

// TestIOUringFixedRWErrors verifies the errors that Linux v6.18 reports in
// Issue: the buffer, the range, the file mode, the RWF flags, and the offset,
// in this order. None of them stops a submission.
func TestIOUringFixedRWErrors(t *testing.T) {
	runRingTest(t, "iouring-fixedbuf-errors", 0, func(r *ringRig) error {
		pages, err := r.pages(2)
		if err != nil {
			return err
		}
		if err := r.registerBuffers(pageIovec(pages, 0), [2]uint64{}); err != nil {
			return err
		}
		fd, err := createTaskRegularFD(r.task, "/fixed.dat", []byte("0123456789"))
		if err != nil {
			return err
		}
		readOnly, err := openTmpfsFileFD(r.task, "/fixed.dat", linux.O_RDONLY)
		if err != nil {
			return err
		}
		writeOnly, err := openTmpfsFileFD(r.task, "/fixed.dat", linux.O_WRONLY)
		if err != nil {
			return err
		}
		const badFlag = 1 << 30
		b0, outside := pageAddrs(pages)
		read := func(fd int32, addr uint64, buf uint16) rawIOUringSQE {
			return atOffset(fixedSQE(linux.IORING_OP_READ_FIXED, fd, addr, 4, buf), 0)
		}
		readv := func(iovs ...[2]uint64) rawIOUringSQE {
			return atOffset(fixedSQE(linux.IORING_OP_READV_FIXED, fd, r.iovecs(iovs...), uint32(len(iovs)), 0), 0)
		}
		empty := read(fd, outside+1, 0)
		empty.length = 0
		write := read(readOnly, b0, 0)
		write.opcode = linux.IORING_OP_WRITE_FIXED
		efault, ebadf := errRes(linuxerr.EFAULT), errRes(linuxerr.EBADF)
		return r.expectStages(false, []ringStep{
			{"empty slot", read(fd, b0, 1), efault},
			{"slot out of range", read(fd, b0, 5), efault},
			{"bad descriptor before the slot", read(-1, b0, 5), ebadf},
			{"range outside the buffer", read(fd, outside, 0), efault},
			{"empty range outside the buffer", empty, efault},
			{"range that wraps around", read(fd, ^uint64(0)-1, 0), efault},
			{"iovec outside the buffer", readv([2]uint64{b0, 3}, [2]uint64{outside, 5}), efault},
			{"empty iovec", readv([2]uint64{b0, 3}, [2]uint64{b0, 0}), efault},
			{"range before the file mode", read(writeOnly, outside, 0), efault},
			{"READ_FIXED write-only", read(writeOnly, b0, 0), ebadf},
			{"WRITE_FIXED read-only", write, ebadf},
			{"file mode before the RWF flags", withOpFlags(read(writeOnly, b0, 0), badFlag), ebadf},
			{"unknown RWF flag", withOpFlags(read(fd, b0, 0), badFlag), errRes(linuxerr.EOPNOTSUPP)},
			{"RWF flags before the offset", withOpFlags(atOffset(read(fd, b0, 0), 1<<63), badFlag), errRes(linuxerr.EOPNOTSUPP)},
			{"negative offset", atOffset(read(fd, b0, 0), 1<<63), errRes(linuxerr.EINVAL)},
		})
	})
}

// TestIOUringFixedRWPrepErrors verifies the errors that stop a submission: the
// priority, the buffer selection, and the copy of the iovecs.
func TestIOUringFixedRWPrepErrors(t *testing.T) {
	runRingTest(t, "iouring-fixedbuf-prep", 0, func(r *ringRig) error {
		pages, err := r.pages(1)
		if err != nil {
			return err
		}
		if err := r.registerBuffers(pageIovec(pages, 0)); err != nil {
			return err
		}
		fd, err := createTaskRegularFD(r.task, "/fixed.dat", nil)
		if err != nil {
			return err
		}
		sqe := fixedSQE(linux.IORING_OP_READ_FIXED, fd, uint64(pages), 4, 0)
		badPrio, selectBuffer := sqe, sqe
		badPrio.ioPrio = 0xffff
		selectBuffer.flags = linux.IOSQE_BUFFER_SELECT
		readv := func(addr uint64, n uint32) rawIOUringSQE {
			return fixedSQE(linux.IORING_OP_READV_FIXED, fd, addr, n, 0)
		}
		return r.expectStages(true, []ringStep{
			{"bad ioprio", badPrio, errRes(linuxerr.EINVAL)},
			{"IOSQE_BUFFER_SELECT", selectBuffer, errRes(linuxerr.EOPNOTSUPP)},
			{"unmapped iovecs", readv(1, 1), errRes(linuxerr.EFAULT)},
			{"too many iovecs", readv(1, linux.UIO_MAXIOV+1), errRes(linuxerr.EINVAL)},
			{"negative iovec length", readv(r.iovecs([2]uint64{uint64(pages), 1 << 63}), 1), errRes(linuxerr.EINVAL)},
		})
	})
}

// TestIOUringFixedBufferResolvedAtIssue verifies when a request takes its fixed
// buffer. A standalone request takes it at submission. Linux v6.18
// io_find_buf_node runs in Issue, so a linked successor observes an update that
// happens before its head completes.
func TestIOUringFixedBufferResolvedAtIssue(t *testing.T) {
	const tag = 0xBEEF
	runRingTest(t, "iouring-fixedbuf-issue", 0, func(r *ringRig) error {
		pages, err := r.pages(2)
		if err != nil {
			return err
		}
		b0, b1 := pageAddrs(pages)
		r.arena.overwrite(b1, []byte("from-buf1"))
		if err := r.registerSparseBuffers(1); err != nil {
			return err
		}
		if err := r.updateBuffer(pageIovec(pages, 0), tag); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		out, err := createTaskRegularFD(r.task, "/out.dat", nil)
		if err != nil {
			return err
		}
		if err := r.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_POLL_ADD, flags: linux.IOSQE_IO_LINK, fd: rfd, opFlags: linux.POLLIN, userData: 1},
			withUserData(fixedSQE(linux.IORING_OP_WRITE_FIXED, out, b1, 9, 0), 2),
			withUserData(fixedSQE(linux.IORING_OP_READ_FIXED, rfd, b0, 4, 0), 3),
		}); err != nil {
			return err
		}
		// The armed READ_FIXED holds buffer 0, so its tag stays pending.
		if err := r.updateBuffer(pageIovec(pages, 1), 0); err != nil {
			return err
		}
		if err := r.expectPending("release of a buffer in use"); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "data"); err != nil {
			return err
		}
		if err := r.expectAll("requests after the update", map[uint64]int32{1: linux.POLLIN, 2: 9, 3: 4, tag: 0}); err != nil {
			return err
		}
		return expectUserBytes(r.task, "READ_FIXED data", b0, "data")
	})
}

// TestIOUringFixedBufferTagsAfterInflightUse verifies that an update and an
// unregister of a buffer in use post its tag only after the request completes.
func TestIOUringFixedBufferTagsAfterInflightUse(t *testing.T) {
	runRingTest(t, "iouring-fixedbuf-tags", 0, func(r *ringRig) error {
		pages, err := r.pages(2)
		if err != nil {
			return err
		}
		if err := r.registerSparseBuffers(2); err != nil {
			return err
		}
		if err := r.updateBuffer(pageIovec(pages, 0), 100); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		for i, release := range []func() error{
			func() error { return r.updateBuffer(pageIovec(pages, 1), 101) },
			func() error { return registerIOUringOp(r.task, r.ringFD, linux.IORING_UNREGISTER_BUFFERS, 0, 0) },
		} {
			step, buf := fmt.Sprintf("round %d", i), pageIovec(pages, uint64(i))[0]
			if err := r.submitOnly(withUserData(fixedSQE(linux.IORING_OP_READ_FIXED, rfd, buf, 8, 0), 1)); err != nil {
				return err
			}
			if err := release(); err != nil {
				return fmt.Errorf("%s: %w", step, err)
			}
			if err := r.expectPending(step); err != nil {
				return err
			}
			if err := writeTaskFD(r.task, wfd, "inflight"); err != nil {
				return err
			}
			if err := r.expectNext(step+" READ_FIXED", 1, cqeWant{res: 8}); err != nil {
				return err
			}
			if err := r.expectNext(step+" tag", uint64(100+i), cqeWant{}); err != nil {
				return err
			}
			if err := expectUserBytes(r.task, step, buf, "inflight"); err != nil {
				return err
			}
		}
		return r.registerBuffers(pageIovec(pages, 0))
	})
}

// TestIOUringFixedBufferCloneAndMunmap verifies CLONE_BUFFERS, and that a fixed
// buffer whose pages the task unmapped fails with EFAULT.
func TestIOUringFixedBufferCloneAndMunmap(t *testing.T) {
	runRingTest(t, "iouring-fixedbuf-clone", 0, func(r *ringRig) error {
		pages, err := r.pages(2)
		if err != nil {
			return err
		}
		b0, b1 := pageAddrs(pages)
		r.arena.overwrite(b0, []byte("cloned-buffer"))
		if err := r.registerBuffers(pageIovec(pages, 0), pageIovec(pages, 1)); err != nil {
			return err
		}
		dst, err := newTaskRingHelper(r.task, r.h.scratch+hostarch.Addr(hostarch.PageSize), 8, 0)
		if err != nil {
			return err
		}
		clone := func(c linux.IOUringCloneBuffers) hostarch.Addr {
			buf := make([]byte, c.SizeBytes())
			c.MarshalBytes(buf)
			return hostarch.Addr(r.arena.put(buf))
		}
		all := clone(linux.IOUringCloneBuffers{SrcFD: uint32(r.ringFD)})
		self := clone(linux.IOUringCloneBuffers{SrcFD: uint32(dst.ringFD), Flags: linux.IORING_REGISTER_DST_REPLACE, DstOff: 1, Nr: 1})
		if err := dst.expectRegisters([]registerStep{
			{"clone all", linux.IORING_REGISTER_CLONE_BUFFERS, all, 1, nil},
			{"clone over a table", linux.IORING_REGISTER_CLONE_BUFFERS, all, 1, linuxerr.EBUSY},
			{"clone slot 0 to slot 1", linux.IORING_REGISTER_CLONE_BUFFERS, self, 1, nil},
		}); err != nil {
			return err
		}
		fd, err := createTaskRegularFD(r.task, "/clone.dat", nil)
		if err != nil {
			return err
		}
		if err := dst.expect("WRITE_FIXED from a clone", fixedSQE(linux.IORING_OP_WRITE_FIXED, fd, b0, 13, 1), 13); err != nil {
			return err
		}
		if err := r.task.MemoryManager().MUnmap(r.task, hostarch.Addr(b1), uint64(hostarch.PageSize)); err != nil {
			return fmt.Errorf("munmap: %w", err)
		}
		return r.expect("WRITE_FIXED after munmap", fixedSQE(linux.IORING_OP_WRITE_FIXED, fd, b1, 16, 1), errRes(linuxerr.EFAULT))
	})
}

// TestIOUringFixedBufferSharedRing verifies that a task with another memory
// manager uses the memory of the task that registered the buffer.
func TestIOUringFixedBufferSharedRing(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-shared")
	var (
		r   *ringRig
		buf uint64
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newRingRig(h, task, 0); err != nil {
			return err
		}
		pages, err := r.pages(1)
		if err != nil {
			return err
		}
		buf = uint64(pages)
		r.arena.overwrite(buf, []byte("from-the-creator"))
		return r.registerBuffers(pageIovec(pages, 0))
	})
	ringFile := shareRing(t, h, r.taskRingHelper)
	defer ringFile.DecRef(h.k.SupervisorContext())
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	peer.run(t, func(task *kernel.Task) error {
		ring, err := attachTaskRing(task, ringFile, r.params)
		if err != nil {
			return err
		}
		rfd, wfd, err := makeFileOpsPipeFDs(task, peer.scratch+512)
		if err != nil {
			return err
		}
		if err := ring.expect("WRITE_FIXED of a peer", fixedSQE(linux.IORING_OP_WRITE_FIXED, wfd, buf, 16, 0), 16); err != nil {
			return err
		}
		if err := expectFDData(task, "WRITE_FIXED of a peer", rfd, "from-the-creator"); err != nil {
			return err
		}
		if err := writeTaskFD(task, wfd, "peer-to-creator!"); err != nil {
			return err
		}
		return ring.expect("READ_FIXED of a peer", fixedSQE(linux.IORING_OP_READ_FIXED, rfd, buf+64, 16, 0), 16)
	})
	h.run(t, func(task *kernel.Task) error {
		return expectUserBytes(task, "memory of the creator", buf+64, "peer-to-creator!")
	})
}

// TestIOUringFixedBufferSQPoll verifies fixed buffers on the SQPOLL thread.
func TestIOUringFixedBufferSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-sqpoll")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, h.scratch, 8, 50)
		if err != nil {
			return err
		}
		r := &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}
		pages, err := r.pages(1)
		if err != nil {
			return err
		}
		b0 := uint64(pages)
		r.arena.overwrite(b0, []byte("sqpoll-fixed-io!"))
		if err := r.registerBuffers(pageIovec(pages, 0)); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := r.expectBatch("SQPOLL", []rawIOUringSQE{
			withUserData(fixedSQE(linux.IORING_OP_WRITE_FIXED, wfd, b0, 16, 0), 1),
			withUserData(fixedSQE(linux.IORING_OP_READ_FIXED, rfd, b0+64, 16, 0), 2),
		}, map[uint64]int32{1: 16, 2: 16}); err != nil {
			return err
		}
		return expectUserBytes(task, "SQPOLL READ_FIXED data", b0+64, "sqpoll-fixed-io!")
	})
}

// TestIOUringFixedBufferMemlock verifies RLIMIT_MEMLOCK for a task without
// CAP_IPC_LOCK.
func TestIOUringFixedBufferMemlock(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-memlock")
	creds := auth.NewUserCredentials(auth.KUID(1000), auth.KGID(1000), nil, nil, h.task.Credentials().UserNamespace)
	peer := spawnPeerTaskWithCreds(t, h, creds)
	peer.run(t, func(task *kernel.Task) error {
		page := uint64(hostarch.PageSize)
		if _, err := task.Limits().Set(limits.MemoryLocked, limits.Limit{Cur: page, Max: page}, true); err != nil {
			return err
		}
		r, err := newRingRig(peer, task, 0)
		if err != nil {
			return err
		}
		pages, err := r.pages(2)
		if err != nil {
			return err
		}
		return r.expectRegisters([]registerStep{
			{"two pages", linux.IORING_REGISTER_BUFFERS, hostarch.Addr(r.iovecs([2]uint64{uint64(pages), 2 * page})), 1, linuxerr.ENOMEM},
			{"one page", linux.IORING_REGISTER_BUFFERS, hostarch.Addr(r.iovecs([2]uint64{uint64(pages), page})), 1, nil},
			{"unregister", linux.IORING_UNREGISTER_BUFFERS, 0, 0, nil},
		})
	})
}

// TestIOUringFixedBufferTaskExitReleasesRing verifies that a task that exits
// with a registered buffer and an armed READ_FIXED releases its ring. The ring
// and the memory manager must not keep each other alive.
func TestIOUringFixedBufferTaskExitReleasesRing(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-exit")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	peer.run(t, func(task *kernel.Task) error {
		r, err := newRingRig(peer, task, 0)
		if err != nil {
			return err
		}
		pages, err := r.pages(1)
		if err != nil {
			return err
		}
		if err := r.registerBuffers(pageIovec(pages, 0)); err != nil {
			return err
		}
		rfd, _, err := r.pipe(0)
		if err != nil {
			return err
		}
		return r.submitOnly(fixedSQE(linux.IORING_OP_READ_FIXED, rfd, uint64(pages), 16, 0))
	})
	killPeer(t, peer)
	waitRingsReleased(t, h.k)
}

// waitRingsReleased waits until the sandbox has no ring and no worker.
func waitRingsReleased(t *testing.T, k *kernel.Kernel) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		st := iouring.SandboxStats(k)
		if st.Rings == 0 && st.Workers == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("rings = %d and workers = %d after the exit, want 0", st.Rings, st.Workers)
		}
	}
}
