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
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// provideSQE returns a PROVIDE_BUFFERS of n buffers of size bytes at addr.
func provideSQE(addr uint64, size uint32, n int32, group, firstID uint16) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_PROVIDE_BUFFERS, fd: n, addr: addr, length: size, off: uint64(firstID), bufIndex: group,
	}
}

func removeSQE(n int32, group uint16) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_REMOVE_BUFFERS, fd: n, bufIndex: group}
}

// selectReadSQE returns a READ of n bytes into a buffer of group.
func selectReadSQE(fd int32, off uint64, n uint32, group uint16) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_READ, flags: linux.IOSQE_BUFFER_SELECT, fd: fd, off: off, length: n, bufIndex: group,
	}
}

func readMultishotSQE(fd int32, group uint16) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_READ_MULTISHOT, flags: linux.IOSQE_BUFFER_SELECT, fd: fd, off: noOffset, bufIndex: group,
	}
}

// bufRing is a provided buffer ring whose buffer i has the ID firstID+i and
// starts at data+i*64.
type bufRing struct {
	r       *ringRig
	group   uint16
	entries uint32
	ring    hostarch.Addr
	data    hostarch.Addr
}

// putBufReg places a struct io_uring_buf_reg.
func (r *ringRig) putBufReg(reg linux.IOUringBufReg) hostarch.Addr {
	buf := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(buf)
	return hostarch.Addr(r.arena.put(buf))
}

// newBufRing registers an IOU_PBUF_RING_MMAP ring of group and maps it.
func newBufRing(r *ringRig, group uint16, entries uint32) (*bufRing, error) {
	reg := r.putBufReg(linux.IOUringBufReg{RingEntries: entries, Bgid: group, Flags: linux.IOU_PBUF_RING_MMAP})
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_PBUF_RING, reg, 1); err != nil {
		return nil, fmt.Errorf("REGISTER_PBUF_RING(IOU_PBUF_RING_MMAP): %w", err)
	}
	ring, err := mapBufRing(r, group, entries)
	if err != nil {
		return nil, err
	}
	data, err := r.pages(1)
	return &bufRing{r: r, group: group, entries: entries, ring: ring, data: data}, err
}

// newGuestBufRing registers a ring of group in memory of the task.
func newGuestBufRing(r *ringRig, group uint16, entries uint32) (*bufRing, error) {
	pages, err := r.pages(2)
	if err != nil {
		return nil, err
	}
	reg := r.putBufReg(linux.IOUringBufReg{RingAddr: uint64(pages), RingEntries: entries, Bgid: group})
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_PBUF_RING, reg, 1); err != nil {
		return nil, fmt.Errorf("REGISTER_PBUF_RING: %w", err)
	}
	return &bufRing{r: r, group: group, entries: entries, ring: pages, data: pages + hostarch.Addr(hostarch.PageSize)}, nil
}

func mapBufRing(r *ringRig, group uint16, entries uint32) (hostarch.Addr, error) {
	file := r.task.GetFile(r.ringFD)
	if file == nil {
		return 0, linuxerr.EBADF
	}
	defer file.DecRef(r.task)
	length, _ := hostarch.Addr(uint64(entries) * 16).RoundUp()
	opts := memmap.MMapOpts{
		Length:   uint64(length),
		Offset:   linux.IORING_OFF_PBUF_RING | uint64(group)<<linux.IORING_OFF_PBUF_SHIFT,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(r.task, &opts); err != nil {
		return 0, fmt.Errorf("configure mmap of group %d: %w", group, err)
	}
	addr, err := r.task.MemoryManager().MMap(r.task, opts)
	if opts.MappingIdentity != nil {
		opts.MappingIdentity.DecRef(r.task)
	}
	if err != nil {
		return 0, fmt.Errorf("mmap of group %d: %w", group, err)
	}
	return addr, nil
}

// addr returns the address of buffer i.
func (b *bufRing) addr(i int) uint64 {
	return uint64(b.data) + uint64(i)*64
}

// publish adds n buffers of size bytes and sets the tail to n.
func (b *bufRing) publish(n int, size uint32, firstID uint16) error {
	for i := range n {
		if err := b.put(i, linux.IOUringBuf{Addr: b.addr(i), Len: size, Bid: firstID + uint16(i)}); err != nil {
			return err
		}
	}
	return b.setTail(uint16(n))
}

func (b *bufRing) put(slot int, buf linux.IOUringBuf) error {
	raw := make([]byte, buf.SizeBytes())
	buf.MarshalBytes(raw)
	// The tail shares its bytes with the reserved field of entry 0.
	_, err := b.r.task.CopyOutBytes(b.ring+hostarch.Addr(slot*16), raw[:14])
	return err
}

func (b *bufRing) setTail(tail uint16) error {
	_, err := b.r.task.CopyOutBytes(b.ring+14, hostarch.ByteOrder.AppendUint16(nil, tail))
	return err
}

// expectHead compares the head that REGISTER_PBUF_STATUS reports.
func (b *bufRing) expectHead(step string, want uint32) error {
	st := linux.IOUringBufStatus{BufGroup: uint32(b.group)}
	raw := make([]byte, st.SizeBytes())
	st.MarshalBytes(raw)
	addr := hostarch.Addr(b.r.arena.put(raw))
	if err := registerIOUringOp(b.r.task, b.r.ringFD, linux.IORING_REGISTER_PBUF_STATUS, addr, 1); err != nil {
		return fmt.Errorf("%s: REGISTER_PBUF_STATUS: %w", step, err)
	}
	if _, err := b.r.task.CopyInBytes(addr, raw); err != nil {
		return err
	}
	st.UnmarshalBytes(raw)
	if st.Head != want {
		return fmt.Errorf("%s: buffer ring head = %d, want %d", step, st.Head, want)
	}
	return nil
}

// TestIOUringProvideBuffersErrors verifies the checks of PROVIDE_BUFFERS and
// REMOVE_BUFFERS in the order of Linux v6.18 kbuf.c. All of them run in Prep.
func TestIOUringProvideBuffersErrors(t *testing.T) {
	runRingTest(t, "iouring-pbuf-errors", 0, func(r *ringRig) error {
		addr := r.arena.reserve(64)
		withOffset := provideSQE(addr, 64, 1, 0, 0)
		withOffset.off = math.MaxUint16 + 1
		return r.expectStages(true, []ringStep{
			{"opcode flags", withOpFlags(provideSQE(addr, 64, 1, 0, 0), 1), errRes(linuxerr.EINVAL)},
			{"no buffers", provideSQE(addr, 64, 0, 0, 0), errRes(linuxerr.E2BIG)},
			{"too many buffers", provideSQE(addr, 64, math.MaxUint16+2, 0, 0), errRes(linuxerr.E2BIG)},
			{"count before length", provideSQE(addr, 0, 0, 0, 0), errRes(linuxerr.E2BIG)},
			{"length 0", provideSQE(addr, 0, 1, 0, 0), errRes(linuxerr.EINVAL)},
			{"IDs past the maximum", provideSQE(addr, 64, 2, 0, math.MaxUint16), errRes(linuxerr.EINVAL)},
			{"first ID too large", withOffset, errRes(linuxerr.E2BIG)},
			{"address overflow", provideSQE(math.MaxUint64-32, 64, 2, 0, 0), errRes(linuxerr.EOVERFLOW)},
			{"kernel address", provideSQE(0xffff800000000000, 64, 1, 0, 0), errRes(linuxerr.EFAULT)},
			{"remove no buffers", removeSQE(0, 0), errRes(linuxerr.EINVAL)},
			{"IOSQE_BUFFER_SELECT on NOP", rawIOUringSQE{opcode: linux.IORING_OP_NOP, flags: linux.IOSQE_BUFFER_SELECT}, errRes(linuxerr.EOPNOTSUPP)},
		})
	})
}

// TestIOUringProvidedBufferSelect verifies legacy provided buffers from
// PROVIDE_BUFFERS to REMOVE_BUFFERS.
func TestIOUringProvidedBufferSelect(t *testing.T) {
	const group = 5
	runRingTest(t, "iouring-pbuf-select", 0, func(r *ringRig) error {
		fd, err := createTaskRegularFD(r.task, "/pbuf.dat", []byte("0123456789ABCDEF"))
		if err != nil {
			return err
		}
		data := r.arena.reserve(4 * 32)
		provide := provideSQE(data, 32, 4, group, 100)
		remove := removeSQE(10, group)
		// Linux ignores IOSQE_FIXED_FILE on opcodes without a file.
		provide.flags, remove.flags = linux.IOSQE_FIXED_FILE, linux.IOSQE_FIXED_FILE
		reg := r.putBufReg(linux.IOUringBufReg{RingEntries: 4, Bgid: group, Flags: linux.IOU_PBUF_RING_MMAP})
		ringOverLegacy := []registerStep{
			{"buffer ring over legacy buffers", linux.IORING_REGISTER_PBUF_RING, reg, 1, linuxerr.EEXIST},
		}
		if err := r.expect("PROVIDE_BUFFERS", provide, 0); err != nil {
			return err
		}
		if err := r.expectRegisters(ringOverLegacy); err != nil {
			return err
		}
		for _, s := range []struct {
			name string
			sqe  rawIOUringSQE
			want cqeWant
		}{
			{"READ of less than a buffer", selectReadSQE(fd, 0, 10, group), bufferCQE(10, 100)},
			{"READ with length 0 takes the buffer length", selectReadSQE(fd, 10, 0, group), bufferCQE(6, 101)},
			{"READ at the end of the file uses a buffer", selectReadSQE(fd, 16, 32, group), bufferCQE(0, 102)},
			{"REMOVE_BUFFERS", remove, cqeWant{res: 1}},
			{"READ from an empty group", selectReadSQE(fd, 0, 16, group), cqeWant{res: errRes(linuxerr.ENOBUFS)}},
		} {
			if err := r.expectCQE(s.name, s.sqe, s.want); err != nil {
				return err
			}
		}
		if err := expectUserBytes(r.task, "first buffer", data, "0123456789"); err != nil {
			return err
		}
		if err := expectUserBytes(r.task, "second buffer", data+32, "ABCDEF"); err != nil {
			return err
		}
		ringOverLegacy[0].want = nil
		if err := r.expectRegisters(ringOverLegacy); err != nil {
			return err
		}
		return r.expectSteps([]ringStep{
			{"PROVIDE_BUFFERS to a buffer ring", provide, errRes(linuxerr.EINVAL)},
			{"REMOVE_BUFFERS from a buffer ring", remove, errRes(linuxerr.EINVAL)},
			{"REMOVE_BUFFERS from an unknown group", removeSQE(1, 77), errRes(linuxerr.ENOENT)},
		})
	})
}

// TestIOUringProvidedBufferReuse verifies that a failed read returns its buffer
// to the group, and that a group holds at most 65535 buffers.
func TestIOUringProvidedBufferReuse(t *testing.T) {
	runRingTest(t, "iouring-pbuf-reuse", 0, func(r *ringRig) error {
		fd, err := createTaskRegularFD(r.task, "/pbuf.dat", []byte("data"))
		if err != nil {
			return err
		}
		const unmapped = 0x1000
		addr := r.arena.reserve(64)
		return r.expectSteps([]ringStep{
			{"PROVIDE_BUFFERS unmapped", provideSQE(unmapped, 32, 1, 9, 1), 0},
			{"READ into an unmapped buffer", selectReadSQE(fd, 0, 16, 9), errRes(linuxerr.EFAULT)},
			{"the group still has the buffer", removeSQE(1, 9), 1},
			{"PROVIDE_BUFFERS 65535", provideSQE(addr, 1, math.MaxUint16, 10, 0), 0},
			{"PROVIDE_BUFFERS to a full group", provideSQE(addr, 1, 1, 10, 0), errRes(linuxerr.EOVERFLOW)},
			{"REMOVE_BUFFERS 2", removeSQE(2, 10), 2},
			{"PROVIDE_BUFFERS adds what fits", provideSQE(addr, 1, 5, 10, 0), 0},
			{"REMOVE_BUFFERS all", removeSQE(math.MaxUint16, 10), math.MaxUint16},
			{"the group is empty", removeSQE(1, 10), 0},
		})
	})
}

// TestIOUringReadvBufferSelect verifies that READV with IOSQE_BUFFER_SELECT
// takes the length of its iovec and the address of the selected buffer.
func TestIOUringReadvBufferSelect(t *testing.T) {
	runRingTest(t, "iouring-readv-select", 0, func(r *ringRig) error {
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		data := r.arena.reserve(16)
		if err := r.expect("PROVIDE_BUFFERS", provideSQE(data, 16, 1, 3, 7), 0); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "vecbuf"); err != nil {
			return err
		}
		readv := selectReadSQE(rfd, noOffset, 1, 3)
		readv.opcode, readv.addr = linux.IORING_OP_READV, r.iovecs([2]uint64{0, 16})
		if err := r.expectCQE("READV", readv, bufferCQE(6, 7)); err != nil {
			return err
		}
		return expectUserBytes(r.task, "READV data", data, "vecbuf")
	})
}

// TestIOUringBufRingRegistration verifies the errors of REGISTER_PBUF_RING,
// REGISTER_PBUF_STATUS, and UNREGISTER_PBUF_RING.
func TestIOUringBufRingRegistration(t *testing.T) {
	runRingTest(t, "iouring-pbuf-register", 0, func(r *ringRig) error {
		page, err := r.pages(1)
		if err != nil {
			return err
		}
		const register, unregister = linux.IORING_REGISTER_PBUF_RING, linux.IORING_UNREGISTER_PBUF_RING
		valid := r.putBufReg(linux.IOUringBufReg{RingAddr: uint64(page), RingEntries: 4, Bgid: 1})
		mmapped := func(entries uint32, addr uint64) hostarch.Addr {
			return r.putBufReg(linux.IOUringBufReg{RingAddr: addr, RingEntries: entries, Bgid: 1, Flags: linux.IOU_PBUF_RING_MMAP})
		}
		status := func(group uint32) hostarch.Addr {
			st := linux.IOUringBufStatus{BufGroup: group}
			raw := make([]byte, st.SizeBytes())
			st.MarshalBytes(raw)
			return hostarch.Addr(r.arena.put(raw))
		}
		if err := r.expect("PROVIDE_BUFFERS", provideSQE(uint64(page), 64, 1, 3, 0), 0); err != nil {
			return err
		}
		return r.expectRegisters([]registerStep{
			{"entries not a power of two", register, mmapped(3, 0), 1, linuxerr.EINVAL},
			{"too many entries", register, mmapped(65536, 0), 1, linuxerr.EINVAL},
			{"reserved field", register, r.putBufReg(linux.IOUringBufReg{RingEntries: 4, Bgid: 1, Resv: [3]uint64{2: 1}}), 1, linuxerr.EINVAL},
			{"refused IOU_PBUF_RING_INC", register, r.putBufReg(linux.IOUringBufReg{RingAddr: uint64(page), RingEntries: 4, Bgid: 1, Flags: linux.IOU_PBUF_RING_INC}), 1, linuxerr.EINVAL},
			{"address with IOU_PBUF_RING_MMAP", register, mmapped(4, uint64(page)), 1, linuxerr.EINVAL},
			{"register", register, valid, 1, nil},
			{"register twice", register, valid, 1, linuxerr.EEXIST},
			{"unregister ignores the address and the entries", unregister, valid, 1, nil},
			{"unregister twice", unregister, valid, 1, linuxerr.ENOENT},
			{"register with IOU_PBUF_RING_MMAP", register, mmapped(4, 0), 1, nil},
			{"unregister with IOU_PBUF_RING_MMAP", unregister, valid, 1, nil},
			{"register the group again", register, valid, 1, nil},
			{"status of a missing group", linux.IORING_REGISTER_PBUF_STATUS, status(2), 1, linuxerr.ENOENT},
			{"status of a PROVIDE_BUFFERS group", linux.IORING_REGISTER_PBUF_STATUS, status(3), 1, linuxerr.EINVAL},
		})
	})
}

// TestIOUringBufRingSelectsAtWake verifies that an armed READ holds no buffer
// of a guest buffer ring while it waits.
func TestIOUringBufRingSelectsAtWake(t *testing.T) {
	runRingTest(t, "iouring-pbuf-wake", 0, func(r *ringRig) error {
		b, err := newGuestBufRing(r, 1, 4)
		if err != nil {
			return err
		}
		if err := b.publish(2, 16, 10); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := r.submitOnly(withUserData(selectReadSQE(rfd, noOffset, 16, 1), 1)); err != nil {
			return err
		}
		if err := b.expectHead("while the READ waits", 0); err != nil {
			return err
		}
		if err := writeTaskFD(r.task, wfd, "hello-pbuf"); err != nil {
			return err
		}
		if err := r.expectNext("READ", 1, bufferCQE(10, 10)); err != nil {
			return err
		}
		if err := b.expectHead("after the READ", 1); err != nil {
			return err
		}
		return expectUserBytes(r.task, "READ data", b.addr(0), "hello-pbuf")
	})
}

// TestIOUringBufRingSharedRing verifies that a task with another memory manager
// reads the entries of the buffer ring from the memory of the task that
// registered it, and stores data in its own memory.
func TestIOUringBufRingSharedRing(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-pbuf-shared")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	var peerData hostarch.Addr
	peer.run(t, func(task *kernel.Task) (err error) {
		peerData, err = mmapTaskAnonPages(task, 1)
		return err
	})
	var r *ringRig
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newRingRig(h, task, 0); err != nil {
			return err
		}
		b, err := newGuestBufRing(r, 2, 4)
		if err != nil {
			return err
		}
		if err := b.put(0, linux.IOUringBuf{Addr: uint64(peerData), Len: 64, Bid: 77}); err != nil {
			return err
		}
		return b.setTail(1)
	})
	ringFile := shareRing(t, h, r.taskRingHelper)
	defer ringFile.DecRef(h.k.SupervisorContext())
	peer.run(t, func(task *kernel.Task) error {
		ring, err := attachTaskRing(task, ringFile, r.params)
		if err != nil {
			return err
		}
		pr := &ringRig{taskRingHelper: ring, h: peer, arena: newUserArena(task, peer.scratch)}
		rfd, wfd, err := pr.pipe(0)
		if err != nil {
			return err
		}
		if err := writeTaskFD(task, wfd, "shared-ring"); err != nil {
			return err
		}
		if err := pr.expectCQE("READ of a peer", selectReadSQE(rfd, noOffset, 64, 2), bufferCQE(11, 77)); err != nil {
			return err
		}
		return expectUserBytes(task, "READ of a peer", uint64(peerData), "shared-ring")
	})
}
