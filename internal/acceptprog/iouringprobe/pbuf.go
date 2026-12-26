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

//go:build linux

package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for provided buffers from
// include/uapi/linux/io_uring.h.
const (
	ioRingRegisterPbufRing   = 22
	ioRingUnregisterPbufRing = 23
	ioRingRegisterPbufStatus = 26

	ioRingOffPbufRing  = 0x80000000
	ioRingOffPbufShift = 16

	iouPbufRingMmap = 1 << 0
	iouPbufRingInc  = 1 << 1
)

// pbufEntry is struct io_uring_buf. The Resv field of entry 0 is the tail of
// the ring.
type pbufEntry struct {
	Addr uint64
	Len  uint32
	Bid  uint16
	Resv uint16
}

// pbufReg is struct io_uring_buf_reg.
type pbufReg struct {
	RingAddr    uint64
	RingEntries uint32
	Bgid        uint16
	Flags       uint16
	Resv        [3]uint64
}

// pbufStatus is struct io_uring_buf_status.
type pbufStatus struct {
	BufGroup uint32
	Head     uint32
	Resv     [8]uint32
}

var pbufSubtests = []subtest{
	{"provide-remove", withOpRig(ioUringParams{}, testPbufProvideRemove)},
	{"buf-ring-user", withOpRig(ioUringParams{}, testPbufRingUser)},
	{"buf-ring-mmap", withOpRig(ioUringParams{}, testPbufRingMmap)},
	{"pbuf-status", withOpRig(ioUringParams{}, testPbufStatus)},
	{"select-read", withOpRig(ioUringParams{}, testPbufSelectRead)},
	{"read-multishot", withOpRig(ioUringParams{}, testPbufReadMultishot)},
	{"read-multishot-errors", withOpRig(ioUringParams{}, testPbufReadMultishotErrors)},
	{"read-multishot-full-cq", withOpRig(ioUringParams{Flags: ioRingSetupCQSize, CQEntries: 16}, testPbufReadMultishotFullCQ)},
}

// provideOp returns a PROVIDE_BUFFERS of n buffers of size bytes from bid.
func provideOp(addr uint64, size uint32, n int32, bgid uint16, bid uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpProvideBuffers, FD: n, Addr: addr, Len: size, BufIndex: bgid, Off: bid}
}

func removeOp(n int32, bgid uint16) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpRemoveBuffers, FD: n, BufIndex: bgid}
}

// selectOp returns a read at off with a buffer from group bgid.
func selectOp(op uint8, fd int, n uint32, bgid uint16, off uint64) ioUringSQE {
	return ioUringSQE{Opcode: op, Flags: ioSQEBufferSelect, FD: int32(fd), Len: n, BufIndex: bgid, Off: off}
}

// bufCQE is the CQE of a read of n bytes into buffer bid.
func bufCQE(n int32, bid uint32, flags uint32) ioUringCQE {
	return ioUringCQE{Res: n, Flags: bid<<ioRingCQEBufferShift | ioRingCQEFBuffer | flags}
}

// bufRing is a provided buffer ring in guest memory.
type bufRing struct {
	entries []pbufEntry
	tail    uint16
}

// add appends a buffer and publishes the tail.
func (b *bufRing) add(addr uint64, n uint32, bid uint16) {
	e := &b.entries[int(b.tail)&(len(b.entries)-1)]
	e.Addr, e.Len, e.Bid = addr, n, bid
	b.tail++
	// The tail shares a 32-bit word with the bid of entry 0, and only this
	// function writes the word.
	word := (*uint32)(unsafe.Pointer(&b.entries[0].Bid))
	atomic.StoreUint32(word, uint32(b.entries[0].Bid)|uint32(b.tail)<<16)
}

func (g *opRig) registerBufRing(reg pbufReg) error {
	if _, errno := g.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return errno
	}
	return nil
}

func (g *opRig) unregisterBufRing(bgid uint16) error {
	reg := pbufReg{Bgid: bgid}
	if _, errno := g.register(ioRingUnregisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return errno
	}
	return nil
}

// userBufRing registers a ring of n entries in the memory of g.
func (g *opRig) userBufRing(n int, bgid uint16) (*bufRing, error) {
	page, addr := g.allocPage()
	if err := g.registerBufRing(pbufReg{RingAddr: addr, RingEntries: uint32(n), Bgid: bgid}); err != nil {
		return nil, fmt.Errorf("REGISTER_PBUF_RING: %w", err)
	}
	return &bufRing{entries: unsafe.Slice((*pbufEntry)(unsafe.Pointer(&page[0])), n)}, nil
}

// expectHead compares the consumed count of a buffer ring.
func (g *opRig) expectHead(step string, bgid, want uint32) error {
	st := pbufStatus{BufGroup: bgid}
	if _, errno := g.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != 0 {
		return fmt.Errorf("%s: REGISTER_PBUF_STATUS: %w", step, errno)
	}
	if st.Head != want {
		return fmt.Errorf("%s: head = %d, want %d", step, st.Head, want)
	}
	return nil
}

func testPbufProvideRemove(g *opRig) error {
	_, addr := g.alloc(4 * 32)
	if err := g.steps([]opStep{
		{"zero buffers", provideOp(addr, 32, 0, 7, 0), -int32(unix.E2BIG)},
		{"zero length", provideOp(addr, 0, 1, 7, 0), -int32(unix.EINVAL)},
		{"last bid above 65535", provideOp(addr, 32, 2, 7, 65535), -int32(unix.EINVAL)},
		{"address overflow", provideOp(math.MaxUint64-16, 32, 2, 7, 0), -int32(unix.EOVERFLOW)},
		{"unknown group", removeOp(1, 99), -int32(unix.ENOENT)},
		{"four buffers", provideOp(addr, 32, 4, 7, 10), 0},
	}); err != nil {
		return err
	}
	if err := g.registerBufRing(pbufReg{RingEntries: 4, Bgid: 7, Flags: iouPbufRingMmap}); !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("REGISTER_PBUF_RING of a group in use: %w, want EEXIST", err)
	}
	return g.steps([]opStep{
		{"remove two of four", removeOp(2, 7), 2},
		{"remove five of two", removeOp(5, 7), 2},
		{"remove from an empty group", removeOp(1, 7), 0},
	})
}

func testPbufRingUser(g *opRig) error {
	_, ringAddr := g.allocPage()
	for _, tc := range []struct {
		name string
		reg  pbufReg
	}{
		{"IOU_PBUF_RING_INC", pbufReg{RingAddr: ringAddr, RingEntries: 4, Bgid: 1, Flags: iouPbufRingInc}},
		{"six entries", pbufReg{RingAddr: ringAddr, RingEntries: 6, Bgid: 1}},
	} {
		if err := g.registerBufRing(tc.reg); !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("%s: %w, want EINVAL", tc.name, err)
		}
	}
	ring, err := g.userBufRing(4, 1)
	if err != nil {
		return err
	}
	if err := g.registerBufRing(pbufReg{RingAddr: ringAddr, RingEntries: 4, Bgid: 1}); !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("second registration: %w, want EEXIST", err)
	}
	fd, err := g.file("user-ring-ok")
	if err != nil {
		return err
	}
	buf, addr := g.alloc(32)
	read := selectOp(ioRingOpRead, fd, 32, 1, 0)
	if err := g.steps([]opStep{
		{"REMOVE_BUFFERS from a ring", removeOp(1, 1), -int32(unix.EINVAL)},
		{"unknown group", selectOp(ioRingOpRead, fd, 32, 9, 0), -int32(unix.ENOBUFS)},
		{"empty ring", read, -int32(unix.ENOBUFS)},
	}); err != nil {
		return err
	}
	ring.add(addr, 32, 42)
	if err := g.submit(read); err != nil {
		return err
	}
	if err := g.next("READ with a ring buffer", bufCQE(12, 42, 0)); err != nil {
		return err
	}
	if err := expectMem("READ with a ring buffer", buf, "user-ring-ok"); err != nil {
		return err
	}
	if err := g.unregisterBufRing(1); err != nil {
		return fmt.Errorf("UNREGISTER_PBUF_RING: %w", err)
	}
	if err := g.unregisterBufRing(1); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("second UNREGISTER_PBUF_RING: %w, want ENOENT", err)
	}
	return g.registerBufRing(pbufReg{RingAddr: ringAddr, RingEntries: 4, Bgid: 1})
}

func testPbufRingMmap(g *opRig) error {
	const entries, bgid = 8, 3
	bad := pbufReg{RingAddr: uint64(os.Getpagesize()), RingEntries: entries, Bgid: bgid, Flags: iouPbufRingMmap}
	if err := g.registerBufRing(bad); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("IOU_PBUF_RING_MMAP with an address: %w, want EINVAL", err)
	}
	if err := g.registerBufRing(pbufReg{RingEntries: entries, Bgid: bgid, Flags: iouPbufRingMmap}); err != nil {
		return fmt.Errorf("REGISTER_PBUF_RING: %w", err)
	}
	mem, err := unix.Mmap(g.fd, ioRingOffPbufRing|bgid<<ioRingOffPbufShift, os.Getpagesize(),
		unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap of the buffer ring: %w", err)
	}
	return errors.Join(g.useMmapBufRing(mem, entries, bgid), unix.Munmap(mem))
}

func (g *opRig) useMmapBufRing(mem []byte, entries int, bgid uint16) error {
	ring := &bufRing{entries: unsafe.Slice((*pbufEntry)(unsafe.Pointer(&mem[0])), entries)}
	buf, addr := g.alloc(32)
	ring.add(addr, 32, 77)
	fd, err := g.file("mmap-ring-ok")
	if err != nil {
		return err
	}
	if err := g.submit(selectOp(ioRingOpRead, fd, 32, bgid, 0)); err != nil {
		return err
	}
	if err := g.next("READ with a ring buffer", bufCQE(12, 77, 0)); err != nil {
		return err
	}
	if err := expectMem("READ with a ring buffer", buf, "mmap-ring-ok"); err != nil {
		return err
	}
	if err := g.unregisterBufRing(bgid); err != nil {
		return fmt.Errorf("UNREGISTER_PBUF_RING: %w", err)
	}
	// The mapping keeps the memory after the group is gone.
	ring.add(addr, 32, 78)
	return nil
}

func testPbufStatus(g *opRig) error {
	_, addr := g.alloc(2 * 32)
	if err := g.step("legacy group", provideOp(addr, 32, 1, 6, 0), 0); err != nil {
		return err
	}
	for bgid, want := range map[uint32]unix.Errno{5: unix.ENOENT, 6: unix.EINVAL} {
		st := pbufStatus{BufGroup: bgid}
		if _, errno := g.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != want {
			return fmt.Errorf("REGISTER_PBUF_STATUS of group %d: errno = %d, want %d", bgid, int(errno), int(want))
		}
	}
	ring, err := g.userBufRing(4, 5)
	if err != nil {
		return err
	}
	ring.add(addr, 32, 1)
	ring.add(addr+32, 32, 2)
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.submit(selectOp(ioRingOpRead, rfd, 32, 5, 0)); err != nil {
		return err
	}
	if err := g.expectHead("a waiting READ holds no buffer", 5, 0); err != nil {
		return err
	}
	if err := writeAll(wfd, "abc"); err != nil {
		return err
	}
	if err := g.next("READ after the write", bufCQE(3, 1, 0)); err != nil {
		return err
	}
	return g.expectHead("one buffer used", 5, 1)
}

func testPbufSelectRead(g *opRig) error {
	fd, err := g.file("ABCDEFGHIJKLMNOP")
	if err != nil {
		return err
	}
	pool, addr := g.alloc(4 * 32)
	write := selectOp(ioRingOpWrite, fd, 4, 8, 0)
	if err := g.steps([]opStep{
		{"four buffers", provideOp(addr, 32, 4, 8, 20), 0},
		{"WRITE with IOSQE_BUFFER_SELECT", write, -int32(unix.EOPNOTSUPP)},
	}); err != nil {
		return err
	}
	for i, tc := range []struct {
		name string
		n    uint32
		off  uint64
		want string
	}{
		{"length below the buffer size", 6, 0, "ABCDEF"},
		{"length 0 takes the buffer size", 0, 6, "GHIJKLMNOP"},
		{"end of file uses a buffer", 32, 16, ""},
		{"buffer after the end of file", 4, 0, "ABCD"},
	} {
		if err := g.submit(selectOp(ioRingOpRead, fd, tc.n, 8, tc.off)); err != nil {
			return err
		}
		if err := g.next(tc.name, bufCQE(int32(len(tc.want)), uint32(20+i), 0)); err != nil {
			return err
		}
		if err := expectMem(tc.name, pool[32*i:], tc.want); err != nil {
			return err
		}
	}
	return nil
}

func testPbufReadMultishot(g *opRig) error {
	const bgid, size = 10, 8
	ring, err := g.userBufRing(8, bgid)
	if err != nil {
		return err
	}
	pool, addr := g.alloc(8 * size)
	add := func(bid uint16) { ring.add(addr+uint64(bid)*size, size, bid) }
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	for bid := range uint16(3) {
		add(bid)
	}
	read := selectOp(ioRingOpReadMultishot, rfd, 0, bgid, 0)
	if err := g.submit(read); err != nil {
		return err
	}
	if err := writeAll(wfd, "0123456789"); err != nil {
		return err
	}
	if err := errors.Join(
		g.next("first buffer", bufCQE(8, 0, ioRingCQEFMore)),
		g.next("second buffer", bufCQE(2, 1, ioRingCQEFMore)),
		g.quiet("empty pipe"),
		expectMem("two buffers", pool, "0123456789"),
	); err != nil {
		return err
	}
	if err := writeAll(wfd, "abcdefgh"); err != nil {
		return err
	}
	if err := errors.Join(
		g.next("third buffer", bufCQE(8, 2, ioRingCQEFMore)),
		g.next("empty group", ioUringCQE{Res: -int32(unix.ENOBUFS)}),
	); err != nil {
		return err
	}

	add(3)
	add(4)
	if err := writeAll(wfd, "boom"); err != nil {
		return err
	}
	if err := g.submit(read); err != nil {
		return err
	}
	if err := g.next("new request", bufCQE(4, 3, ioRingCQEFMore)); err != nil {
		return err
	}
	if err := g.closeFD(wfd); err != nil {
		return err
	}
	if err := g.next("end of file", ioUringCQE{}); err != nil {
		return err
	}
	return g.expectHead("the end of file returns its buffer", bgid, 4)
}

func testPbufReadMultishotErrors(g *opRig) error {
	fd, err := g.file("data")
	if err != nil {
		return err
	}
	_, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	_, addr := g.alloc(32)
	noSelect := selectOp(ioRingOpReadMultishot, fd, 0, 11, 0)
	noSelect.Flags = 0
	length := selectOp(ioRingOpReadMultishot, fd, 4, 11, 0)
	length.Addr = addr
	return g.steps([]opStep{
		{"two legacy buffers", provideOp(addr, 16, 2, 11, 0), 0},
		{"without IOSQE_BUFFER_SELECT", noSelect, -int32(unix.EINVAL)},
		{"with an address", length, -int32(unix.EINVAL)},
		{"regular file", selectOp(ioRingOpReadMultishot, fd, 0, 11, 0), -int32(unix.EBADFD)},
		{"write end of a pipe", selectOp(ioRingOpReadMultishot, wfd, 0, 11, 0), -int32(unix.EBADF)},
	})
}

// testPbufReadMultishotFullCQ reads more buffers than the CQ has entries. The
// request ends without IORING_CQE_F_MORE and loses no data.
func testPbufReadMultishotFullCQ(g *opRig) error {
	const bgid, size, buffers = 12, 4, 32
	ring, err := g.userBufRing(buffers, bgid)
	if err != nil {
		return err
	}
	pool, addr := g.alloc(buffers * size)
	for bid := range uint16(buffers) {
		ring.add(addr+uint64(bid)*size, size, bid)
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	data := make([]byte, buffers*size)
	for i := range data {
		data[i] = 'A' + byte(i/size)
	}
	if err := writeAll(wfd, string(data)); err != nil {
		return err
	}
	if err := g.submit(selectOp(ioRingOpReadMultishot, rfd, 0, bgid, 0)); err != nil {
		return err
	}
	for bid := range uint32(buffers) {
		cqes, err := probeWaitCQE(g.probeRing, 1)
		if err != nil {
			return fmt.Errorf("CQE %d: %w", bid, err)
		}
		if want := bufCQE(size, bid, cqes[0].Flags&ioRingCQEFMore); cqes[0] != want {
			return fmt.Errorf("CQE %d = %+v, want %+v", bid, cqes[0], want)
		}
		if cqes[0].Flags&ioRingCQEFMore != 0 {
			continue
		}
		if bid < g.params.CQEntries {
			return fmt.Errorf("the request ended at CQE %d, want a full CQ of %d entries", bid, g.params.CQEntries)
		}
		n := int(bid+1) * size
		return errors.Join(
			expectMem("buffers", pool, string(data[:n])),
			expectRead("rest of the pipe", rfd, string(data[n:min(len(data), n+64)])),
		)
	}
	return errors.New("the request did not end after the CQ was full")
}
