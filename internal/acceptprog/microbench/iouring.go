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

//go:build linux && (amd64 || arm64)

package main

// The io_uring benchmarks use raw system calls and their own transcription of
// include/uapi/linux/io_uring.h, as iouringprobe does.

import (
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Linux system call numbers on amd64 and arm64.
const (
	sysIOUringSetup    = 425
	sysIOUringEnter    = 426
	sysIOUringRegister = 427
)

const (
	ioRingSetupSQPoll    = 1 << 1
	ioRingSetupNoSQArray = 1 << 16

	ioRingFeatSingleMMap = 1 << 0

	ioRingEnterGetEvents = 1 << 0
	ioRingEnterSQWakeup  = 1 << 1

	ioRingSQNeedWakeup = 1 << 0

	ioRingOffSQRing = 0
	ioRingOffSQEs   = 0x10000000

	ioSQEFixedFile = 1 << 0
	ioSQEIOLink    = 1 << 2

	ioRingOpNOP       = 0
	ioRingOpReadFixed = 4
	ioRingOpRead      = 22
	ioRingOpWrite     = 23

	ioRingRegisterBuffers = 0
	ioRingRegisterFiles   = 2

	// ringEntries is the SQ size of every ring.
	ringEntries = 64
)

type ioSQRingOffsets struct {
	Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
	UserAddr                                                        uint64
}

type ioCQRingOffsets struct {
	Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
	UserAddr                                                        uint64
}

type ioUringParams struct {
	SQEntries, CQEntries, Flags, SQThreadCPU, SQThreadIdle, Features, WQFd uint32
	Resv                                                                   [3]uint32
	SQOff                                                                  ioSQRingOffsets
	CQOff                                                                  ioCQRingOffsets
}

type ioUringSQE struct {
	Opcode      uint8
	Flags       uint8
	IOPrio      uint16
	FD          int32
	Off         uint64
	Addr        uint64
	Len         uint32
	OpFlags     uint32
	UserData    uint64
	BufIndex    uint16
	Personality uint16
	SpliceFD    int32
	Addr3       uint64
	Pad2        uint64
}

type ioUringCQE struct {
	UserData uint64
	Res      int32
	Flags    uint32
}

// ring is one io_uring instance that one thread drives.
type ring struct {
	fd     int
	p      ioUringParams
	rings  []byte
	sqes   []byte
	sqTail uint32
	cqHead uint32
}

func newRing(flags uint32) (*ring, error) {
	r := &ring{p: ioUringParams{Flags: flags | ioRingSetupNoSQArray}}
	fd, _, errno := syscall.RawSyscall(sysIOUringSetup, ringEntries, uintptr(unsafe.Pointer(&r.p)), 0)
	if errno != 0 {
		return nil, fmt.Errorf("io_uring_setup(%d, %#x): %w", ringEntries, flags, errno)
	}
	r.fd = int(fd)
	if err := r.mmap(); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *ring) mmap() error {
	if r.p.Features&ioRingFeatSingleMMap == 0 {
		return errors.New("io_uring_setup: IORING_FEAT_SINGLE_MMAP is missing")
	}
	const prot = syscall.PROT_READ | syscall.PROT_WRITE
	size := int(r.p.CQOff.Cqes) + int(r.p.CQEntries)*int(unsafe.Sizeof(ioUringCQE{}))
	var err error
	if r.rings, err = syscall.Mmap(r.fd, ioRingOffSQRing, size, prot, syscall.MAP_SHARED); err != nil {
		return fmt.Errorf("mmap the rings: %w", err)
	}
	size = int(r.p.SQEntries) * int(unsafe.Sizeof(ioUringSQE{}))
	if r.sqes, err = syscall.Mmap(r.fd, ioRingOffSQEs, size, prot, syscall.MAP_SHARED); err != nil {
		return fmt.Errorf("mmap the SQEs: %w", err)
	}
	return nil
}

func (r *ring) close() {
	if r.sqes != nil {
		syscall.Munmap(r.sqes)
	}
	if r.rings != nil {
		syscall.Munmap(r.rings)
	}
	syscall.Close(r.fd)
}

// word returns the ring word at offset off.
func (r *ring) word(off uint32) *uint32 {
	return (*uint32)(unsafe.Pointer(&r.rings[off]))
}

// cqReady returns the number of CQEs that the ring holds for the reader.
func (r *ring) cqReady() uint32 {
	return atomic.LoadUint32(r.word(r.p.CQOff.Tail)) - r.cqHead
}

// push writes one SQE into the next free slot. submitAndReap publishes it.
func (r *ring) push(sqe ioUringSQE) {
	slot := r.sqTail & (r.p.SQEntries - 1)
	*(*ioUringSQE)(unsafe.Pointer(&r.sqes[uintptr(slot)*unsafe.Sizeof(sqe)])) = sqe
	r.sqTail++
}

// submitAndReap publishes the pushed SQEs, waits for n CQEs, and checks that
// each result equals want.
//
// io_uring_enter can return earlier: a short submission returns at once, and an
// interrupted wait returns the submitted count or EINTR. So the loop reads the
// SQ head and the CQ tail after every return and submits what is still pending.
// It wakes an idle SQPOLL poller while SQEs are pending. A wait that submits
// nothing, returns 0, and leaves the CQ empty breaks the contract of
// io_cqring_wait, so it fails the benchmark.
func (r *ring) submitAndReap(n uint32, want int32) error {
	atomic.StoreUint32(r.word(r.p.SQOff.Tail), r.sqTail)
	for r.cqReady() < n {
		pending := r.sqTail - atomic.LoadUint32(r.word(r.p.SQOff.Head))
		flags := uintptr(ioRingEnterGetEvents)
		if r.p.Flags&ioRingSetupSQPoll != 0 && pending > 0 && atomic.LoadUint32(r.word(r.p.SQOff.Flags))&ioRingSQNeedWakeup != 0 {
			flags |= ioRingEnterSQWakeup
		}
		_, _, errno := syscall.Syscall6(sysIOUringEnter, uintptr(r.fd), uintptr(pending), uintptr(n), flags, 0, 0)
		if errno != 0 && errno != syscall.EINTR {
			return fmt.Errorf("io_uring_enter(%d, %d, %#x): %w", pending, n, flags, errno)
		}
		if errno == 0 && pending == 0 && r.cqReady() == 0 {
			return fmt.Errorf("io_uring_enter(0, %d, %#x) = 0 with an empty CQ", n, flags)
		}
	}
	for range n {
		off := uintptr(r.p.CQOff.Cqes) + uintptr(r.cqHead&(r.p.CQEntries-1))*unsafe.Sizeof(ioUringCQE{})
		if cqe := *(*ioUringCQE)(unsafe.Pointer(&r.rings[off])); cqe.Res != want {
			return fmt.Errorf("CQE user_data %d res %d, want %d", cqe.UserData, cqe.Res, want)
		}
		r.cqHead++
	}
	atomic.StoreUint32(r.word(r.p.CQOff.Head), r.cqHead)
	return nil
}

func (r *ring) register(op uintptr, arg unsafe.Pointer, n uintptr) error {
	if _, _, errno := syscall.Syscall6(sysIOUringRegister, uintptr(r.fd), op, uintptr(arg), n, 0, 0); errno != 0 {
		return fmt.Errorf("io_uring_register(%d): %w", op, errno)
	}
	return nil
}

func addrOf(b []byte) uint64 {
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

// inBatches pushes n SQEs in batches of at most qd and reaps each batch. sqe
// returns the SQE of op i. Each CQE must have the result want.
func (r *ring) inBatches(n, qd int, want int32, sqe func(i int) ioUringSQE) error {
	for done := 0; done < n; {
		count := min(qd, n-done)
		for i := range count {
			r.push(sqe(done + i))
		}
		if err := r.submitAndReap(uint32(count), want); err != nil {
			return err
		}
		done += count
	}
	return nil
}

// uringNop submits NOP SQEs in batches of batch. One op is one SQE.
func uringNop(batch int) benchSetup {
	return func() (func(n int) error, func(), error) {
		r, err := newRing(0)
		if err != nil {
			return nil, nil, err
		}
		return func(n int) error {
			return r.inBatches(n, batch, 0, func(i int) ioUringSQE {
				return ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(i)}
			})
		}, r.close, nil
	}
}

// uringFileOpts selects the variant of a file benchmark.
type uringFileOpts struct {
	opcode     uint8
	qd         int
	setupFlags uint32
}

// uringFile transfers 4 KiB blocks with qd SQEs for each io_uring_enter call.
// One op is one SQE. Op i uses block and buffer i mod ioSlots, as syscallFile
// does. READ_FIXED also uses a registered file and registered buffers.
func uringFile(o uringFileOpts) benchSetup {
	return func() (func(n int) error, func(), error) {
		f, err := openIOFile()
		if err != nil {
			return nil, nil, err
		}
		r, err := newRing(o.setupFlags)
		if err != nil {
			f.close()
			return nil, nil, err
		}
		cleanup := func() {
			r.close()
			f.close()
		}
		fixed := o.opcode == ioRingOpReadFixed
		if fixed {
			if err := registerIOFile(r, f); err != nil {
				cleanup()
				return nil, nil, err
			}
		}
		return func(n int) error {
			return r.inBatches(n, o.qd, ioSize, func(i int) ioUringSQE {
				slot := i % ioSlots
				sqe := ioUringSQE{
					Opcode:   o.opcode,
					FD:       int32(f.fd),
					Off:      uint64(slot * ioSize),
					Addr:     addrOf(f.buf(slot)),
					Len:      ioSize,
					UserData: uint64(i),
				}
				if fixed {
					sqe.FD, sqe.Flags, sqe.BufIndex = 0, ioSQEFixedFile, uint16(slot)
				}
				return sqe
			})
		}, cleanup, nil
	}
}

// registerIOFile registers the descriptor of f as fixed file 0 and each buffer
// of f as fixed buffer i.
func registerIOFile(r *ring, f *ioFile) error {
	fd := int32(f.fd)
	if err := r.register(ioRingRegisterFiles, unsafe.Pointer(&fd), 1); err != nil {
		return err
	}
	var iovs [ioSlots]syscall.Iovec
	for i := range iovs {
		iovs[i].Base = &f.buf(i)[0]
		iovs[i].SetLen(ioSize)
	}
	return r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), ioSlots)
}

// uringPipeEcho is pipeEcho with one ring on each thread. The first thread
// links a WRITE to p1 with a READ from p2; the second links a READ from p1 with
// a WRITE to p2. So a round trip takes one io_uring_enter call on each thread,
// where pipeEcho makes two system calls on each.
func uringPipeEcho() (func(n int) error, func(), error) {
	p, err := openEchoPipes()
	if err != nil {
		return nil, nil, err
	}
	// Both rings exist before a side starts, so a setup error never leaves one
	// side waiting for a peer that does not run.
	ra, err := newRing(0)
	if err != nil {
		p.close()
		return nil, nil, err
	}
	rb, err := newRing(0)
	if err != nil {
		ra.close()
		p.close()
		return nil, nil, err
	}
	sqe := func(op uint8, fd int, buf []byte) ioUringSQE {
		return ioUringSQE{Opcode: op, FD: int32(fd), Addr: addrOf(buf), Len: echoLen, UserData: uint64(op)}
	}
	linked := func(r *ring, first, second ioUringSQE) error {
		first.Flags |= ioSQEIOLink
		r.push(first)
		r.push(second)
		return r.submitAndReap(2, echoLen)
	}
	op := func(n int) error {
		aw, ar, br, bw := p.p1[1], p.p2[0], p.p1[0], p.p2[1]
		return p.run(func() error {
			for k := range n {
				fillRound(p.send, k)
				clear(p.recv)
				if err := linked(ra, sqe(ioRingOpWrite, aw, p.send), sqe(ioRingOpRead, ar, p.recv)); err != nil {
					return err
				}
				if err := checkRound(p.recv, k); err != nil {
					return err
				}
			}
			return nil
		}, func() error {
			for k := range n {
				if err := linked(rb, sqe(ioRingOpRead, br, p.echo), sqe(ioRingOpWrite, bw, p.echo)); err != nil {
					return err
				}
				if err := checkRound(p.echo, k); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return op, func() {
		ra.close()
		rb.close()
		p.close()
	}, nil
}
