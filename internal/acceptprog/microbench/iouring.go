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
// include/uapi/linux/io_uring.h, as iouringprobe does. Each one has a plain
// system call benchmark that does the same work. When io_uring_setup returns
// ENOSYS, the program prints MICROBENCH_SKIP for each io_uring benchmark, and
// the host harness records a skip.

import (
	"errors"
	"fmt"
	"strings"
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
	ioRingOffCQRing = 0x8000000
	ioRingOffSQEs   = 0x10000000

	ioSQEFixedFile = 1 << 0
	ioSQEIOLink    = 1 << 2

	ioRingOpNOP       = 0
	ioRingOpReadFixed = 4
	ioRingOpRead      = 22
	ioRingOpWrite     = 23

	ioRingRegisterBuffers = 0
	ioRingRegisterFiles   = 2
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

// errNoIOUring reports that the sandbox does not offer io_uring.
var errNoIOUring = errors.New("io_uring_setup: ENOSYS")

// ring is one io_uring instance that one thread drives.
type ring struct {
	fd     int
	p      ioUringParams
	sq     []byte
	cq     []byte
	sqes   []byte
	single bool
	sqTail uint32
	cqHead uint32
}

func newRing(entries, flags uint32) (*ring, error) {
	r := &ring{p: ioUringParams{Flags: flags | ioRingSetupNoSQArray}}
	fd, _, errno := syscall.RawSyscall(sysIOUringSetup, uintptr(entries), uintptr(unsafe.Pointer(&r.p)), 0)
	if errno == syscall.ENOSYS {
		return nil, errNoIOUring
	}
	if errno != 0 {
		return nil, fmt.Errorf("io_uring_setup(%d, %#x): %v", entries, flags, errno)
	}
	r.fd = int(fd)
	sqSize := int(r.p.SQOff.Array)
	if r.p.Flags&ioRingSetupNoSQArray != 0 {
		sqSize = int(r.p.CQOff.Cqes)
	}
	cqSize := int(r.p.CQOff.Cqes) + int(r.p.CQEntries)*int(unsafe.Sizeof(ioUringCQE{}))
	var err error
	if r.p.Features&ioRingFeatSingleMMap != 0 {
		r.single = true
		if r.sq, err = mmapRing(r.fd, ioRingOffSQRing, max(sqSize, cqSize)); err != nil {
			r.close()
			return nil, err
		}
		r.cq = r.sq
	} else {
		if r.sq, err = mmapRing(r.fd, ioRingOffSQRing, sqSize); err != nil {
			r.close()
			return nil, err
		}
		if r.cq, err = mmapRing(r.fd, ioRingOffCQRing, cqSize); err != nil {
			r.close()
			return nil, err
		}
	}
	if r.sqes, err = mmapRing(r.fd, ioRingOffSQEs, int(r.p.SQEntries)*int(unsafe.Sizeof(ioUringSQE{}))); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func mmapRing(fd int, off int64, size int) ([]byte, error) {
	mem, err := syscall.Mmap(fd, off, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap ring offset %#x (%d bytes): %w", off, size, err)
	}
	return mem, nil
}

func (r *ring) close() {
	if r.sqes != nil {
		syscall.Munmap(r.sqes)
	}
	if r.cq != nil && !r.single {
		syscall.Munmap(r.cq)
	}
	if r.sq != nil {
		syscall.Munmap(r.sq)
	}
	syscall.Close(r.fd)
}

func word(mem []byte, off uint32) *uint32 {
	return (*uint32)(unsafe.Pointer(&mem[off]))
}

// push writes one SQE into the next free slot. submit publishes it.
func (r *ring) push(sqe ioUringSQE) {
	slot := r.sqTail & (r.p.SQEntries - 1)
	*(*ioUringSQE)(unsafe.Pointer(&r.sqes[uintptr(slot)*unsafe.Sizeof(sqe)])) = sqe
	r.sqTail++
}

// submitAndWait publishes the pushed SQEs and waits for want CQEs, as
// io_uring_submit_and_wait does in liburing.
func (r *ring) submitAndWait(toSubmit, want uint32) error {
	atomic.StoreUint32(word(r.sq, r.p.SQOff.Tail), r.sqTail)
	flags := uintptr(ioRingEnterGetEvents)
	if r.p.Flags&ioRingSetupSQPoll != 0 && atomic.LoadUint32(word(r.sq, r.p.SQOff.Flags))&ioRingSQNeedWakeup != 0 {
		flags |= ioRingEnterSQWakeup
	}
	for {
		_, _, errno := syscall.Syscall6(sysIOUringEnter, uintptr(r.fd), uintptr(toSubmit), uintptr(want), flags, 0, 0)
		if errno == syscall.EINTR {
			// The SQEs are consumed; only the wait is left.
			toSubmit = 0
			continue
		}
		if errno != 0 {
			return fmt.Errorf("io_uring_enter(%d, %d): %v", toSubmit, want, errno)
		}
		return nil
	}
}

// reap consumes n CQEs and checks that each result equals want.
func (r *ring) reap(n uint32, want int32) error {
	tail := atomic.LoadUint32(word(r.cq, r.p.CQOff.Tail))
	if tail-r.cqHead < n {
		return fmt.Errorf("CQ holds %d entries, want %d", tail-r.cqHead, n)
	}
	for range n {
		off := uintptr(r.p.CQOff.Cqes) + uintptr(r.cqHead&(r.p.CQEntries-1))*unsafe.Sizeof(ioUringCQE{})
		cqe := *(*ioUringCQE)(unsafe.Pointer(&r.cq[off]))
		if cqe.Res != want {
			return fmt.Errorf("CQE user_data %d res %d, want %d", cqe.UserData, cqe.Res, want)
		}
		r.cqHead++
	}
	atomic.StoreUint32(word(r.cq, r.p.CQOff.Head), r.cqHead)
	return nil
}

func (r *ring) register(op uint32, arg unsafe.Pointer, n uint32) error {
	_, _, errno := syscall.Syscall6(sysIOUringRegister, uintptr(r.fd), uintptr(op), uintptr(arg), uintptr(n), 0, 0)
	if errno != 0 {
		return fmt.Errorf("io_uring_register(%d): %v", op, errno)
	}
	return nil
}

// ioUringAvailable reports whether io_uring_setup works. It returns
// errNoIOUring on ENOSYS.
func ioUringAvailable() error {
	r, err := newRing(1, 0)
	if err != nil {
		return err
	}
	r.close()
	return nil
}

// isIOUringCase reports whether name is an io_uring benchmark.
func isIOUringCase(name string) bool {
	return strings.HasPrefix(name, "uring_")
}

const (
	ioSize  = 4096
	ioSlots = 32
)

// ioFile is a file of ioSlots blocks of ioSize bytes, and one buffer for each
// block. The file lives in the scratch directory of the guest.
type ioFile struct {
	fd   int
	bufs []byte
}

func openIOFile(path string) (*ioFile, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	f := &ioFile{fd: fd, bufs: make([]byte, ioSlots*ioSize)}
	for i := range f.bufs {
		f.bufs[i] = byte(i)
	}
	if _, err := syscall.Pwrite(fd, f.bufs, 0); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return f, nil
}

func (f *ioFile) buf(i int) []byte {
	return f.bufs[i*ioSize : (i+1)*ioSize]
}

func (f *ioFile) close() {
	syscall.Close(f.fd)
}

// pread4k reads 4 KiB blocks at fixed offsets with pread64. It is the baseline
// of the uring_pread4k cases.
func pread4k(path string) func(n int) error {
	return func(n int) error {
		f, err := openIOFile(path)
		if err != nil {
			return err
		}
		defer f.close()
		for i := range n {
			slot := i % ioSlots
			if got, err := syscall.Pread(f.fd, f.buf(slot), int64(slot*ioSize)); err != nil || got != ioSize {
				return fmt.Errorf("pread64 = (%d, %v), want %d", got, err, ioSize)
			}
		}
		return nil
	}
}

// pwrite4k writes 4 KiB blocks at fixed offsets with pwrite64. It is the
// baseline of the uring_pwrite4k cases.
func pwrite4k(path string) func(n int) error {
	return func(n int) error {
		f, err := openIOFile(path)
		if err != nil {
			return err
		}
		defer f.close()
		for i := range n {
			slot := i % ioSlots
			if got, err := syscall.Pwrite(f.fd, f.buf(slot), int64(slot*ioSize)); err != nil || got != ioSize {
				return fmt.Errorf("pwrite64 = (%d, %v), want %d", got, err, ioSize)
			}
		}
		return nil
	}
}

// uringNop submits n NOP SQEs in batches of batch and reaps them. One op is
// one SQE.
func uringNop(batch int) func(n int) error {
	return func(n int) error {
		r, err := newRing(64, 0)
		if err != nil {
			return err
		}
		defer r.close()
		for done := 0; done < n; {
			k := min(batch, n-done)
			for i := range k {
				r.push(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(i)})
			}
			if err := r.submitAndWait(uint32(k), uint32(k)); err != nil {
				return err
			}
			if err := r.reap(uint32(k), 0); err != nil {
				return err
			}
			done += k
		}
		return nil
	}
}

// uringFileOpts selects the variant of a uring file benchmark.
type uringFileOpts struct {
	write  bool
	qd     int
	sqpoll bool
	// fixed registers the file and the buffers and uses READ_FIXED.
	fixed bool
}

// uringFile reads or writes 4 KiB blocks at fixed offsets, qd SQEs for each
// io_uring_enter call. One op is one SQE.
func uringFile(path string, o uringFileOpts) func(n int) error {
	return func(n int) error {
		f, err := openIOFile(path)
		if err != nil {
			return err
		}
		defer f.close()
		var flags uint32
		if o.sqpoll {
			flags = ioRingSetupSQPoll
		}
		r, err := newRing(64, flags)
		if err != nil {
			return err
		}
		defer r.close()
		if o.fixed {
			fds := []int32{int32(f.fd)}
			if err := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1); err != nil {
				return err
			}
			iovs := make([]syscall.Iovec, ioSlots)
			for i := range iovs {
				iovs[i].Base = &f.buf(i)[0]
				iovs[i].SetLen(ioSize)
			}
			if err := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), ioSlots); err != nil {
				return err
			}
		}
		opcode := uint8(ioRingOpRead)
		if o.write {
			opcode = ioRingOpWrite
		}
		for done := 0; done < n; {
			k := min(o.qd, n-done)
			for i := range k {
				sqe := ioUringSQE{
					Opcode:   opcode,
					FD:       int32(f.fd),
					Off:      uint64(i * ioSize),
					Addr:     uint64(uintptr(unsafe.Pointer(&f.buf(i)[0]))),
					Len:      ioSize,
					UserData: uint64(i),
				}
				if o.fixed {
					sqe.Opcode = ioRingOpReadFixed
					sqe.FD = 0
					sqe.Flags = ioSQEFixedFile
					sqe.BufIndex = uint16(i)
				}
				r.push(sqe)
			}
			if err := r.submitAndWait(uint32(k), uint32(k)); err != nil {
				return err
			}
			if err := r.reap(uint32(k), ioSize); err != nil {
				return err
			}
			done += k
		}
		return nil
	}
}

// uringPipePingPong is pipePingPong with io_uring. Each thread owns one ring.
// The first thread links a WRITE to p1 with a READ from p2; the second links
// a READ from p1 with a WRITE to p2. One iteration is one round trip with one
// io_uring_enter call on each thread, where pipe_pingpong makes four system
// calls.
func uringPipePingPong(n int) error {
	var p1, p2 [2]int
	if err := syscall.Pipe(p1[:]); err != nil {
		return err
	}
	if err := syscall.Pipe(p2[:]); err != nil {
		return err
	}
	defer func() {
		for _, fd := range append(p1[:], p2[:]...) {
			syscall.Close(fd)
		}
	}()
	side := func(first, second ioUringSQE) func() error {
		return func() error {
			r, err := newRing(8, 0)
			if err != nil {
				return err
			}
			defer r.close()
			first.Flags |= ioSQEIOLink
			for range n {
				r.push(first)
				r.push(second)
				if err := r.submitAndWait(2, 2); err != nil {
					return err
				}
				if err := r.reap(2, 64); err != nil {
					return err
				}
			}
			return nil
		}
	}
	bufA := make([]byte, 64)
	bufB := make([]byte, 64)
	sqe := func(op uint8, fd int, buf []byte) ioUringSQE {
		return ioUringSQE{Opcode: op, FD: int32(fd), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 64, UserData: uint64(op)}
	}
	return pingPong(
		side(sqe(ioRingOpWrite, p1[1], bufA), sqe(ioRingOpRead, p2[0], bufA)),
		side(sqe(ioRingOpRead, p1[0], bufB), sqe(ioRingOpWrite, p2[1], bufB)),
	)
}
