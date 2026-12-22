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
	"fmt"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type probeRing struct {
	fd         int
	params     ioUringParams
	sqMem      []byte
	cqMem      []byte
	sqesMem    []byte
	singleMMap bool
}

func openRing(entries, flags, cqEntries uint32) (*probeRing, error) {
	params := ioUringParams{
		Flags:     flags,
		CQEntries: cqEntries,
	}
	fd, errno := rawSetup(entries, &params)
	if errno != 0 {
		return nil, fmt.Errorf("io_uring_setup(%d, flags=%#x): %w", entries, flags, errno)
	}
	return mapRing(fd, params)
}

// mapRing maps the rings and SQE array of the io_uring descriptor fd, which
// io_uring_setup returned with params. It closes fd on failure.
func mapRing(fd int, params ioUringParams) (*probeRing, error) {
	r := &probeRing{
		fd:     fd,
		params: params,
	}

	sqSize := ringRegionSizeSQ(&params)
	cqSize := ringRegionSizeCQ(&params)
	if params.Features&ioRingFeatSingleMMap != 0 {
		r.singleMMap = true
		mapSize := max(sqSize, cqSize)
		mem, err := unix.Mmap(fd, ioRingOffSQRing, mapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("mmap single ring (%d bytes): %w", mapSize, err)
		}
		r.sqMem = mem
		r.cqMem = mem
	} else {
		sqMem, err := unix.Mmap(fd, ioRingOffSQRing, sqSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("mmap sq ring (%d bytes): %w", sqSize, err)
		}
		cqMem, err := unix.Mmap(fd, ioRingOffCQRing, cqSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Munmap(sqMem)
			_ = unix.Close(fd)
			return nil, fmt.Errorf("mmap cq ring (%d bytes): %w", cqSize, err)
		}
		r.sqMem = sqMem
		r.cqMem = cqMem
	}

	sqesSize := int(params.SQEntries) * int(unsafe.Sizeof(ioUringSQE{}))
	sqesMem, err := unix.Mmap(fd, ioRingOffSQEs, sqesSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		r.Close()
		return nil, fmt.Errorf("mmap sqes (%d bytes): %w", sqesSize, err)
	}
	r.sqesMem = sqesMem
	return r, nil
}

func ringRegionSizeSQ(p *ioUringParams) int {
	if p.Flags&ioRingSetupNoSQArray != 0 {
		return int(p.CQOff.Cqes)
	}
	return int(p.SQOff.Array) + int(p.SQEntries)*4
}

func ringRegionSizeCQ(p *ioUringParams) int {
	return int(p.CQOff.Cqes) + int(p.CQEntries)*int(unsafe.Sizeof(ioUringCQE{}))
}

func (r *probeRing) Close() {
	if r.sqesMem != nil {
		_ = unix.Munmap(r.sqesMem)
		r.sqesMem = nil
	}
	if r.cqMem != nil && !r.singleMMap {
		_ = unix.Munmap(r.cqMem)
	}
	r.cqMem = nil
	if r.sqMem != nil {
		_ = unix.Munmap(r.sqMem)
		r.sqMem = nil
	}
	if r.fd >= 0 {
		_ = unix.Close(r.fd)
		r.fd = -1
	}
}

func u32Ptr(mem []byte, off uint32) *uint32 {
	return (*uint32)(unsafe.Pointer(&mem[off]))
}

func (r *probeRing) sqHead() uint32 { return atomic.LoadUint32(u32Ptr(r.sqMem, r.params.SQOff.Head)) }

func (r *probeRing) sqTail() uint32 { return atomic.LoadUint32(u32Ptr(r.sqMem, r.params.SQOff.Tail)) }

func (r *probeRing) setSQTail(v uint32) { atomic.StoreUint32(u32Ptr(r.sqMem, r.params.SQOff.Tail), v) }

func (r *probeRing) sqMask() uint32 {
	return atomic.LoadUint32(u32Ptr(r.sqMem, r.params.SQOff.RingMask))
}

func (r *probeRing) sqEntries() uint32 {
	return atomic.LoadUint32(u32Ptr(r.sqMem, r.params.SQOff.RingEntries))
}

func (r *probeRing) sqFlags() uint32 { return atomic.LoadUint32(u32Ptr(r.sqMem, r.params.SQOff.Flags)) }

func (r *probeRing) sqDropped() uint32 {
	return atomic.LoadUint32(u32Ptr(r.sqMem, r.params.SQOff.Dropped))
}

func (r *probeRing) cqHead() uint32 { return atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.Head)) }

func (r *probeRing) setCQHead(v uint32) { atomic.StoreUint32(u32Ptr(r.cqMem, r.params.CQOff.Head), v) }

func (r *probeRing) cqTail() uint32 { return atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.Tail)) }

func (r *probeRing) cqMask() uint32 {
	return atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.RingMask))
}

func (r *probeRing) cqEntries() uint32 {
	return atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.RingEntries))
}

func (r *probeRing) cqOverflow() uint32 {
	return atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.Overflow))
}

func (r *probeRing) cqFlags() uint32 { return atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.Flags)) }

func (r *probeRing) setCQFlags(v uint32) {
	atomic.StoreUint32(u32Ptr(r.cqMem, r.params.CQOff.Flags), v)
}

func (r *probeRing) setSQArray(slot, idx uint32) {
	off := r.params.SQOff.Array + (slot&r.sqMask())*4
	atomic.StoreUint32(u32Ptr(r.sqMem, off), idx)
}

func (r *probeRing) writeSQE(idx uint32, sqe ioUringSQE) {
	off := uintptr(idx&r.sqMask()) * unsafe.Sizeof(ioUringSQE{})
	dst := (*ioUringSQE)(unsafe.Pointer(&r.sqesMem[off]))
	*dst = sqe
}

func (r *probeRing) readCQE(seq uint32) ioUringCQE {
	off := uintptr(r.params.CQOff.Cqes) + uintptr(seq&r.cqMask())*unsafe.Sizeof(ioUringCQE{})
	src := (*ioUringCQE)(unsafe.Pointer(&r.cqMem[off]))
	return *src
}

func (r *probeRing) pushSQE(sqe ioUringSQE) {
	tail := r.sqTail()
	slot := tail & r.sqMask()
	r.writeSQE(slot, sqe)
	if r.params.Flags&ioRingSetupNoSQArray == 0 {
		r.setSQArray(slot, slot)
	}
	r.setSQTail(tail + 1)
}

func (r *probeRing) enter(toSubmit, minComplete, flags uint32, arg unsafe.Pointer, argsz uintptr) (int, syscall.Errno) {
	return rawEnter(r.fd, toSubmit, minComplete, flags, arg, argsz)
}

// withSignalsBlocked runs f on a thread that blocks all signals. A preemption
// signal of the Go runtime can then not end a wait in f with EINTR.
func withSignalsBlocked(f func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	all := ^uint64(0)
	old, errno := sigprocmask(unix.SIG_BLOCK, &all)
	if errno != 0 {
		return fmt.Errorf("block all signals: %w", errno)
	}
	f()
	if _, errno := sigprocmask(unix.SIG_SETMASK, &old); errno != 0 {
		return fmt.Errorf("restore the signal mask: %w", errno)
	}
	return nil
}

// sigprocmask changes the signal mask of the calling thread, or only reads it
// if set is nil. It returns the previous mask.
func sigprocmask(how uintptr, set *uint64) (uint64, syscall.Errno) {
	var old uint64
	_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, how, uintptr(unsafe.Pointer(set)), uintptr(unsafe.Pointer(&old)), 8, 0, 0)
	return old, errno
}

func (r *probeRing) register(op uint32, arg unsafe.Pointer, nrArgs uint32) (int, syscall.Errno) {
	return rawRegister(r.fd, op, arg, nrArgs)
}
