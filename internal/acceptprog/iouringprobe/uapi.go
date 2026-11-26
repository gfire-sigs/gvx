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

// Independent Linux uapi transcription from include/uapi/linux/io_uring.h
// (kernel v6.18). This package never imports pkg/abi/linux or pkg/sentry/iouring.
package main

import (
	"syscall"
	"unsafe"
)

// Linux syscall numbers on both amd64 and arm64.
const (
	sysIOUringSetup    = 425
	sysIOUringEnter    = 426
	sysIOUringRegister = 427
)

// io_uring_setup flags.
const (
	ioRingSetupIOPoll       = 1 << 0
	ioRingSetupCQSize       = 1 << 3
	ioRingSetupClamp        = 1 << 4
	ioRingSetupRDisabled    = 1 << 6
	ioRingSetupSubmitAll    = 1 << 7
	ioRingSetupCoopTaskrun  = 1 << 8
	ioRingSetupTaskrunFlag  = 1 << 9
	ioRingSetupSingleIssuer = 1 << 12
	ioRingSetupDeferTaskrun = 1 << 13
	ioRingSetupNoSQArray    = 1 << 16
)

// io_uring_params.features bits.
const (
	ioRingFeatSingleMMap     = 1 << 0
	ioRingFeatNoDrop         = 1 << 1
	ioRingFeatSubmitStable   = 1 << 2
	ioRingFeatRWCurPos       = 1 << 3
	ioRingFeatCurPersonality = 1 << 4
	ioRingFeatFastPoll       = 1 << 5
	ioRingFeatExtArg         = 1 << 8
	ioRingFeatNativeWorkers  = 1 << 9
	ioRingFeatCQESkip        = 1 << 11
)

// io_uring_enter flags.
const (
	ioRingEnterGetEvents = 1 << 0
	ioRingEnterExtArg    = 1 << 3
)

// mmap offsets for io_uring file descriptors.
const (
	ioRingOffSQRing int64 = 0
	ioRingOffCQRing int64 = 0x8000000
	ioRingOffSQEs   int64 = 0x10000000
)

// Ring header flag bits.
const (
	ioRingSQCQOverflow      = 1 << 1
	ioRingSQTaskrun         = 1 << 2
	ioRingCQEventFDDisabled = 1 << 0
)

// SQE flags.
const (
	ioSQEIODrain        = 1 << 1
	ioSQEIOLink         = 1 << 2
	ioSQEIOHardlink     = 1 << 3
	ioSQEAsync          = 1 << 4
	ioSQECQESkipSuccess = 1 << 6
)

// CQE flags.
const (
	ioRingCQEFMore = 1 << 1
)

// io_uring_op values.
const (
	ioRingOpNOP           = 0
	ioRingOpReadv         = 1
	ioRingOpWritev        = 2
	ioRingOpFsync         = 3
	ioRingOpSyncFileRange = 8
	ioRingOpTimeout       = 11
	ioRingOpTimeoutRemove = 12
	ioRingOpAsyncCancel   = 14
	ioRingOpLinkTimeout   = 15
	ioRingOpFallocate     = 17
	ioRingOpRead          = 22
	ioRingOpWrite         = 23
	ioRingOpFadvise       = 24
	ioRingOpMadvise       = 25
	ioRingOpSplice        = 30
	ioRingOpTee           = 33
	ioRingOpFtruncate     = 55
	ioRingOpPipe          = 62
	ioRingOpLast          = 63
)

// Opcode-specific flags.
const (
	ioRingFsyncDatasync  = 1 << 0
	rwfNowait            = 0x00000008
	spliceFFdInFixed     = 1 << 31

	ioRingTimeoutAbs          = 1 << 0
	ioRingTimeoutUpdate       = 1 << 1
	ioRingTimeoutBoottime     = 1 << 2
	ioRingTimeoutRealtime     = 1 << 3
	ioRingLinkTimeoutUpdate   = 1 << 4
	ioRingTimeoutEtimeSuccess = 1 << 5
	ioRingTimeoutMultishot    = 1 << 6

	ioRingAsyncCancelAll      = 1 << 0
	ioRingAsyncCancelFD       = 1 << 1
	ioRingAsyncCancelAny      = 1 << 2
	ioRingAsyncCancelFDFixed  = 1 << 3
	ioRingAsyncCancelUserdata = 1 << 4
	ioRingAsyncCancelOp       = 1 << 5
)

// io_uring_register opcodes and probe flags.
const (
	ioRingRegisterEventFD      = 4
	ioRingUnregisterEventFD    = 5
	ioRingRegisterEventFDAsync = 7
	ioRingRegisterProbe        = 8
	ioRingRegisterEnableRings  = 12
	ioRingRegisterSyncCancel   = 24
	ioRingRegisterClock        = 29

	ioUringOpSupported = 1 << 0
)

// Ring entry limits from io_uring/io_uring.c.
const (
	ioRingMaxEntries = 32768
)

type ioSQRingOffsets struct {
	Head        uint32
	Tail        uint32
	RingMask    uint32
	RingEntries uint32
	Flags       uint32
	Dropped     uint32
	Array       uint32
	Resv1       uint32
	UserAddr    uint64
}

type ioCQRingOffsets struct {
	Head        uint32
	Tail        uint32
	RingMask    uint32
	RingEntries uint32
	Overflow    uint32
	Cqes        uint32
	Flags       uint32
	Resv1       uint32
	UserAddr    uint64
}

type ioUringParams struct {
	SQEntries    uint32
	CQEntries    uint32
	Flags        uint32
	SQThreadCPU  uint32
	SQThreadIdle uint32
	Features     uint32
	WQFd         uint32
	Resv         [3]uint32
	SQOff        ioSQRingOffsets
	CQOff        ioCQRingOffsets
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

type ioUringGeteventsArg struct {
	SigMask     uint64
	SigMaskSz   uint32
	MinWaitUsec uint32
	Ts          uint64
}

type ioUringProbeHeader struct {
	LastOp uint8
	OpsLen uint8
	Resv   uint16
	Resv2  [3]uint32
}

type ioUringProbeOp struct {
	Op    uint8
	Resv  uint8
	Flags uint16
	Resv2 uint32
}

type kernelTimespec struct {
	Sec  int64
	Nsec int64
}

type ioUringSyncCancelReg struct {
	Addr    uint64
	FD      int32
	Flags   uint32
	Timeout kernelTimespec
	Opcode  uint8
	Pad     [7]uint8
	Pad2    [3]uint64
}

type ioUringClockRegister struct {
	ClockID uint32
	Resv    [3]uint32
}

func rawSetup(entries uint32, params *ioUringParams) (int, syscall.Errno) {
	r1, _, e := syscall.Syscall6(
		sysIOUringSetup,
		uintptr(entries),
		uintptr(unsafe.Pointer(params)),
		0, 0, 0, 0,
	)
	return int(r1), e
}

func rawEnter(fd int, toSubmit, minComplete, flags uint32, arg unsafe.Pointer, argsz uintptr) (int, syscall.Errno) {
	r1, _, e := syscall.Syscall6(
		sysIOUringEnter,
		uintptr(fd),
		uintptr(toSubmit),
		uintptr(minComplete),
		uintptr(flags),
		uintptr(arg),
		argsz,
	)
	return int(r1), e
}

func rawRegister(fd int, op uint32, arg unsafe.Pointer, nrArgs uint32) (int, syscall.Errno) {
	r1, _, e := syscall.Syscall6(
		sysIOUringRegister,
		uintptr(fd),
		uintptr(op),
		uintptr(arg),
		uintptr(nrArgs),
		0, 0,
	)
	return int(r1), e
}
