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

//go:build linux || windows || darwin

package linux

import (
	"fmt"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// rwFidelityBgid is the buffer group that the rw fidelity tests register.
const rwFidelityBgid = 1

// registerTaskPbufRing registers a buffer ring for group bgid on ringFD. The
// ring holds one bufLen-byte buffer for each ID in bids. It uses 40 bytes of
// scratch.
func registerTaskPbufRing(task *kernel.Task, ringFD int32, scratch hostarch.Addr, bids []uint16, bufLen uint32) error {
	ringAddr, err := mmapTaskAnonPages(task, 1)
	if err != nil {
		return err
	}
	bufs, err := mmapTaskAnonPages(task, 1)
	if err != nil {
		return err
	}
	// Each struct io_uring_buf is 16 bytes. The ring tail overlays the resv
	// field of entry 0 at byte 14, so write it after the entries.
	for i, bid := range bids {
		var raw [16]byte
		hostarch.ByteOrder.PutUint64(raw[0:8], uint64(bufs)+uint64(i)*uint64(bufLen))
		hostarch.ByteOrder.PutUint32(raw[8:12], bufLen)
		hostarch.ByteOrder.PutUint16(raw[12:14], bid)
		if _, err := task.CopyOutBytes(ringAddr+hostarch.Addr(i*16), raw[:]); err != nil {
			return err
		}
	}
	var tail [2]byte
	hostarch.ByteOrder.PutUint16(tail[:], uint16(len(bids)))
	if _, err := task.CopyOutBytes(ringAddr+14, tail[:]); err != nil {
		return err
	}
	reg := linux.IOUringBufReg{RingAddr: uint64(ringAddr), RingEntries: 4, Bgid: rwFidelityBgid}
	raw := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(raw)
	if _, err := task.CopyOutBytes(scratch, raw); err != nil {
		return err
	}
	return registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, scratch, 1)
}

// closeTaskFD removes fd from the task FD table and drops its reference.
func closeTaskFD(task *kernel.Task, fd int32) {
	if f := task.FDTable().Remove(task, fd); f != nil {
		f.DecRef(task)
	}
}

// newRWFidelityRing sets up an 8-entry ring for task and returns its cursor.
func newRWFidelityRing(task *kernel.Task, scratch hostarch.Addr) (*taskRingCursor, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return nil, err
	}
	return &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// requireBufferCQE requires cqe to carry res and IORING_CQE_F_BUFFER with bid.
func requireBufferCQE(what string, cqe linux.IOUringCqe, res int32, bid uint16) error {
	want := linux.IORING_CQE_F_BUFFER | uint32(bid)<<linux.IORING_CQE_BUFFER_SHIFT
	if cqe.Res != res || cqe.Flags != want {
		return fmt.Errorf("%s cqe = %+v, want Res=%d Flags=%#x (bid %d)", what, cqe, res, want, bid)
	}
	return nil
}

// testBufferSelectEOFConsumesBuffer checks that a buffer-select READ at EOF
// consumes its buffer and reports the buffer ID, as Linux v6.18 kiocb_done
// does through io_put_kbuf for any result >= 0.
func testBufferSelectEOFConsumesBuffer(task *kernel.Task, scratch hostarch.Addr) error {
	r, err := newRWFidelityRing(task, scratch)
	if err != nil {
		return err
	}
	if err := registerTaskPbufRing(task, r.ringFD, scratch+512, []uint16{7, 8}, 64); err != nil {
		return fmt.Errorf("register buffer ring: %w", err)
	}
	eofR, eofW, err := makeTaskPipeFDs(task, scratch+1024, 0)
	if err != nil {
		return err
	}
	closeTaskFD(task, eofW)
	cqe, err := submitAndReap(task, r, linux.IOUringSqe{
		Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_BUFFER_SELECT,
		Fd: eofR, BufIndexOrGroup: rwFidelityBgid, UserData: 1,
	})
	if err != nil {
		return err
	}
	if err := requireBufferCQE("READ at EOF", cqe, 0, 7); err != nil {
		return err
	}
	// The next selection must take buffer 8, because buffer 7 was consumed.
	dataR, dataW, err := makeTaskPipeFDs(task, scratch+1024, 0)
	if err != nil {
		return err
	}
	if err := writeTaskFile(task, dataW, []byte("abc")); err != nil {
		return err
	}
	cqe, err = submitAndReap(task, r, linux.IOUringSqe{
		Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_BUFFER_SELECT,
		Fd: dataR, BufIndexOrGroup: rwFidelityBgid, UserData: 2,
	})
	if err != nil {
		return err
	}
	return requireBufferCQE("READ after EOF", cqe, 3, 8)
}

// makeTaskUnixStreamPair creates an AF_UNIX SOCK_STREAM socket pair and
// returns its two descriptors. It uses 8 bytes of scratch.
func makeTaskUnixStreamPair(task *kernel.Task, scratch hostarch.Addr) (int32, int32, error) {
	if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
		{Value: linux.AF_UNIX},
		{Value: uintptr(linux.SOCK_STREAM)},
		{Value: 0},
		{Value: uintptr(scratch)},
	}); err != nil {
		return -1, -1, fmt.Errorf("socketpair: %w", err)
	}
	var sv [8]byte
	if _, err := task.CopyInBytes(scratch, sv[:]); err != nil {
		return -1, -1, err
	}
	return int32(hostarch.ByteOrder.Uint32(sv[0:4])), int32(hostarch.ByteOrder.Uint32(sv[4:8])), nil
}

// testEOFReadBreaksLink checks that a READ returning 0 of 8 bytes at EOF
// cancels its linked successor, on a pipe and on a stream socket. Linux
// __io_complete_rw_common fails the link whenever the result differs from
// the requested length.
func testEOFReadBreaksLink(task *kernel.Task, scratch hostarch.Addr) error {
	producers := []struct {
		name string
		make func(*kernel.Task, hostarch.Addr) (int32, int32, error)
	}{
		{"pipe", func(task *kernel.Task, at hostarch.Addr) (int32, int32, error) { return makeTaskPipeFDs(task, at, 0) }},
		{"unix stream", makeTaskUnixStreamPair},
	}
	for _, p := range producers {
		if err := eofReadBreaksLinkOn(task, scratch, p.make); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
	}
	return nil
}

// eofReadBreaksLinkOn runs testEOFReadBreaksLink on a descriptor pair from
// makePair, after closing the peer of the read end.
func eofReadBreaksLinkOn(task *kernel.Task, scratch hostarch.Addr, makePair func(*kernel.Task, hostarch.Addr) (int32, int32, error)) error {
	r, err := newRWFidelityRing(task, scratch)
	if err != nil {
		return err
	}
	readFD, peerFD, err := makePair(task, scratch+1024)
	if err != nil {
		return err
	}
	closeTaskFD(task, peerFD)
	if err := queueAll(task, r,
		linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_IO_LINK,
			Fd: readFD, AddrOrSpliceOff: uint64(scratch + 2048), Len: 8, UserData: 1,
		},
		linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 2},
	); err != nil {
		return err
	}
	if n, err := ioUringEnterBounded(task, r.ringFD, 2, 2, linux.IORING_ENTER_GETEVENTS); err != nil || n != 2 {
		return fmt.Errorf("enter = (%d, %w), want (2, nil)", n, err)
	}
	if err := requireCQEAt(task, r, 0, 1, 0); err != nil {
		return err
	}
	return requireCQEAt(task, r, 1, 2, -int32(linuxerr.ECANCELED.Errno()))
}

// testInvalidOffsetsFailEINVAL checks the rw_verify_area offset checks of
// Linux v6.18: a negative offset other than -1 fails even on a pipe, and an
// offset whose end passes LLONG_MAX fails on a regular file.
func testInvalidOffsetsFailEINVAL(task *kernel.Task, scratch hostarch.Addr) error {
	r, err := newRWFidelityRing(task, scratch)
	if err != nil {
		return err
	}
	pr, pw, err := makeTaskPipeFDs(task, scratch+1024, 0)
	if err != nil {
		return err
	}
	if err := writeTaskFile(task, pw, []byte("x")); err != nil {
		return err
	}
	file, fileFD, err := openTaskRWFile(task, "/rw-fidelity-offset")
	if err != nil {
		return err
	}
	defer file.DecRef(task)
	buf := uint64(scratch + 2048)
	nearMax := uint64(math.MaxInt64 - 10)
	cases := []struct {
		name string
		sqe  linux.IOUringSqe
	}{
		{"pipe READ at -2", linux.IOUringSqe{Opcode: linux.IORING_OP_READ, Fd: pr, OffOrAddrOrCmdOp: ^uint64(1), AddrOrSpliceOff: buf, Len: 1}},
		{"file READ past LLONG_MAX", linux.IOUringSqe{Opcode: linux.IORING_OP_READ, Fd: fileFD, OffOrAddrOrCmdOp: nearMax, AddrOrSpliceOff: buf, Len: 100}},
		{"file WRITE past LLONG_MAX", linux.IOUringSqe{Opcode: linux.IORING_OP_WRITE, Fd: fileFD, OffOrAddrOrCmdOp: nearMax, AddrOrSpliceOff: buf, Len: 100}},
	}
	for i, tc := range cases {
		tc.sqe.UserData = uint64(i + 1)
		cqe, err := submitAndReap(task, r, tc.sqe)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("%s cqe = %+v, want Res=-EINVAL", tc.name, cqe)
		}
	}
	return nil
}

// testReadvBufferSelectTruncatesIovLen checks that READV with buffer select
// keeps the low 32 bits of iov_len, as Linux v6.18 io_iov_buffer_select_prep
// stores it in the u32 rw->len.
func testReadvBufferSelectTruncatesIovLen(task *kernel.Task, scratch hostarch.Addr) error {
	r, err := newRWFidelityRing(task, scratch)
	if err != nil {
		return err
	}
	if err := registerTaskPbufRing(task, r.ringFD, scratch+512, []uint16{3}, 64); err != nil {
		return fmt.Errorf("register buffer ring: %w", err)
	}
	pr, pw, err := makeTaskPipeFDs(task, scratch+1024, 0)
	if err != nil {
		return err
	}
	if err := writeTaskFile(task, pw, make([]byte, 64)); err != nil {
		return err
	}
	var iov [16]byte
	hostarch.ByteOrder.PutUint64(iov[8:16], 1<<32|16)
	iovAddr := scratch + 2048
	if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
		return err
	}
	cqe, err := submitAndReap(task, r, linux.IOUringSqe{
		Opcode: linux.IORING_OP_READV, Flags: linux.IOSQE_BUFFER_SELECT,
		Fd: pr, AddrOrSpliceOff: uint64(iovAddr), Len: 1,
		BufIndexOrGroup: rwFidelityBgid, UserData: 1,
	})
	if err != nil {
		return err
	}
	return requireBufferCQE("READV with iov_len 2^32+16", cqe, 16, 3)
}

func submitAndReapWithOpFlags(task *kernel.Task, r *taskRingCursor, sqe linux.IOUringSqe, opFlags uint32) (linux.IOUringCqe, error) {
	if err := r.queue(task, sqe, opFlags); err != nil {
		return linux.IOUringCqe{}, err
	}
	if err := r.publish(task); err != nil {
		return linux.IOUringCqe{}, err
	}
	if n, err := ioUringEnterBounded(task, r.ringFD, 1, 1, 0); err != nil || n != 1 {
		return linux.IOUringCqe{}, fmt.Errorf("enter = (%d, %w), want (1, nil)", n, err)
	}
	return r.popCQE(task)
}

// testUnreadableBufSelectAndModeFailEBADF checks that READ/WRITE check file
// open mode before readiness, buffer selection, and offset validation so
// unreadable/unwritable descriptors fail immediately with -EBADF instead of
// arming poll, returning -ENOBUFS/-EAGAIN, or returning -EINVAL.
func testUnreadableBufSelectAndModeFailEBADF(task *kernel.Task, scratch hostarch.Addr) error {
	r, err := newRWFidelityRing(task, scratch)
	if err != nil {
		return err
	}
	if err := registerTaskPbufRing(task, r.ringFD, scratch+512, nil, 64); err != nil {
		return fmt.Errorf("register empty buffer ring: %w", err)
	}
	pr, pw, err := makeTaskPipeFDs(task, scratch+1024, 0)
	if err != nil {
		return err
	}
	woPath := "/rw-fidelity-wronly"
	woAddr := scratch + 1536
	if _, err := task.CopyOutBytes(woAddr, append([]byte(woPath), 0)); err != nil {
		return err
	}
	woVal, _, err := Openat(task, 0, arch.SyscallArguments{
		{Value: uintptr(uint64(math.MaxUint64 - 99))}, // AT_FDCWD (-100)
		{Value: uintptr(woAddr)},
		{Value: uintptr(linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC)},
		{Value: 0o600},
	})
	if err != nil {
		return fmt.Errorf("openat O_WRONLY: %w", err)
	}
	woFD := int32(woVal)
	buf := uint64(scratch + 2048)

	cases := []struct {
		name    string
		sqe     linux.IOUringSqe
		opFlags uint32
	}{
		{"buf-select READ on pipe write end", linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_BUFFER_SELECT,
			Fd: pw, Len: 16, BufIndexOrGroup: rwFidelityBgid,
		}, 0},
		{"buf-select RWF_NOWAIT READ on pipe write end", linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_BUFFER_SELECT,
			Fd: pw, Len: 16, BufIndexOrGroup: rwFidelityBgid,
		}, rwfNowait},
		{"buf-select READ on O_WRONLY file with empty buffer ring", linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_BUFFER_SELECT,
			Fd: woFD, Len: 16, BufIndexOrGroup: rwFidelityBgid,
		}, 0},
		{"WRITE on pipe read end with bad offset", linux.IOUringSqe{
			Opcode: linux.IORING_OP_WRITE, Fd: pr,
			OffOrAddrOrCmdOp: ^uint64(1), AddrOrSpliceOff: buf, Len: 1,
		}, 0},
	}
	for i, tc := range cases {
		tc.sqe.UserData = uint64(i + 1)
		cqe, err := submitAndReapWithOpFlags(task, r, tc.sqe, tc.opFlags)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("%s cqe = %+v, want Res=-EBADF", tc.name, cqe)
		}
	}
	return nil
}

// testKernelAddressAndInvalidRWFlagsFail checks that prepIOUringRW enforces
// user address space bounds (access_ok) and rejects unsupported RWF_* flags
// such as RWF_APPEND on all filesystems.
func testKernelAddressAndInvalidRWFlagsFail(task *kernel.Task, scratch hostarch.Addr) error {
	r, err := newRWFidelityRing(task, scratch)
	if err != nil {
		return err
	}
	file, fileFD, err := openTaskRWFile(task, "/rw-fidelity-bounds")
	if err != nil {
		return err
	}
	defer file.DecRef(task)
	_, pw, err := makeTaskPipeFDs(task, scratch+1024, 0)
	if err != nil {
		return err
	}

	const (
		kernelAddr = uint64(0xffff800000000000)
		rwfAppend  = uint32(0x00000010)
		rwfUnknown = uint32(0x80000000)
	)
	buf := uint64(scratch + 2048)
	cases := []struct {
		name    string
		sqe     linux.IOUringSqe
		opFlags uint32
		wantRes int32
	}{
		{"READ at EOF with kernel address", linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Fd: fileFD,
			AddrOrSpliceOff: kernelAddr, Len: 16,
		}, 0, -int32(linuxerr.EFAULT.Errno())},
		{"WRITE with kernel address", linux.IOUringSqe{
			Opcode: linux.IORING_OP_WRITE, Fd: fileFD,
			AddrOrSpliceOff: kernelAddr, Len: 16,
		}, 0, -int32(linuxerr.EFAULT.Errno())},
		{"WRITE with unsupported RWF_APPEND", linux.IOUringSqe{
			Opcode: linux.IORING_OP_WRITE, Fd: pw,
			AddrOrSpliceOff: buf, Len: 1,
		}, rwfAppend, -int32(linuxerr.EOPNOTSUPP.Errno())},
		{"READ with unknown rw_flags", linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Fd: fileFD,
			AddrOrSpliceOff: buf, Len: 1,
		}, rwfUnknown, -int32(linuxerr.EOPNOTSUPP.Errno())},
		{"WRITEV with unsupported RWF_APPEND", linux.IOUringSqe{
			Opcode: linux.IORING_OP_WRITEV, Fd: pw,
			AddrOrSpliceOff: buf, Len: 0,
		}, rwfAppend, -int32(linuxerr.EOPNOTSUPP.Errno())},
	}
	for i, tc := range cases {
		tc.sqe.UserData = uint64(i + 1)
		cqe, err := submitAndReapWithOpFlags(task, r, tc.sqe, tc.opFlags)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if cqe.Res != tc.wantRes {
			return fmt.Errorf("%s cqe = %+v, want Res=%d", tc.name, cqe, tc.wantRes)
		}
	}
	return nil
}

// TestIOUringRWLinuxFidelity checks rw opcode results against Linux v6.18
// for EOF, link breaking, offset validation, and buffer selection.
func TestIOUringRWLinuxFidelity(t *testing.T) {
	cases := []struct {
		name string
		run  func(*kernel.Task, hostarch.Addr) error
	}{
		{"buffer-select-eof-consumes-buffer", testBufferSelectEOFConsumesBuffer},
		{"eof-read-breaks-link", testEOFReadBreaksLink},
		{"invalid-offsets-fail-einval", testInvalidOffsetsFailEINVAL},
		{"readv-buffer-select-truncates-iov-len", testReadvBufferSelectTruncatesIovLen},
		{"unreadable-buf-select-and-mode-fail-ebadf", testUnreadableBufSelectAndModeFailEBADF},
		{"kernel-address-and-invalid-rw-flags-fail", testKernelAddressAndInvalidRWFlagsFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-rw-"+tc.name)
			h.run(t, func(task *kernel.Task) error { return tc.run(task, h.scratch) })
		})
	}
}
