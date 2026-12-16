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
	"bytes"
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi transcription for M9 network opcodes
// (include/uapi/linux/io_uring.h, kernel v6.12).
const (
	ioRingOpSendMsg   = 9
	ioRingOpRecvMsg   = 10
	ioRingOpAccept    = 13
	ioRingOpConnect   = 16
	ioRingOpSend      = 26
	ioRingOpRecv      = 27
	ioRingOpShutdown  = 34
	ioRingOpSocket    = 45
	ioRingOpSendZC    = 47
	ioRingOpSendMsgZC = 48
	ioRingOpBind      = 56
	ioRingOpListen    = 57

	ioRingRecvSendPollFirst  = 1 << 0
	ioRingRecvMultishot      = 1 << 1
	ioRingRecvSendFixedBuf   = 1 << 2
	ioRingSendZCReportUsage  = 1 << 3
	ioRingRecvSendBundle     = 1 << 4
	ioRingNotifUsageZCCopied = 1 << 31

	ioRingAcceptMultishot = 1 << 0
	ioRingAcceptDontWait  = 1 << 1
	ioRingAcceptPollFirst = 1 << 2

	ioRingCQEFSockNonEmpty = 1 << 2
	ioRingCQEFNotif        = 1 << 3
)

type rawSockAddrIn struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

type rawIOVec struct {
	Base uint64
	Len  uint64
}

type rawMsgHdr struct {
	Name       uint64
	NameLen    uint32
	Pad0       uint32
	Iov        uint64
	IovLen     uint64
	Control    uint64
	ControlLen uint64
	Flags      int32
	Pad1       int32
}

type rawRecvMsgOut struct {
	NameLen    uint32
	ControlLen uint32
	PayloadLen uint32
	Flags      uint32
}

func init() {
	registerSubtest("net", "send-recv", testNetSendRecv)
	registerSubtest("net", "sendmsg-recvmsg-scm-rights", testNetSendMsgRecvMsgSCMRights)
	registerSubtest("net", "recv-multishot-pbuf", testNetRecvMultishotPbuf)
	registerSubtest("net", "recvmsg-multishot-header", testNetRecvMsgMultishotHeader)
	registerSubtest("net", "accept-multishot", testNetAcceptMultishot)
	registerSubtest("net", "accept-direct-alloc", testNetAcceptDirectAlloc)
	registerSubtest("net", "connect-inprogress", testNetConnectInProgress)
	registerSubtest("net", "shutdown", testNetShutdown)
	registerSubtest("net", "socket-direct", testNetSocketDirect)
	registerSubtest("net", "bind-listen", testNetBindListen)
	registerSubtest("net", "send-zc-notif", testNetSendZCNotif)
	registerSubtest("net", "sendmsg-zc", testNetSendMsgZC)
	registerSubtest("net", "poll-first", testNetPollFirst)
	registerSubtest("net", "sock-nonempty", testNetSockNonEmpty)
	registerSubtest("net", "link-accept-recv", testNetLinkAcceptRecv)
	registerSubtest("net", "short-waitall", testNetShortWaitall)
	registerSubtest("net", "sqpoll-net", testNetSQPoll)
	registerSubtest("net", "exit-armed-recv", testNetExitArmedRecv)
}

func makeLoopbackAddr(port uint16) rawSockAddrIn {
	return rawSockAddrIn{
		Family: unix.AF_INET,
		Port:   uint16(port>>8) | uint16(port<<8),
		Addr:   [4]byte{127, 0, 0, 1},
	}
}

func netWaitCQEs(r *probeRing, head *uint32, want int, timeout time.Duration) ([]ioUringCQE, error) {
	deadline := time.Now().Add(timeout)
	out := make([]ioUringCQE, 0, want)
	for len(out) < want {
		tail := r.cqTail()
		for *head != tail && len(out) < want {
			out = append(out, r.readCQE(*head))
			*head++
		}
		r.setCQHead(*head)
		if len(out) >= want {
			break
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return out, fmt.Errorf("timed out waiting for %d CQEs (got %d)", want, len(out))
		}
		ts := kernelTimespec{
			Sec:  int64(rem / time.Second),
			Nsec: int64(rem % time.Second),
		}
		arg := ioUringGeteventsArg{Ts: uint64(uintptr(unsafe.Pointer(&ts)))}
		need := uint32(want - len(out))
		_, errno := r.enter(0, need, ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
		if errno != 0 && errno != unix.ETIME && errno != unix.EINTR {
			return out, fmt.Errorf("io_uring_enter wait: %v", errno)
		}
	}
	return out, nil
}

func netSubmitAndWait(r *probeRing, head *uint32, sqes ...ioUringSQE) ([]ioUringCQE, error) {
	for _, s := range sqes {
		r.pushSQE(s)
	}
	n, errno := r.enter(uint32(len(sqes)), 0, 0, nil, 0)
	if errno != 0 || n != len(sqes) {
		return nil, fmt.Errorf("enter submit(%d) = (%d, %v)", len(sqes), n, errno)
	}
	return netWaitCQEs(r, head, len(sqes), 5*time.Second)
}

func newLoopbackTCPListener() (int, rawSockAddrIn, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, rawSockAddrIn{}, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	sa := makeLoopbackAddr(0)
	if _, _, errno := syscall.Syscall(unix.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		_ = unix.Close(fd)
		return -1, rawSockAddrIn{}, errno
	}
	if err := unix.Listen(fd, 16); err != nil {
		_ = unix.Close(fd)
		return -1, rawSockAddrIn{}, err
	}
	var bound rawSockAddrIn
	slen := uint32(unsafe.Sizeof(bound))
	if _, _, errno := syscall.Syscall(unix.SYS_GETSOCKNAME, uintptr(fd), uintptr(unsafe.Pointer(&bound)), uintptr(unsafe.Pointer(&slen))); errno != 0 {
		_ = unix.Close(fd)
		return -1, rawSockAddrIn{}, errno
	}
	return fd, bound, nil
}

func newLoopbackTCPPair() (int, int, error) {
	lfd, bound, err := newLoopbackTCPListener()
	if err != nil {
		return -1, -1, err
	}
	defer unix.Close(lfd)

	cfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, -1, err
	}
	if _, _, errno := syscall.Syscall(unix.SYS_CONNECT, uintptr(cfd), uintptr(unsafe.Pointer(&bound)), unsafe.Sizeof(bound)); errno != 0 {
		_ = unix.Close(cfd)
		return -1, -1, errno
	}
	sfd, _, err := unix.Accept4(lfd, unix.SOCK_CLOEXEC)
	if err != nil {
		_ = unix.Close(cfd)
		return -1, -1, err
	}
	return cfd, sfd, nil
}

func newLoopbackUDPSocket() (int, rawSockAddrIn, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, rawSockAddrIn{}, err
	}
	sa := makeLoopbackAddr(0)
	if _, _, errno := syscall.Syscall(unix.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		_ = unix.Close(fd)
		return -1, rawSockAddrIn{}, errno
	}
	var bound rawSockAddrIn
	slen := uint32(unsafe.Sizeof(bound))
	if _, _, errno := syscall.Syscall(unix.SYS_GETSOCKNAME, uintptr(fd), uintptr(unsafe.Pointer(&bound)), uintptr(unsafe.Pointer(&slen))); errno != 0 {
		_ = unix.Close(fd)
		return -1, rawSockAddrIn{}, errno
	}
	return fd, bound, nil
}

func testNetSendRecv() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	// TCP loopback SEND + RECV.
	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return fmt.Errorf("tcp pair: %w", err)
	}
	defer unix.Close(c)
	defer unix.Close(s)

	msg := []byte("tcp-loopback-send-recv")
	recvBuf := make([]byte, len(msg))
	cqes, err := netSubmitAndWait(r, &cqHead,
		ioUringSQE{
			Opcode:   ioRingOpRecv,
			FD:       int32(s),
			Addr:     uint64(uintptr(unsafe.Pointer(&recvBuf[0]))),
			Len:      uint32(len(recvBuf)),
			OpFlags:  unix.MSG_WAITALL,
			UserData: 1,
		},
		ioUringSQE{
			Opcode:   ioRingOpSend,
			FD:       int32(c),
			Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
			Len:      uint32(len(msg)),
			UserData: 2,
		},
	)
	if err != nil {
		return err
	}
	for _, cqe := range cqes {
		if cqe.Res != int32(len(msg)) {
			return fmt.Errorf("tcp cqe %+v, want Res=%d", cqe, len(msg))
		}
	}
	if !bytes.Equal(recvBuf, msg) {
		return fmt.Errorf("tcp recv = %q, want %q", recvBuf, msg)
	}

	// UDP loopback SEND with destination addr2 + addr_len.
	u1, _, err := newLoopbackUDPSocket()
	if err != nil {
		return err
	}
	defer unix.Close(u1)
	u2, u2Addr, err := newLoopbackUDPSocket()
	if err != nil {
		return err
	}
	defer unix.Close(u2)

	udpMsg := []byte("udp-sendto")
	udpRecv := make([]byte, 32)
	cqes, err = netSubmitAndWait(r, &cqHead,
		ioUringSQE{
			Opcode:   ioRingOpSend,
			FD:       int32(u1),
			Addr:     uint64(uintptr(unsafe.Pointer(&udpMsg[0]))),
			Len:      uint32(len(udpMsg)),
			Off:      uint64(uintptr(unsafe.Pointer(&u2Addr))),
			SpliceFD: int32(unsafe.Sizeof(u2Addr)),
			UserData: 3,
		},
		ioUringSQE{
			Opcode:   ioRingOpRecv,
			FD:       int32(u2),
			Addr:     uint64(uintptr(unsafe.Pointer(&udpRecv[0]))),
			Len:      uint32(len(udpRecv)),
			UserData: 4,
		},
	)
	if err != nil {
		return err
	}
	for _, cqe := range cqes {
		if cqe.Res != int32(len(udpMsg)) {
			return fmt.Errorf("udp cqe %+v, want Res=%d", cqe, len(udpMsg))
		}
	}
	if !bytes.Equal(udpRecv[:len(udpMsg)], udpMsg) {
		return fmt.Errorf("udp recv = %q, want %q", udpRecv[:len(udpMsg)], udpMsg)
	}
	return nil
}

func testNetSendMsgRecvMsgSCMRights() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])

	// Passing an io_uring fd over SCM_RIGHTS via IORING_OP_SENDMSG must fail with EINVAL.
	badData := []byte("x")
	badIov := rawIOVec{Base: uint64(uintptr(unsafe.Pointer(&badData[0]))), Len: 1}
	badCmsg := unix.UnixRights(r.fd)
	badMsg := rawMsgHdr{
		Iov:        uint64(uintptr(unsafe.Pointer(&badIov))),
		IovLen:     1,
		Control:    uint64(uintptr(unsafe.Pointer(&badCmsg[0]))),
		ControlLen: uint64(len(badCmsg)),
	}
	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpSendMsg,
		FD:       int32(sv[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&badMsg))),
		UserData: 1,
	})
	if err != nil {
		return err
	}
	if cqes[0].Res != -int32(unix.EINVAL) {
		return fmt.Errorf("SENDMSG(SCM_RIGHTS, ringFD) res = %d, want -EINVAL", cqes[0].Res)
	}
	if err := unix.Sendmsg(sv[0], badData, badCmsg, nil, 0); err != unix.EINVAL {
		return fmt.Errorf("sendmsg(SCM_RIGHTS, ringFD) err = %v, want EINVAL", err)
	}

	// Passing a normal pipe fd over SCM_RIGHTS succeeds and transfers the open file.
	var pfd [2]int
	if err := unix.Pipe2(pfd[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(pfd[0])
	defer unix.Close(pfd[1])

	if _, err := unix.Write(pfd[1], []byte("scm-pipe-ok")); err != nil {
		return err
	}

	sendData := []byte("fdpass")
	sendIov := rawIOVec{Base: uint64(uintptr(unsafe.Pointer(&sendData[0]))), Len: uint64(len(sendData))}
	sendCmsg := unix.UnixRights(pfd[0])
	sendMsg := rawMsgHdr{
		Iov:        uint64(uintptr(unsafe.Pointer(&sendIov))),
		IovLen:     1,
		Control:    uint64(uintptr(unsafe.Pointer(&sendCmsg[0]))),
		ControlLen: uint64(len(sendCmsg)),
	}

	recvData := make([]byte, 16)
	recvIov := rawIOVec{Base: uint64(uintptr(unsafe.Pointer(&recvData[0]))), Len: uint64(len(recvData))}
	recvCmsg := make([]byte, unix.CmsgSpace(4))
	recvMsg := rawMsgHdr{
		Iov:        uint64(uintptr(unsafe.Pointer(&recvIov))),
		IovLen:     1,
		Control:    uint64(uintptr(unsafe.Pointer(&recvCmsg[0]))),
		ControlLen: uint64(len(recvCmsg)),
	}

	cqes, err = netSubmitAndWait(r, &cqHead,
		ioUringSQE{
			Opcode:   ioRingOpSendMsg,
			FD:       int32(sv[0]),
			Addr:     uint64(uintptr(unsafe.Pointer(&sendMsg))),
			UserData: 2,
		},
		ioUringSQE{
			Opcode:   ioRingOpRecvMsg,
			FD:       int32(sv[1]),
			Addr:     uint64(uintptr(unsafe.Pointer(&recvMsg))),
			OpFlags:  unix.MSG_CMSG_CLOEXEC,
			UserData: 3,
		},
	)
	if err != nil {
		return err
	}
	for _, cqe := range cqes {
		if cqe.Res != int32(len(sendData)) {
			return fmt.Errorf("scm-rights cqe %+v, want Res=%d", cqe, len(sendData))
		}
	}
	if !bytes.Equal(recvData[:len(sendData)], sendData) {
		return fmt.Errorf("recvmsg data = %q, want %q", recvData[:len(sendData)], sendData)
	}
	scms, err := unix.ParseSocketControlMessage(recvCmsg[:recvMsg.ControlLen])
	if err != nil || len(scms) != 1 {
		return fmt.Errorf("ParseSocketControlMessage = (%d, %v)", len(scms), err)
	}
	fds, err := unix.ParseUnixRights(&scms[0])
	if err != nil || len(fds) != 1 {
		return fmt.Errorf("ParseUnixRights = (%v, %v)", fds, err)
	}
	defer unix.Close(fds[0])

	pipeOut := make([]byte, 16)
	n, err := unix.Read(fds[0], pipeOut)
	if err != nil || string(pipeOut[:n]) != "scm-pipe-ok" {
		return fmt.Errorf("read received pipe fd = (%q, %v), want scm-pipe-ok", pipeOut[:n], err)
	}
	return nil
}

func registerMmapPbufRing(r *probeRing, bgid uint16, entries uint32) ([]byte, error) {
	reg := ioUringBufReg{
		RingEntries: entries,
		Bgid:        bgid,
		Flags:       iouPbufRingMmap,
	}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return nil, fmt.Errorf("REGISTER_PBUF_RING(%d): %v", bgid, errno)
	}
	off := ioRingOffPbufRing | (int64(bgid) << ioRingOffPbufShift)
	size := max(int(entries)*16, unix.Getpagesize())
	mem, err := unix.Mmap(r.fd, off, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap pbuf ring: %w", err)
	}
	return mem, nil
}

func testNetRecvMultishotPbuf() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	const bgid = 1
	ringMem, err := registerMmapPbufRing(r, bgid, 8)
	if err != nil {
		return err
	}
	defer unix.Munmap(ringMem)

	backing := make([]byte, 8*8)
	for i := range uint16(4) {
		writeBufRingEntry(ringMem, i, uint64(uintptr(unsafe.Pointer(&backing[int(i)*8]))), 8, 20+i)
	}
	storeBufRingTail(ringMem, 4)

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	// Arm multishot RECV on TCP socket s.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		Flags:    ioSQEBufferSelect,
		IOPrio:   ioRingRecvMultishot,
		FD:       int32(s),
		BufIndex: bgid,
		UserData: 10,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit mshot recv = (%d, %v)", n, errno)
	}

	if _, err := unix.Write(c, []byte("aaaa1111bbbb2222")); err != nil {
		return err
	}
	cqes, err := netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	var assembled []byte
	for _, cqe := range cqes {
		if cqe.Res <= 0 || cqe.Flags&ioRingCQEFMore == 0 || cqe.Flags&ioRingCQEFBuffer == 0 {
			return fmt.Errorf("mshot recv cqe = %+v, want Res>0 F_MORE|F_BUFFER", cqe)
		}
		bid := uint16(cqe.Flags >> ioRingCQEBufferShift)
		idx := int(bid - 20)
		assembled = append(assembled, backing[idx*8:idx*8+int(cqe.Res)]...)
	}
	if string(assembled) != "aaaa1111bbbb2222" {
		return fmt.Errorf("mshot recv data = %q, want aaaa1111bbbb2222", assembled)
	}

	// Cancel multishot recv and verify terminal ECANCELED without F_MORE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     10,
		UserData: 11,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel submit = (%d, %v)", n, errno)
	}
	cqes, err = netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	sawCancel, sawTerm := false, false
	for _, cqe := range cqes {
		switch cqe.UserData {
		case 11:
			if cqe.Res != 0 {
				return fmt.Errorf("cancel res = %d, want 0", cqe.Res)
			}
			sawCancel = true
		case 10:
			if cqe.Res != -int32(unix.ECANCELED) || cqe.Flags&ioRingCQEFMore != 0 {
				return fmt.Errorf("mshot term = %+v, want -ECANCELED without F_MORE", cqe)
			}
			sawTerm = true
		}
	}
	if !sawCancel || !sawTerm {
		return fmt.Errorf("cancel=%v term=%v", sawCancel, sawTerm)
	}

	// Also verify ring close with an armed multishot recv exits cleanly without hang.
	r2, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	rm2, err := registerMmapPbufRing(r2, 2, 4)
	if err != nil {
		r2.Close()
		return err
	}
	writeBufRingEntry(rm2, 0, uint64(uintptr(unsafe.Pointer(&backing[0]))), 8, 1)
	storeBufRingTail(rm2, 1)
	r2.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		Flags:    ioSQEBufferSelect,
		IOPrio:   ioRingRecvMultishot,
		FD:       int32(s),
		BufIndex: 2,
		UserData: 99,
	})
	_, _ = r2.enter(1, 0, 0, nil, 0)
	_ = unix.Munmap(rm2)
	r2.Close()
	return nil
}

func testNetRecvMsgMultishotHeader() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	const bgid = 3
	ringMem, err := registerMmapPbufRing(r, bgid, 8)
	if err != nil {
		return err
	}
	defer unix.Munmap(ringMem)

	bufs := make([]byte, 4*128)
	for i := range uint16(4) {
		writeBufRingEntry(ringMem, i, uint64(uintptr(unsafe.Pointer(&bufs[int(i)*128]))), 128, i)
	}
	storeBufRingTail(ringMem, 4)

	u1, u1Addr, err := newLoopbackUDPSocket()
	if err != nil {
		return err
	}
	defer unix.Close(u1)
	u2, u2Addr, err := newLoopbackUDPSocket()
	if err != nil {
		return err
	}
	defer unix.Close(u2)

	tpl := rawMsgHdr{NameLen: uint32(unsafe.Sizeof(rawSockAddrIn{})), ControlLen: 0}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecvMsg,
		Flags:    ioSQEBufferSelect,
		IOPrio:   ioRingRecvMultishot,
		FD:       int32(u2),
		Addr:     uint64(uintptr(unsafe.Pointer(&tpl))),
		BufIndex: bgid,
		UserData: 10,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit mshot recvmsg = (%d, %v)", n, errno)
	}

	pkts := []string{"pkt-one", "pkt-two"}
	for _, p := range pkts {
		b := []byte(p)
		if _, _, errno := syscall.Syscall6(unix.SYS_SENDTO, uintptr(u1), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, uintptr(unsafe.Pointer(&u2Addr)), unsafe.Sizeof(u2Addr)); errno != 0 {
			return fmt.Errorf("sendto: %v", errno)
		}
	}

	cqes, err := netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	for i, cqe := range cqes {
		wantRes := int32(16 + tpl.NameLen + uint32(len(pkts[i])))
		if cqe.Res != wantRes || cqe.Flags&ioRingCQEFMore == 0 || cqe.Flags&ioRingCQEFBuffer == 0 {
			return fmt.Errorf("mshot recvmsg[%d] = %+v, want Res=%d F_MORE|F_BUFFER", i, cqe, wantRes)
		}
		bid := int(cqe.Flags >> ioRingCQEBufferShift)
		base := bufs[bid*128 : (bid+1)*128]
		hdr := (*rawRecvMsgOut)(unsafe.Pointer(&base[0]))
		if hdr.NameLen != uint32(unsafe.Sizeof(rawSockAddrIn{})) || hdr.PayloadLen != uint32(len(pkts[i])) || hdr.ControlLen != 0 {
			return fmt.Errorf("mshot recvmsg[%d] hdr = %+v", i, *hdr)
		}
		gotAddr := (*rawSockAddrIn)(unsafe.Pointer(&base[16]))
		if gotAddr.Port != u1Addr.Port || gotAddr.Addr != u1Addr.Addr {
			return fmt.Errorf("mshot recvmsg[%d] sender = %+v, want %+v", i, *gotAddr, u1Addr)
		}
		payload := string(base[16+tpl.NameLen : 16+tpl.NameLen+hdr.PayloadLen])
		if payload != pkts[i] {
			return fmt.Errorf("mshot recvmsg[%d] payload = %q, want %q", i, payload, pkts[i])
		}
	}

	// Cancel multishot recvmsg.
	_, err = netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     10,
		UserData: 11,
	})
	if err != nil {
		return err
	}
	_, err = netWaitCQEs(r, &cqHead, 1, 5*time.Second)
	return err
}

func testNetAcceptMultishot() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	lfd, bound, err := newLoopbackTCPListener()
	if err != nil {
		return err
	}
	defer unix.Close(lfd)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAccept,
		IOPrio:   ioRingAcceptMultishot,
		FD:       int32(lfd),
		OpFlags:  unix.SOCK_CLOEXEC,
		UserData: 1,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit mshot accept = (%d, %v)", n, errno)
	}

	var clients [3]int
	for i := range 3 {
		cfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		clients[i] = cfd
		defer unix.Close(cfd)
		if _, _, errno := syscall.Syscall(unix.SYS_CONNECT, uintptr(cfd), uintptr(unsafe.Pointer(&bound)), unsafe.Sizeof(bound)); errno != 0 {
			return fmt.Errorf("connect %d: %v", i, errno)
		}
	}

	cqes, err := netWaitCQEs(r, &cqHead, 3, 5*time.Second)
	if err != nil {
		return err
	}
	for i, cqe := range cqes {
		if cqe.Res < 0 || cqe.Flags&ioRingCQEFMore == 0 {
			return fmt.Errorf("mshot accept[%d] = %+v, want fd>=0 with F_MORE", i, cqe)
		}
		_ = unix.Close(int(cqe.Res))
	}

	// Cancel multishot accept and verify clean termination.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     1,
		UserData: 2,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel mshot accept = (%d, %v)", n, errno)
	}
	cqes, err = netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	sawTerm := false
	for _, cqe := range cqes {
		if cqe.UserData == 1 && cqe.Res == -int32(unix.ECANCELED) && cqe.Flags&ioRingCQEFMore == 0 {
			sawTerm = true
		}
	}
	if !sawTerm {
		return fmt.Errorf("missing terminal ECANCELED for multishot accept: %+v", cqes)
	}

	// Also verify ring close with armed multishot accept.
	r2, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	r2.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAccept,
		IOPrio:   ioRingAcceptMultishot,
		FD:       int32(lfd),
		UserData: 9,
	})
	_, _ = r2.enter(1, 0, 0, nil, 0)
	r2.Close()
	return nil
}

func testNetAcceptDirectAlloc() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	reg := ioUringRsrcRegister{Nr: 8, Flags: ioRingRsrcRegisterSparse}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2 sparse: %v", errno)
	}

	lfd, bound, err := newLoopbackTCPListener()
	if err != nil {
		return err
	}
	defer unix.Close(lfd)

	cfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(cfd)
	if _, _, errno := syscall.Syscall(unix.SYS_CONNECT, uintptr(cfd), uintptr(unsafe.Pointer(&bound)), unsafe.Sizeof(bound)); errno != 0 {
		return fmt.Errorf("connect: %v", errno)
	}

	var peer rawSockAddrIn
	peerLen := uint32(unsafe.Sizeof(peer))
	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpAccept,
		FD:       int32(lfd),
		Addr:     uint64(uintptr(unsafe.Pointer(&peer))),
		Off:      uint64(uintptr(unsafe.Pointer(&peerLen))),
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		UserData: 1,
	})
	if err != nil {
		return err
	}
	slot := cqes[0].Res
	if slot < 0 || peer.Family != unix.AF_INET {
		return fmt.Errorf("direct accept = (%+v, peer=%+v)", cqes[0], peer)
	}

	// Send from client and receive on the direct slot using IOSQE_FIXED_FILE.
	if _, err := unix.Write(cfd, []byte("direct-ok")); err != nil {
		return err
	}
	buf := make([]byte, 9)
	cqes, err = netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpRecv,
		Flags:    ioSQEFixedFile,
		FD:       slot,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		OpFlags:  unix.MSG_WAITALL,
		UserData: 2,
	})
	if err != nil || cqes[0].Res != 9 || string(buf) != "direct-ok" {
		return fmt.Errorf("direct recv = (%+v, %q, %v)", cqes, buf, err)
	}
	return nil
}

func testNetConnectInProgress() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	lfd, bound, err := newLoopbackTCPListener()
	if err != nil {
		return err
	}
	defer unix.Close(lfd)

	// Non-blocking TCP socket still completes async IORING_OP_CONNECT with 0.
	cfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(cfd)

	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpConnect,
		FD:       int32(cfd),
		Addr:     uint64(uintptr(unsafe.Pointer(&bound))),
		Off:      uint64(unsafe.Sizeof(bound)),
		UserData: 1,
	})
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("CONNECT(listening) = (%+v, %v), want Res=0", cqes, err)
	}
	sfd, _, err := unix.Accept4(lfd, unix.SOCK_CLOEXEC)
	if err != nil {
		return err
	}
	_ = unix.Close(sfd)

	// Connecting to an unbound loopback port must fail asynchronously with ECONNREFUSED.
	_ = unix.Close(lfd)
	cfd2, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(cfd2)
	cqes, err = netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpConnect,
		FD:       int32(cfd2),
		Addr:     uint64(uintptr(unsafe.Pointer(&bound))),
		Off:      uint64(unsafe.Sizeof(bound)),
		UserData: 2,
	})
	if err != nil || cqes[0].Res != -int32(unix.ECONNREFUSED) {
		return fmt.Errorf("CONNECT(closed port) = (%+v, %v), want -ECONNREFUSED", cqes, err)
	}
	return nil
}

func testNetShutdown() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpShutdown,
		FD:       int32(c),
		Len:      unix.SHUT_WR,
		UserData: 1,
	})
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("SHUTDOWN = (%+v, %v), want 0", cqes, err)
	}
	buf := make([]byte, 8)
	cqes, err = netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpRecv,
		FD:       int32(s),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 2,
	})
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("RECV after SHUT_WR = (%+v, %v), want 0", cqes, err)
	}
	return nil
}

func testNetSocketDirect() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	reg := ioUringRsrcRegister{Nr: 4, Flags: ioRingRsrcRegisterSparse}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2: %v", errno)
	}

	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpSocket,
		FD:       unix.AF_INET,
		Off:      unix.SOCK_STREAM,
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		UserData: 1,
	})
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("SOCKET(direct alloc) = (%+v, %v), want slot 0", cqes, err)
	}
	sa := makeLoopbackAddr(0)
	cqes, err = netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpBind,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&sa))),
		Off:      uint64(unsafe.Sizeof(sa)),
		UserData: 2,
	})
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("BIND(direct) = (%+v, %v), want 0", cqes, err)
	}
	return nil
}

func testNetBindListen() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpSocket,
		FD:       unix.AF_INET,
		Off:      unix.SOCK_STREAM | unix.SOCK_CLOEXEC,
		UserData: 1,
	})
	if err != nil || cqes[0].Res < 0 {
		return fmt.Errorf("SOCKET = (%+v, %v)", cqes, err)
	}
	lfd := int(cqes[0].Res)
	defer unix.Close(lfd)

	sa := makeLoopbackAddr(0)
	cqes, err = netSubmitAndWait(r, &cqHead,
		ioUringSQE{
			Opcode:   ioRingOpBind,
			Flags:    ioSQEIOLink,
			FD:       int32(lfd),
			Addr:     uint64(uintptr(unsafe.Pointer(&sa))),
			Off:      uint64(unsafe.Sizeof(sa)),
			UserData: 2,
		},
		ioUringSQE{
			Opcode:   ioRingOpListen,
			FD:       int32(lfd),
			Len:      8,
			UserData: 3,
		},
	)
	if err != nil || cqes[0].Res != 0 || cqes[1].Res != 0 {
		return fmt.Errorf("BIND+LISTEN = (%+v, %v)", cqes, err)
	}
	return nil
}

func testNetSendZCNotif() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	data := []byte("zerocopy-payload")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSendZC,
		IOPrio:   ioRingSendZCReportUsage,
		FD:       int32(c),
		Addr:     uint64(uintptr(unsafe.Pointer(&data[0]))),
		Len:      uint32(len(data)),
		UserData: 50,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter SEND_ZC = (%d, %v)", n, errno)
	}
	cqes, err := netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 50 || cqes[0].Res != int32(len(data)) || cqes[0].Flags != ioRingCQEFMore {
		return fmt.Errorf("SEND_ZC cqe[0] = %+v, want Res=%d F_MORE", cqes[0], len(data))
	}
	if cqes[1].UserData != 50 || uint32(cqes[1].Res) != ioRingNotifUsageZCCopied || cqes[1].Flags != ioRingCQEFNotif {
		return fmt.Errorf("SEND_ZC cqe[1] = %+v, want ZC_COPIED F_NOTIF", cqes[1])
	}

	got := make([]byte, len(data))
	if _, err := unix.Read(s, got); err != nil || !bytes.Equal(got, data) {
		return fmt.Errorf("peer read = (%q, %v), want %q", got, err, data)
	}
	return nil
}

func testNetSendMsgZC() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	u1, _, err := newLoopbackUDPSocket()
	if err != nil {
		return err
	}
	defer unix.Close(u1)
	u2, u2Addr, err := newLoopbackUDPSocket()
	if err != nil {
		return err
	}
	defer unix.Close(u2)

	payload := []byte("sendmsg-zc-udp")
	iov := rawIOVec{Base: uint64(uintptr(unsafe.Pointer(&payload[0]))), Len: uint64(len(payload))}
	msg := rawMsgHdr{
		Name:    uint64(uintptr(unsafe.Pointer(&u2Addr))),
		NameLen: uint32(unsafe.Sizeof(u2Addr)),
		Iov:     uint64(uintptr(unsafe.Pointer(&iov))),
		IovLen:  1,
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSendMsgZC,
		FD:       int32(u1),
		Addr:     uint64(uintptr(unsafe.Pointer(&msg))),
		UserData: 60,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter SENDMSG_ZC = (%d, %v)", n, errno)
	}
	cqes, err := netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].Res != int32(len(payload)) || cqes[0].Flags != ioRingCQEFMore {
		return fmt.Errorf("SENDMSG_ZC cqe[0] = %+v", cqes[0])
	}
	if cqes[1].Res != 0 || cqes[1].Flags != ioRingCQEFNotif {
		return fmt.Errorf("SENDMSG_ZC cqe[1] = %+v, want Res=0 F_NOTIF", cqes[1])
	}

	got := make([]byte, 32)
	n, _, err := unix.Recvfrom(u2, got, 0)
	if err != nil || string(got[:n]) != string(payload) {
		return fmt.Errorf("udp recv = (%q, %v), want %q", got[:n], err, payload)
	}
	return nil
}

func testNetPollFirst() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	if _, err := unix.Write(c, []byte("pollfirst")); err != nil {
		return err
	}
	buf := make([]byte, 9)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		IOPrio:   ioRingRecvSendPollFirst,
		FD:       int32(s),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		OpFlags:  unix.MSG_WAITALL,
		UserData: 1,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter POLL_FIRST = (%d, %v)", n, errno)
	}
	cqes, err := netWaitCQEs(r, &cqHead, 1, 5*time.Second)
	if err != nil || cqes[0].Res != 9 || string(buf) != "pollfirst" {
		return fmt.Errorf("POLL_FIRST recv = (%+v, %q, %v)", cqes, buf, err)
	}
	return nil
}

func testNetSockNonEmpty() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	if _, err := unix.Write(c, []byte("0123456789")); err != nil {
		return err
	}
	// Wait until all 10 bytes have arrived on s before checking SOCK_NONEMPTY.
	pfd := []unix.PollFd{{Fd: int32(s), Events: unix.POLLIN}}
	if _, err := unix.Poll(pfd, 5000); err != nil {
		return err
	}

	buf := make([]byte, 10)
	cqes, err := netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpRecv,
		FD:       int32(s),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      4,
		UserData: 1,
	})
	if err != nil || cqes[0].Res != 4 || cqes[0].Flags&ioRingCQEFSockNonEmpty == 0 {
		return fmt.Errorf("first recv = (%+v, %v), want Res=4 with F_SOCK_NONEMPTY", cqes, err)
	}
	cqes, err = netSubmitAndWait(r, &cqHead, ioUringSQE{
		Opcode:   ioRingOpRecv,
		FD:       int32(s),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[4]))),
		Len:      6,
		OpFlags:  unix.MSG_WAITALL,
		UserData: 2,
	})
	if err != nil || cqes[0].Res != 6 || cqes[0].Flags&ioRingCQEFSockNonEmpty != 0 {
		return fmt.Errorf("second recv = (%+v, %v), want Res=6 without F_SOCK_NONEMPTY", cqes, err)
	}
	if string(buf) != "0123456789" {
		return fmt.Errorf("buf = %q, want 0123456789", buf)
	}
	return nil
}

func testNetLinkAcceptRecv() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	lfd, bound, err := newLoopbackTCPListener()
	if err != nil {
		return err
	}
	defer unix.Close(lfd)

	// Pair already connected for the linked RECV after ACCEPT completes.
	c2, s2, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c2)
	defer unix.Close(s2)

	if _, err := unix.Write(c2, []byte("after-accept")); err != nil {
		return err
	}
	recvBuf := make([]byte, 12)

	// Submit ACCEPT linked to RECV; ACCEPT arms until a client connects.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAccept,
		Flags:    ioSQEIOLink,
		FD:       int32(lfd),
		OpFlags:  unix.SOCK_CLOEXEC,
		UserData: 1,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		FD:       int32(s2),
		Addr:     uint64(uintptr(unsafe.Pointer(&recvBuf[0]))),
		Len:      12,
		OpFlags:  unix.MSG_WAITALL,
		UserData: 2,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit accept->recv = (%d, %v)", n, errno)
	}

	cfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(cfd)
	if _, _, errno := syscall.Syscall(unix.SYS_CONNECT, uintptr(cfd), uintptr(unsafe.Pointer(&bound)), unsafe.Sizeof(bound)); errno != 0 {
		return fmt.Errorf("connect: %v", errno)
	}

	cqes, err := netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 1 || cqes[0].Res < 0 {
		return fmt.Errorf("linked accept = %+v", cqes[0])
	}
	_ = unix.Close(int(cqes[0].Res))
	if cqes[1].UserData != 2 || cqes[1].Res != 12 || string(recvBuf) != "after-accept" {
		return fmt.Errorf("linked recv = (%+v, %q)", cqes[1], recvBuf)
	}
	return nil
}

func testNetShortWaitall() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	// Short RECV (4 of 10 bytes) WITHOUT MSG_WAITALL does NOT break IOSQE_IO_LINK
	// (Linux v6.12 io_uring/net.c sets min_ret only when MSG_WAITALL is set).
	if _, err := unix.Write(c, []byte("1234")); err != nil {
		return err
	}
	pfd := []unix.PollFd{{Fd: int32(s), Events: unix.POLLIN}}
	if _, err := unix.Poll(pfd, 5000); err != nil {
		return err
	}

	buf := make([]byte, 10)
	cqes, err := netSubmitAndWait(r, &cqHead,
		ioUringSQE{
			Opcode:   ioRingOpRecv,
			Flags:    ioSQEIOLink,
			FD:       int32(s),
			Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
			Len:      10,
			UserData: 1,
		},
		ioUringSQE{
			Opcode:   ioRingOpNOP,
			UserData: 2,
		},
	)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 1 || cqes[0].Res != 4 {
		return fmt.Errorf("short recv = %+v, want Res=4", cqes[0])
	}
	if cqes[1].UserData != 2 || cqes[1].Res != 0 {
		return fmt.Errorf("linked NOP after non-MSG_WAITALL short recv = %+v, want Res=0", cqes[1])
	}

	// Short RECV WITH MSG_WAITALL | MSG_DONTWAIT DOES break IOSQE_IO_LINK.
	if _, err := unix.Write(c, []byte("ab")); err != nil {
		return err
	}
	if _, err := unix.Poll(pfd, 5000); err != nil {
		return err
	}
	cqes, err = netSubmitAndWait(r, &cqHead,
		ioUringSQE{
			Opcode:   ioRingOpRecv,
			Flags:    ioSQEIOLink,
			FD:       int32(s),
			Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
			Len:      10,
			OpFlags:  unix.MSG_WAITALL | unix.MSG_DONTWAIT,
			UserData: 10,
		},
		ioUringSQE{
			Opcode:   ioRingOpNOP,
			UserData: 11,
		},
	)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 10 || cqes[0].Res != 2 {
		return fmt.Errorf("short MSG_WAITALL recv = %+v, want Res=2", cqes[0])
	}
	if cqes[1].UserData != 11 || cqes[1].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("linked NOP after short MSG_WAITALL recv = %+v, want -ECANCELED", cqes[1])
	}

	// MSG_WAITALL collects two split writes and allows linked NOP to succeed.
	buf2 := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		Flags:    ioSQEIOLink,
		FD:       int32(s),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf2[0]))),
		Len:      8,
		OpFlags:  unix.MSG_WAITALL,
		UserData: 3,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 4,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit waitall link = (%d, %v)", n, errno)
	}
	if _, err := unix.Write(c, []byte("WXYZ")); err != nil {
		return err
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := unix.Write(c, []byte("5678")); err != nil {
		return err
	}
	cqes, err = netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 3 || cqes[0].Res != 8 || string(buf2) != "WXYZ5678" {
		return fmt.Errorf("waitall recv = (%+v, %q)", cqes[0], buf2)
	}
	if cqes[1].UserData != 4 || cqes[1].Res != 0 {
		return fmt.Errorf("linked NOP after waitall = %+v, want 0", cqes[1])
	}
	return nil
}

func testNetSQPoll() error {
	r, _, err := openRingWithParams(16, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	msg := []byte("sqpoll-tcp-msg")
	buf := make([]byte, len(msg))

	// Push task-bound SEND and RECV without calling io_uring_enter to submit.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSend,
		FD:       int32(c),
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 1,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		FD:       int32(s),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		OpFlags:  unix.MSG_WAITALL,
		UserData: 2,
	})

	cqes, err := netWaitCQEs(r, &cqHead, 2, 5*time.Second)
	if err != nil {
		return err
	}
	for _, cqe := range cqes {
		if cqe.Res != int32(len(msg)) {
			return fmt.Errorf("sqpoll net cqe = %+v, want Res=%d", cqe, len(msg))
		}
	}
	if !bytes.Equal(buf, msg) {
		return fmt.Errorf("sqpoll net recv = %q, want %q", buf, msg)
	}
	return nil
}

func testNetExitArmedRecv() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqHead uint32

	c, s, err := newLoopbackTCPPair()
	if err != nil {
		return err
	}
	defer unix.Close(c)
	defer unix.Close(s)

	// Spawn a locked non-m0 OS thread that arms RECV on idle TCP socket s and
	// exits via SYS_exit. The task exit hook must cancel the armed RECV with
	// ECANCELED.
	buf := make([]byte, 16)
	if err := runOnExitingOSThread(func() error {
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpRecv,
			FD:       int32(s),
			Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
			Len:      uint32(len(buf)),
			UserData: 777,
		})
		n, errno := r.enter(1, 0, 0, nil, 0)
		if errno != 0 || n != 1 {
			return fmt.Errorf("worker enter = (%d, %v)", n, errno)
		}
		return nil
	}); err != nil {
		return err
	}

	cqes, err := netWaitCQEs(r, &cqHead, 1, 5*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 777 || cqes[0].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("exit armed recv CQE = %+v, want {777 -ECANCELED}", cqes[0])
	}
	return nil
}

var _ = binary.LittleEndian
