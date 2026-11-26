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
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func putUserSQERaw(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe rawIOUringSQE) error {
	raw := sqe.marshal()
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, raw[:])
	return err
}

func submitRawOne(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, sqTail, cqHead *uint32, sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	idx := *sqTail & (params.SqEntries - 1)
	if err := putUserSQERaw(task, sqesAddr, idx, sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	*sqTail++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), *sqTail); err != nil {
		return linux.IOUringCqe{}, err
	}
	if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: 1},
		{Value: 1},
		{Value: linux.IORING_ENTER_GETEVENTS},
	}); err != nil {
		return linux.IOUringCqe{}, err
	}
	cqe, err := readTaskCQE(task, ringsAddr, params, *cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	*cqHead++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

func pushRawSQE(task *kernel.Task, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, sqTail *uint32, sqe rawIOUringSQE) error {
	idx := *sqTail & (params.SqEntries - 1)
	if err := putUserSQERaw(task, sqesAddr, idx, sqe); err != nil {
		return err
	}
	*sqTail++
	return putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), *sqTail)
}

func popOneCQE(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr hostarch.Addr, cqHead *uint32) (linux.IOUringCqe, error) {
	cqTail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	if cqTail == *cqHead {
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return linux.IOUringCqe{}, err
		}
	}
	cqe, err := readTaskCQE(task, ringsAddr, params, *cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	*cqHead++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

func unixAbstractAddr(name string) []byte {
	out := make([]byte, 2+1+len(name))
	binary.LittleEndian.PutUint16(out[0:2], linux.AF_UNIX)
	out[2] = 0
	copy(out[3:], name)
	return out
}

func TestIOUringNetSocketBindListenConnectAcceptShutdown(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-lifecycle")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		dataBase, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}

		// Register a sparse fixed file table with 8 slots for direct socket and accept.
		regAddr := dataBase
		var reg linux.IOUringRsrcRegister
		reg.Nr = 8
		reg.Flags = linux.IORING_RSRC_REGISTER_SPARSE
		var regRaw [32]byte
		reg.MarshalBytes(regRaw[:])
		if _, err := task.CopyOutBytes(regAddr, regRaw[:]); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, regAddr, uint32(reg.SizeBytes())); err != nil {
			return fmt.Errorf("REGISTER_FILES2 sparse: %w", err)
		}

		// SOCKET with direct descriptor rejects SOCK_CLOEXEC with EINVAL.
		allocIdx := uint32(linux.IORING_FILE_INDEX_ALLOC)
		cqe, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SOCKET,
			fd:       linux.AF_UNIX,
			off:      uint64(linux.SOCK_STREAM | linux.SOCK_CLOEXEC),
			spliceFD: int32(allocIdx),
			userData: 1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("SOCKET(direct+CLOEXEC) = (%+v, %v), want -EINVAL", cqe, err)
		}

		// Create listening AF_UNIX socket directly into auto-allocated fixed slot.
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SOCKET,
			fd:       linux.AF_UNIX,
			off:      uint64(linux.SOCK_STREAM),
			spliceFD: int32(allocIdx),
			userData: 2,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("SOCKET(direct alloc) = (%+v, %v), want slot >= 0", cqe, err)
		}
		listenSlot := cqe.Res

		// BIND and LISTEN via IOSQE_FIXED_FILE.
		sockAddrBytes := unixAbstractAddr("gvx-iouring-unit-listen")
		addrPtr := dataBase + 128
		if _, err := task.CopyOutBytes(addrPtr, sockAddrBytes); err != nil {
			return err
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_BIND,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       listenSlot,
			addr:     uint64(addrPtr),
			off:      uint64(len(sockAddrBytes)),
			userData: 3,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("BIND = (%+v, %v), want 0", cqe, err)
		}

		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_LISTEN,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       listenSlot,
			length:   8,
			userData: 4,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("LISTEN = (%+v, %v), want 0", cqe, err)
		}

		// ACCEPT with IORING_ACCEPT_DONTWAIT on empty backlog returns -EAGAIN immediately.
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_ACCEPT,
			flags:    linux.IOSQE_FIXED_FILE,
			ioPrio:   linux.IORING_ACCEPT_DONTWAIT,
			fd:       listenSlot,
			userData: 5,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("ACCEPT(DONTWAIT) = (%+v, %v), want -EAGAIN", cqe, err)
		}

		// Arm multishot direct ACCEPT before any client connects.
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ACCEPT,
			flags:    linux.IOSQE_FIXED_FILE,
			ioPrio:   linux.IORING_ACCEPT_MULTISHOT,
			fd:       listenSlot,
			spliceFD: int32(allocIdx),
			userData: 100,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 0},
			{Value: 0},
		}); err != nil {
			return fmt.Errorf("submit multishot accept: %w", err)
		}

		// Connect two clients via IORING_OP_SOCKET + IORING_OP_CONNECT.
		var clientFDs [2]int32
		var acceptedSlots [2]int32
		for i := range 2 {
			cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
				opcode:   linux.IORING_OP_SOCKET,
				fd:       linux.AF_UNIX,
				off:      uint64(linux.SOCK_STREAM | linux.SOCK_CLOEXEC),
				userData: uint64(200 + i),
			})
			if err != nil || cqe.Res < 0 {
				return fmt.Errorf("client SOCKET %d = (%+v, %v)", i, cqe, err)
			}
			clientFDs[i] = cqe.Res

			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode:   linux.IORING_OP_CONNECT,
				fd:       clientFDs[i],
				addr:     uint64(addrPtr),
				off:      uint64(len(sockAddrBytes)),
				userData: uint64(300 + i),
			}); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)},
				{Value: 1},
				{Value: 2},
				{Value: linux.IORING_ENTER_GETEVENTS},
			}); err != nil {
				return fmt.Errorf("enter connect %d: %w", i, err)
			}

			var gotConnect, gotAccept bool
			for range 2 {
				c, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
				if err != nil {
					return err
				}
				switch c.UserData {
				case uint64(300 + i):
					if c.Res != 0 {
						return fmt.Errorf("CONNECT %d res = %d, want 0", i, c.Res)
					}
					gotConnect = true
				case 100:
					if c.Res < 0 || c.Flags&linux.IORING_CQE_F_MORE == 0 {
						return fmt.Errorf("multishot ACCEPT %d = %+v, want slot >= 0 with F_MORE", i, c)
					}
					acceptedSlots[i] = c.Res
					gotAccept = true
				default:
					return fmt.Errorf("unexpected CQE %+v", c)
				}
			}
			if !gotConnect || !gotAccept {
				return fmt.Errorf("missing connect(%v) or accept(%v) for client %d", gotConnect, gotAccept, i)
			}
		}

		// Cancel multishot accept and verify final ECANCELED CQE without F_MORE.
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			addr:     100,
			userData: 101,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 2},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("cancel multishot accept: %w", err)
		}
		var sawCancelOK, sawAcceptCanceled bool
		for range 2 {
			c, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			switch c.UserData {
			case 101:
				if c.Res != 0 {
					return fmt.Errorf("ASYNC_CANCEL res = %d, want 0", c.Res)
				}
				sawCancelOK = true
			case 100:
				if c.Res != -int32(linuxerr.ECANCELED.Errno()) || c.Flags&linux.IORING_CQE_F_MORE != 0 {
					return fmt.Errorf("canceled multishot accept = %+v, want -ECANCELED without F_MORE", c)
				}
				sawAcceptCanceled = true
			}
		}
		if !sawCancelOK || !sawAcceptCanceled {
			return fmt.Errorf("cancel incomplete: cancelOK=%v acceptCanceled=%v", sawCancelOK, sawAcceptCanceled)
		}

		// SHUTDOWN(SHUT_WR) on clientFDs[0] causes peer RECV on acceptedSlots[0] to return 0 (EOF).
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SHUTDOWN,
			fd:       clientFDs[0],
			length:   linux.SHUT_WR,
			userData: 400,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SHUTDOWN = (%+v, %v), want 0", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       acceptedSlots[0],
			addr:     uint64(dataBase + 512),
			length:   16,
			userData: 401,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("RECV after SHUT_WR = (%+v, %v), want Res=0", cqe, err)
		}
		return nil
	})
}

func TestIOUringNetSendZCRecvMultishotAndWaitall(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-sendzc-mshot")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		dataBase, err := mmapTaskAnonPages(task, 4)
		if err != nil {
			return err
		}

		// Create a connected AF_UNIX SOCK_STREAM socketpair.
		svAddr := dataBase
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}

		// Linux v6.12 io_uring/net.c: SEND_ZC(FIXED_BUF) without registered
		// buffers returns -EFAULT without F_NOTIF; SEND/SENDMSG/SENDMSG_ZC
		// reject FIXED_BUF with -EINVAL, and RECV rejects RECVSEND_BUNDLE.
		cqe, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(dataBase + 256),
			length:   4,
			userData: 10,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) || cqe.Flags != 0 {
			return fmt.Errorf("SEND_ZC(FIXED_BUF unregistered) = (%+v, %v), want -EFAULT without F_NOTIF", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(dataBase + 256),
			length:   4,
			userData: 12,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("SEND(FIXED_BUF) = (%+v, %v), want -EINVAL", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SENDMSG,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(dataBase + 256),
			userData: 13,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("SENDMSG(FIXED_BUF) = (%+v, %v), want -EINVAL", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SENDMSG_ZC,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(dataBase + 256),
			userData: 14,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("SENDMSG_ZC(FIXED_BUF) = (%+v, %v), want -EINVAL", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			ioPrio:   linux.IORING_RECVSEND_BUNDLE,
			fd:       sv[1],
			addr:     uint64(dataBase + 256),
			length:   4,
			userData: 11,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("RECV(BUNDLE) = (%+v, %v), want -EINVAL", cqe, err)
		}

		// SEND_ZC with IORING_SEND_ZC_REPORT_USAGE linked to NOP must post F_MORE,
		// F_NOTIF (with IORING_NOTIF_USAGE_ZC_COPIED), and then execute the linked NOP.
		payload := []byte("hello-zc-world")
		sendBuf := dataBase + 256
		if _, err := task.CopyOutBytes(sendBuf, payload); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			flags:    linux.IOSQE_IO_LINK,
			ioPrio:   linux.IORING_SEND_ZC_REPORT_USAGE,
			fd:       sv[0],
			addr:     uint64(sendBuf),
			length:   uint32(len(payload)),
			userData: 20,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 21,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 2},
			{Value: 3},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("enter SEND_ZC link: %w", err)
		}
		c1, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		c2, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		c3, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if c1.UserData != 20 || c1.Res != int32(len(payload)) || c1.Flags != linux.IORING_CQE_F_MORE {
			return fmt.Errorf("SEND_ZC result CQE = %+v, want {20 %d F_MORE}", c1, len(payload))
		}
		zcCopiedBit := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
		if c2.UserData != 20 || c2.Res != int32(zcCopiedBit) || c2.Flags != linux.IORING_CQE_F_NOTIF {
			return fmt.Errorf("SEND_ZC notif CQE = %+v, want {20 ZC_COPIED F_NOTIF}", c2)
		}
		if c3.UserData != 21 || c3.Res != 0 {
			return fmt.Errorf("linked NOP after SEND_ZC = %+v, want {21 0}", c3)
		}

		// Partial RECV sets IORING_CQE_F_SOCK_NONEMPTY; draining the rest clears it.
		recvBuf := dataBase + 512
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			fd:       sv[1],
			addr:     uint64(recvBuf),
			length:   5,
			userData: 30,
		})
		if err != nil || cqe.Res != 5 || cqe.Flags&linux.IORING_CQE_F_SOCK_NONEMPTY == 0 {
			return fmt.Errorf("partial RECV = (%+v, %v), want Res=5 with F_SOCK_NONEMPTY", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			fd:       sv[1],
			addr:     uint64(recvBuf + 5),
			length:   uint32(len(payload) - 5),
			userData: 31,
		})
		if err != nil || cqe.Res != int32(len(payload)-5) || cqe.Flags&linux.IORING_CQE_F_SOCK_NONEMPTY != 0 {
			return fmt.Errorf("final RECV = (%+v, %v), want Res=%d without F_SOCK_NONEMPTY", cqe, err, len(payload)-5)
		}
		got := make([]byte, len(payload))
		if _, err := task.CopyInBytes(recvBuf, got); err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			return fmt.Errorf("received %q, want %q", got, payload)
		}

		// MSG_WAITALL collects two separate sends into one 8-byte receive.
		waitBuf := dataBase + 768
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			fd:       sv[1],
			addr:     uint64(waitBuf),
			length:   8,
			opFlags:  linux.MSG_WAITALL,
			userData: 40,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 0},
			{Value: 0},
		}); err != nil {
			return err
		}
		for i, chunk := range []string{"ABCD", "EFGH"} {
			chunkAddr := dataBase + hostarch.Addr(1024+i*16)
			if _, err := task.CopyOutBytes(chunkAddr, []byte(chunk)); err != nil {
				return err
			}
			c, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
				opcode:   linux.IORING_OP_SEND,
				fd:       sv[0],
				addr:     uint64(chunkAddr),
				length:   4,
				userData: uint64(41 + i),
			})
			if err != nil || c.Res != 4 {
				return fmt.Errorf("chunk SEND %d = (%+v, %v), want 4", i, c, err)
			}
		}
		c, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if c.UserData != 40 || c.Res != 8 {
			return fmt.Errorf("RECV(MSG_WAITALL) = %+v, want {40 8}", c)
		}
		waitGot := make([]byte, 8)
		if _, err := task.CopyInBytes(waitBuf, waitGot); err != nil {
			return err
		}
		if string(waitGot) != "ABCDEFGH" {
			return fmt.Errorf("MSG_WAITALL payload = %q, want ABCDEFGH", waitGot)
		}

		// Register an mmap buffer ring for RECV multishot and verify ENOBUFS exhaustion.
		bgid := uint16(7)
		regAddr := dataBase + 1536
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingEntries: 4,
			Bgid:        bgid,
			Flags:       linux.IOU_PBUF_RING_MMAP,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING: %w", err)
		}
		pbufRingAddr, _, err := mmapTaskPbufRing(task, ringFD, bgid, 4)
		if err != nil {
			return err
		}
		pbufDataBase := dataBase + 4096
		for i := range uint16(2) {
			if err := putUserBufRingEntry(task, pbufRingAddr, i, linux.IOUringBuf{
				Addr: uint64(pbufDataBase + hostarch.Addr(i)*16),
				Len:  4,
				Bid:  10 + i,
			}); err != nil {
				return err
			}
		}
		if err := putUserBufRingTail(task, pbufRingAddr, 2); err != nil {
			return err
		}

		// Write 12 bytes so 2 buffers of 4 bytes each are consumed and the 3rd triggers ENOBUFS.
		twelveAddr := dataBase + 2048
		if _, err := task.CopyOutBytes(twelveAddr, []byte("0123456789AB")); err != nil {
			return err
		}
		c, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND,
			fd:       sv[0],
			addr:     uint64(twelveAddr),
			length:   12,
			userData: 50,
		})
		if err != nil || c.Res != 12 {
			return fmt.Errorf("SEND 12 bytes = (%+v, %v)", c, err)
		}

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_BUFFER_SELECT,
			ioPrio:   linux.IORING_RECV_MULTISHOT,
			fd:       sv[1],
			bufIndex: bgid,
			userData: 60,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 3},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("enter RECV multishot: %w", err)
		}

		m1, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		m2, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		m3, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if m1.Res != 4 || m1.Flags&linux.IORING_CQE_F_MORE == 0 || m1.Flags&linux.IORING_CQE_F_BUFFER == 0 || (m1.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 10 {
			return fmt.Errorf("mshot CQE 1 = %+v, want Res=4 F_MORE|F_BUFFER bid=10", m1)
		}
		if m2.Res != 4 || m2.Flags&linux.IORING_CQE_F_MORE == 0 || m2.Flags&linux.IORING_CQE_F_BUFFER == 0 || (m2.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 11 {
			return fmt.Errorf("mshot CQE 2 = %+v, want Res=4 F_MORE|F_BUFFER bid=11", m2)
		}
		if m3.Res != -int32(linuxerr.ENOBUFS.Errno()) || m3.Flags&linux.IORING_CQE_F_MORE != 0 {
			return fmt.Errorf("mshot CQE 3 = %+v, want -ENOBUFS without F_MORE", m3)
		}
		return nil
	})
}

func TestIOUringNetRecvMsgMultishotHeaderAndSCMRights(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-recvmsg-mshot")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		dataBase, err := mmapTaskAnonPages(task, 4)
		if err != nil {
			return err
		}

		// Create AF_UNIX SOCK_DGRAM pair for SENDMSG / RECVMSG with SCM_RIGHTS.
		svAddr := dataBase
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_DGRAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair dgram: %w", err)
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}

		// Create a normal pipe fd to pass over SCM_RIGHTS.
		pipeAddr := dataBase + 64
		if _, _, err := Pipe2(task, 0, arch.SyscallArguments{
			{Value: uintptr(pipeAddr)},
			{Value: linux.O_CLOEXEC},
		}); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		pipeFDs, err := getInt32Slice(task, pipeAddr, 2)
		if err != nil {
			return err
		}

		// Build msghdr with 1 iovec and 1 SCM_RIGHTS fd (pipeFDs[0]).
		payloadAddr := dataBase + 128
		if _, err := task.CopyOutBytes(payloadAddr, []byte("rights!")); err != nil {
			return err
		}
		iovAddr := dataBase + 160
		var iovRaw [16]byte
		hostarch.ByteOrder.PutUint64(iovRaw[0:8], uint64(payloadAddr))
		hostarch.ByteOrder.PutUint64(iovRaw[8:16], 7)
		if _, err := task.CopyOutBytes(iovAddr, iovRaw[:]); err != nil {
			return err
		}
		cmsgAddr := dataBase + 192
		var cmsgRaw [24]byte
		hostarch.ByteOrder.PutUint64(cmsgRaw[0:8], 20)
		hostarch.ByteOrder.PutUint32(cmsgRaw[8:12], linux.SOL_SOCKET)
		hostarch.ByteOrder.PutUint32(cmsgRaw[12:16], linux.SCM_RIGHTS)
		hostarch.ByteOrder.PutUint32(cmsgRaw[16:20], uint32(pipeFDs[0]))
		if _, err := task.CopyOutBytes(cmsgAddr, cmsgRaw[:]); err != nil {
			return err
		}
		sendMsgAddr := dataBase + 256
		sendMsg := MessageHeader64{
			Iov:        uint64(iovAddr),
			IovLen:     1,
			Control:    uint64(cmsgAddr),
			ControlLen: 20,
		}
		if _, err := sendMsg.CopyOut(task, sendMsgAddr); err != nil {
			return err
		}

		cqe, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SENDMSG,
			fd:       sv[0],
			addr:     uint64(sendMsgAddr),
			userData: 70,
		})
		if err != nil || cqe.Res != 7 {
			return fmt.Errorf("SENDMSG(SCM_RIGHTS) = (%+v, %v), want Res=7", cqe, err)
		}

		// Receive via IORING_OP_RECVMSG multishot with IOUringRecvmsgOut header.
		bgid := uint16(9)
		regAddr := dataBase + 512
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingEntries: 4,
			Bgid:        bgid,
			Flags:       linux.IOU_PBUF_RING_MMAP,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING: %w", err)
		}
		pbufRingAddr, _, err := mmapTaskPbufRing(task, ringFD, bgid, 4)
		if err != nil {
			return err
		}
		pbufData := dataBase + 4096
		if err := putUserBufRingEntry(task, pbufRingAddr, 0, linux.IOUringBuf{
			Addr: uint64(pbufData),
			Len:  256,
			Bid:  3,
		}); err != nil {
			return err
		}
		if err := putUserBufRingTail(task, pbufRingAddr, 1); err != nil {
			return err
		}

		tplAddr := dataBase + 640
		tpl := MessageHeader64{
			NameLen:    16,
			ControlLen: 32,
		}
		if _, err := tpl.CopyOut(task, tplAddr); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECVMSG,
			flags:    linux.IOSQE_BUFFER_SELECT,
			ioPrio:   linux.IORING_RECV_MULTISHOT,
			fd:       sv[1],
			addr:     uint64(tplAddr),
			bufIndex: bgid,
			userData: 71,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("enter RECVMSG multishot: %w", err)
		}
		cqe, err = popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		wantTotal := int32(16 + tpl.NameLen + uint32(tpl.ControlLen) + 7)
		if cqe.Res != wantTotal || cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 || (cqe.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 3 {
			return fmt.Errorf("RECVMSG multishot CQE = %+v, want Res=%d bid=3", cqe, wantTotal)
		}

		// Verify IOUringRecvmsgOut header, control message FD, and payload offset.
		var rawOut [16]byte
		if _, err := task.CopyInBytes(pbufData, rawOut[:]); err != nil {
			return err
		}
		var outHdr linux.IOUringRecvmsgOut
		outHdr.UnmarshalBytes(rawOut[:])
		if outHdr.Payloadlen != 7 || outHdr.Controllen < 20 {
			return fmt.Errorf("IOUringRecvmsgOut = %+v, want Payloadlen=7 Controllen>=20", outHdr)
		}
		gotPayload := make([]byte, 7)
		if _, err := task.CopyInBytes(pbufData+hostarch.Addr(16+tpl.NameLen+uint32(tpl.ControlLen)), gotPayload); err != nil {
			return err
		}
		if string(gotPayload) != "rights!" {
			return fmt.Errorf("multishot recvmsg payload = %q, want rights!", gotPayload)
		}
		var gotCtrl [20]byte
		if _, err := task.CopyInBytes(pbufData+hostarch.Addr(16+tpl.NameLen), gotCtrl[:]); err != nil {
			return err
		}
		recvFD := int32(hostarch.ByteOrder.Uint32(gotCtrl[16:20]))
		if recvFD <= 0 || task.GetFile(recvFD) == nil {
			return fmt.Errorf("received SCM_RIGHTS fd = %d, want valid open descriptor", recvFD)
		}
		if f := task.GetFile(recvFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
}
