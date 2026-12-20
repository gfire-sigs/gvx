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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"

	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func putUserSQERaw(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe rawIOUringSQE) error {
	raw := sqe.marshal()
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, raw[:])
	return err
}

// taskRingCursor locates a ring mapped into a task and tracks the SQ tail and
// CQ head that the task publishes.
type taskRingCursor struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

// queue writes sqe with opFlags at the SQ tail of r and advances the tail
// without publishing it.
func (r *taskRingCursor) queue(task *kernel.Task, sqe linux.IOUringSqe, opFlags uint32) error {
	if err := putUserSQEWithOpFlags(task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe, opFlags); err != nil {
		return err
	}
	r.sqTail++
	return nil
}

// publish stores the SQ tail of r in the ring.
func (r *taskRingCursor) publish(task *kernel.Task) error {
	return putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail)
}

// popCQE reads the CQE at the CQ head of r, then advances and publishes the
// head.
func (r *taskRingCursor) popCQE(task *kernel.Task) (linux.IOUringCqe, error) {
	cqe, err := getUserCQE(task, r.ringsAddr, r.params, r.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	r.cqHead++
	return cqe, putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead)
}

// submitRawCursor submits sqe on c and waits for its CQE, advancing the
// cursor.
func submitRawCursor(task *kernel.Task, c *taskRingCursor, sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	return submitRawOne(task, c.ringFD, c.params, c.ringsAddr, c.sqesAddr, &c.sqTail, &c.cqHead, sqe)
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
	if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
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
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil {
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
			if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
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
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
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
	h := bootIOUringTestTask(t, "iouring-net-sendzc-mshot", withIOUringTestNetwork(t))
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

		// Zero copy needs a TCP or UDP socket, so connect a loopback TCP
		// pair.
		client, server, err := loopbackTCPPair(task, dataBase)
		if err != nil {
			return err
		}
		sv := [2]int32{client, server}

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
		if _, err := ioUringEnterBounded(task, ringFD, 2, 3, 0, defaultTestEnterTimeout); err != nil {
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
		if _, err := ioUringEnterBounded(task, ringFD, 1, 3, 0, defaultTestEnterTimeout); err != nil {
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
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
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

func TestIOUringSendZCIssueFailuresPostMoreAndNotif(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-issue-fail", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		page, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		payloadAddr := page
		if _, err := task.CopyOutBytes(payloadAddr, []byte("zc-fail")); err != nil {
			return err
		}

		// Prepare a valid msghdr for SENDMSG_ZC.
		iovAddr := page + 64
		msgAddr := page + 128
		var iov [16]byte
		hostarch.ByteOrder.PutUint64(iov[0:8], uint64(payloadAddr))
		hostarch.ByteOrder.PutUint64(iov[8:16], 7)
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		hdr := MessageHeader64{Iov: uint64(iovAddr), IovLen: 1}
		hdrBytes := make([]byte, hdr.SizeBytes())
		hdr.MarshalUnsafe(hdrBytes)
		if _, err := task.CopyOutBytes(msgAddr, hdrBytes); err != nil {
			return err
		}

		// 1. SEND_ZC on a non-socket file with REPORT_USAGE posts -ENOTSOCK|F_MORE
		// then USAGE_ZC_COPIED|F_NOTIF. The request never used zero copy, and
		// Linux v6.12 reports that as copied (io_uring/notif.c:23-24).
		usageBit := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
		usageCopied := int32(usageBit)
		regFD, err := openTmpfsFileFD(task, "/not-a-sock", linux.O_CREAT|linux.O_RDWR|linux.O_TRUNC)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, regFD); f != nil {
				f.DecRef(task)
			}
		}()

		s1 := liburingPrepSendZC(regFD, payloadAddr, 7, 0, linux.IORING_SEND_ZC_REPORT_USAGE)
		s1.userData = 6001
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{s1}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("SEND_ZC ENOTSOCK = (%+v, %v), want 2 CQEs", cqes, err)
		}
		if cqes[0].UserData != 6001 || cqes[0].Res != -int32(linuxerr.ENOTSOCK.Errno()) || cqes[0].Flags != linux.IORING_CQE_F_MORE {
			return fmt.Errorf("SEND_ZC ENOTSOCK cqe[0] = %+v, want -ENOTSOCK|F_MORE", cqes[0])
		}
		if cqes[1].UserData != 6001 || cqes[1].Res != usageCopied || cqes[1].Flags != linux.IORING_CQE_F_NOTIF {
			return fmt.Errorf("SEND_ZC ENOTSOCK cqe[1] = %+v, want USAGE_ZC_COPIED|F_NOTIF", cqes[1])
		}

		// 2. SENDMSG_ZC on a non-socket file posts -ENOTSOCK|F_MORE then 0|F_NOTIF.
		s2 := liburingPrepSendMsgZC(regFD, msgAddr, 0)
		s2.userData = 6002
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{s2}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("SENDMSG_ZC ENOTSOCK = (%+v, %v), want 2 CQEs", cqes, err)
		}
		if cqes[0].Res != -int32(linuxerr.ENOTSOCK.Errno()) || cqes[0].Flags != linux.IORING_CQE_F_MORE ||
			cqes[1].Res != 0 || cqes[1].Flags != linux.IORING_CQE_F_NOTIF {
			return fmt.Errorf("SENDMSG_ZC ENOTSOCK cqes = %+v, want (-ENOTSOCK|F_MORE, 0|F_NOTIF)", cqes)
		}

		// 3. SEND_ZC on an invalid FD posts -EBADF|F_MORE then 0|F_NOTIF.
		s3 := liburingPrepSendZC(9999, payloadAddr, 7, 0, 0)
		s3.userData = 6003
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{s3}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("SEND_ZC EBADF = (%+v, %v), want 2 CQEs", cqes, err)
		}
		if cqes[0].Res != -int32(linuxerr.EBADF.Errno()) || cqes[0].Flags != linux.IORING_CQE_F_MORE ||
			cqes[1].Res != 0 || cqes[1].Flags != linux.IORING_CQE_F_NOTIF {
			return fmt.Errorf("SEND_ZC EBADF cqes = %+v, want (-EBADF|F_MORE, 0|F_NOTIF)", cqes)
		}

		// 4. SEND_ZC after SHUT_WR (EPIPE) linked to a NOP cancels the NOP.
		// Zero copy needs a TCP or UDP socket, so use a loopback TCP pair.
		svAddr := page + 256
		client, server, err := loopbackTCPPair(task, svAddr)
		if err != nil {
			return err
		}
		sv := []int32{client, server}
		defer func() {
			for _, fd := range sv {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}
		}()
		if _, _, err := Shutdown(task, 0, arch.SyscallArguments{{Value: uintptr(client)}, {Value: linux.SHUT_WR}}); err != nil {
			return fmt.Errorf("shutdown(SHUT_WR): %w", err)
		}

		s4 := liburingPrepSendZC(sv[0], payloadAddr, 7, linux.MSG_NOSIGNAL, 0)
		s4.flags = linux.IOSQE_IO_LINK
		s4.userData = 6004
		nop := liburingPrepNOP()
		nop.userData = 6005
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{s4, nop}, 3)
		if err != nil || len(cqes) != 3 {
			return fmt.Errorf("SEND_ZC EPIPE linked = (%+v, %v), want 3 CQEs", cqes, err)
		}
		if cqes[0].UserData != 6004 || cqes[0].Res != -int32(linuxerr.EPIPE.Errno()) || cqes[0].Flags != linux.IORING_CQE_F_MORE {
			return fmt.Errorf("SEND_ZC EPIPE cqe[0] = %+v, want -EPIPE|F_MORE", cqes[0])
		}
		if cqes[1].UserData != 6004 || cqes[1].Res != 0 || cqes[1].Flags != linux.IORING_CQE_F_NOTIF {
			return fmt.Errorf("SEND_ZC EPIPE cqe[1] = %+v, want 0|F_NOTIF", cqes[1])
		}
		if cqes[2].UserData != 6005 || cqes[2].Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("linked NOP cqe[2] = %+v, want -ECANCELED", cqes[2])
		}

		// 5. Armed SEND_ZC cancelled before sending any bytes posts -ECANCELED|F_MORE then 0|F_NOTIF.
		client2, server2, err := loopbackTCPPair(task, svAddr)
		if err != nil {
			return err
		}
		sv2 := []int32{client2, server2}
		defer func() {
			for _, fd := range sv2 {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}
		}()
		senderFile := task.GetFile(sv2[0])
		if senderFile == nil {
			return fmt.Errorf("GetFile(sv2[0]) nil")
		}
		defer senderFile.DecRef(task)
		if err := senderFile.SetStatusFlags(task, task.Credentials(), linux.O_NONBLOCK); err != nil {
			return err
		}
		fillChunk := make([]byte, 4096)
		for {
			_, werr := senderFile.Write(task, usermem.BytesIOSequence(fillChunk), vfs.WriteOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, werr) {
				break
			}
			if werr != nil {
				return fmt.Errorf("fill socket: %w", werr)
			}
		}

		s5 := liburingPrepSendZC(sv2[0], payloadAddr, 7, 0, 0)
		s5.userData = 6006
		if err := ring.submitOnly(s5); err != nil {
			return err
		}
		cancelSQE := liburingPrepCancel64(6006, 0)
		cancelSQE.userData = 6007
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{cancelSQE}, 3)
		if err != nil || len(cqes) != 3 {
			return fmt.Errorf("SEND_ZC cancel = (%+v, %v), want 3 CQEs", cqes, err)
		}
		var sawMore, sawNotif, sawCancel bool
		for _, c := range cqes {
			switch {
			case c.UserData == 6007 && c.Res == 0:
				sawCancel = true
			case c.UserData == 6006 && c.Res == -int32(linuxerr.ECANCELED.Errno()) && c.Flags == linux.IORING_CQE_F_MORE:
				sawMore = true
			case c.UserData == 6006 && c.Res == 0 && c.Flags == linux.IORING_CQE_F_NOTIF:
				sawNotif = true
			}
		}
		if !sawCancel || !sawMore || !sawNotif {
			return fmt.Errorf("SEND_ZC cancel cqes = %+v, want cancel=0, -ECANCELED|F_MORE, 0|F_NOTIF", cqes)
		}

		// 6. AF_UNIX lacks SOCK_SUPPORT_ZC, so SEND_ZC and SENDMSG_ZC post
		// -EOPNOTSUPP|F_MORE then an F_NOTIF CQE (Linux v6.12
		// io_uring/net.c:1377-1378, 1445-1446). With REPORT_USAGE, its res
		// is USAGE_ZC_COPIED; without it, res is 0.
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		unixSV, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}
		defer func() {
			for _, fd := range unixSV {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}
		}()
		s6 := liburingPrepSendZC(unixSV[0], payloadAddr, 7, 0, linux.IORING_SEND_ZC_REPORT_USAGE)
		s6.userData = 6008
		s7 := liburingPrepSendMsgZC(unixSV[0], msgAddr, 0)
		s7.userData = 6009
		s8 := liburingPrepSendMsgZC(unixSV[0], msgAddr, 0)
		s8.ioPrio = linux.IORING_SEND_ZC_REPORT_USAGE
		s8.userData = 6010
		for _, s := range []rawIOUringSQE{s6, s7, s8} {
			wantNotif := int32(0)
			if s.ioPrio&linux.IORING_SEND_ZC_REPORT_USAGE != 0 {
				wantNotif = usageCopied
			}
			cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{s}, 2)
			if err != nil || len(cqes) != 2 {
				return fmt.Errorf("opcode %d on AF_UNIX = (%+v, %v), want 2 CQEs", s.opcode, cqes, err)
			}
			if cqes[0].UserData != s.userData || cqes[0].Res != -int32(linuxerr.EOPNOTSUPP.Errno()) || cqes[0].Flags != linux.IORING_CQE_F_MORE {
				return fmt.Errorf("opcode %d on AF_UNIX cqe[0] = %+v, want -EOPNOTSUPP|F_MORE", s.opcode, cqes[0])
			}
			if cqes[1].UserData != s.userData || cqes[1].Res != wantNotif || cqes[1].Flags != linux.IORING_CQE_F_NOTIF {
				return fmt.Errorf("user_data %d on AF_UNIX cqe[1] = %+v, want %d|F_NOTIF", s.userData, cqes[1], wantNotif)
			}
		}
		// The refused sends must not deliver data.
		peerFile := task.GetFile(unixSV[1])
		if peerFile == nil {
			return fmt.Errorf("GetFile(unixSV[1]) nil")
		}
		defer peerFile.DecRef(task)
		var peerBuf [16]byte
		if n, err := peerFile.Read(task, usermem.BytesIOSequence(peerBuf[:]), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return fmt.Errorf("AF_UNIX peer read after refused sends = (%d, %v), want EWOULDBLOCK", n, err)
		}
		return nil
	})
}

func TestIOUringRecvMsgCancelDoesNotWriteBackHeader(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-cancel-nowb")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		dataPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		msgPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}

		svAddr := dataPage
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
		defer func() {
			for _, fd := range sv {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}
		}()

		wFile := task.GetFile(sv[0])
		if wFile == nil {
			return fmt.Errorf("GetFile(sv[0]) nil")
		}
		defer wFile.DecRef(task)

		// Case 1: mapped msghdr with sentinel msg_flags must remain untouched on cancel.
		rxAddr := dataPage + 64
		iovAddr := dataPage + 128
		var iov [16]byte
		hostarch.ByteOrder.PutUint64(iov[0:8], uint64(rxAddr))
		hostarch.ByteOrder.PutUint64(iov[8:16], 10)
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		const sentinelFlags = 0x1234
		hdr := MessageHeader64{Iov: uint64(iovAddr), IovLen: 1, Flags: sentinelFlags}
		hdrBytes := make([]byte, hdr.SizeBytes())
		hdr.MarshalUnsafe(hdrBytes)
		if _, err := task.CopyOutBytes(msgPage, hdrBytes); err != nil {
			return err
		}
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("part")), vfs.WriteOptions{}); err != nil {
			return err
		}
		rm1 := liburingPrepRecvMsg(sv[1], msgPage, linux.MSG_WAITALL)
		rm1.userData = 7001
		if err := ring.submitOnly(rm1); err != nil {
			return err
		}
		cancel1 := liburingPrepCancel64(7001, 0)
		cancel1.userData = 7002
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{cancel1}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("cancel mapped RECVMSG = (%+v, %v)", cqes, err)
		}
		byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[7001] != 4 || byUD[7002] != 0 {
			return fmt.Errorf("cancel mapped RECVMSG cqes = %+v, want {7001:4, 7002:0}", cqes)
		}
		gotHdrBytes := make([]byte, hdr.SizeBytes())
		if _, err := task.CopyInBytes(msgPage, gotHdrBytes); err != nil {
			return err
		}
		var gotHdr MessageHeader64
		gotHdr.UnmarshalUnsafe(gotHdrBytes)
		if gotHdr.Flags != sentinelFlags {
			return fmt.Errorf("msghdr.Flags modified on cancel = %#x, want untouched %#x", gotHdr.Flags, sentinelFlags)
		}

		// Case 2: unmapping msgPage after partial recv must still report Res=4 on cancel.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("four")), vfs.WriteOptions{}); err != nil {
			return err
		}
		rm2 := liburingPrepRecvMsg(sv[1], msgPage, linux.MSG_WAITALL)
		rm2.userData = 7003
		if err := ring.submitOnly(rm2); err != nil {
			return err
		}
		if _, _, err := Munmap(task, 11, arch.SyscallArguments{
			{Value: uintptr(msgPage)},
			{Value: uintptr(hostarch.PageSize)},
		}); err != nil {
			return fmt.Errorf("Munmap(msgPage): %w", err)
		}
		cancel2 := liburingPrepCancel64(7003, 0)
		cancel2.userData = 7004
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{cancel2}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("cancel unmapped RECVMSG = (%+v, %v)", cqes, err)
		}
		byUD = map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[7003] != 4 || byUD[7004] != 0 {
			return fmt.Errorf("cancel unmapped RECVMSG cqes = %+v, want {7003:4, 7004:0}", cqes)
		}
		return nil
	})
}

// TestIOUringMultishotRecvDrainsExactBufferGroupWithENOBUFS verifies that
// multishot RECV terminates with -ENOBUFS without IORING_CQE_F_MORE when the
// buffer group empties on the same read that drains the socket (both below and
// at maxNetMultishotBatch).
func TestIOUringMultishotRecvDrainsExactBufferGroupWithENOBUFS(t *testing.T) {
	for _, nBufs := range []uint16{2, 64} {
		t.Run(fmt.Sprintf("nbufs_%d", nBufs), func(t *testing.T) {
			h := bootIOUringTestTask(t, fmt.Sprintf("iouring-mshot-exact-%d", nBufs))
			h.run(t, func(task *kernel.Task) error {
				svAddr := h.scratch + 128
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
				defer func() {
					for _, fd := range sv {
						if f := task.FDTable().Remove(task, fd); f != nil {
							f.DecRef(task)
						}
					}
				}()
				ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 128, linux.IORING_SETUP_NO_SQARRAY, 0)
				if err != nil {
					return err
				}
				defer func() {
					if f := task.FDTable().Remove(task, ringFD); f != nil {
						f.DecRef(task)
					}
				}()

				const bgid = uint16(9)
				regAddr := h.scratch + 256
				if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
					RingEntries: uint32(nBufs),
					Bgid:        bgid,
					Flags:       linux.IOU_PBUF_RING_MMAP,
				}); err != nil {
					return err
				}
				if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
					return fmt.Errorf("REGISTER_PBUF_RING: %w", err)
				}
				pbufRingAddr, _, err := mmapTaskPbufRing(task, ringFD, bgid, uint32(nBufs))
				if err != nil {
					return err
				}
				dataBase := h.scratch + 2048
				for i := range nBufs {
					if err := putUserBufRingEntry(task, pbufRingAddr, i, linux.IOUringBuf{
						Addr: uint64(dataBase + hostarch.Addr(i)*8),
						Len:  4,
						Bid:  1 + i,
					}); err != nil {
						return err
					}
				}
				if err := putUserBufRingTail(task, pbufRingAddr, nBufs); err != nil {
					return err
				}

				// Write exactly nBufs*4 bytes so both socket and buffer group
				// empty together.
				wFile := task.GetFile(sv[0])
				if wFile == nil {
					return fmt.Errorf("missing sv[0]")
				}
				defer wFile.DecRef(task)
				payload := bytes.Repeat([]byte("abcd"), int(nBufs))
				if _, err := wFile.Write(task, usermem.BytesIOSequence(payload), vfs.WriteOptions{}); err != nil {
					return fmt.Errorf("Write(%d): %w", len(payload), err)
				}

				var sqTail, cqHead uint32
				if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
					opcode:   linux.IORING_OP_RECV,
					flags:    linux.IOSQE_BUFFER_SELECT,
					ioPrio:   linux.IORING_RECV_MULTISHOT,
					fd:       sv[1],
					bufIndex: bgid,
					userData: 8801,
				}); err != nil {
					return err
				}
				wantCQEs := uint32(nBufs) + 1
				if _, err := ioUringEnterBounded(task, ringFD, 1, wantCQEs, 0, defaultTestEnterTimeout); err != nil {
					return fmt.Errorf("enter RECV multishot (want %d CQEs): %w", wantCQEs, err)
				}
				for i := range nBufs {
					c, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
					if err != nil {
						return err
					}
					if c.Res != 4 || c.Flags&linux.IORING_CQE_F_MORE == 0 || c.Flags&linux.IORING_CQE_F_BUFFER == 0 {
						return fmt.Errorf("data CQE %d = %+v, want Res=4 F_MORE|F_BUFFER", i, c)
					}
				}
				term, err := popOneCQE(task, ringFD, params, ringsAddr, &cqHead)
				if err != nil {
					return err
				}
				wantENOBUFS := -int32(linuxerr.ENOBUFS.Errno())
				if term.Res != wantENOBUFS || term.Flags&linux.IORING_CQE_F_MORE != 0 {
					return fmt.Errorf("terminal CQE = %+v, want Res=%d without F_MORE", term, wantENOBUFS)
				}
				return nil
			})
		})
	}
}

func TestIOUringRecvMsgNullNameIgnoresNameLen(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-null-name")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		svAddr := h.scratch + 0x400
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_DGRAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}
		wFile := task.GetFile(sv[0])
		if wFile == nil {
			return fmt.Errorf("missing sv[0]")
		}
		defer wFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("ping")), vfs.WriteOptions{}); err != nil {
			return fmt.Errorf("write: %w", err)
		}

		// Populate msghdr with msg_name=NULL and nonzero msg_namelen=16.
		// Linux clears msg_namelen when msg_name is NULL instead of returning EFAULT.
		recvBuf := h.scratch + 0x500
		iovAddr := h.scratch + 0x540
		var iovBuf [16]byte
		hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(recvBuf))
		hostarch.ByteOrder.PutUint64(iovBuf[8:16], 16)
		if _, err := task.CopyOutBytes(iovAddr, iovBuf[:]); err != nil {
			return err
		}
		msgAddr := h.scratch + 0x580
		msg := MessageHeader64{
			Name:    0,
			NameLen: 16,
			Iov:     uint64(iovAddr),
			IovLen:  1,
		}
		rawMsg := make([]byte, msg.SizeBytes())
		msg.MarshalUnsafe(rawMsg)
		if _, err := task.CopyOutBytes(msgAddr, rawMsg); err != nil {
			return err
		}

		var sqTail, cqHead uint32
		cqe, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECVMSG,
			fd:       sv[1],
			addr:     uint64(msgAddr),
			length:   1,
			userData: 8901,
		})
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("RECVMSG(msg_name=NULL, namelen=16) = (%+v, %v), want Res=4", cqe, err)
		}
		got := make([]byte, 4)
		if _, err := task.CopyInBytes(recvBuf, got); err != nil {
			return err
		}
		if string(got) != "ping" {
			return fmt.Errorf("payload = %q, want %q", got, "ping")
		}
		return nil
	})
}
