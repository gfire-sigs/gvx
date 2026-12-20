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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"

	"sync"
	"time"
	"z.gfire.dev/gvx/pkg/sentry/arch"
)

func TestIOUringRegisterSendMsgRing(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-reg-send-msg")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, _, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		disabledFD, _, _, _, err := setupRingForTask(task, h.scratch+256, 4, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_R_DISABLED, 0)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/send-msg-non-ring", nil)
		if err != nil {
			return err
		}

		sqeAddr := h.scratch + 512
		sendBlind := func(sqe linux.IOUringSqe, opFlags uint32, fileIdx uint32, nr uint32) error {
			var buf [64]byte
			sqe.MarshalBytes(buf[:])
			hostarch.ByteOrder.PutUint32(buf[28:32], opFlags)
			hostarch.ByteOrder.PutUint32(buf[44:48], fileIdx)
			if _, err := task.CopyOutBytes(sqeAddr, buf[:]); err != nil {
				return err
			}
			_, err := registerIOUringOp(task, -1, linux.IORING_REGISTER_SEND_MSG_RING, sqeAddr, nr)
			return err
		}

		if err := sendBlind(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0x7777,
			Len:              123,
		}, linux.IORING_MSG_RING_FLAGS_PASS, 0xabcd, 1); err != nil {
			return fmt.Errorf("IORING_REGISTER_SEND_MSG_RING: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 0x7777 || cqe.Res != 123 || cqe.Flags != 0xabcd {
			return fmt.Errorf("blind target cqe = %+v, want {UD=0x7777 Res=123 Flags=0xabcd}", cqe)
		}

		// Error cases.
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringFD}, 0, 0, 2); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("nrArgs=2 err = %w, want EINVAL", err)
		}
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: regFD}, 0, 0, 1); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("non-ring fd err = %w, want EBADFD", err)
		}
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: disabledFD}, 0, 0, 1); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("disabled target err = %w, want EBADFD", err)
		}
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringFD, AddrOrSpliceOff: linux.IORING_MSG_SEND_FD}, 0, 1, 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("SEND_FD blind err = %w, want EINVAL", err)
		}
		return nil
	})
}

func TestIOUringMsgRingBidirectionalAndSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-sqpoll")
	sharedFDs := h.task.FDTable()
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), sharedFDs)

	var (
		ringAFD, ringBFD int32
		paramsA, paramsB linux.IOUringParams
		ringsA, sqesA    hostarch.Addr
		ringsB, sqesB    hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringAFD, paramsA, ringsA, sqesA, err = setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_CQSIZE, 32)
		return err
	})
	peer.run(t, func(task *kernel.Task) error {
		var err error
		ringBFD, paramsB, ringsB, sqesB, err = setupRingForTask(task, peer.scratch, 16, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_CQSIZE, 32)
		return err
	})

	// Bidirectional concurrent MSG_DATA between two live tasks.
	const count = 40
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	runHalf := func(harness *ioUringTaskHarness, myFD, peerFD int32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, sendTag, recvTag uint64) {
		defer wg.Done()
		var runErr error
		done := make(chan struct{})
		harness.task.RegisterWork(ioUringTaskWork(func(task *kernel.Task) {
			defer close(done)
			var sq, cq uint32
			var gotMsgs, gotSrc int
			for i := range count {
				if err := putUserMsgRingSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
					Opcode:           linux.IORING_OP_MSG_RING,
					Fd:               peerFD,
					AddrOrSpliceOff:  linux.IORING_MSG_DATA,
					OffOrAddrOrCmdOp: sendTag + uint64(i),
					Len:              uint32(i),
					UserData:         uint64(i + 1),
				}, 0, 0, 0); err != nil {
					runErr = err
					return
				}
				sq++
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
					runErr = err
					return
				}
				if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
					{Value: uintptr(myFD)}, {Value: 1}, {Value: 0}, {Value: 0},
				}); err != nil {
					runErr = err
					return
				}
				// Drain any available CQEs each iteration so CQ never stays full.
				tail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
				if err != nil {
					runErr = err
					return
				}
				for cq != tail {
					c, err := getUserCQEByMask(task, ringsAddr, params, cq)
					if err != nil {
						runErr = err
						return
					}
					cq++
					if c.UserData >= recvTag && c.UserData < recvTag+count {
						gotMsgs++
					} else if c.UserData >= 1 && c.UserData <= count {
						if c.Res != 0 {
							runErr = fmt.Errorf("src cqe = %+v, want Res=0", c)
							return
						}
						gotSrc++
					}
				}
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
					runErr = err
					return
				}
			}
			// Drain remaining CQEs with timeout.
			for gotMsgs < count || gotSrc < count {
				if _, err := enterWithTimeout(task, myFD, harness.scratch+1024, 0, 1, 5*time.Second); err != nil {
					runErr = fmt.Errorf("wait remaining (msgs=%d src=%d): %w", gotMsgs, gotSrc, err)
					return
				}
				tail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
				if err != nil {
					runErr = err
					return
				}
				for cq != tail {
					c, err := getUserCQEByMask(task, ringsAddr, params, cq)
					if err != nil {
						runErr = err
						return
					}
					cq++
					if c.UserData >= recvTag && c.UserData < recvTag+count {
						gotMsgs++
					} else if c.UserData >= 1 && c.UserData <= count {
						if c.Res != 0 {
							runErr = fmt.Errorf("src cqe = %+v, want Res=0", c)
							return
						}
						gotSrc++
					}
				}
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
					runErr = err
					return
				}
			}
		}))
		harness.pctx.Interrupt()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			errCh <- fmt.Errorf("msg_ring peer worker timed out after 10s")
			return
		}
		if runErr != nil {
			errCh <- runErr
		}
	}

	go runHalf(h, ringAFD, ringBFD, paramsA, ringsA, sqesA, 0xA000, 0xB000)
	go runHalf(peer, ringBFD, ringAFD, paramsB, ringsB, sqesB, 0xB000, 0xA000)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("bidirectional syscall MSG_RING deadlocked")
	}
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// SQPOLL ring submits MSG_DATA without io_uring_enter.
	h.run(t, func(task *kernel.Task) error {
		sqFD, sqParams, sqRings, sqSQEs, err := setupSQPollRingForTask(task, h.scratch+2048, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 200,
		})
		if err != nil {
			return err
		}
		defer Close(task, 3, arch.SyscallArguments{{Value: uintptr(sqFD)}})

		tgtFD, tgtParams, tgtRings, _, err := setupRingForTask(task, h.scratch+2304, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := putUserMsgRingSQE(task, sqSQEs, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               tgtFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0x5099,
			Len:              88,
			UserData:         501,
		}, 0, 0, 0); err != nil {
			return err
		}
		if err := putUserU32(task, sqRings+hostarch.Addr(sqParams.SqOff.Tail), 1); err != nil {
			return err
		}
		if err := waitUserCQTail(task, sqRings, sqParams, 1, 5*time.Second); err != nil {
			return fmt.Errorf("SQPOLL source CQE: %w", err)
		}
		srcCQE, err := sqPollGetUserCQE(task, sqRings, sqParams, 0)
		if err != nil {
			return err
		}
		if srcCQE.UserData != 501 || srcCQE.Res != 0 {
			return fmt.Errorf("SQPOLL MSG_DATA src cqe = %+v, want {UD=501 Res=0}", srcCQE)
		}
		tgtCQE, err := getUserCQEByMask(task, tgtRings, tgtParams, 0)
		if err != nil {
			return err
		}
		if tgtCQE.UserData != 0x5099 || tgtCQE.Res != 88 {
			return fmt.Errorf("SQPOLL MSG_DATA target cqe = %+v, want {UD=0x5099 Res=88}", tgtCQE)
		}
		return nil
	})
}

func putUserMsgRingSQE(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, opFlags uint32, fileIdx uint32, addr3 uint64) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	hostarch.ByteOrder.PutUint32(buf[28:32], opFlags)
	hostarch.ByteOrder.PutUint32(buf[44:48], fileIdx)
	hostarch.ByteOrder.PutUint64(buf[48:56], addr3)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

func TestIOUringMsgRingDataFlagsSelfAndErrors(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-data")
	h.run(t, func(task *kernel.Task) error {
		ringAFD, paramsA, ringsA, sqesA, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		ringBFD, paramsB, ringsB, _, err := setupRingForTask(task, h.scratch+256, 4, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_CQSIZE, 4)
		if err != nil {
			return err
		}
		disabledFD, _, _, _, err := setupRingForTask(task, h.scratch+512, 4, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_R_DISABLED, 0)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/msg-non-ring.txt", []byte("x"))
		if err != nil {
			return err
		}

		var sqA, cqA, cqB uint32
		submitA := func(sqe linux.IOUringSqe, opFlags uint32, fileIdx uint32, addr3 uint64) (linux.IOUringCqe, error) {
			if err := putUserMsgRingSQE(task, sqesA, sqA&(paramsA.SqEntries-1), sqe, opFlags, fileIdx, addr3); err != nil {
				return linux.IOUringCqe{}, err
			}
			sqA++
			if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), sqA); err != nil {
				return linux.IOUringCqe{}, err
			}
			if _, err := enterWithTimeout(task, ringAFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
				return linux.IOUringCqe{}, err
			}
			cqe, err := getUserCQEByMask(task, ringsA, paramsA, cqA)
			if err != nil {
				return linux.IOUringCqe{}, err
			}
			cqA++
			if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.CqOff.Head), cqA); err != nil {
				return linux.IOUringCqe{}, err
			}
			return cqe, nil
		}

		// 1. MSG_DATA from A to B.
		cqe, err := submitA(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringBFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0xbeef01,
			Len:              42,
			UserData:         1,
		}, 0, 0, 0)
		if err != nil || cqe.UserData != 1 || cqe.Res != 0 {
			return fmt.Errorf("MSG_DATA source cqe = (%+v, %v), want Res=0", cqe, err)
		}
		bCQE, err := getUserCQEByMask(task, ringsB, paramsB, cqB)
		if err != nil {
			return err
		}
		if bCQE.UserData != 0xbeef01 || bCQE.Res != 42 || bCQE.Flags != 0 {
			return fmt.Errorf("MSG_DATA target cqe = %+v, want {UD=0xbeef01 Res=42 Flags=0}", bCQE)
		}
		cqB++
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Head), cqB); err != nil {
			return err
		}

		// 2. MSG_DATA with IORING_MSG_RING_FLAGS_PASS.
		cqe, err = submitA(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringBFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0xbeef02,
			Len:              99,
			UserData:         2,
		}, linux.IORING_MSG_RING_FLAGS_PASS, 0x12340000, 0)
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("MSG_DATA FLAGS_PASS source cqe = (%+v, %v)", cqe, err)
		}
		bCQE, err = getUserCQEByMask(task, ringsB, paramsB, cqB)
		if err != nil {
			return err
		}
		if bCQE.UserData != 0xbeef02 || bCQE.Res != 99 || bCQE.Flags != 0x12340000 {
			return fmt.Errorf("FLAGS_PASS target cqe = %+v, want Flags=0x12340000", bCQE)
		}
		cqB++
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Head), cqB); err != nil {
			return err
		}

		// 3. Self-target MSG_DATA posts both target CQE and source CQE to A.
		if err := putUserMsgRingSQE(task, sqesA, sqA&(paramsA.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringAFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0x5e1f01,
			Len:              77,
			UserData:         3,
		}, 0, 0, 0); err != nil {
			return err
		}
		sqA++
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), sqA); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringAFD, h.scratch+1024, 1, 2, 5*time.Second); err != nil {
			return fmt.Errorf("self MSG_DATA enter: %w", err)
		}
		var sawSelfTarget, sawSelfSrc bool
		for range 2 {
			c, err := getUserCQEByMask(task, ringsA, paramsA, cqA)
			if err != nil {
				return err
			}
			cqA++
			switch c.UserData {
			case 0x5e1f01:
				if c.Res != 77 {
					return fmt.Errorf("self target cqe = %+v, want Res=77", c)
				}
				sawSelfTarget = true
			case 3:
				if c.Res != 0 {
					return fmt.Errorf("self source cqe = %+v, want Res=0", c)
				}
				sawSelfSrc = true
			default:
				return fmt.Errorf("unexpected self cqe = %+v", c)
			}
		}
		if !sawSelfTarget || !sawSelfSrc {
			return fmt.Errorf("self MSG_DATA missing CQEs target=%v src=%v", sawSelfTarget, sawSelfSrc)
		}
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.CqOff.Head), cqA); err != nil {
			return err
		}

		// 4. Error cases.
		errCases := []struct {
			name    string
			sqe     linux.IOUringSqe
			opFlags uint32
			fileIdx uint32
			addr3   uint64
			want    int32
		}{
			{
				name: "non-ring fd",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: regFD, AddrOrSpliceOff: linux.IORING_MSG_DATA, UserData: 10},
				want: -int32(linuxerr.EBADFD.Errno()),
			},
			{
				name: "bad fd",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: 9999, AddrOrSpliceOff: linux.IORING_MSG_DATA, UserData: 11},
				want: -int32(linuxerr.EBADF.Errno()),
			},
			{
				name: "disabled target",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: disabledFD, AddrOrSpliceOff: linux.IORING_MSG_DATA, UserData: 12},
				want: -int32(linuxerr.EBADFD.Errno()),
			},
			{
				name:    "CQE_SKIP invalid on MSG_DATA",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringBFD, AddrOrSpliceOff: linux.IORING_MSG_DATA, UserData: 13},
				opFlags: linux.IORING_MSG_RING_CQE_SKIP,
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "file_index without FLAGS_PASS",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringBFD, AddrOrSpliceOff: linux.IORING_MSG_DATA, UserData: 14},
				fileIdx: 5,
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name: "unknown cmd",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringBFD, AddrOrSpliceOff: 99, UserData: 15},
				want: -int32(linuxerr.EINVAL.Errno()),
			},
		}
		for _, tc := range errCases {
			c, err := submitA(tc.sqe, tc.opFlags, tc.fileIdx, tc.addr3)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if c.Res != tc.want {
				return fmt.Errorf("%s: res = %d, want %d", tc.name, c.Res, tc.want)
			}
		}

		// 5. Target CQ overflow: B has CQEntries=4; send 8 messages before B drains.
		for i := range uint32(8) {
			c, err := submitA(linux.IOUringSqe{
				Opcode:           linux.IORING_OP_MSG_RING,
				Fd:               ringBFD,
				AddrOrSpliceOff:  linux.IORING_MSG_DATA,
				OffOrAddrOrCmdOp: uint64(0x900 + i),
				Len:              i + 1,
				UserData:         uint64(20 + i),
			}, 0, 0, 0)
			if err != nil || c.Res != 0 {
				return fmt.Errorf("overflow send %d = (%+v, %v)", i, c, err)
			}
		}
		sqFlagsB, err := getUserU32(task, ringsB+hostarch.Addr(paramsB.SqOff.Flags))
		if err != nil {
			return err
		}
		if sqFlagsB&linux.IORING_SQ_CQ_OVERFLOW == 0 {
			return fmt.Errorf("ringB sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW", sqFlagsB)
		}
		for i := range uint32(8) {
			if _, err := enterWithTimeout(task, ringBFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
				return fmt.Errorf("ringB drain[%d]: %w", i, err)
			}
			c, err := getUserCQEByMask(task, ringsB, paramsB, cqB)
			if err != nil {
				return err
			}
			if c.UserData != uint64(0x900+i) || c.Res != int32(i+1) {
				return fmt.Errorf("ringB overflow cqe[%d] = %+v, want {UD=%#x Res=%d}", i, c, 0x900+i, i+1)
			}
			cqB++
			if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Head), cqB); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestIOUringMsgRingDeferTaskrunAndSingleIssuer(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-defer")
	sharedFDs := h.task.FDTable()
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), sharedFDs)

	var (
		ringBFD int32
		paramsB linux.IOUringParams
		ringsB  hostarch.Addr
	)
	peer.run(t, func(task *kernel.Task) error {
		var err error
		flags := uint32(linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SINGLE_ISSUER |
			linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG)
		ringBFD, paramsB, ringsB, _, err = setupRingForTask(task, peer.scratch, 8, flags, 0)
		return err
	})

	// Main task sends MSG_DATA to peer's DEFER_TASKRUN ring.
	h.run(t, func(task *kernel.Task) error {
		ringAFD, paramsA, ringsA, sqesA, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := putUserMsgRingSQE(task, sqesA, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringBFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0xdefe01,
			Len:              55,
			UserData:         1,
		}, 0, 0, 0); err != nil {
			return err
		}
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), 1); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringAFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
			return fmt.Errorf("submit MSG_DATA to defer ring: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsA, paramsA, 0)
		if err != nil {
			return err
		}
		if cqe.Res != 0 {
			return fmt.Errorf("MSG_DATA source cqe = %+v, want Res=0", cqe)
		}
		return nil
	})

	// Peer verifies CQE stays hidden until GETEVENTS drains deferred messages.
	peer.run(t, func(task *kernel.Task) error {
		tailBefore, err := getUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Tail))
		if err != nil {
			return err
		}
		if tailBefore != 0 {
			return fmt.Errorf("ringB cq.tail before GETEVENTS = %d, want 0", tailBefore)
		}
		sqFlags, err := getUserU32(task, ringsB+hostarch.Addr(paramsB.SqOff.Flags))
		if err != nil {
			return err
		}
		if sqFlags&linux.IORING_SQ_TASKRUN == 0 {
			return fmt.Errorf("ringB sq.flags = %#x, want IORING_SQ_TASKRUN", sqFlags)
		}
		if _, err := enterWithTimeout(task, ringBFD, peer.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("ringB GETEVENTS: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsB, paramsB, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 0xdefe01 || cqe.Res != 55 {
			return fmt.Errorf("ringB cqe = %+v, want {UD=0xdefe01 Res=55}", cqe)
		}
		return nil
	})
}

func TestIOUringMsgRingSendFDAndReadFixed(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-sendfd")
	h.run(t, func(task *kernel.Task) error {
		ringAFD, paramsA, ringsA, sqesA, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		ringBFD, paramsB, ringsB, sqesB, err := setupRingForTask(task, h.scratch+256, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		ringNoTableFD, _, _, _, err := setupRingForTask(task, h.scratch+512, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		payload := []byte("hello-send-fd")
		srcRegFD, err := createTaskRegularFD(task, "/sendfd-src.txt", payload)
		if err != nil {
			return err
		}
		fdsAddr := h.scratch + 768
		if err := putInt32Slice(task, fdsAddr, []int32{srcRegFD, -1}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringAFD, linux.IORING_REGISTER_FILES, fdsAddr, 2); err != nil {
			return fmt.Errorf("REGISTER_FILES(A): %w", err)
		}
		if err := putInt32Slice(task, fdsAddr, []int32{-1, -1, -1, -1}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringBFD, linux.IORING_REGISTER_FILES, fdsAddr, 4); err != nil {
			return fmt.Errorf("REGISTER_FILES(B): %w", err)
		}

		var sqA, cqA, sqB, cqB uint32
		submitA := func(sqe linux.IOUringSqe, opFlags uint32, fileIdx uint32, addr3 uint64) (linux.IOUringCqe, error) {
			if err := putUserMsgRingSQE(task, sqesA, sqA&(paramsA.SqEntries-1), sqe, opFlags, fileIdx, addr3); err != nil {
				return linux.IOUringCqe{}, err
			}
			sqA++
			if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), sqA); err != nil {
				return linux.IOUringCqe{}, err
			}
			if _, err := enterWithTimeout(task, ringAFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
				return linux.IOUringCqe{}, err
			}
			cqe, err := getUserCQEByMask(task, ringsA, paramsA, cqA)
			if err != nil {
				return linux.IOUringCqe{}, err
			}
			cqA++
			if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.CqOff.Head), cqA); err != nil {
				return linux.IOUringCqe{}, err
			}
			return cqe, nil
		}

		// 1. Explicit target slot 2 (1-based file_index = 3).
		cqe, err := submitA(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringBFD,
			AddrOrSpliceOff:  linux.IORING_MSG_SEND_FD,
			OffOrAddrOrCmdOp: 0x501,
			UserData:         1,
		}, 0, 3, 0)
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SEND_FD explicit src = (%+v, %v), want Res=0", cqe, err)
		}
		bCQE, err := getUserCQEByMask(task, ringsB, paramsB, cqB)
		if err != nil {
			return err
		}
		if bCQE.UserData != 0x501 || bCQE.Res != 0 {
			return fmt.Errorf("SEND_FD explicit target = %+v, want {UD=0x501 Res=0}", bCQE)
		}
		cqB++
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Head), cqB); err != nil {
			return err
		}

		// 2. Allocated slot via IORING_FILE_INDEX_ALLOC returns the allocated
		// slot in both the source CQE and the target CQE (Linux io_uring/msg_ring.c).
		cqe, err = submitA(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringBFD,
			AddrOrSpliceOff:  linux.IORING_MSG_SEND_FD,
			OffOrAddrOrCmdOp: 0x502,
			UserData:         2,
		}, 0, linux.IORING_FILE_INDEX_ALLOC, 0)
		if err != nil || cqe.Res < 0 || cqe.Res == 2 {
			return fmt.Errorf("SEND_FD alloc src = (%+v, %v), want allocated slot != 2", cqe, err)
		}
		bCQE, err = getUserCQEByMask(task, ringsB, paramsB, cqB)
		if err != nil {
			return err
		}
		if bCQE.UserData != 0x502 || bCQE.Res != cqe.Res {
			return fmt.Errorf("SEND_FD alloc target = %+v, want {UD=0x502 Res=%d}", bCQE, cqe.Res)
		}
		cqB++
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Head), cqB); err != nil {
			return err
		}

		// 3. Allocated slot with IORING_MSG_RING_CQE_SKIP returns slot in source CQE and posts no target CQE.
		cqe, err = submitA(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringBFD,
			AddrOrSpliceOff:  linux.IORING_MSG_SEND_FD,
			OffOrAddrOrCmdOp: 0x503,
			UserData:         3,
		}, linux.IORING_MSG_RING_CQE_SKIP, linux.IORING_FILE_INDEX_ALLOC, 0)
		if err != nil || cqe.Res < 0 || cqe.Res == 2 || cqe.Res == bCQE.Res {
			return fmt.Errorf("SEND_FD CQE_SKIP src = (%+v, %v), want fresh slot", cqe, err)
		}
		tailB, err := getUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Tail))
		if err != nil {
			return err
		}
		if tailB != cqB {
			return fmt.Errorf("ringB cq.tail after CQE_SKIP = %d, want %d", tailB, cqB)
		}

		// 4. Read transferred fixed slot 2 from ring B using IOSQE_FIXED_FILE.
		readBuf := h.scratch + 2048
		if err := putUserSQE(task, sqesB, sqB&(paramsB.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_FIXED_FILE,
			Fd:               2,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(readBuf),
			Len:              uint32(len(payload)),
			UserData:         44,
		}); err != nil {
			return err
		}
		sqB++
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.SqOff.Tail), sqB); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringBFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
			return fmt.Errorf("ringB fixed READ: %w", err)
		}
		bCQE, err = getUserCQEByMask(task, ringsB, paramsB, cqB)
		if err != nil {
			return err
		}
		if bCQE.UserData != 44 || bCQE.Res != int32(len(payload)) {
			return fmt.Errorf("ringB fixed READ cqe = %+v, want Res=%d", bCQE, len(payload))
		}
		got := make([]byte, len(payload))
		if _, err := task.CopyInBytes(readBuf, got); err != nil {
			return err
		}
		if string(got) != string(payload) {
			return fmt.Errorf("fixed slot read = %q, want %q", got, payload)
		}

		// 5. Error cases: self-target, empty src slot, target without fixed table.
		errCases := []struct {
			name    string
			fd      int32
			opFlags uint32
			fileIdx uint32
			addr3   uint64
			length  uint32
			want    int32
		}{
			{"self SEND_FD", ringAFD, 0, 1, 0, 0, -int32(linuxerr.EINVAL.Errno())},
			{"empty src slot", ringBFD, 0, linux.IORING_FILE_INDEX_ALLOC, 1, 0, -int32(linuxerr.EBADF.Errno())},
			{"no fixed table on target (alloc)", ringNoTableFD, 0, linux.IORING_FILE_INDEX_ALLOC, 0, 0, -int32(linuxerr.ENFILE.Errno())},
			{"no fixed table on target (explicit)", ringNoTableFD, 0, 1, 0, 0, -int32(linuxerr.ENXIO.Errno())},
			{"nonzero len", ringBFD, 0, 1, 0, 1, -int32(linuxerr.EINVAL.Errno())},
			{"FLAGS_PASS invalid on SEND_FD", ringBFD, linux.IORING_MSG_RING_FLAGS_PASS, 1, 0, 0, -int32(linuxerr.EINVAL.Errno())},
		}
		for i, tc := range errCases {
			c, err := submitA(linux.IOUringSqe{
				Opcode:          linux.IORING_OP_MSG_RING,
				Fd:              tc.fd,
				AddrOrSpliceOff: linux.IORING_MSG_SEND_FD,
				Len:             tc.length,
				UserData:        uint64(60 + i),
			}, tc.opFlags, tc.fileIdx, tc.addr3)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if c.Res != tc.want {
				return fmt.Errorf("%s: res = %d, want %d", tc.name, c.Res, tc.want)
			}
		}
		return nil
	})
}
