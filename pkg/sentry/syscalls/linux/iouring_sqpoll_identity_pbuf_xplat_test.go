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

	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func sqPollPushTail(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, tail uint32) error {
	var buf [4]byte
	hostarch.ByteOrder.PutUint32(buf[:], tail)
	_, err := task.CopyOutBytes(ringsAddr+hostarch.Addr(params.SqOff.Tail), buf[:])
	return err
}

// TestIOUringSQPollRestrictionsAndRegisteredRingFD verifies SQE and register
// allowlists installed while R_DISABLED on an SQPOLL ring, plus wakeup through
// IORING_ENTER_REGISTERED_RING.
func TestIOUringSQPollRestrictionsAndRegisteredRingFD(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-restrictions")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_R_DISABLED | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		if err := installSQPollRestrictions(task, ringFD, h.scratch+512, h.scratch+768); err != nil {
			return err
		}

		// SQE 0: allowed NOP returns 0.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 201,
		}); err != nil {
			return err
		}
		// SQE 1: disallowed opcode READ returns EACCES.
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_READ,
			UserData: 202,
		}); err != nil {
			return err
		}
		// SQE 2: allowed NOP with disallowed flag IOSQE_ASYNC returns EACCES.
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			Flags:    linux.IOSQE_ASYNC,
			UserData: 203,
		}); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 3); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, 0, 0, 3, linux.IORING_ENTER_REGISTERED_RING|linux.IORING_ENTER_SQ_WAKEUP); err != nil {
			return fmt.Errorf("enter(REGISTERED_RING|SQ_WAKEUP|GETEVENTS): %w", err)
		}

		seen := map[uint64]int32{}
		for i := range uint32(3) {
			cqe, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			seen[cqe.UserData] = cqe.Res
		}
		wantEACCES := -int32(linuxerr.EACCES.Errno())
		if seen[201] != 0 || seen[202] != wantEACCES || seen[203] != wantEACCES {
			return fmt.Errorf("restricted SQPOLL cqes = %+v, want 201:0 202:%d 203:%d", seen, wantEACCES, wantEACCES)
		}
		return nil
	})
}

// installSQPollRestrictions registers NOP-only restrictions on the R_DISABLED
// ring ringFD, enables it, and registers it in registered ring slot 0.
func installSQPollRestrictions(task *kernel.Task, ringFD int32, restAddr, updAddr hostarch.Addr) error {
	// Allow only NOP (with optional IOSQE_IO_LINK), and allow only
	// REGISTER_RING_FDS + REGISTER_ENABLE_RINGS as register ops.
	entries := []linux.IOUringRestriction{
		{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_IO_LINK},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_RING_FDS},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_ENABLE_RINGS},
	}
	raw := make([]byte, len(entries)*16)
	rem := raw
	for i := range entries {
		rem = entries[i].MarshalBytes(rem)
	}
	if _, err := task.CopyOutBytes(restAddr, raw); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_RESTRICTIONS)},
		{Value: uintptr(restAddr)},
		{Value: uintptr(len(entries))},
	}); err != nil {
		return fmt.Errorf("REGISTER_RESTRICTIONS: %w", err)
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_ENABLE_RINGS)},
	}); err != nil {
		return fmt.Errorf("REGISTER_ENABLE_RINGS: %w", err)
	}

	// Disallowed register op returns EACCES.
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_PERSONALITY)},
	}); !linuxerr.Equals(linuxerr.EACCES, err) {
		return fmt.Errorf("disallowed REGISTER_PERSONALITY err = %w, want EACCES", err)
	}

	// Register ringFD in slot 0 and wake/wait using IORING_ENTER_REGISTERED_RING.
	var upd [16]byte
	hostarch.ByteOrder.PutUint32(upd[0:4], 0)
	hostarch.ByteOrder.PutUint64(upd[8:16], uint64(ringFD))
	if _, err := task.CopyOutBytes(updAddr, upd[:]); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_RING_FDS)},
		{Value: uintptr(updAddr)},
		{Value: 1},
	}); err != nil {
		return fmt.Errorf("REGISTER_RING_FDS: %w", err)
	}
	return nil
}

// submitTwoPipeReads submits 4-byte READs of rFDs[0] and rFDs[1] into
// bufAddr and bufAddr+64 with user data firstUD and firstUD+1.
func submitTwoPipeReads(task *kernel.Task, r *taskRingCursor, rFDs [2]int32, bufAddr hostarch.Addr, firstUD uint64) error {
	for i, fd := range rFDs {
		if err := r.queue(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              fd,
			AddrOrSpliceOff: uint64(bufAddr + hostarch.Addr(i)*64),
			Len:             4,
			UserData:        firstUD + uint64(i),
		}, 0); err != nil {
			return err
		}
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: 2},
	}); err != nil || n != 2 {
		return fmt.Errorf("submit two pipe reads = (%d, %w), want (2, nil)", n, err)
	}
	return nil
}

// writeFromOtherGoroutine writes data to f from a new goroutine and returns
// after the write ends. The task-work enqueue then runs off the task
// goroutine.
func writeFromOtherGoroutine(ctx context.Context, f *vfs.FileDescription, data []byte) {
	wrote := make(chan struct{})
	f.IncRef()
	go func() {
		defer f.DecRef(ctx)
		_, _ = f.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
		close(wrote)
	}()
	<-wrote
}

// TestIOUringWaitDoesNotReturnEarlyOnTaskWorkInterrupt verifies that a
// synthetic Task.Interrupt sent by taskCtx.enqueue before Ring.Wait installs
// enterWakeCh does not cause io_uring_enter(GETEVENTS) to return before
// min_complete CQEs are visible.
func TestIOUringWaitDoesNotReturnEarlyOnTaskWorkInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-wait-tw-intr")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		rFD1, _, rF1, wF1, err := makePipeFDs(task, h.scratch+256)
		if err != nil {
			return err
		}
		defer rF1.DecRef(task)
		defer wF1.DecRef(task)

		rFD2, _, rF2, wF2, err := makePipeFDs(task, h.scratch+288)
		if err != nil {
			return err
		}
		defer rF2.DecRef(task)
		defer wF2.DecRef(task)

		if err := submitTwoPipeReads(task, &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, [2]int32{rFD1, rFD2}, h.scratch+512, 501); err != nil {
			return err
		}

		// Trigger taskCtx.enqueue from another goroutine while enterWakeCh is
		// nil so taskCtx.enqueue calls task.Interrupt before Ring.Wait starts.
		sctx := h.k.SupervisorContext()
		writeFromOtherGoroutine(sctx, wF1, []byte("aa"))

		// Complete the second pipe read shortly after Ring.Wait blocks.
		wF2.IncRef()
		go func() {
			defer wF2.DecRef(sctx)
			time.Sleep(20 * time.Millisecond)
			_, _ = wF2.Write(sctx, usermem.BytesIOSequence([]byte("bbb")), vfs.WriteOptions{})
		}()

		if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0); err != nil {
			return fmt.Errorf("io_uring_enter(GETEVENTS, min=2): %w", err)
		}
		cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 2 {
			return fmt.Errorf("cq.tail after GETEVENTS(min=2) = %d, want 2", cqTail)
		}
		seen, err := cqeResultsByUserData(task, ringsAddr, params, 2)
		if err != nil {
			return err
		}
		if len(seen) != 2 || seen[501] != 2 || seen[502] != 3 {
			return fmt.Errorf("cqes = %+v, want 501:2 and 502:3", seen)
		}
		return nil
	})
}

// TestIOUringWaitPreservesRealSignalWithTaskWorkInterrupt verifies that
// clearing a synthetic task-work interrupt in Ring.Wait never swallows a
// concurrent real signal delivered to the waiting task.
func TestIOUringWaitPreservesRealSignalWithTaskWorkInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-wait-tw-real-sig")
	h.run(t, func(task *kernel.Task) error {
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 128
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return err
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGUSR1)},
			{Value: uintptr(actAddr)},
			{Value: 0},
			{Value: 8},
		}); err != nil {
			return fmt.Errorf("rt_sigaction(SIGUSR1): %w", err)
		}

		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		rFD1, _, rF1, wF1, err := makePipeFDs(task, h.scratch+256)
		if err != nil {
			return err
		}
		defer rF1.DecRef(task)
		defer wF1.DecRef(task)

		rFD2, _, rF2, wF2, err := makePipeFDs(task, h.scratch+288)
		if err != nil {
			return err
		}
		defer rF2.DecRef(task)
		defer wF2.DecRef(task)

		if err := submitTwoPipeReads(task, &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, [2]int32{rFD1, rFD2}, h.scratch+512, 601); err != nil {
			return err
		}

		sctx := h.k.SupervisorContext()
		writeFromOtherGoroutine(sctx, wF1, []byte("aa"))

		// Deliver a real unmasked SIGUSR1 alongside the synthetic task-work
		// interrupt while the second pipe read stays blocked.
		if err := h.k.SendExternalSignalThreadGroup(task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGUSR1)}); err != nil {
			return fmt.Errorf("SendExternalSignalThreadGroup(SIGUSR1): %w", err)
		}

		start := time.Now()
		if _, err := ioUringEnterWithin(task, ringFD, 0, 2, 0, 2*time.Second); err != nil {
			return fmt.Errorf("io_uring_enter(GETEVENTS, min=2) with SIGUSR1: %w", err)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			return fmt.Errorf("io_uring_enter waited %v despite pending SIGUSR1", elapsed)
		}
		cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 1 {
			return fmt.Errorf("cq.tail after SIGUSR1-interrupted GETEVENTS = %d, want 1", cqTail)
		}
		return nil
	})
}
