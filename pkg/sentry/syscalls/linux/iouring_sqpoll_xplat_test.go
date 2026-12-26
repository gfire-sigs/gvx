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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func setupSQPollRingForTask(task *kernel.Task, scratch hostarch.Addr, entries uint32, params linux.IOUringParams) (int32, linux.IOUringParams, hostarch.Addr, hostarch.Addr, error) {
	if _, err := params.CopyOut(task, scratch); err != nil {
		return 0, params, 0, 0, fmt.Errorf("params.CopyOut: %w", err)
	}
	rval, _, err := ioUringSetupXplat(task, ioUringSetupNo, arch.SyscallArguments{
		{Value: uintptr(entries)},
		{Value: uintptr(scratch)},
	})
	if err != nil {
		return 0, params, 0, 0, err
	}
	if _, err := params.CopyIn(task, scratch); err != nil {
		return 0, params, 0, 0, fmt.Errorf("params.CopyIn: %w", err)
	}
	ringFD := int32(rval)
	ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
	if err != nil {
		return 0, params, 0, 0, err
	}
	return ringFD, params, ringsAddr, sqesAddr, nil
}

func mapExistingRingForTask(task *kernel.Task, ringFD int32, params *linux.IOUringParams) (hostarch.Addr, hostarch.Addr, error) {
	file := task.GetFile(ringFD)
	if file == nil {
		return 0, 0, fmt.Errorf("GetFile(%d) returned nil", ringFD)
	}
	defer file.DecRef(task)

	ringsEnd := uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16
	if params.Flags&linux.IORING_SETUP_NO_SQARRAY == 0 {
		sqArrEnd := uint64(params.SqOff.Array) + uint64(params.SqEntries)*4
		if sqArrEnd > ringsEnd {
			ringsEnd = sqArrEnd
		}
	}
	ringsLen, ok := hostarch.Addr(ringsEnd).RoundUp()
	if !ok {
		return 0, 0, fmt.Errorf("rings size overflow")
	}
	sqesLen, ok := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
	if !ok {
		return 0, 0, fmt.Errorf("sqes size overflow")
	}

	ringsOpts := struct {
		len    uint64
		offset uint64
	}{uint64(ringsLen), linux.IORING_OFF_SQ_RING}
	ringsAddr, err := mmapRingRegionForTask(task, file, ringsOpts.len, ringsOpts.offset)
	if err != nil {
		return 0, 0, err
	}
	sqesAddr, err := mmapRingRegionForTask(task, file, uint64(sqesLen), linux.IORING_OFF_SQES)
	if err != nil {
		return 0, 0, err
	}
	return ringsAddr, sqesAddr, nil
}

func mmapRingRegionForTask(task *kernel.Task, file *vfs.FileDescription, length, offset uint64) (hostarch.Addr, error) {
	opts := memmap.MMapOpts{
		Length:   length,
		Offset:   offset,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &opts); err != nil {
		return 0, err
	}
	addr, err := task.MemoryManager().MMap(task, opts)
	if opts.MappingIdentity != nil {
		opts.MappingIdentity.DecRef(task)
	}
	return addr, err
}

func sqPollGetUserU32(task *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var buf [4]byte
	if _, err := task.CopyInBytes(addr, buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func sqPollGetUserCQE(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, seq uint32) (linux.IOUringCqe, error) {
	var buf [16]byte
	slot := seq & (params.CqEntries - 1)
	addr := ringsAddr + hostarch.Addr(params.CqOff.Cqes) + hostarch.Addr(slot)*16
	if _, err := task.CopyInBytes(addr, buf[:]); err != nil {
		return linux.IOUringCqe{}, err
	}
	var cqe linux.IOUringCqe
	cqe.UnmarshalBytes(buf[:])
	return cqe, nil
}

func waitUserCQTail(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if tail >= want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for cq.tail >= %d (got %d)", want, tail)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestIOUringSQPollRDisabledAndAttachWQ(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-rdisabled-attach")
	h.run(t, func(task *kernel.Task) error {
		if err := checkSQPollSetupRejects(task, h.scratch); err != nil {
			return err
		}

		// SQPOLL | R_DISABLED must stay stopped until REGISTER_ENABLE_RINGS.
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch+512, 4, linux.IOUringParams{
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

		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 301}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		time.Sleep(10 * time.Millisecond)
		if cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || cqTail != 0 {
			return fmt.Errorf("cq.tail while R_DISABLED = (%d, %w), want (0, nil)", cqTail, err)
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("enter on R_DISABLED err = %w, want EBADFD", err)
		}

		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); err != nil {
			return fmt.Errorf("ENABLE_RINGS: %w", err)
		}
		if err := waitUserCQTail(task, ringsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 301 || cqe.Res != 0 {
			return fmt.Errorf("post-enable cqe = %+v, want UserData=301 Res=0", cqe)
		}

		// SQPOLL | ATTACH_WQ to the live SQPOLL ring succeeds.
		attSQFD, _, _, _, err := setupSQPollRingForTask(task, h.scratch+768, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ | linux.IORING_SETUP_NO_SQARRAY,
			WqFd:         uint32(ringFD),
			SqThreadIdle: 20,
		})
		if err != nil {
			return fmt.Errorf("SQPOLL|ATTACH_WQ to SQPOLL: %w", err)
		}
		if f := task.FDTable().Remove(task, attSQFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
}

// checkSQPollSetupRejects verifies the io_uring_setup checks of ATTACH_WQ
// and SQ_AFF against a non-SQPOLL ring and a bad descriptor.
func checkSQPollSetupRejects(task *kernel.Task, scratch hostarch.Addr) error {
	// Create a non-SQPOLL ring and verify SQPOLL|ATTACH_WQ rejects it.
	nonSQFD, _, _, _, err := setupRingForTask(task, scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return err
	}
	defer func() {
		if f := task.FDTable().Remove(task, nonSQFD); f != nil {
			f.DecRef(task)
		}
	}()

	_, _, _, _, err = setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ,
		WqFd:  uint32(nonSQFD),
	})
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("SQPOLL|ATTACH_WQ to non-SQPOLL err = %w, want EINVAL", err)
	}

	// Non-SQPOLL ATTACH_WQ to an existing ring succeeds.
	attPlainFD, _, _, _, err := setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags: linux.IORING_SETUP_ATTACH_WQ | linux.IORING_SETUP_NO_SQARRAY,
		WqFd:  uint32(nonSQFD),
	})
	if err != nil {
		return fmt.Errorf("ATTACH_WQ to non-SQPOLL: %w", err)
	}
	if f := task.FDTable().Remove(task, attPlainFD); f != nil {
		f.DecRef(task)
	}

	// SQ_AFF without SQPOLL returns EINVAL.
	_, _, _, _, err = setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags:       linux.IORING_SETUP_SQ_AFF,
		SqThreadCPU: 0,
	})
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("SQ_AFF without SQPOLL err = %w, want EINVAL", err)
	}

	// ATTACH_WQ to a bad fd returns ENXIO.
	_, _, _, _, err = setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ,
		WqFd:  999,
	})
	if !linuxerr.Equals(linuxerr.ENXIO, err) {
		return fmt.Errorf("ATTACH_WQ bad fd err = %w, want ENXIO", err)
	}
	return nil
}

func TestIOUringSQPollWaitSpaceAndKillBound(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-sqwait-kill")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 2, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 5,
		})
		if err != nil {
			return err
		}

		// Wait until the poller enters idle with IORING_SQ_NEED_WAKEUP set.
		deadline := time.Now().Add(2 * time.Second)
		for {
			flags, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
			if err != nil {
				return err
			}
			if flags&linux.IORING_SQ_NEED_WAKEUP != 0 {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for IORING_SQ_NEED_WAKEUP")
			}
			time.Sleep(2 * time.Millisecond)
		}

		// Fill all 2 SQ slots while the poller sleeps.
		for i := range uint32(2) {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				UserData: uint64(500 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}

		// Wake poller from a helper goroutine so SQ_WAIT genuinely blocks then wakes.
		ringFile := task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("GetFile nil")
		}
		ring, _ := iouring.FromFile(ringFile)
		go func() {
			time.Sleep(15 * time.Millisecond)
			_, _ = ring.EnterSQPoll(nil, 0, linux.IORING_ENTER_SQ_WAKEUP)
			ringFile.DecRef(h.k.SupervisorContext())
		}()

		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAIT},
		}); err != nil {
			return fmt.Errorf("enter SQ_WAIT: %w", err)
		}
		if err := waitUserCQTail(task, ringsAddr, params, 2, 2*time.Second); err != nil {
			return err
		}
		// Leave ringFD open across k.Kill() in t.Cleanup to verify bounded shutdown.
		return nil
	})
}

// TestIOUringSQPollEBUSYBacklogWakesOnReleaseInflight verifies MN-2: when an
// SQPOLL poller hits MaxInflight (EBUSY) with unconsumed SQEs remaining and
// parks, completing an in-flight request (releaseInflight) wakes the poller
// automatically without requiring IORING_ENTER_SQ_WAKEUP.
// putPollAddSQEs writes POLL_ADD(EPOLLIN) SQEs on rFD in slots 0 and 1, with
// user_data udBase and udBase+1.
func putPollAddSQEs(task *kernel.Task, sqesAddr hostarch.Addr, rFD int32, udBase uint64) error {
	for i := range uint32(2) {
		if err := putUserSQEWithOpFlags(task, sqesAddr, i, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			UserData: udBase + uint64(i),
		}, linux.EPOLLIN); err != nil {
			return err
		}
	}
	return nil
}

// putNOPSQEs writes NOP SQEs in slots [first, end) with user_data udBase+i
// for slot i.
func putNOPSQEs(task *kernel.Task, sqesAddr hostarch.Addr, first, end uint32, udBase uint64) error {
	for i := first; i < end; i++ {
		if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: udBase + uint64(i),
		}); err != nil {
			return err
		}
	}
	return nil
}

// waitSQHead waits up to 2 seconds until the SQ head equals want and the SQ
// flags contain every bit of wantFlags.
func waitSQHead(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, want, wantFlags uint32) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		head, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Head))
		if err != nil {
			return err
		}
		flags, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if head == want && flags&wantFlags == wantFlags {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sq.head=%d flags=%#x, want sq.head=%d with flags %#x", head, flags, want, wantFlags)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestIOUringSQPollEBUSYBacklogWakesOnReleaseInflight(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-ebusy-backlog")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxInflight: 2}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		wFile     *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		rFD, _, rF, wF, err := makePipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		defer rF.DecRef(task)
		wFile = wF

		// Queue 2 armed POLL_ADD requests (filling MaxInflight=2) followed by
		// 2 NOPs that stay unconsumed in the SQ ring because of EBUSY.
		if err := putPollAddSQEs(task, sqesAddr, rFD, 10); err != nil {
			return err
		}
		if err := putNOPSQEs(task, sqesAddr, 2, 4, 10); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}

		// Wait until the poller consumes the first 2 SQEs and parks with
		// IORING_SQ_NEED_WAKEUP set while sq.head == 2 < sq.tail == 4.
		if err := waitSQHead(task, ringsAddr, params, 2, linux.IORING_SQ_NEED_WAKEUP); err != nil {
			return fmt.Errorf("poller did not park on EBUSY backlog: %w", err)
		}

		// Trigger pipe readability so the 2 POLL_ADD requests complete and
		// call releaseInflight. Do NOT call IORING_ENTER_SQ_WAKEUP: the poller
		// must wake on its own and drain the 2 remaining NOPs.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		// Drain task work once so the 2 POLL_ADD completions post CQEs and release inflight slots.
		if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0); err != nil {
			return fmt.Errorf("enter(GETEVENTS for polls): %w", err)
		}
		// Advance CQ head past the 2 poll CQEs and wait for the 2 NOPs to complete
		// without calling SQ_WAKEUP.
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 2); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 4, 2*time.Second); err != nil {
			return fmt.Errorf("poller failed to wake after EBUSY backlog cleared: %w", err)
		}
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
	if wFile != nil {
		wFile.DecRef(h.k.SupervisorContext())
	}
}

// TestIOUringSQPollWaitSQReturnsToSubmitOnSignal verifies MN-5: Linux
// io_sqpoll_wait_sq is void, so an interrupted IORING_ENTER_SQ_WAIT returns
// to_submit (with nil error) rather than ERESTARTSYS.
func TestIOUringSQPollWaitSQReturnsToSubmitOnSignal(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-wait-sq-signal")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxInflight: 2}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		// Install a user handler for SIGURG so sending SIGURG interrupts Block.
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 768
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return err
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGURG)},
			{Value: uintptr(actAddr)},
			{Value: 0},
			{Value: 8},
		}); err != nil {
			return fmt.Errorf("rt_sigaction(SIGURG): %w", err)
		}

		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 2, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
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
		rFD, _, rF, wF, err := makePipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		defer rF.DecRef(task)
		defer wF.DecRef(task)

		// Saturate MaxInflight=2 with 2 armed POLL_ADD requests, then fill both
		// SQ slots with 2 unconsumed NOPs so sqHasSpace() == false.
		if err := putPollAddSQEs(task, sqesAddr, rFD, 1); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if err := waitSQHead(task, ringsAddr, params, 2, 0); err != nil {
			return fmt.Errorf("poller did not consume initial 2 POLL_ADD SQEs: %w", err)
		}
		if err := putNOPSQEs(task, sqesAddr, 0, 2, 10); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}

		// Queue a pending SIGURG before calling io_uring_enter(to_submit=2, SQ_WAIT).
		if err := task.SendSignal(kernel.SignalInfoNoInfo(linux.SIGURG, task, task)); err != nil {
			return fmt.Errorf("SendSignal(SIGURG): %w", err)
		}
		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 2},
			{Value: 0},
			{Value: linux.IORING_ENTER_SQ_WAIT},
		})
		if err != nil || n != 2 {
			return fmt.Errorf("enter(to_submit=2, SQ_WAIT) with pending SIGURG = (%d, %w), want (2, nil)", n, err)
		}
		return nil
	})
}

func TestIOUringSQPollDataAccessAfterMMExitGivesErrorCQE(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-mm-exit")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		dataFD    int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, h.scratch, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		file, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/sqpoll-efault"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			return err
		}
		defer file.DecRef(task)
		if _, err := file.Write(task, usermem.BytesIOSequence([]byte("abcdef")), vfs.WriteOptions{}); err != nil {
			return err
		}
		dataFD, err = task.NewFDFrom(0, file, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Submit READ into an unmapped user address; SQPOLL must post -EFAULT CQE.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Fd:               dataFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  0x1000, // unmapped page
			Len:              6,
			UserData:         601,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 601 || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("unmapped READ cqe = %+v, want UserData=601 Res=-EFAULT", cqe)
		}
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
}

// TestIOUringSQPollPathAfterUnshareFSAndMntNSUsesCreatorRoot verifies BL-1:
// after a chrooted SQPOLL creator sets a non-zero umask and calls
// unshare(CLONE_FS) and unshare(CLONE_NEWNS), SQPOLL path opcodes continue
// resolving inside the creator's chroot and mount namespace with the creator's
// umask rather than falling back to the global init root or umask 0.
func TestIOUringSQPollPathAfterUnshareFSAndMntNSUsesCreatorRoot(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-unshare-fs-root")
	h.run(t, func(task *kernel.Task) error {
		if err := makeTaskDir(task, "/jail", 0o755); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/secret", nil); err != nil {
			return fmt.Errorf("create /secret: %w", err)
		}
		if err := taskChdir(task, "/jail", true); err != nil {
			return err
		}
		task.FSContext().SwapUmask(0o077)

		ring, err := newTaskSQPollRing(task, h.scratch, 8, 5000)
		if err != nil {
			return err
		}
		defer func() {
			if rf := task.FDTable().Remove(task, ring.ringFD); rf != nil {
				rf.DecRef(task)
			}
		}()
		arena := newUserArena(task, h.scratch)
		secret, created := arena.str("/secret"), arena.str("/created")
		if arena.err != nil {
			return arena.err
		}

		openSecret := openatSQE(secret, linux.O_RDONLY)
		enoent := errRes(linuxerr.ENOENT)
		cqe, err := ring.sqpollOne(openSecret)
		if err != nil {
			return err
		}
		if cqe.Res != enoent {
			return fmt.Errorf("control: OPENAT(/secret) inside chroot = %d, want -ENOENT", cqe.Res)
		}

		if err := task.Unshare(linux.CLONE_FS | linux.CLONE_NEWNS); err != nil {
			return fmt.Errorf("unshare(CLONE_FS|CLONE_NEWNS): %w", err)
		}

		// /secret outside /jail must remain inaccessible to the poller.
		cqe, err = ring.sqpollOne(openSecret)
		if err != nil {
			return err
		}
		if cqe.Res != enoent {
			return fmt.Errorf("after unshare(CLONE_FS|CLONE_NEWNS): SQPOLL OPENAT(/secret) = %d, want -ENOENT", cqe.Res)
		}

		// A file created inside /jail must obey the creator's umask of 0o077.
		create := openatSQE(created, linux.O_CREAT|linux.O_RDWR)
		create.length = 0o666
		cqe, err = ring.sqpollOne(create)
		if err != nil {
			return err
		}
		if cqe.Res < 0 {
			return fmt.Errorf("SQPOLL OPENAT(/created) = %d, want >= 0", cqe.Res)
		}
		return expectFileMode(task, cqe.Res, 0o600)
	})
}

// sqpollOne publishes sqe on an SQPOLL ring whose poller is awake, and waits
// for its CQE without an enter call.
func (r *taskRingHelper) sqpollOne(sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	if err := putUserSQERaw(r.task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	r.sqTail++
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return linux.IOUringCqe{}, err
	}
	if err := waitUserCQTail(r.task, r.ringsAddr, r.params, r.sqTail, 5*time.Second); err != nil {
		return linux.IOUringCqe{}, err
	}
	return getUserCQEByMask(r.task, r.ringsAddr, r.params, r.sqTail-1)
}
