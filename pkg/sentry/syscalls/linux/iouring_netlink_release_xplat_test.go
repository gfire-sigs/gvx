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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
)

func openNetlinkRouteSocket(task *kernel.Task) (int32, error) {
	fdv, _, err := Socket(task, 0, arch.SyscallArguments{
		{Value: linux.AF_NETLINK},
		{Value: uintptr(linux.SOCK_RAW)},
		{Value: linux.NETLINK_ROUTE},
	})
	if err != nil {
		return -1, fmt.Errorf("socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE): %w", err)
	}
	return int32(fdv), nil
}

// TestIOUringNetlinkLastRefDropsOffTask verifies that dropping the final
// reference to a netlink socket on an off-task worker goroutine (via
// ASYNC_CANCEL with IOSQE_ASYNC) releases the socket cleanly without a nil
// task panic.
func TestIOUringNetlinkLastRefDropsOffTask(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-worker-drop")
	h.run(t, func(task *kernel.Task) error {
		fd, err := openNetlinkRouteSocket(task)
		if err != nil {
			return err
		}
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ring.ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_POLL_ADD,
			fd:       fd,
			opFlags:  linux.POLLIN,
			userData: 1,
		}); err != nil {
			return err
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}

		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			flags:    linux.IOSQE_ASYNC,
			fd:       -1,
			addr:     1,
			userData: 2,
		}}, 2)
		if err != nil {
			return fmt.Errorf("ASYNC_CANCEL wait: %w", err)
		}
		got := map[uint64]int32{}
		for _, cqe := range cqes {
			got[cqe.UserData] = cqe.Res
		}
		wantECANCELED := -int32(linuxerr.ECANCELED.Errno())
		if len(got) != 2 || got[1] != wantECANCELED || got[2] != 0 {
			return fmt.Errorf("cqes = %+v, want 1:%d and 2:0", got, wantECANCELED)
		}
		return nil
	})
}

// TestIOUringNetlinkLastRefDropsOnTaskExit verifies that cancelling a parked
// request holding the last netlink socket reference during task exit releases
// the socket cleanly under Kernel.SupervisorContext.
func TestIOUringNetlinkLastRefDropsOnTaskExit(t *testing.T) {
	hMain := bootIOUringTestTask(t, "iouring-netlink-exit-main")
	creds := auth.NewRootCredentials(hMain.k.RootUserNamespace())
	hChild := spawnPeerTaskWithCreds(t, hMain, creds, nil)

	hChild.run(t, func(task *kernel.Task) error {
		fd, err := openNetlinkRouteSocket(task)
		if err != nil {
			return err
		}
		ring, err := newTaskRingHelper(task, hChild.scratch, 8, 0)
		if err != nil {
			return err
		}
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_POLL_ADD,
			fd:       fd,
			opFlags:  linux.POLLIN,
			userData: 11,
		}); err != nil {
			return err
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}
		return nil
	})

	_ = hChild.k.SendExternalSignalThreadGroup(hChild.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	hChild.pctx.Interrupt()
	hChild.task.ThreadGroup().WaitExited()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := iouring.QuiesceForSave(hMain.k.SupervisorContext(), hMain.k, time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("QuiesceForSave still busy after child exit")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIOUringNetlinkLastRefDropsOnFixedFileDetach verifies that a fixed-file
// node holding the last netlink socket reference releases cleanly on an
// off-task worker completion after UNREGISTER_FILES detaches the table slot.
func TestIOUringNetlinkLastRefDropsOnFixedFileDetach(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-fixed-drop")
	h.run(t, func(task *kernel.Task) error {
		fd, err := openNetlinkRouteSocket(task)
		if err != nil {
			return err
		}
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ring.ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		fdsAddr := h.scratch + 256
		if err := putUserU32(task, fdsAddr, uint32(fd)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_FILES)},
			{Value: uintptr(fdsAddr)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}

		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_POLL_ADD,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			opFlags:  linux.POLLIN,
			userData: 21,
		}); err != nil {
			return err
		}

		// Drop the table slot so only the pinned fixed-file node holds the
		// netlink socket.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: uintptr(linux.IORING_UNREGISTER_FILES)},
		}); err != nil {
			return fmt.Errorf("UNREGISTER_FILES: %w", err)
		}

		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			flags:    linux.IOSQE_ASYNC,
			fd:       -1,
			addr:     21,
			userData: 22,
		}}, 2)
		if err != nil {
			return fmt.Errorf("ASYNC_CANCEL wait: %w", err)
		}
		got := map[uint64]int32{}
		for _, cqe := range cqes {
			got[cqe.UserData] = cqe.Res
		}
		wantECANCELED := -int32(linuxerr.ECANCELED.Errno())
		if len(got) != 2 || got[21] != wantECANCELED || got[22] != 0 {
			return fmt.Errorf("cqes = %+v, want 21:%d and 22:0", got, wantECANCELED)
		}
		return nil
	})
}

// TestIOUringNetlinkLastRefDropsOnSQPollRingClose verifies that closing an
// SQPOLL ring while an armed POLL_ADD holds the last netlink socket reference
// releases the socket cleanly without a task in the context.
func TestIOUringNetlinkLastRefDropsOnSQPollRingClose(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-sqpoll-close")
	h.run(t, func(task *kernel.Task) error {
		fd, err := openNetlinkRouteSocket(task)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		if err := putUserSQEWithOpFlags(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       fd,
			UserData: 31,
		}, linux.POLLIN); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 1); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 0},
			{Value: uintptr(linux.IORING_ENTER_SQ_WAKEUP)},
		}); err != nil {
			return fmt.Errorf("SQ_WAKEUP: %w", err)
		}

		// Wait until SQPOLL consumes SQE 0 and pins the netlink socket.
		deadline := time.Now().Add(2 * time.Second)
		for {
			head, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Head))
			if err != nil {
				return err
			}
			if head >= 1 {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for SQPOLL sq.head >= 1")
			}
			time.Sleep(time.Millisecond)
		}

		// Close the netlink fd so only the parked request holds it, then close
		// and unmap the SQPOLL ring to drop the last ring and socket refs.
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}
		page := uint64(hostarch.PageSize)
		_ = task.MemoryManager().MUnmap(task, ringsAddr, page)
		_ = task.MemoryManager().MUnmap(task, sqesAddr, page)
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})

	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := iouring.QuiesceForSave(h.k.SupervisorContext(), h.k, time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("QuiesceForSave still busy after SQPOLL ring close")
		}
		time.Sleep(time.Millisecond)
	}
}
