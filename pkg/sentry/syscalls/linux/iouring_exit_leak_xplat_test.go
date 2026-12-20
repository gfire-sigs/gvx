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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func waitRingQuiesceAndDeadMM(t *testing.T, k *kernel.Kernel, deadMM *mm.MemoryManager, label string) {
	t.Helper()
	sctx := k.SupervisorContext()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(k)
		released := st.Rings == 0 && st.Workers == 0
		mmDead := true
		if deadMM != nil {
			if deadMM.IncUsers() {
				deadMM.DecUsers(sctx)
				mmDead = false
			}
		}
		if released && mmDead {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: leaked after process exit (rings=%d workers=%d mmDead=%v)", label, st.Rings, st.Workers, mmDead)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// linkedReadExitReleaseTest maps a ring in an exiting process, submits
// head -> IOSQE_IO_LINK -> READ(pipe), kills the process, and verifies both
// the ring and the process address space release promptly.
func linkedReadExitReleaseTest(t *testing.T, name string, head func(task *kernel.Task, scratch hostarch.Addr, rfd int32) (linux.IOUringSqe, error)) {
	h := bootIOUringTestTask(t, name)
	exiter := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	var exiterMM *mm.MemoryManager
	exiter.run(t, func(task *kernel.Task) error {
		exiterMM = task.MemoryManager()
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, exiter.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		bufPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		rfd, _, rFile, wFile, err := makePipeFDs(task, exiter.scratch+640)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)
		hd, err := head(task, bufPage, rfd)
		if err != nil {
			return err
		}
		hd.Flags |= linux.IOSQE_IO_LINK
		hd.UserData = 1
		if err := putUserSQE(task, sqesAddr, 0, hd); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rfd,
			AddrOrSpliceOff: uint64(bufPage + 256),
			Len:             16,
			UserData:        2,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		}); err != nil || n != 2 {
			return fmt.Errorf("enter = (%d, %v)", n, err)
		}
		return nil
	})
	if err := h.k.SendExternalSignalThreadGroup(exiter.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	waitRingQuiesceAndDeadMM(t, h.k, exiterMM, name)
}

func TestIOUringTimeoutLinkedReadReleasesRingOnProcessExit(t *testing.T) {
	linkedReadExitReleaseTest(t, "iouring-timeout-link-exit", func(task *kernel.Task, page hostarch.Addr, _ int32) (linux.IOUringSqe, error) {
		ts := linux.Timespec{Sec: 3600}
		if _, err := ts.CopyOut(task, page); err != nil {
			return linux.IOUringSqe{}, err
		}
		return linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, Fd: -1, AddrOrSpliceOff: uint64(page), Len: 1}, nil
	})
}

func TestIOUringPollLinkedReadReleasesRingOnProcessExit(t *testing.T) {
	linkedReadExitReleaseTest(t, "iouring-poll-link-exit", func(_ *kernel.Task, _ hostarch.Addr, rfd int32) (linux.IOUringSqe, error) {
		return linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Fd: rfd}, nil
	})
}

func TestIOUringPlainReadControlReleasesRingOnProcessExit(t *testing.T) {
	linkedReadExitReleaseTest(t, "iouring-plain-read-control", func(_ *kernel.Task, _ hostarch.Addr, _ int32) (linux.IOUringSqe, error) {
		return linux.IOUringSqe{Opcode: linux.IORING_OP_NOP}, nil
	})
}

// TestIOUringDeferTaskrunTwoThreadLastExiterReleasesRingAndMM verifies that a
// DEFER_TASKRUN request holding hasMM survives when the issuer exits while a
// sibling lives (preserving sibling EEXIST), and cancels when the last sibling
// exits regardless of ownerTask so the ring and MM release cleanly.
func TestIOUringDeferTaskrunTwoThreadLastExiterReleasesRingAndMM(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-defer-twothread-exit")
	proc := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)

	var (
		procMM    *mm.MemoryManager
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		rfd       int32
		bufPage   hostarch.Addr
		sibTask   *kernel.Task
	)
	proc.run(t, func(task *kernel.Task) error {
		procMM = task.MemoryManager()
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(
			task, proc.scratch, 4,
			linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_R_DISABLED,
			0,
		)
		if err != nil {
			return err
		}
		bufPage, err = mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		var rFile, wFile *vfs.FileDescription
		rfd, _, rFile, wFile, err = makePipeFDs(task, proc.scratch+640)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)
		tid, _, err := task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		})
		if err != nil {
			return fmt.Errorf("Clone sibling thread: %w", err)
		}
		sibTask = task.PIDNamespace().TaskWithID(tid)
		if sibTask == nil {
			return fmt.Errorf("missing cloned sibling task tid=%d", tid)
		}
		return nil
	})
	plat := h.k.Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	sibPctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()

	// Issuer (sibTask) enables the ring, parks a READ holding hasMM, and exits
	// via real SYS_exit(0) while proc.task remains alive in the ThreadGroup.
	sibDone := make(chan error, 1)
	sibTask.RegisterWork(ioUringTaskWork(func(st *kernel.Task) {
		if _, _, err := ioUringRegisterXplat(st, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); err != nil {
			sibDone <- fmt.Errorf("ENABLE_RINGS: %w", err)
			return
		}
		if err := putUserSQE(st, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rfd,
			AddrOrSpliceOff: uint64(bufPage),
			Len:             16,
			UserData:        42,
		}); err != nil {
			sibDone <- err
			return
		}
		if err := putUserU32(st, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			sibDone <- err
			return
		}
		if n, _, err := ioUringEnterXplat(st, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			sibDone <- fmt.Errorf("issuer enter = (%d, %v)", n, err)
			return
		}
		sibPctx.exitSyscall.Store(true)
		sibDone <- nil
	}))
	sibTask.Interrupt()
	select {
	case err := <-sibDone:
		if err != nil {
			t.Fatalf("issuer setup: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for issuer thread")
	}
	sibTask.Interrupt()

	deadline := time.Now().Add(5 * time.Second)
	for sibTask.ExitState() == kernel.TaskExitNone {
		if time.Now().After(deadline) {
			t.Fatal("issuer thread did not exit via SYS_exit")
		}
		time.Sleep(time.Millisecond)
	}
	// Wait until onTaskExit has completed for sibTask while proc.task still lives.
	for proc.task.ThreadGroup().Count() > 1 {
		if time.Now().After(deadline) {
			t.Fatal("issuer thread did not leave thread group")
		}
		time.Sleep(time.Millisecond)
	}

	// Surviving sibling observes -EEXIST from GETEVENTS because the issuer's
	// parked READ survived issuer exit with no CQE posted.
	proc.run(t, func(task *kernel.Task) error {
		_, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1}, {Value: linux.IORING_ENTER_GETEVENTS},
		})
		if !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("sibling GETEVENTS err = %v, want EEXIST", err)
		}
		return nil
	})

	// Exit the last remaining task of the thread group (proc.task != ownerTask):
	// cancelTaskRequests must cancel sibTask's parked hasMM request so the MM
	// and ring tear down promptly.
	if err := h.k.SendExternalSignalThreadGroup(proc.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	waitRingQuiesceAndDeadMM(t, h.k, procMM, "defer-taskrun-two-thread")
}

// TestIOUringUnreachableStandaloneTimeoutReleasesRingAndSlot confirms that a
// standalone 3600s TIMEOUT on a ring with no remaining FD or VMA references
// releases the ring and its MaxRings slot immediately when the process exits.
func TestIOUringUnreachableStandaloneTimeoutReleasesRingAndSlot(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-unreachable-timeout")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxRings: 1}); err != nil {
		t.Fatalf("SetLimits(MaxRings=1): %v", err)
	}

	exiter := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	var exiterMM *mm.MemoryManager
	exiter.run(t, func(task *kernel.Task) error {
		exiterMM = task.MemoryManager()
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, exiter.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		tsPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		ts := linux.Timespec{Sec: 3600}
		if _, err := ts.CopyOut(task, tsPage); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			Fd:              -1,
			AddrOrSpliceOff: uint64(tsPage),
			Len:             1,
			UserData:        77,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("enter = (%d, %w)", n, err)
		}
		return nil
	})
	if err := h.k.SendExternalSignalThreadGroup(exiter.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	waitRingQuiesceAndDeadMM(t, h.k, exiterMM, "unreachable-3600s-timeout")

	// Prove the sole MaxRings slot returned by setting up a fresh ring.
	h.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return fmt.Errorf("MaxRings=1 slot did not return after unreachable ring exit: %w", err)
		}
		if file := task.FDTable().Remove(task, ringFD); file != nil {
			file.DecRef(task)
		}
		return nil
	})
}

// TestIOUringForkExitLoopReturnsRingAndMMCountToBaseline repeatedly spawns
// real processes submitting survivor-head chains and standalone long timeouts,
// kills each process, and verifies MaxRings slots and MMs return to baseline.
func TestIOUringForkExitLoopReturnsRingAndMMCountToBaseline(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fork-exit-baseline")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxRings: 1}); err != nil {
		t.Fatalf("SetLimits(MaxRings=1): %v", err)
	}

	const rounds = 6
	for i := range rounds {
		exiter := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
		var exiterMM *mm.MemoryManager
		exiter.run(t, func(task *kernel.Task) error {
			exiterMM = task.MemoryManager()
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, exiter.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return fmt.Errorf("round %d setup: %w", i, err)
			}
			bufPage, err := mmapTaskAnonPages(task, 1)
			if err != nil {
				return err
			}
			rfd, _, rFile, wFile, err := makePipeFDs(task, exiter.scratch+640)
			if err != nil {
				return err
			}
			defer rFile.DecRef(task)
			defer wFile.DecRef(task)

			var toSubmit uint32
			switch i % 3 {
			case 0:
				ts := linux.Timespec{Sec: 3600}
				if _, err := ts.CopyOut(task, bufPage); err != nil {
					return err
				}
				if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
					Opcode:          linux.IORING_OP_TIMEOUT,
					Flags:           linux.IOSQE_IO_LINK,
					Fd:              -1,
					AddrOrSpliceOff: uint64(bufPage),
					Len:             1,
					UserData:        1,
				}); err != nil {
					return err
				}
				if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
					Opcode:          linux.IORING_OP_READ,
					Fd:              rfd,
					AddrOrSpliceOff: uint64(bufPage + 256),
					Len:             16,
					UserData:        2,
				}); err != nil {
					return err
				}
				toSubmit = 2
			case 1:
				if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
					Opcode:   linux.IORING_OP_POLL_ADD,
					Flags:    linux.IOSQE_IO_LINK,
					Fd:       rfd,
					UserData: 1,
				}); err != nil {
					return err
				}
				if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
					Opcode:          linux.IORING_OP_READ,
					Fd:              rfd,
					AddrOrSpliceOff: uint64(bufPage + 256),
					Len:             16,
					UserData:        2,
				}); err != nil {
					return err
				}
				toSubmit = 2
			default:
				ts := linux.Timespec{Sec: 3600}
				if _, err := ts.CopyOut(task, bufPage); err != nil {
					return err
				}
				if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
					Opcode:          linux.IORING_OP_TIMEOUT,
					Fd:              -1,
					AddrOrSpliceOff: uint64(bufPage),
					Len:             1,
					UserData:        1,
				}); err != nil {
					return err
				}
				toSubmit = 1
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), toSubmit); err != nil {
				return err
			}
			if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: uintptr(toSubmit)}, {Value: 0}, {Value: 0},
			}); err != nil || uint32(n) != toSubmit {
				return fmt.Errorf("round %d enter = (%d, %v)", i, n, err)
			}
			return nil
		})
		if err := h.k.SendExternalSignalThreadGroup(exiter.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
			t.Fatalf("round %d SIGKILL: %v", i, err)
		}
		waitRingQuiesceAndDeadMM(t, h.k, exiterMM, fmt.Sprintf("fork-exit-round-%d", i))
	}
}
