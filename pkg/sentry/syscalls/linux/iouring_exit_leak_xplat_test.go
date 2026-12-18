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

// TestIOUringUnreachableStandaloneTimeoutReleasesRingAndSlot confirms that a
// standalone 3600s TIMEOUT on a ring with no remaining FD or VMA references
// releases the ring and its MaxRings slot immediately when the process exits.
func TestIOUringUnreachableStandaloneTimeoutReleasesRingAndSlot(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-unreachable-timeout")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxRings: 1}); err != nil {
		t.Fatalf("SetLimits(MaxRings=1): %v", err)
	}

	exiter := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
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
