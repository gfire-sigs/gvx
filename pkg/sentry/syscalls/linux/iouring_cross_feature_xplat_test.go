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
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestIOUringPersonalityNeverMutatesTaskCredentialsForCrossTaskObservers
// verifies MJ-A: while a root task executes io_uring requests carrying an
// unprivileged registered personality, no cross-task observer (MayKill,
// CanTrace, or Credentials) ever observes the personality credentials on the
// root task.
func TestIOUringPersonalityNeverMutatesTaskCredentialsForCrossTaskObservers(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-mja-creds")
	unpriv := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUser := spawnPeerTaskWithCreds(t, hRoot, unpriv)
	hAttacker := spawnPeerTaskWithCreds(t, hRoot, unpriv)

	var (
		ringFile *vfs.FileDescription
		params   linux.IOUringParams
		pers     uint16
	)
	hUser.run(t, func(task *kernel.Task) error {
		ringFD, p, _, _, err := setupRingForTask(task, hUser.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY}, {Value: 0}, {Value: 0},
		})
		if err != nil {
			return fmt.Errorf("REGISTER_PERSONALITY: %w", err)
		}
		pers = uint16(rval)
		return nil
	})
	defer ringFile.DecRef(hRoot.k.SupervisorContext())

	if hAttacker.task.MayKill(hRoot.task, linux.SIGKILL) || hAttacker.task.CanTrace(hRoot.task, false) {
		t.Fatal("baseline: uid 1000 already may kill or trace the root task")
	}

	var stop atomic.Bool
	var killSeen, traceSeen, uidSeen atomic.Int64
	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		for !stop.Load() {
			if hAttacker.task.MayKill(hRoot.task, linux.SIGKILL) {
				killSeen.Add(1)
			}
			if hAttacker.task.CanTrace(hRoot.task, false) {
				traceSeen.Add(1)
			}
			if hRoot.task.Credentials().RealKUID != 0 {
				uidSeen.Add(1)
			}
		}
	}()

	hRoot.run(t, func(task *kernel.Task) error {
		ringFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
		if err != nil {
			return err
		}
		cursor := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		deadline := time.Now().Add(150 * time.Millisecond)
		for time.Now().Before(deadline) {
			cqe, err := submitRawOne(task, &cursor, rawIOUringSQE{
				opcode:      linux.IORING_OP_NOP,
				personality: pers,
				userData:    1,
			})
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("NOP(pers) = (%+v, %w)", cqe, err)
			}
			if task.Credentials().RealKUID != 0 {
				return fmt.Errorf("root creds mutated")
			}
		}
		return nil
	})
	stop.Store(true)
	select {
	case <-obsDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for observer goroutine")
	}
	if killSeen.Load() > 0 || traceSeen.Load() > 0 || uidSeen.Load() > 0 {
		t.Fatalf("observer saw personality creds on root task: mayKill=%d canTrace=%d uid!=0:%d",
			killSeen.Load(), traceSeen.Load(), uidSeen.Load())
	}
}
