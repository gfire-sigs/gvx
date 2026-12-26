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

package gvx

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringFutexCancelWithBlockedWaitCompleteDoesNotBlockPause parks a
// shared FUTEX_WAIT of an owner process while another process holds the shared
// futex bucket mutex. When the owner closes its ring or exits, the cancelled
// futex watcher blocks in fm.WaitComplete. The owner task goroutine must not
// join it, so Kernel.Pause returns, and the request finishes once the fault
// returns.
func TestIOUringFutexCancelWithBlockedWaitCompleteDoesNotBlockPause(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel func(t *testing.T, r *waitOpRing) <-chan error
	}{
		{name: "RingClose", cancel: closeOwnerRingAsync},
		{name: "TaskExit", cancel: killOwnerAsync},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootCkptIOUringKernel(t, "iouring-futex-cancel-pause")
			owner := spawnCkptPeerTask(t, h)
			var r *waitOpRing
			owner.run(t, func(task *kernel.Task) error {
				addr, err := mmapSharedFutex(task)
				if err != nil {
					return err
				}
				if r, err = newWaitOpRing(task, owner, 0); err != nil {
					return err
				}
				return r.submit(task, ckptFutexSQE(linux.IORING_OP_FUTEX_WAIT, futexSharedU32, addr, 0, 1))
			})
			waitIOUringInflight(t, h, "the owner FUTEX_WAIT parked", 1)
			fault := holdSharedFutexBucket(t, h)

			done := tc.cancel(t, r)
			err, ok := receiveWithin(done, 3*time.Second)
			if !ok {
				fault.release()
				<-done
				t.Fatal("the owner task joined the futex watcher that blocks in WaitComplete")
			}
			if err != nil {
				t.Fatal(err)
			}
			pauseDuringFault(t, h, fault, func() {
				// The request stays inflight until the watcher unqueues
				// its waiter.
				if st := iouring.SandboxStats(h.k); st.Inflight < 2 {
					t.Errorf("stats while the watcher blocks = %+v, want the owner request still inflight", st)
				}
			})

			// Only the SQPOLL ring of the other process remains.
			fault.release()
			waitIOUringStats(t, h, "after the fault returned", func(st iouring.Stats) bool {
				return st.Rings == 1 && st.Inflight == 0 && st.Workers == 0
			})
		})
	}
}

// closeOwnerRingAsync drops every reference of the owner to r.
func closeOwnerRingAsync(t *testing.T, r *waitOpRing) <-chan error {
	t.Helper()
	r.owner.run(t, r.unmap)
	return r.owner.runAsync(func(task *kernel.Task) error {
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(r.ringFD)}})
		return err
	})
}

// killOwnerAsync kills the owner of r. The ring stays mapped: the request pins
// the MemoryManager, so the exit itself never drops the last ring reference.
func killOwnerAsync(t *testing.T, r *waitOpRing) <-chan error {
	t.Helper()
	tg := r.owner.task.ThreadGroup()
	if err := r.owner.k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL owner: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		tg.WaitExited()
		done <- nil
	}()
	return done
}
