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

package iouring

import (
	"context"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestPrepareAfterRestoreClosesAdmissionOfStoppedSQPoll covers a ring whose
// SQPOLL poller stopped before the save, as it does when the creator thread
// group execs or exits. Ring.sqPollAdmissionClosed is nosave, so state.Load
// leaves it zero. PrepareAfterRestore must derive it from the saved poller
// state, or a request whose chain pins the creator thread group joins the
// restored ring (LC-6).
func TestPrepareAfterRestoreClosesAdmissionOfStoppedSQPoll(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-restore-sqpoll-admission")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL, SqThreadIdle: 1}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	defer fd.DecRef(ctx)
	ring, _ := FromFile(fd)
	reg := ring.registry
	sp := ring.sqPoll
	sp.mu.Lock()
	done := sp.done
	sp.mu.Unlock()
	ring.stopSQPollNoWait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("poller did not exit after the stop")
	}
	// The poller reads creatorTG without sp.mu, so set it only after the
	// poller has exited.
	creatorTG := &kernel.ThreadGroup{}
	sp.mu.Lock()
	sp.creatorTG = creatorTG
	sp.mu.Unlock()

	// State just after state.Load: nosave fields are zero, the worker gate
	// is closed, and callbacks are quiescing.
	ring.sqPollAdmissionClosed.Store(0)
	reg.cbState.Store(cbQuiescingBit)
	reg.restoredPending.Store(1)
	reg.workers.closeGate()
	if err := PrepareAfterRestore(context.Background(), k); err != nil {
		t.Fatalf("PrepareAfterRestore: %v", err)
	}
	defer func() {
		if err := StartAfterRestore(context.Background(), k); err != nil {
			t.Errorf("StartAfterRestore: %v", err)
		}
	}()

	if err := reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FSYNC, UserData: 0x7c01},
		ring: ring,
	}
	req.id.tg = creatorTG
	req.id.hasMM = true
	req.state.Store(reqQueued)
	if ring.registerInflight(req) {
		t.Fatal("restored ring admitted a request pinning the creator thread group of its stopped SQPOLL poller")
	}
	reg.releaseInflight(1)
}
