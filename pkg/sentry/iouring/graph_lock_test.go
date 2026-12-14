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
	"errors"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
)

// TestIOUringCheckpointRollbackScanRacesFutexFinalize parks a FUTEX_WAIT
// whose watcher has a delivered wake but stalls before it completes the
// request. QuiesceForSave times out pausing the watcher and rolls back, and
// resumeRingActive scans futexPaused under Ring.mu. The watcher resumes from
// a goroutine with no ordering to that scan and finalizes the request, which
// clears futexWS and futexPaused. Run it with -race: those writes must hold
// Ring.mu too.
func TestIOUringCheckpointRollbackScanRacesFutexFinalize(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-rollback-futex-race")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	reg := r.registry

	fm := futex.NewManager()
	target := &fakeFutexTarget{Context: ctx, val: 7}
	const addr hostarch.Addr = 0x5000

	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: 0x8901},
		ring: r,
		desc: OpDesc{
			Name:  "FUTEX_WAIT",
			Class: ClassWait,
			Issue: func(*IssueContext, *Request) Result { return Result{Err: linuxerr.EINVAL} },
		},
	}
	req.state.Store(reqIssuing)
	if err := reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}

	hookEntered := make(chan struct{})
	releaseHook := make(chan struct{})
	setTestFutexWatcherHook(func() {
		close(hookEntered)
		<-releaseHook
	})
	defer func() { setTestFutexWatcherHook(nil) }()

	w := futex.NewWaiter()
	if err := fm.WaitPrepare(w, target, addr, true, 7, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	if res := req.ParkFutexWait(ctx, false, fm, target, []*futex.Waiter{w}, false); !res.Parked {
		t.Fatal("ParkFutexWait not parked")
	}
	r.mu.Lock()
	ws := req.futexWS
	r.mu.Unlock()
	if n, err := fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		close(releaseHook)
		t.Fatalf("Wake = (%d, %v), want (1, nil)", n, err)
	}
	<-hookEntered

	// Release the watcher from a goroutine that nothing orders after the
	// rollback scan below. It waits until the quiesce pauses the watcher
	// (ws.stopCh), so a slow host cannot release it before the pause.
	go func() {
		select {
		case <-ws.stopCh:
		case <-time.After(5 * time.Second):
		}
		time.Sleep(100 * time.Millisecond)
		close(releaseHook)
	}()
	if err := QuiesceForSave(context.Background(), k, 25*time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave = %v, want ErrBusy", err)
	}

	for deadline := time.Now().Add(5 * time.Second); req.state.Load() != reqDone; {
		if time.Now().After(deadline) {
			t.Fatalf("req.state = %d, want reqDone (%d)", req.state.Load(), reqDone)
		}
		time.Sleep(time.Millisecond)
	}
	r.mu.Lock()
	paused, attached := req.futexPaused, req.futexWS != nil
	r.mu.Unlock()
	if paused || attached {
		t.Fatalf("after the woken finalize: futexPaused=%v futexWS attached=%v, want both clear", paused, attached)
	}
}
