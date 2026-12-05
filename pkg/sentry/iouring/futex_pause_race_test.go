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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
)

// futexRaceFixture is a registered FUTEX_WAIT request whose Issue body
// prepares a real futex.Manager waiter and parks through ParkFutexWait.
type futexRaceFixture struct {
	r      *Ring
	reg    *Registry
	fm     *futex.Manager
	target *fakeFutexTarget
	addr   hostarch.Addr
	req    *Request
	issues atomic.Int32
}

func newFutexRaceFixture(t *testing.T, name string, ud uint64) *futexRaceFixture {
	t.Helper()
	ctx, _, _, _ := newTestEnv(t, name)
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { rfd.DecRef(ctx) })
	r, _ := FromFile(rfd)
	f := &futexRaceFixture{
		r:      r,
		reg:    r.registry,
		fm:     futex.NewManager(),
		target: &fakeFutexTarget{Context: ctx, val: 5},
		addr:   0x5000,
	}
	f.req = &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: ud},
		ring: r,
		desc: OpDesc{
			Name:  "FUTEX_WAIT",
			Class: ClassWait,
			Issue: func(ic *IssueContext, rq *Request) Result {
				f.issues.Add(1)
				w := futex.NewWaiter()
				if err := f.fm.WaitPrepare(w, f.target, f.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
					if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
						return Result{Res: 0}
					}
					return Result{Err: err}
				}
				return rq.ParkFutexWait(ic.Ctx, false, f.fm, f.target, []*futex.Waiter{w}, false)
			},
		},
	}
	f.req.state.Store(reqIssuing)
	if err := f.reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(f.req) {
		t.Fatal("registerInflight failed")
	}
	return f
}

// holdFirstPause makes the first testFutexPauseHook call block until the
// returned release function runs.
func holdFirstPause(t *testing.T) (entered <-chan struct{}, release func()) {
	t.Helper()
	in := make(chan struct{})
	out := make(chan struct{})
	var once, releaseOnce sync.Once
	testFutexPauseHook = func() {
		once.Do(func() {
			close(in)
			<-out
		})
	}
	release = func() { releaseOnce.Do(func() { close(out) }) }
	t.Cleanup(func() {
		release()
		testFutexPauseHook = nil
	})
	return in, release
}

// requireRearmed requires that req was issued again and that a FUTEX_WAKE
// on its address completes it.
func (f *futexRaceFixture) requireRearmed(t *testing.T) {
	t.Helper()
	f.reg.pool.waitIdle(blocker{})
	if got := f.issues.Load(); got != 1 {
		t.Fatalf("Issue ran %d times after rollback, want 1 (state %d, futexPaused %v, watcher %v)",
			got, f.req.state.Load(), f.req.futexPaused, f.req.futexWS != nil)
	}
	if n, err := f.fm.Wake(f.target, f.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("FUTEX_WAKE after rollback = (%d, %v), want (1, nil): orphaned futex wait", n, err)
	}
	f.reg.goroutines.waitIdle(blocker{})
	f.reg.pool.waitIdle(blocker{})
	if st := f.req.state.Load(); st != reqDone {
		t.Fatalf("req.state after wake = %d, want reqDone (%d)", st, reqDone)
	}
}

// TestFutexPauseRacingRollbackRearms runs a quiesce rollback between the
// pause continuation's quiesce read and its move to reqWaiting. The
// rollback's resumeRingActive must still re-arm the wait (R-2).
func TestFutexPauseRacingRollbackRearms(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-pause-rollback", 0x8301)
	entered, release := holdFirstPause(t)

	w := futex.NewWaiter()
	if err := f.fm.WaitPrepare(w, f.target, f.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	if res := f.req.ParkFutexWait(supervisorContext(f.r.k), false, f.fm, f.target, []*futex.Waiter{w}, false); !res.Parked {
		t.Fatal("ParkFutexWait not parked")
	}

	// The watcher blocks in the hook, so quiesce times out and rolls back
	// while the pause continuation is between its decision and its action.
	err := QuiesceForSave(context.Background(), f.r.k, 50*time.Millisecond)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave = %v, want ErrBusy", err)
	}
	select {
	case <-entered:
	default:
		t.Fatal("pause continuation never reached the hook")
	}
	release()
	f.requireRearmed(t)
}

// TestFutexRearmRacingRollbackRearms runs a quiesce rollback between the
// re-arm job's quiesce read and its move to reqWaiting. The rollback must
// still re-arm the wait (R-2).
func TestFutexRearmRacingRollbackRearms(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-rearm-rollback", 0x8302)
	entered, release := holdFirstPause(t)

	if err := f.reg.beginQuiesceCallbacksUntil(context.Background(), time.Now().Add(time.Second)); err != nil {
		t.Fatalf("beginQuiesceCallbacksUntil: %v", err)
	}
	f.r.submitFutexRearm(f.req)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("re-arm job never reached the hook")
	}
	// Roll the quiesce back while the job sits in the gap.
	ResumeAfterSave(f.r.k)
	release()
	f.requireRearmed(t)
}

// poolWaiterPresent reports whether a caller waits for p to go idle.
func poolWaiterPresent(p *lifecyclePool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.idleCh != nil
}

// TestQuiescePausesWatcherParkedDuringPoolWait rolls a quiesce back, then
// starts a second quiesce while the re-arm job is inside Issue. The job
// parks a fresh watcher only once the second quiesce waits for the pool,
// which is after its first pauseFutexWaits pass. The second quiesce must
// pause that watcher and succeed instead of timing out on it.
func TestQuiescePausesWatcherParkedDuringPoolWait(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-quiesce-late-watcher", 0x8303)
	inIssue := make(chan struct{})
	var held atomic.Bool
	issue := f.req.desc.Issue
	f.req.desc.Issue = func(ic *IssueContext, rq *Request) Result {
		// Hold only the first re-issue, until the second quiesce waits for
		// the pool.
		if ic.FutexResume && held.CompareAndSwap(false, true) {
			close(inIssue)
			for !poolWaiterPresent(&f.reg.pool) {
				time.Sleep(time.Millisecond)
			}
		}
		return issue(ic, rq)
	}

	w := futex.NewWaiter()
	if err := f.fm.WaitPrepare(w, f.target, f.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	if res := f.req.ParkFutexWait(supervisorContext(f.r.k), false, f.fm, f.target, []*futex.Waiter{w}, false); !res.Parked {
		t.Fatal("ParkFutexWait not parked")
	}
	if err := QuiesceForSave(context.Background(), f.r.k, 2*time.Second); err != nil {
		t.Fatalf("first QuiesceForSave = %v, want nil", err)
	}
	ResumeAfterSave(f.r.k)
	select {
	case <-inIssue:
	case <-time.After(5 * time.Second):
		t.Fatal("ResumeAfterSave did not re-issue the paused wait")
	}

	if err := QuiesceForSave(context.Background(), f.r.k, time.Second); err != nil {
		t.Fatalf("second QuiesceForSave = %v, want nil", err)
	}
	if !f.req.futexPaused || f.req.futexWS != nil || f.req.state.Load() != reqWaiting {
		t.Fatalf("after quiesce: futexPaused %v, watcher %v, state %d; want a paused wait",
			f.req.futexPaused, f.req.futexWS != nil, f.req.state.Load())
	}
	ResumeAfterSave(f.r.k)
	f.reg.pool.waitIdle(blocker{})
	if n, err := f.fm.Wake(f.target, f.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("FUTEX_WAKE after resume = (%d, %v), want (1, nil)", n, err)
	}
	f.reg.goroutines.waitIdle(blocker{})
	f.reg.pool.waitIdle(blocker{})
	if st := f.req.state.Load(); st != reqDone {
		t.Fatalf("req.state after wake = %d, want reqDone (%d)", st, reqDone)
	}
}
