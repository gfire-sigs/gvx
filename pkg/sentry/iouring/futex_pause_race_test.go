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
	view   *guestRingView
	params linux.IOUringParams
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
		view:   mapGuestRingView(t, ctx, rfd, params),
		params: params,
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
	setTestFutexPauseHook(func() {
		once.Do(func() {
			close(in)
			<-out
		})
	})
	release = func() { releaseOnce.Do(func() { close(out) }) }
	t.Cleanup(func() {
		release()
		setTestFutexPauseHook(nil)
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

// goroutineWaiterPresent reports whether a caller waits for gt's engine
// goroutines to exit.
func goroutineWaiterPresent(gt *goroutineTracker) bool {
	gt.mu.Lock()
	defer gt.mu.Unlock()
	return gt.idleCh != nil
}

// TestQuiescePausesLinkedFutexWaitParkedDuringGoroutineWait links F1
// FUTEX_WAIT to F2 FUTEX_WAIT. A wake reaches F1, but its watcher stays
// before fm.WaitComplete until the quiesce waits for engine goroutines,
// after both pauseFutexWaits passes. The watcher then completes F1, F2 runs
// on laneCont, and ParkFutexWait parks F2's watcher during that wait.
// ParkFutexWait must pause it itself, so the quiesce succeeds.
func TestQuiescePausesLinkedFutexWaitParkedDuringGoroutineWait(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-quiesce-linked-futex", 0x8304)
	const addr2 hostarch.Addr = 0x6000
	var f2Issues atomic.Int32
	if err := f.reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	f.r.mu.Lock()
	baseSeq, _, _ := f.r.assignChainSeqsLocked(2, false)
	f.r.mu.Unlock()
	f.req.SQE.Flags |= linux.IOSQE_IO_LINK
	f.req.submitSeq = baseSeq
	f.req.seqAccounted.Store(1)
	f2 := &Request{
		SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: 0x8305},
		ring:      f.r,
		submitSeq: baseSeq + 1,
		desc: OpDesc{
			Name:  "FUTEX_WAIT",
			Class: ClassWait,
			Issue: func(ic *IssueContext, rq *Request) Result {
				f2Issues.Add(1)
				w := futex.NewWaiter()
				if err := f.fm.WaitPrepare(w, f.target, addr2, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
					if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
						return Result{Res: 0}
					}
					return Result{Err: err}
				}
				return rq.ParkFutexWait(ic.Ctx, false, f.fm, f.target, []*futex.Waiter{w}, false)
			},
		},
	}
	f2.state.Store(reqDeferred)
	f2.seqAccounted.Store(1)
	f.req.linkNext = f2

	// Hold F1's watcher, once, until the quiesce waits for goroutines.
	var hookOnce sync.Once
	setTestFutexWatcherHook(func() {
		hookOnce.Do(func() {
			for !goroutineWaiterPresent(&f.reg.goroutines) {
				time.Sleep(time.Millisecond)
			}
		})
	})
	t.Cleanup(func() { setTestFutexWatcherHook(nil) })

	w := futex.NewWaiter()
	if err := f.fm.WaitPrepare(w, f.target, f.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	if res := f.req.ParkFutexWait(supervisorContext(f.r.k), false, f.fm, f.target, []*futex.Waiter{w}, false); !res.Parked {
		t.Fatal("ParkFutexWait not parked")
	}
	if n, err := f.fm.Wake(f.target, f.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("Wake(F1) = (%d, %v), want (1, nil)", n, err)
	}

	if err := QuiesceForSave(context.Background(), f.r.k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave = %v, want nil", err)
	}
	if st := f.req.state.Load(); st != reqDone {
		t.Fatalf("F1 state = %d, want reqDone (%d)", st, reqDone)
	}
	if got := f2Issues.Load(); got != 1 || !f2.futexPaused || f2.futexWS != nil || f2.state.Load() != reqWaiting {
		t.Fatalf("F2 after quiesce: issues %d, futexPaused %v, watcher %v, state %d; want a paused wait",
			got, f2.futexPaused, f2.futexWS != nil, f2.state.Load())
	}
	ResumeAfterSave(f.r.k)
	f.reg.pool.waitIdle(blocker{})
	if n, err := f.fm.Wake(f.target, addr2, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("Wake(F2) after resume = (%d, %v), want (1, nil)", n, err)
	}
	f.reg.goroutines.waitIdle(blocker{})
	f.reg.pool.waitIdle(blocker{})
	if st := f2.state.Load(); st != reqDone {
		t.Fatalf("F2 state after wake = %d, want reqDone (%d)", st, reqDone)
	}
}

// TestFutexWatchersAreCapped fills the futex watcher budget of a sandbox. A
// further FUTEX_WAIT must complete with ENOMEM and leave no queued waiter,
// unless a wake already reached it. A second sandbox keeps its own budget:
// a wait there parks one watcher and returns it after the wake.
func TestFutexWatchersAreCapped(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-futex-watcher-cap", 0x8401)
	f.reg.futexWatchers.Store(maxFutexWatchers)

	w := futex.NewWaiter()
	if err := f.fm.WaitPrepare(w, f.target, f.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	f.req.ParkFutexWait(supervisorContext(f.r.k), false, f.fm, f.target, []*futex.Waiter{w}, false)
	f.reg.pool.waitIdle(blocker{})
	if st := f.req.state.Load(); st != reqDone {
		t.Fatalf("req.state at the watcher cap = %d, want reqDone (%d)", st, reqDone)
	}
	if got := f.view.loadWord(f.params.CqOff.Tail); got != 1 {
		t.Fatalf("cq.tail = %d, want 1", got)
	}
	if cqe := f.view.readCQE(0); cqe.UserData != 0x8401 || cqe.Res != -int32(linuxerr.ENOMEM.Errno()) {
		t.Fatalf("CQE at the watcher cap = %+v, want ENOMEM", cqe)
	}
	if n, err := f.fm.Wake(f.target, f.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 0 {
		t.Fatalf("FUTEX_WAKE after ENOMEM = (%d, %v), want (0, nil)", n, err)
	}
	if got := f.reg.futexWatchers.Load(); got != maxFutexWatchers {
		t.Fatalf("futexWatchers after ENOMEM = %d, want %d", got, maxFutexWatchers)
	}

	// A FUTEX_WAKE that lands between WaitPrepare and the cap check consumes
	// the queued waiter. The wait must complete as woken, not with ENOMEM,
	// or the wake is lost.
	h := newFutexRaceFixture(t, "iouring-futex-watcher-cap-woken", 0x8403)
	h.reg.futexWatchers.Store(maxFutexWatchers)
	w = futex.NewWaiter()
	if err := h.fm.WaitPrepare(w, h.target, h.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	if n, err := h.fm.Wake(h.target, h.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("FUTEX_WAKE before the cap check = (%d, %v), want (1, nil)", n, err)
	}
	h.req.ParkFutexWait(supervisorContext(h.r.k), false, h.fm, h.target, []*futex.Waiter{w}, false)
	h.reg.pool.waitIdle(blocker{})
	if cqe := h.view.readCQE(0); h.view.loadWord(h.params.CqOff.Tail) != 1 || cqe.UserData != 0x8403 || cqe.Res != 0 {
		t.Fatalf("CQE of a woken wait at the watcher cap = %+v, want Res 0", cqe)
	}

	// Each sandbox has its own budget: g parks while f's sandbox is full.
	g := newFutexRaceFixture(t, "iouring-futex-watcher-below-cap", 0x8402)
	if g.reg == f.reg {
		t.Fatal("fixtures share a Registry, want two sandboxes")
	}
	w = futex.NewWaiter()
	if err := g.fm.WaitPrepare(w, g.target, g.addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		t.Fatalf("WaitPrepare: %v", err)
	}
	if res := g.req.ParkFutexWait(supervisorContext(g.r.k), false, g.fm, g.target, []*futex.Waiter{w}, false); !res.Parked {
		t.Fatalf("ParkFutexWait below the cap = %+v, want Parked", res)
	}
	if got := g.reg.futexWatchers.Load(); got != 1 {
		t.Fatalf("futexWatchers with one parked wait = %d, want 1", got)
	}
	if n, err := g.fm.Wake(g.target, g.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("FUTEX_WAKE = (%d, %v), want (1, nil)", n, err)
	}
	g.reg.goroutines.waitIdle(blocker{})
	if got := g.reg.futexWatchers.Load(); got != 0 {
		t.Fatalf("futexWatchers after the wake = %d, want 0", got)
	}
}
