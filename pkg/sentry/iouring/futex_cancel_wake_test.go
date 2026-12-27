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
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
)

// These tests cover Invariant W-2: a FUTEX_WAKE that counted a waiter
// completes its request, whoever claims the request afterwards.

const (
	wakeWaitTag   = 0x71
	wakeCancelTag = 0x72
	wakeSecondTag = 0x73
	wakeUpdateTag = 0x74
)

func errnoResult(err error) int32 {
	return resultToCQE(0, Result{Err: err}).Res
}

// holdFutexWatchers stops every futex watcher between the end of its wait and
// fm.WaitComplete until release runs. entered receives one value per watcher.
func holdFutexWatchers(t *testing.T) (entered <-chan struct{}, release func()) {
	t.Helper()
	in := make(chan struct{}, 8)
	out := make(chan struct{})
	setTestFutexWatcherHook(func() {
		in <- struct{}{}
		<-out
	})
	release = sync.OnceFunc(func() { close(out) })
	t.Cleanup(func() {
		release()
		setTestFutexWatcherHook(nil)
	})
	return in, release
}

func awaitWatcher(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no futex watcher ended its wait")
	}
}

// prepareWaiters queues one private waiter on each address.
func (f *futexRaceFixture) prepareWaiters(t *testing.T, addrs ...hostarch.Addr) []*futex.Waiter {
	t.Helper()
	waiters := make([]*futex.Waiter, 0, len(addrs))
	for _, addr := range addrs {
		w := futex.NewWaiter()
		if err := f.fm.WaitPrepare(w, f.target, addr, true, 5, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			t.Fatalf("WaitPrepare: %v", err)
		}
		waiters = append(waiters, w)
	}
	return waiters
}

// park parks req on addrs, as FUTEX_WAITV if waitv is set.
func (f *futexRaceFixture) park(t *testing.T, req *Request, waitv bool, addrs ...hostarch.Addr) {
	t.Helper()
	waiters := f.prepareWaiters(t, addrs...)
	if res := req.ParkFutexWait(supervisorContext(f.r.k), false, f.fm, f.target, waiters, waitv); !res.Parked {
		t.Fatalf("ParkFutexWait = %+v, want a parked request", res)
	}
}

// newRequest returns a published request in reqIssuing.
func (f *futexRaceFixture) newRequest(t *testing.T, opcode uint8, userData uint64) *Request {
	t.Helper()
	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: opcode, UserData: userData},
		ring: f.r,
		desc: opTable[opcode],
	}
	req.state.Store(reqIssuing)
	if err := f.reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !f.r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}
	return req
}

func (f *futexRaceFixture) wakeOne(t *testing.T, addr hostarch.Addr) {
	t.Helper()
	if n, err := f.fm.Wake(f.target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
		t.Fatalf("FUTEX_WAKE = (%d, %v), want (1, nil)", n, err)
	}
}

// asyncCancel issues ASYNC_CANCEL with flags for wakeWaitTag.
func (f *futexRaceFixture) asyncCancel(t *testing.T, flags uint32) {
	t.Helper()
	f.issue(t, linux.IORING_OP_ASYNC_CANCEL, wakeCancelTag, &cancelArgs{Flags: flags, UserData: wakeWaitTag}, issueAsyncCancel)
}

// issue runs one request as the submitter of an inline request does.
func (f *futexRaceFixture) issue(t *testing.T, opcode uint8, userData uint64, args OpArgs, fn func(*IssueContext, *Request) Result) {
	t.Helper()
	ctx := supervisorContext(f.r.k)
	self := f.newRequest(t, opcode, userData)
	self.SetArgs(args)
	res := fn(&IssueContext{Ctx: ctx, Ring: f.r}, self)
	if res.partner != nil {
		var owned bool
		if res, owned = self.releaseParked(nil, res); !owned {
			return
		}
	}
	self.finishFromIssuing(ctx, res, true)
}

// expectCQEs reaps one CQE for each entry of want in that order.
func (f *futexRaceFixture) expectCQEs(t *testing.T, want ...linux.IOUringCqe) {
	t.Helper()
	got := waitForCQEs(t, f.r, f.view, uint32(len(want)), 5*time.Second)
	if !slices.Equal(got, want) {
		t.Fatalf("CQEs = %+v, want %+v", got, want)
	}
}

// expectResults is expectCQEs for the last CQEs of a test. It also waits for
// the goroutines of the ring.
func (f *futexRaceFixture) expectResults(t *testing.T, want ...linux.IOUringCqe) {
	t.Helper()
	f.expectCQEs(t, want...)
	f.reg.goroutines.waitIdle(blocker{})
	f.reg.pool.waitIdle(blocker{})
}

func TestFutexCancelAfterCountedWake(t *testing.T) {
	enoent := errnoResult(linuxerr.ENOENT)
	for _, tc := range []struct {
		name string
		// waitv parks a FUTEX_WAITV with two entries and wakes entry 1.
		waitv  bool
		cancel func(t *testing.T, f *futexRaceFixture)
		// after holds the CQEs that follow the CQE of the futex wait.
		after []linux.IOUringCqe
	}{
		{
			name:   "ASYNC_CANCEL",
			cancel: func(t *testing.T, f *futexRaceFixture) { f.asyncCancel(t, 0) },
			after:  []linux.IOUringCqe{{UserData: wakeCancelTag, Res: enoent}},
		},
		{
			name:   "ASYNC_CANCEL of FUTEX_WAITV",
			waitv:  true,
			cancel: func(t *testing.T, f *futexRaceFixture) { f.asyncCancel(t, 0) },
			after:  []linux.IOUringCqe{{UserData: wakeCancelTag, Res: enoent}},
		},
		{
			name:   "ASYNC_CANCEL_ALL",
			cancel: func(t *testing.T, f *futexRaceFixture) { f.asyncCancel(t, linux.IORING_ASYNC_CANCEL_ALL) },
			after:  []linux.IOUringCqe{{UserData: wakeCancelTag}},
		},
		{
			name:   "LINK_TIMEOUT",
			cancel: expireLinkTimeout,
			after:  []linux.IOUringCqe{{UserData: wakeCancelTag, Res: enoent}},
		},
		{
			// Task exit, execve, and Ring.Release cancel this way.
			name:   "lifecycle",
			cancel: func(_ *testing.T, f *futexRaceFixture) { f.req.cancel(supervisorContext(f.r.k)) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFutexRaceFixture(t, "iouring-futex-cancel-wake", wakeWaitTag)
			entered, release := holdFutexWatchers(t)
			want := linux.IOUringCqe{UserData: wakeWaitTag}
			if tc.waitv {
				f.req.SQE.Opcode = linux.IORING_OP_FUTEX_WAITV
				f.park(t, f.req, true, f.addr, f.addr+4)
				f.wakeOne(t, f.addr+4)
				want.Res = 1
			} else {
				f.park(t, f.req, false, f.addr)
				f.wakeOne(t, f.addr)
			}
			awaitWatcher(t, entered)
			tc.cancel(t, f)
			if st := f.req.state.Load(); st != reqCompleting {
				t.Fatalf("state after the cancel = %d, want reqCompleting (%d)", st, reqCompleting)
			}
			release()
			f.expectResults(t, append([]linux.IOUringCqe{want}, tc.after...)...)
		})
	}
}

// expireLinkTimeout expires a LINK_TIMEOUT of f.req at once.
func expireLinkTimeout(t *testing.T, f *futexRaceFixture) {
	t.Helper()
	attachTestClocks(f.r)
	lt := f.newRequest(t, linux.IORING_OP_LINK_TIMEOUT, wakeCancelTag)
	lt.linkMaster = f.req
	lt.timeout = &timeoutState{isLink: true}
	f.r.mu.Lock()
	f.req.linkTimeout = lt
	f.r.mu.Unlock()
	lt.handleTimeoutExpiry(supervisorContext(f.r.k), 1, false)
}

// TestFutexCancelAllCountsOnlyCancelledWaits cancels two futex waits, one of
// which a FUTEX_WAKE had already taken.
func TestFutexCancelAllCountsOnlyCancelledWaits(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-futex-cancel-all-wake", wakeWaitTag)
	entered, release := holdFutexWatchers(t)
	f.park(t, f.req, false, f.addr)
	f.park(t, f.newRequest(t, linux.IORING_OP_FUTEX_WAIT, wakeWaitTag), false, f.addr+4)
	f.wakeOne(t, f.addr)
	awaitWatcher(t, entered)
	f.asyncCancel(t, linux.IORING_ASYNC_CANCEL_ALL)
	awaitWatcher(t, entered)
	release()

	got := waitForCQEs(t, f.r, f.view, 3, 5*time.Second)
	results := map[int32]int{}
	for _, cqe := range got[:2] {
		results[cqe.Res]++
	}
	if results[0] != 1 || results[errnoResult(linuxerr.ECANCELED)] != 1 {
		t.Errorf("futex waits completed with %+v, want one 0 and one -ECANCELED", got[:2])
	}
	if want := (linux.IOUringCqe{UserData: wakeCancelTag, Res: 1}); got[2] != want {
		t.Errorf("ASYNC_CANCEL CQE = %+v, want %+v", got[2], want)
	}
	f.reg.goroutines.waitIdle(blocker{})
	f.reg.pool.waitIdle(blocker{})
}

// TestFutexParkAfterCancelKeepsCountedWake cancels a futex wait and wakes its
// waiter before the request parks.
func TestFutexParkAfterCancelKeepsCountedWake(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-futex-cancel-park", wakeWaitTag)
	waiters := f.prepareWaiters(t, f.addr)
	f.wakeOne(t, f.addr)
	f.req.cancelled.Store(1)
	ctx := supervisorContext(f.r.k)
	res := f.req.ParkFutexWait(ctx, false, f.fm, f.target, waiters, false)
	if !res.Parked {
		f.req.finishFromIssuing(ctx, res, true)
	}
	f.expectResults(t, linux.IOUringCqe{UserData: wakeWaitTag})
}

// TestFutexWakeRacingCancelAgrees races FUTEX_WAKE against ASYNC_CANCEL. The
// count of the wake, the result of the wait, and the result of the cancel must
// name the same winner.
func TestFutexWakeRacingCancelAgrees(t *testing.T) {
	for range 200 {
		f := newFutexRaceFixture(t, "iouring-futex-wake-cancel-race", wakeWaitTag)
		f.park(t, f.req, false, f.addr)
		start := make(chan struct{})
		woken := make(chan int, 1)
		go func() {
			<-start
			n, err := f.fm.Wake(f.target, f.addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1)
			if err != nil {
				t.Errorf("FUTEX_WAKE: %v", err)
			}
			woken <- n
		}()
		close(start)
		f.asyncCancel(t, 0)
		wait, cancel := errnoResult(linuxerr.ECANCELED), int32(1)
		if <-woken == 1 {
			wait, cancel = 0, errnoResult(linuxerr.ENOENT)
		}
		got := map[uint64]int32{}
		for _, cqe := range waitForCQEs(t, f.r, f.view, 2, 5*time.Second) {
			got[cqe.UserData] = cqe.Res
		}
		if got[wakeWaitTag] != wait || got[wakeCancelTag] != cancel {
			t.Fatalf("results = %v, want %d for the wait and %d for the cancel", got, wait, cancel)
		}
	}
}

// TestFutexLinkTimeoutAfterOtherCancel expires a LINK_TIMEOUT whose futex wait
// another cancel has claimed. Linux v6.18 io_try_cancel does not find the
// waiter of such a wait, so the LINK_TIMEOUT posts -ENOENT.
func TestFutexLinkTimeoutAfterOtherCancel(t *testing.T) {
	enoent, canceled := errnoResult(linuxerr.ENOENT), errnoResult(linuxerr.ECANCELED)
	for _, tc := range []struct {
		name string
		// lateArm arms the timeout after the cancel, with a zero timespec.
		lateArm bool
		expire  func(t *testing.T, f *futexRaceFixture, lt *Request)
		// after holds the CQEs of expire that follow the one of the timeout.
		after []linux.IOUringCqe
	}{
		{name: "Timer", expire: func(_ *testing.T, _ *futexRaceFixture, lt *Request) {
			lt.timeout.listener.NotifyTimer(1)
		}},
		{
			name: "Update",
			expire: func(t *testing.T, f *futexRaceFixture, _ *Request) {
				f.issue(t, linux.IORING_OP_TIMEOUT_REMOVE, wakeUpdateTag, &timeoutRemoveArgs{
					TargetUserData: wakeSecondTag,
					Flags:          linux.IORING_TIMEOUT_UPDATE | linux.IORING_LINK_TIMEOUT_UPDATE,
				}, issueTimeoutRemove)
			},
			after: []linux.IOUringCqe{{UserData: wakeUpdateTag}},
		},
		{name: "Arm", lateArm: true, expire: func(_ *testing.T, f *futexRaceFixture, lt *Request) {
			f.r.armLinkTimeout(supervisorContext(f.r.k), lt)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFutexRaceFixture(t, "iouring-futex-link-timeout", wakeWaitTag)
			attachTestClocks(f.r)
			entered, release := holdFutexWatchers(t)
			f.park(t, f.req, false, f.addr)
			var spec linux.Timespec
			if !tc.lateArm {
				spec.Sec = 60
			}
			lt := f.newLinkTimeout(t, spec)
			if !tc.lateArm {
				f.r.armLinkTimeout(supervisorContext(f.r.k), lt)
			}
			f.asyncCancel(t, 0)
			awaitWatcher(t, entered)

			tc.expire(t, f, lt)
			f.expectCQEs(t, append([]linux.IOUringCqe{{UserData: wakeSecondTag, Res: enoent}}, tc.after...)...)
			release()
			f.expectResults(t, linux.IOUringCqe{UserData: wakeWaitTag, Res: canceled}, linux.IOUringCqe{UserData: wakeCancelTag, Res: 1})
		})
	}
}

// newLinkTimeout attaches a LINK_TIMEOUT to f.req that armLinkTimeout can arm.
func (f *futexRaceFixture) newLinkTimeout(t *testing.T, spec linux.Timespec) *Request {
	t.Helper()
	if err := f.reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	lt := &Request{
		SQE:        linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: wakeSecondTag},
		ring:       f.r,
		desc:       opTable[linux.IORING_OP_LINK_TIMEOUT],
		linkMaster: f.req,
	}
	lt.SetArgs(&timeoutArgs{TS: spec})
	lt.state.Store(reqDeferred)
	f.r.mu.Lock()
	f.req.linkTimeout = lt
	f.r.mu.Unlock()
	return lt
}

// TestFutexCancelLosesToClaimedWait covers a cancel that matched a futex wait
// just before another cancel claimed it. Linux v6.18 has removed the waiter by
// then and returns -ENOENT, so the wait must not count as running (-EALREADY).
func TestFutexCancelLosesToClaimedWait(t *testing.T) {
	f := newFutexRaceFixture(t, "iouring-futex-second-cancel", wakeWaitTag)
	entered, release := holdFutexWatchers(t)
	f.park(t, f.req, false, f.addr)
	f.asyncCancel(t, 0)
	awaitWatcher(t, entered)

	// ASYNC_CANCEL skips a completing request in its search, so claim the
	// request directly, as a cancel whose search came earlier does.
	won, interrupted := f.req.tryCancelFor(supervisorContext(f.r.k), false, nil, nil)
	if won || interrupted {
		t.Errorf("second cancel: won = %t, interrupted = %t, want false and false", won, interrupted)
	}
	if cancelFoundRunning(f.req, interrupted) {
		t.Error("the second cancel found the claimed futex wait running")
	}
	release()
	f.expectResults(t,
		linux.IOUringCqe{UserData: wakeWaitTag, Res: errnoResult(linuxerr.ECANCELED)},
		linux.IOUringCqe{UserData: wakeCancelTag, Res: 1})
}
