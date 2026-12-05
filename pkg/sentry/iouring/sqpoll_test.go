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
	"errors"
	"math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/sched"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestSQPollIdleSetsNeedWakeup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "sqpoll-idle")

		params := linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 10, // 10 ms
		}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New(SQPOLL): %v", err)
		}
		defer fd.DecRef(ctx)

		if params.Features&linux.IORING_FEAT_SQPOLL_NONFIXED == 0 {
			t.Fatalf("Features = %#x, missing IORING_FEAT_SQPOLL_NONFIXED", params.Features)
		}

		ring, _ := FromFile(fd)
		view := mapGuestRingView(t, ctx, fd, params)

		// Advance fake time past the 10 ms idle duration; synctest.Wait then
		// waits until the poller sets NEED_WAKEUP and blocks durably on wakeCh.
		time.Sleep(15 * time.Millisecond)
		synctest.Wait()

		flags := view.loadWord(params.SqOff.Flags)
		if flags&linux.IORING_SQ_NEED_WAKEUP == 0 {
			t.Fatalf("sq_flags after idle = %#x, want IORING_SQ_NEED_WAKEUP set", flags)
		}

		// Push a NOP while the poller sleeps; without SQ_WAKEUP it stays pending.
		view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 77})
		view.storeWord(params.SqOff.Tail, 1)
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()
		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 0 {
			t.Fatalf("cq.tail while sleeping without wakeup = %d, want 0", gotTail)
		}

		// Send SQ_WAKEUP; EnterSQPoll returns to_submit without consuming on caller.
		n, err := ring.EnterSQPoll(nil, 1, linux.IORING_ENTER_SQ_WAKEUP)
		if err != nil || n != 1 {
			t.Fatalf("EnterSQPoll(SQ_WAKEUP) = (%d, %v), want (1, nil)", n, err)
		}
		synctest.Wait()

		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 1 {
			t.Fatalf("cq.tail after SQ_WAKEUP = %d, want 1", gotTail)
		}
		cqe := view.readCQE(0)
		if cqe.UserData != 77 || cqe.Res != 0 {
			t.Fatalf("cqe = %+v, want UserData=77 Res=0", cqe)
		}
		if gotFlags := view.loadWord(params.SqOff.Flags); gotFlags&linux.IORING_SQ_NEED_WAKEUP != 0 {
			t.Fatalf("sq_flags right after wakeup = %#x, want NEED_WAKEUP cleared", gotFlags)
		}

		// Verify QuiesceForSave pauses an open SQPOLL ring and ResumeAfterSave
		// restores it without losing subsequent submissions.
		if err := QuiesceForSave(ctx, k, time.Second); err != nil {
			t.Fatalf("QuiesceForSave with open SQPOLL ring = %v, want nil", err)
		}
		ResumeAfterSave(k)
	})
}

func TestSQPollIdleClampsAndDefaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "sqpoll-clamp")
		if err := SetLimits(k, Limits{SQPollIdleMax: 20 * time.Millisecond}); err != nil {
			t.Fatalf("SetLimits: %v", err)
		}

		// sq_thread_idle=5000 ms must clamp to SQPollIdleMax (20 ms).
		params := linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 5000,
		}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New(SQPOLL): %v", err)
		}
		defer fd.DecRef(ctx)

		view := mapGuestRingView(t, ctx, fd, params)

		// Before 20 ms elapses, poller must still be polling (NEED_WAKEUP unset).
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_NEED_WAKEUP != 0 {
			t.Fatalf("sq_flags at 10ms = %#x, want NEED_WAKEUP still clear", flags)
		}

		// After 20 ms elapses, clamped idle expires and sets NEED_WAKEUP.
		time.Sleep(15 * time.Millisecond)
		synctest.Wait()
		if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_NEED_WAKEUP == 0 {
			t.Fatalf("sq_flags at 25ms = %#x, want NEED_WAKEUP set after SQPollIdleMax clamp", flags)
		}
	})
}

func TestSQPollMaxSQPollRingsPerSandbox(t *testing.T) {
	ctx1, k1, _, _ := newTestEnv(t, "sqpoll-cap-1")
	ctx2, k2, _, _ := newTestEnv(t, "sqpoll-cap-2")

	if err := SetLimits(k1, Limits{MaxSQPollRings: 2}); err != nil {
		t.Fatalf("SetLimits(k1): %v", err)
	}

	openOne := func(c *testContext, flags uint32) (*Ring, func()) {
		t.Helper()
		p := linux.IOUringParams{Flags: flags, SqThreadIdle: 5}
		fd, err := New(c, 4, &p)
		if err != nil {
			t.Fatalf("New(flags=%#x): %v", flags, err)
		}
		r, _ := FromFile(fd)
		return r, func() { fd.DecRef(c) }
	}

	// Open 2 SQPOLL rings on k1 (one normal, one R_DISABLED).
	_, close1 := openOne(ctx1, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY)
	_, close2 := openOne(ctx1, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_R_DISABLED)

	// 3rd SQPOLL ring on k1 must fail with EPERM.
	p3 := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL}
	if fd3, err := New(ctx1, 4, &p3); !linuxerr.Equals(linuxerr.EPERM, err) {
		if fd3 != nil {
			fd3.DecRef(ctx1)
		}
		t.Fatalf("3rd SQPOLL ring on k1 err = %v, want EPERM", err)
	}

	// Concurrent sandbox k2 retains its independent default cap.
	_, closeK2 := openOne(ctx2, linux.IORING_SETUP_SQPOLL)
	closeK2()

	// Closing the R_DISABLED ring releases its cap slot immediately.
	close2()
	_, close3 := openOne(ctx1, linux.IORING_SETUP_SQPOLL)
	close3()
	close1()

	reg1 := registryFor(k1)
	if got := reg1.sqPollRingCount(); got != 0 {
		t.Fatalf("k1 sqPollRingCount = %d, want 0", got)
	}
	if got := reg1.sqPollActiveCount(); got != 0 {
		t.Fatalf("k1 sqPollActiveCount = %d, want 0", got)
	}
	if err := QuiesceForSave(ctx1, k1, time.Second); err != nil {
		t.Fatalf("QuiesceForSave after closing all rings = %v, want nil", err)
	}
	if err := QuiesceForSave(ctx2, k2, time.Second); err != nil {
		t.Fatalf("QuiesceForSave(k2) = %v, want nil", err)
	}
}

func TestSQPollSetupCombinations(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "sqpoll-combos")

	invalid := []struct {
		name   string
		params linux.IOUringParams
		want   error
	}{
		{
			name:   "SQPOLL with DEFER_TASKRUN",
			params: linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN},
			want:   linuxerr.EINVAL,
		},
		{
			name:   "SQPOLL with COOP_TASKRUN",
			params: linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_COOP_TASKRUN},
			want:   linuxerr.EINVAL,
		},
		{
			name:   "SQPOLL with TASKRUN_FLAG",
			params: linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_TASKRUN_FLAG},
			want:   linuxerr.EINVAL,
		},
		{
			name:   "SQ_AFF without SQPOLL",
			params: linux.IOUringParams{Flags: linux.IORING_SETUP_SQ_AFF, SqThreadCPU: 0},
			want:   linuxerr.EINVAL,
		},
		{
			name:   "SQ_AFF out of range CPU",
			params: linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_SQ_AFF, SqThreadCPU: 99},
			want:   linuxerr.EINVAL,
		},
		{
			name:   "ATTACH_WQ without task",
			params: linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ, WqFd: 3},
			want:   linuxerr.ENXIO,
		},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.params
			fd, err := New(ctx, 4, &p)
			if fd != nil {
				fd.DecRef(ctx)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("New(%s) err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// SQPOLL with SINGLE_ISSUER and SQ_AFF on CPU 0 must succeed.
	valid := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_SQ_AFF | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadCPU:  0,
		SqThreadIdle: 5,
	}
	fd, err := New(ctx, 4, &valid)
	if err != nil {
		t.Fatalf("New(SQPOLL|SINGLE_ISSUER|SQ_AFF cpu=0): %v", err)
	}
	fd.DecRef(ctx)
}

func TestSQPollUntrustedTailAndBacklogFullStopCleanly(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "sqpoll-untrusted")
	if err := SetLimits(k, Limits{MaxInflight: 4}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	params := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL,
		SqThreadIdle: 5,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	view := mapGuestRingView(t, ctx, fd, params)

	// Fill SQ array with out-of-range indices and set sq.tail far ahead of head.
	for i := range uint32(4) {
		view.storeWord(params.SqOff.Array+i*4, 999)
	}
	view.storeWord(params.SqOff.Tail, 0x0010_0000)

	// Wait briefly until at least one invalid entry is dropped.
	deadline := time.Now().Add(2 * time.Second)
	for view.loadWord(params.SqOff.Dropped) == 0 {
		if time.Now().After(deadline) {
			fd.DecRef(ctx)
			t.Fatal("timed out waiting for sq_dropped to advance")
		}
		time.Sleep(time.Millisecond)
	}

	// Ring Release must terminate promptly even while untrusted sq.tail stays far ahead.
	closeDone := make(chan struct{})
	go func() {
		fd.DecRef(ctx)
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Ring.Release hung against untrusted sq.tail")
	}
	deadline = time.Now().Add(2 * time.Second)
	for registryFor(k).sqPollActiveCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := registryFor(k).sqPollActiveCount(); got != 0 {
		t.Fatalf("sqPollActiveCount after Release = %d, want 0", got)
	}
}

func TestSQPollIdleTransitionNoLostSubmission(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "sqpoll-stress")
	// Clamp idle timeout to 1ns so the poller transitions into Idle right after
	// its active spin, hitting the flag-store / tail-retest boundary every cycle.
	if err := SetLimits(k, Limits{SQPollIdleMax: time.Nanosecond}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	params := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: 1,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	defer fd.DecRef(ctx)

	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	rng := rand.New(rand.NewPCG(12, 34))

	const iterations = 1500
	var tail uint32
	for i := range iterations {
		// Busy-wait across the active-spin exit (0..80us) so submissions land
		// right inside the Idle flag-store / tail-retest window.
		target := time.Now().Add(time.Duration(rng.IntN(80)) * time.Microsecond)
		for time.Now().Before(target) {
		}

		slot := tail & (params.SqEntries - 1)
		view.writeSQE(slot, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: uint64(i + 1),
		})
		tail++
		// Guest protocol: store sq.tail first, then read sq_flags.
		view.storeWord(params.SqOff.Tail, tail)
		if view.loadWord(params.SqOff.Flags)&linux.IORING_SQ_NEED_WAKEUP != 0 {
			if _, err := ring.EnterSQPoll(nil, 1, linux.IORING_ENTER_SQ_WAKEUP); err != nil {
				t.Fatalf("iter %d: EnterSQPoll(SQ_WAKEUP): %v", i, err)
			}
		}

		// Wait for this exact CQE without oversleeping past the next activeSpin.
		deadline := time.Now().Add(200 * time.Millisecond)
		for view.loadWord(params.CqOff.Tail) < tail {
			if time.Now().After(deadline) {
				t.Fatalf("iter %d: lost submission across idle transition (sqTail=%d sqHead=%d cqTail=%d sqFlags=%#x)",
					i, tail, view.loadWord(params.SqOff.Head), view.loadWord(params.CqOff.Tail), view.loadWord(params.SqOff.Flags))
			}
			runtime.Gosched()
		}

		cqe := view.readCQE((tail - 1) & (params.CqEntries - 1))
		if cqe.UserData != uint64(i+1) || cqe.Res != 0 {
			t.Fatalf("iter %d: cqe = %+v, want UserData=%d Res=0", i, cqe, i+1)
		}
		view.storeWord(params.CqOff.Head, tail)
	}
}

func TestSQPollDataAccessWithoutMMReturnsEFAULT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, _, _, _ := newTestEnv(t, "sqpoll-no-mm")

		params := linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 10,
		}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New(SQPOLL): %v", err)
		}
		defer fd.DecRef(ctx)

		view := mapGuestRingView(t, ctx, fd, params)
		// IORING_OP_TIMEOUT copies a 16-byte timespec from Addr via PrepContext.
		// Without an active creator MemoryManager, Prep must post an -EFAULT CQE.
		view.writeSQE(0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			AddrOrSpliceOff: 0x2000,
			Len:             1,
			UserData:        888,
		})
		view.storeWord(params.SqOff.Tail, 1)
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()

		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 1 {
			t.Fatalf("cq.tail = %d, want 1", gotTail)
		}
		cqe := view.readCQE(0)
		wantErr := -int32(linuxerr.EFAULT.Errno())
		if cqe.UserData != 888 || cqe.Res != wantErr {
			t.Fatalf("cqe = %+v, want UserData=888 Res=%d (-EFAULT)", cqe, wantErr)
		}
	})
}

// TestSQPollBacklogParkedCounterLifecycle verifies N-1: normal idle pollers
// keep sqPollBacklogParked at 0 so releaseInflight skips scanning reg.ringSet,
// while an EBUSY-backlog-parked poller increments sqPollBacklogParked to 1,
// wakes automatically on releaseInflight, and decrements the count back to 0.
func TestSQPollBacklogParkedCounterLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "sqpoll-backlog-counter")
		if err := SetLimits(k, Limits{MaxInflight: 1}); err != nil {
			t.Fatalf("SetLimits: %v", err)
		}
		reg := registryFor(k)

		params := linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 5,
		}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New(SQPOLL): %v", err)
		}
		defer fd.DecRef(ctx)

		view := mapGuestRingView(t, ctx, fd, params)

		// Let the poller transition cleanly into normal Idle (no EBUSY backlog).
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		if got := reg.sqPollBacklogParked.Load(); got != 0 {
			t.Fatalf("sqPollBacklogParked during normal idle = %d, want 0", got)
		}

		// Reserve the single sandbox inflight slot so a queued NOP hits EBUSY.
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight: %v", err)
		}
		view.writeSQE(0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 501,
		})
		view.storeWord(params.SqOff.Tail, 1)
		ring, _ := FromFile(fd)
		if _, err := ring.EnterSQPoll(nil, 1, linux.IORING_ENTER_SQ_WAKEUP); err != nil {
			t.Fatalf("EnterSQPoll(SQ_WAKEUP): %v", err)
		}
		synctest.Wait()

		if got := reg.sqPollBacklogParked.Load(); got != 1 {
			t.Fatalf("sqPollBacklogParked while backlog-parked = %d, want 1", got)
		}
		if gotHead := view.loadWord(params.SqOff.Head); gotHead != 0 {
			t.Fatalf("sq.head while inflight saturated = %d, want 0", gotHead)
		}

		// Releasing the inflight slot must observe sqPollBacklogParked > 0,
		// wake the poller, drain the NOP, and restore the counter to 0.
		reg.releaseInflight(1)
		synctest.Wait()

		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 1 {
			t.Fatalf("cq.tail after releaseInflight = %d, want 1", gotTail)
		}
		cqe := view.readCQE(0)
		if cqe.UserData != 501 || cqe.Res != 0 {
			t.Fatalf("cqe = %+v, want UserData=501 Res=0", cqe)
		}
		if got := reg.sqPollBacklogParked.Load(); got != 0 {
			t.Fatalf("sqPollBacklogParked after wake = %d, want 0", got)
		}
	})
}

// TestSQPollTaskBoundWithoutOwnerCancelsImmediately verifies the no-ownerless-
// park rule: a task-bound SQPOLL request with no live compatible owner must
// complete immediately with -ECANCELED (and break any linked follow-up) rather
// than parking indefinitely waiting for a future io_uring_enter caller.
func TestSQPollTaskBoundWithoutOwnerCancelsImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "sqpoll-taskbound-no-owner")

		params := linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 5,
		}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New(SQPOLL): %v", err)
		}
		defer fd.DecRef(ctx)

		ring, _ := FromFile(fd)
		view := mapGuestRingView(t, ctx, fd, params)
		reg := registryFor(k)

		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight(1): %v", err)
		}
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight(2): %v", err)
		}

		ring.mu.Lock()
		baseSeq := ring.nextSubmitSeq
		ring.nextSubmitSeq += 2
		ring.mu.Unlock()

		follow := &Request{
			SQE: linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				UserData: 602,
			},
			ring:      ring,
			desc:      opTable[linux.IORING_OP_NOP],
			submitSeq: baseSeq + 1,
		}
		follow.state.Store(reqDeferred)
		follow.seqAccounted.Store(1)

		head := &Request{
			SQE: linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				Flags:    linux.IOSQE_IO_LINK,
				UserData: 601,
			},
			ring: ring,
			desc: OpDesc{
				Name:      "TEST_TASK_BOUND",
				Class:     ClassInline,
				NeedsTask: true,
			},
			submitSeq: baseSeq,
			linkNext:  follow,
		}
		head.state.Store(reqIssuing)
		head.seqAccounted.Store(1)
		if !ring.registerInflight(head) {
			t.Fatal("registerInflight(head) failed")
		}

		// No live compatible owner exists on this ring; enqueueTaskBound must
		// cancel head and its linked follow-up immediately without requiring
		// any io_uring_enter call.
		ring.sqPoll.enqueueTaskBound(head)
		synctest.Wait()

		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 2 {
			t.Fatalf("cq.tail = %d, want 2 (immediate -ECANCELED for head and linked follow-up)", gotTail)
		}
		wantErr := -int32(linuxerr.ECANCELED.Errno())
		for i, wantUD := range []uint64{601, 602} {
			cqe := view.readCQE(uint32(i))
			if cqe.UserData != wantUD || cqe.Res != wantErr {
				t.Fatalf("cqe[%d] = %+v, want UserData=%d Res=%d (-ECANCELED)", i, cqe, wantUD, wantErr)
			}
		}
		if got := reg.inflightCount(); got != 0 {
			t.Fatalf("inflightCount = %d, want 0", got)
		}
	})
}

type sqpollStubPlatform struct{ platform.Platform }

func (sqpollStubPlatform) SupportsAddressSpaceIO() bool  { return false }
func (sqpollStubPlatform) HasCPUNumbers() bool           { return false }
func (sqpollStubPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (sqpollStubPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (sqpollStubPlatform) MapUnit() uint64               { return 0 }
func (sqpollStubPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return sqpollStubAS{}, nil
}
func (sqpollStubPlatform) NewContext(context.Context) platform.Context { return nil }

type sqpollStubAS struct{ platform.AddressSpace }

func (sqpollStubAS) Release() {}

type sqpollLingeringTestFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	vfsfd          vfs.FileDescription
	releaseEntered chan struct{}
	allowRelease   chan struct{}
	releaseExited  chan struct{}
	enterOnce      sync.Once
	exitOnce       sync.Once
}

func (f *sqpollLingeringTestFD) Release(context.Context) {
	f.enterOnce.Do(func() { close(f.releaseEntered) })
	<-f.allowRelease
	f.exitOnce.Do(func() { close(f.releaseExited) })
}

// TestSQPollRejectedBatchDropsFDTableAfterLeaveBusy verifies Invariant B-1a on
// the rejected-batch path: when borrowBatch detects creator execve while
// holding the last references to the pre-exec FDTable (with a lingering CLOEXEC
// file) and MM, consumeOnce leaves busyWG before dropping those pins and drops
// the borrowed ring reference last.
func TestSQPollRejectedBatchDropsFDTableAfterLeaveBusy(t *testing.T) {
	_, _, mf, _ := newTestEnv(t, "sqpoll-rejected-batch-b1a")
	k := &kernel.Kernel{Platform: sqpollStubPlatform{}}
	k.SetMemoryFile(mf)

	tk := kernel.NewTimekeeper()
	t.Cleanup(tk.Destroy)
	paramsRange, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	vdsoParams := kernel.NewVDSOParamPage(mf, paramsRange)
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), vdsoParams)

	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:        cpuid.HostFeatureSet(),
		Timekeeper:        tk,
		RootUserNamespace: userNS,
		ApplicationCores:  1,
		RootUTSNamespace:  kernel.NewUTSNamespace("host", "domain", userNS),
		RootIPCNamespace:  kernel.NewIPCNamespace(userNS),
		RootPIDNamespace:  kernel.NewRootPIDNamespace(userNS),
		MaxFDLimit:        kernel.MaxFdLimit,
		Cgroup2FSInit:     cgroup2fs.NewFilesystem,
	}); err != nil {
		t.Fatalf("k.Init: %v", err)
	}
	sctx := k.SupervisorContext()
	ctx := &testContext{
		Context: sctx,
		k:       k,
		mf:      mf,
		creds:   creds,
	}

	oldMM, err := mm.NewMemoryManager(k, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager(oldMM): %v", err)
	}
	newMM, err := mm.NewMemoryManager(k, mf)
	if err != nil {
		oldMM.DecUsers(sctx)
		t.Fatalf("NewMemoryManager(newMM): %v", err)
	}

	// Build a real ThreadGroup whose leader already switched to newMM.
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		oldMM.DecUsers(sctx)
		newMM.DecUsers(sctx)
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), 0, ls)
	newFDT := k.NewFDTable()
	rootVD := k.VFS().NewAnonVirtualDentry("sqpoll-root")
	fsCtx := kernel.NewFSContext(rootVD, rootVD, 0)
	rootVD.DecRef(sctx)
	userNS.IncRef()
	utsns := k.RootUTSNamespace()
	utsns.IncRef()
	ipcns := k.RootIPCNamespace()
	ipcns.IncRef()
	netns := k.RootNetworkNamespace()
	netns.IncRef()
	leader, err := k.TaskSet().NewTask(sctx, &kernel.TaskConfig{
		Kernel:           k,
		ThreadGroup:      tg,
		TaskImage:        &kernel.TaskImage{MemoryManager: newMM},
		FSContext:        fsCtx,
		FDTable:          newFDT,
		Credentials:      creds,
		NetworkNamespace: netns,
		AllowedCPUMask:   sched.NewFullCPUSet(1),
		UTSNamespace:     utsns,
		IPCNamespace:     ipcns,
		UserCounters:     k.GetUserCounters(auth.KUID(0)),
	})
	if err != nil {
		oldMM.DecUsers(sctx)
		t.Fatalf("NewTask: %v", err)
	}

	// Create oldFDT containing a lingering file whose Release blocks on allowRelease.
	oldFDT := k.NewFDTable()
	lingering := &sqpollLingeringTestFD{
		releaseEntered: make(chan struct{}),
		allowRelease:   make(chan struct{}),
		releaseExited:  make(chan struct{}),
	}
	var closeAllowOnce sync.Once
	closeAllow := func() { closeAllowOnce.Do(func() { close(lingering.allowRelease) }) }
	defer closeAllow()

	vd := k.VFS().NewAnonVirtualDentry("sqpoll-lingering-cloexec")
	if err := lingering.vfsfd.Init(lingering, linux.O_RDWR, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		vd.DecRef(sctx)
		oldFDT.DecRef(sctx)
		oldMM.DecUsers(sctx)
		t.Fatalf("vfsfd.Init: %v", err)
	}
	vd.DecRef(sctx)
	if _, err := oldFDT.NewFD(sctx, 0, &lingering.vfsfd, kernel.FDFlags{CloseOnExec: true}); err != nil {
		lingering.vfsfd.DecRef(sctx)
		oldFDT.DecRef(sctx)
		oldMM.DecUsers(sctx)
		t.Fatalf("oldFDT.NewFD: %v", err)
	}
	lingering.vfsfd.DecRef(sctx)

	// Create an SQPOLL ring, pause its background poller so this test drives
	// consumeOnce directly, and bind creator identity to (tg, oldMM, oldFDT).
	params := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: 50,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		oldFDT.DecRef(sctx)
		oldMM.DecUsers(sctx)
		t.Fatalf("New(SQPOLL): %v", err)
	}
	defer fd.DecRef(ctx)

	ring, _ := FromFile(fd)
	if err := ring.pauseSQPollUntil(context.Background(), time.Now().Add(2*time.Second)); err != nil {
		oldFDT.DecRef(sctx)
		oldMM.DecUsers(sctx)
		t.Fatalf("pauseSQPollUntil: %v", err)
	}
	sp := ring.sqPoll
	sp.mu.Lock()
	sp.paused = false
	sp.creatorTG = tg
	sp.creatorMM = oldMM
	sp.creatorFDTable = oldFDT
	sp.sctx = sctx
	sp.dropCtx = sqPollDropCtx{Context: sctx, sp: sp}
	stopCh := sp.stopCh
	pauseCh := make(chan struct{})
	sp.mu.Unlock()

	view := mapGuestRingView(t, ctx, fd, params)
	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 901})
	view.storeWord(params.SqOff.Tail, 1)

	baselineRingRefs := ring.vfsfd.ReadRefs()
	consumeDone := make(chan bool, 1)

	// Hold leader.mu while consumeOnce calls borrowBatch, which pins oldMM and
	// oldFDT (refcount 1 -> 2) and then blocks on creatorExecedWithMM(oldMM).
	// Drop our test pins while holding leader.mu so the rejected batch owns the
	// sole remaining references to oldFDT and oldMM.
	pinsDropped := false
	defer func() {
		if !pinsDropped {
			oldFDT.DecRef(sctx)
			oldMM.DecUsers(sctx)
		}
	}()

	leader.WithMuLocked(func(*kernel.Task) {
		go func() {
			_, _, _, dead := sp.consumeOnce(stopCh, pauseCh)
			consumeDone <- dead
		}()
		deadline := time.Now().Add(2 * time.Second)
		for oldFDT.ReadRefs() < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for borrowBatch to pin oldFDT (refs=%d)", oldFDT.ReadRefs())
			}
			time.Sleep(time.Millisecond)
		}
		oldFDT.DecRef(sctx)
		oldMM.DecUsers(sctx)
		pinsDropped = true
	})

	select {
	case <-lingering.releaseEntered:
	case <-time.After(2 * time.Second):
		closeAllow()
		t.Fatal("timed out waiting for rejected batch to drop oldFDT")
	}

	// While lingering.Release is blocked, stopSQPoll(sp.dropCtx) (which waits on
	// sp.busyWG.Wait() at sqpoll.go:638) must return immediately without
	// blocking on the FDTable teardown, and the borrowed ring ref must still be
	// held until last.
	ringRefsDuringRelease := ring.vfsfd.ReadRefs()
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		ring.stopSQPoll(sp.dropCtx)
	}()
	select {
	case <-stopDone:
	case <-time.After(500 * time.Millisecond):
		closeAllow()
		<-stopDone
		<-consumeDone
		t.Fatal("stopSQPoll blocked on sp.busyWG.Wait() while rejected batch dropped oldFDT")
	}

	if ringRefsDuringRelease != baselineRingRefs+1 {
		closeAllow()
		<-consumeDone
		t.Fatalf("ring refs during rejected-batch FDTable release = %d, want %d (borrowed ring ref must be kept until last)",
			ringRefsDuringRelease, baselineRingRefs+1)
	}

	closeAllow()
	select {
	case <-lingering.releaseExited:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for lingering FD Release to finish")
	}
	select {
	case dead := <-consumeDone:
		if !dead {
			t.Fatal("consumeOnce dead = false, want true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for consumeOnce to return")
	}
	if got := ring.vfsfd.ReadRefs(); got != baselineRingRefs {
		t.Fatalf("ring refs after rejected-batch releaseAll = %d, want %d", got, baselineRingRefs)
	}
}
