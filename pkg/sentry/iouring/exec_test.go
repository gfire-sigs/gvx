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
	"bytes"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestRequestCompletionHasSingleWinner(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-single-winner")

	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	const trials = 16
	for i := range trials {
		if err := ring.registry.tryReserveInflight(); err != nil {
			t.Fatalf("trial %d: tryReserveInflight: %v", i, err)
		}
		req := &Request{
			SQE:  linux.IOUringSqe{UserData: uint64(100 + i)},
			ring: ring,
		}
		req.state.Store(reqArmed)
		if !ring.registerInflight(req) {
			t.Fatalf("trial %d: registerInflight returned false", i)
		}

		// Race a readiness wake transition (Armed to Queued to worker completion)
		// against concurrent cancel calls on the same request.
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			if req.tryEnqueueFromArmed() {
				req.finishEnqueue()
				if req.tryStartWorkerFromQueued() {
					req.finishFromRunning(ctx, Result{Res: 42})
				}
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			req.cancel(ctx)
		}()
		go func() {
			defer wg.Done()
			<-start
			req.cancel(ctx)
		}()
		close(start)
		wg.Wait()

		// Exactly one CQE must have been posted for this trial.
		wantTail := uint32(i + 1)
		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != wantTail {
			t.Fatalf("trial %d: cq.tail = %d, want %d (duplicate or missing CQE)", i, gotTail, wantTail)
		}
		cqe := view.readCQE(uint32(i) & (params.CqEntries - 1))
		if cqe.UserData != uint64(100+i) {
			t.Fatalf("trial %d: cqe.UserData = %d, want %d", i, cqe.UserData, 100+i)
		}
		wantCancel := -int32(linuxerr.ECANCELED.Errno())
		if cqe.Res != 42 && cqe.Res != wantCancel {
			t.Fatalf("trial %d: cqe.Res = %d, want 42 or %d", i, cqe.Res, wantCancel)
		}
		view.storeWord(params.CqOff.Head, wantTail)
	}

	if got := ring.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount = %d, want 0", got)
	}
	fd.DecRef(ctx)
	if got := ring.registry.ringCount(); got != 0 {
		t.Fatalf("ringCount after DecRef = %d, want 0", got)
	}
}

func TestWorkerPoolQueuesBeyondCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wp := newWorkerPool(2, nil)

		var (
			mu       sync.Mutex
			started  []int
			releases = make([]chan struct{}, 6)
		)
		for i := range releases {
			releases[i] = make(chan struct{})
		}

		for i := range 6 {
			id := i + 1
			rel := releases[i]
			req := &Request{
				desc: OpDesc{
					Class: ClassWorker,
					Issue: func(*IssueContext, *Request) Result {
						mu.Lock()
						started = append(started, id)
						mu.Unlock()
						<-rel
						return Result{}
					},
				},
			}
			req.state.Store(reqQueued)
			wp.submit(req)
		}

		synctest.Wait()
		mu.Lock()
		gotInitial := append([]int(nil), started...)
		mu.Unlock()
		if len(gotInitial) != 2 {
			t.Fatalf("started with cap=2: %v (len=%d), want len 2", gotInitial, len(gotInitial))
		}
		if got := wp.runningCount(); got != 2 {
			t.Fatalf("runningCount = %d, want 2", got)
		}
		if got := wp.activeCount(); got != 6 {
			t.Fatalf("activeCount = %d, want 6", got)
		}

		// Release running items one by one and confirm queued items 3..6 start
		// in strict FIFO order.
		close(releases[0])
		synctest.Wait()
		mu.Lock()
		if len(started) != 3 || started[2] != 3 {
			t.Fatalf("after releasing #1, started = %v, want 3rd item == 3", started)
		}
		mu.Unlock()

		close(releases[1])
		synctest.Wait()
		mu.Lock()
		if len(started) != 4 || started[3] != 4 {
			t.Fatalf("after releasing #2, started = %v, want 4th item == 4", started)
		}
		mu.Unlock()

		close(releases[2])
		synctest.Wait()
		mu.Lock()
		if len(started) != 5 || started[4] != 5 {
			t.Fatalf("after releasing #3, started = %v, want 5th item == 5", started)
		}
		mu.Unlock()

		close(releases[3])
		synctest.Wait()
		mu.Lock()
		if len(started) != 6 || started[5] != 6 {
			t.Fatalf("after releasing #4, started = %v, want 6th item == 6", started)
		}
		mu.Unlock()

		close(releases[4])
		close(releases[5])
		synctest.Wait()

		if got := wp.activeCount(); got != 0 {
			t.Fatalf("activeCount after drain = %d, want 0", got)
		}
		wantTail := []int{3, 4, 5, 6}
		if !slices.Equal(started[2:], wantTail) {
			t.Fatalf("FIFO tail order = %v, want %v", started[2:], wantTail)
		}
	})
}

func TestWorkerContextBlockReturnsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wctx := newWorkerContext(nil)
		neverCh := make(chan struct{})
		errCh := make(chan error, 1)

		go func() {
			errCh <- wctx.Block(neverCh)
		}()
		synctest.Wait()

		wctx.Interrupt()
		synctest.Wait()

		if err := <-errCh; !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			t.Fatalf("Block after Interrupt err = %v, want ErrInterrupted", err)
		}
		if _, err := wctx.BlockWithTimeout(neverCh, true, time.Second); !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			t.Fatalf("BlockWithTimeout after Interrupt err = %v, want ErrInterrupted", err)
		}
	})
}

func TestClassifySelectsWorkerOutsideMemoryFilesystems(t *testing.T) {
	rwDesc := OpDesc{
		Name:     "READ",
		Class:    ClassWorker,
		PollMask: waiter.ReadableEvents,
	}
	fsyncDesc := OpDesc{
		Name:  "FSYNC",
		Class: ClassWorker,
	}
	nopDesc := OpDesc{
		Name:  "NOP",
		Class: ClassInline,
	}
	taskInlineDesc := OpDesc{
		Name:      "PIPE",
		Class:     ClassInline,
		NeedsTask: true,
	}

	cases := []struct {
		name  string
		mode  uint16
		fs    string
		desc  OpDesc
		async bool
		want  execSite
	}{
		{"regular tmpfs inline", linux.S_IFREG, "tmpfs", rwDesc, false, siteInline},
		{"regular proc inline", linux.S_IFREG, "proc", rwDesc, false, siteInline},
		{"regular sysfs inline", linux.S_IFREG, "sysfs", rwDesc, false, siteInline},
		{"regular cgroup2 inline", linux.S_IFREG, "cgroup2", rwDesc, false, siteInline},
		{"regular devtmpfs inline", linux.S_IFREG, "devtmpfs", rwDesc, false, siteInline},
		{"regular tmpfs with ASYNC", linux.S_IFREG, "tmpfs", rwDesc, true, siteWorker},
		{"regular hostfs worker", linux.S_IFREG, "hostfs", rwDesc, false, siteWorker},
		{"regular ext4lite worker", linux.S_IFREG, "ext4lite", rwDesc, false, siteWorker},
		{"regular erofs worker", linux.S_IFREG, "erofs", rwDesc, false, siteWorker},
		{"block device worker", linux.S_IFBLK, "devtmpfs", fsyncDesc, false, siteInline},
		{"block device hostfs worker", linux.S_IFBLK, "hostfs", rwDesc, false, siteWorker},
		{"directory hostfs worker", linux.S_IFDIR, "hostfs", fsyncDesc, false, siteWorker},
		{"pipe pollable", linux.S_IFIFO, "pipefs", rwDesc, false, sitePoll},
		{"socket pollable", linux.S_IFSOCK, "sockfs", rwDesc, false, sitePoll},
		{"char device pollable", linux.S_IFCHR, "devtmpfs", rwDesc, false, sitePoll},
		{"fsync tmpfs inline", linux.S_IFREG, "tmpfs", fsyncDesc, false, siteInline},
		{"fsync hostfs worker", linux.S_IFREG, "hostfs", fsyncDesc, false, siteWorker},
		{"nop inline", 0, "", nopDesc, false, siteInline},
		{"nop with ASYNC worker", 0, "", nopDesc, true, siteWorker},
		{"task inline with ASYNC stays inline", 0, "", taskInlineDesc, true, siteInline},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyTarget(tc.mode, tc.fs, tc.desc, tc.async); got != tc.want {
				t.Errorf("classifyTarget(mode=%#o, fs=%q, op=%s, async=%v) = %v, want %v",
					tc.mode, tc.fs, tc.desc.Name, tc.async, got, tc.want)
			}
		})
	}
}

func TestReleaseCancelsInflightAndFreesAllResources(t *testing.T) {
	ctx, _, _, acct := newTestEnv(t, "iouring-release-cancel")
	baseStats, _ := acct.Copy()
	baseAnon := baseStats.Anonymous

	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ring, _ := FromFile(fd)

	// Park one worker request inside Block so Release must interrupt and wait
	// for it before releasing ring memory.
	started := make(chan struct{})
	if err := ring.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	req := &Request{
		SQE:  linux.IOUringSqe{UserData: 1},
		ring: ring,
		desc: OpDesc{
			Name:  "TEST_BLOCK",
			Class: ClassWorker,
			Issue: func(ic *IssueContext, _ *Request) Result {
				close(started)
				never := make(chan struct{})
				return Result{Err: ic.Ctx.Block(never)}
			},
		},
	}
	req.state.Store(reqPrepared)
	if !req.tryEnterIssuingFromPrepared() {
		t.Fatal("tryEnterIssuingFromPrepared failed")
	}
	if !ring.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}
	req.dispatchWorker(ctx)

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker request to start")
	}

	// Also place one armed request on the ring.
	if err := ring.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(2): %v", err)
	}
	armedReq := &Request{
		SQE:  linux.IOUringSqe{UserData: 2},
		ring: ring,
	}
	armedReq.state.Store(reqArmed)
	if !ring.registerInflight(armedReq) {
		t.Fatal("registerInflight(2) failed")
	}

	// Releasing the ring fd must cancel both requests. Once the worker exits,
	// its last teardown reference releases rings, in-flight reservations,
	// workers, and memory to zero.
	fd.DecRef(ctx)
	waitRingTeardown(t, ring.registry)

	if got := ring.registry.ringCount(); got != 0 {
		t.Errorf("ringCount after Release = %d, want 0", got)
	}
	if got := ring.registry.inflightCount(); got != 0 {
		t.Errorf("inflightCount after Release = %d, want 0", got)
	}
	// Wait briefly for the worker goroutine to decrement running after fn() returns.
	deadline := time.Now().Add(2 * time.Second)
	for ring.registry.workerCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := ring.registry.workerCount(); got != 0 {
		t.Errorf("workerCount after Release = %d, want 0", got)
	}
	afterStats, _ := acct.Copy()
	if got := afterStats.Anonymous; got != baseAnon {
		t.Errorf("Anonymous memory after Release = %d, want baseline %d", got, baseAnon)
	}
}

func TestRealNotifyEventRacesArmCancelAndRelease(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-real-notify-race")
	const rounds = 16
	for round := range rounds {
		params := linux.IOUringParams{
			Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
		}
		ringFD, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("round %d: New: %v", round, err)
		}
		ring, _ := FromFile(ringFD)
		view := mapGuestRingView(t, ctx, ringFD, params)

		efdFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
		if err != nil {
			ringFD.DecRef(ctx)
			t.Fatalf("round %d: eventfd.New: %v", round, err)
		}
		efd := efdFile.Impl().(*eventfd.EventFileDescription)

		fakeTask := new(kernel.Task)
		tc := ring.registry.acquireTaskCtx(fakeTask)

		if err := ring.registry.tryReserveInflight(); err != nil {
			tc.release(ring.registry)
			efdFile.DecRef(ctx)
			ringFD.DecRef(ctx)
			t.Fatalf("round %d: tryReserveInflight: %v", round, err)
		}
		efdFile.IncRef()
		req := &Request{
			SQE:          linux.IOUringSqe{UserData: uint64(500 + round)},
			ring:         ring,
			file:         efdFile,
			ownerTaskCtx: tc,
			desc: OpDesc{
				Name:     "TEST_POLL",
				Class:    ClassPoll,
				PollMask: waiter.ReadableEvents,
			},
		}
		req.state.Store(reqPrepared)
		if !req.tryEnterIssuingFromPrepared() {
			t.Fatalf("round %d: tryEnterIssuingFromPrepared failed", round)
		}
		if !ring.registerInflight(req) {
			t.Fatalf("round %d: registerInflight failed", round)
		}

		// Race armPoll on a real eventfd waiter.Queue against real Signal
		// (producing real NotifyEvent), cancel, and Ring.Release.
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			req.armPoll(ctx)
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = efd.Signal(1)
		}()
		go func() {
			defer wg.Done()
			<-start
			if round%2 == 0 {
				req.cancel(ctx)
			} else {
				ringFD.DecRef(ctx)
			}
		}()
		close(start)
		wg.Wait()

		if round%2 == 0 {
			// Ensure any queued request completes or cancels before checking CQE count.
			req.cancel(ctx)
			ring.inflightWG.Wait()
			if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 1 {
				t.Fatalf("round %d: cq.tail = %d, want 1", round, gotTail)
			}
			ringFD.DecRef(ctx)
		}
		efdFile.DecRef(ctx)

		// Any in-flight async notifier goroutine (runTaskWorkNotify) holds a
		// transient vfsfd ref and runs Ring.Release when it finishes.
		deadline := time.Now().Add(2 * time.Second)
		for ring.registry.ringCount() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := ring.registry.ringCount(); got != 0 {
			t.Fatalf("round %d: ringCount = %d, want 0", round, got)
		}
		if got := ring.registry.inflightCount(); got != 0 {
			t.Fatalf("round %d: inflightCount = %d, want 0", round, got)
		}
	}
}

func TestWorkerPoolCapThroughRealRing(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-worker-cap-ring")
	if err := SetLimits(k, Limits{MaxWorkers: 2}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	var params linux.IOUringParams
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)
	view := mapGuestRingView(t, ctx, ringFD, params)

	const total = 6
	var (
		active atomic.Int32
		peak   atomic.Int32
	)
	started := make(chan struct{}, total)
	release := make(chan struct{})

	for i := range total {
		if err := ring.registry.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight(%d): %v", i, err)
		}
		req := &Request{
			SQE:  linux.IOUringSqe{UserData: uint64(10 + i)},
			ring: ring,
			desc: OpDesc{
				Name:  "TEST_CAP",
				Class: ClassWorker,
				Issue: func(_ *IssueContext, _ *Request) Result {
					cur := active.Add(1)
					for {
						old := peak.Load()
						if cur <= old || peak.CompareAndSwap(old, cur) {
							break
						}
					}
					started <- struct{}{}
					<-release
					active.Add(-1)
					return Result{Res: 1}
				},
			},
		}
		req.state.Store(reqPrepared)
		if !req.tryEnterIssuingFromPrepared() {
			t.Fatalf("tryEnterIssuingFromPrepared(%d) failed", i)
		}
		if !ring.registerInflight(req) {
			t.Fatalf("registerInflight(%d) failed", i)
		}
		req.dispatchWorker(ctx)
	}

	// Exactly 2 workers may start while the release gate stays closed.
	startTimer := time.NewTimer(5 * time.Second)
	defer startTimer.Stop()
	for range 2 {
		select {
		case <-started:
		case <-startTimer.C:
			t.Fatal("timed out waiting for worker request to start")
		}
	}
	time.Sleep(15 * time.Millisecond)
	if got := ring.registry.workers.runningCount(); got != 2 {
		t.Fatalf("runningCount = %d, want 2", got)
	}
	if got := ring.registry.workerCount(); got != total {
		t.Fatalf("workerCount = %d, want %d", got, total)
	}
	if got := peak.Load(); got > 2 {
		t.Fatalf("peak concurrent workers = %d, want <= 2", got)
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for view.loadWord(params.CqOff.Tail) < total && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := view.loadWord(params.CqOff.Tail); got != total {
		t.Fatalf("cq.tail = %d, want %d", got, total)
	}
	if got := peak.Load(); got > 2 {
		t.Fatalf("final peak concurrent workers = %d, want <= 2", got)
	}
}

func TestRegistryTasksPruneWhenIdle(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-taskctx-prune")
	var params linux.IOUringParams
	ringFD, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)

	// Wait with minComplete=0 must NOT allocate a permanent taskCtx entry.
	for range 32 {
		fakeTask := new(kernel.Task)
		if err := ring.Wait(fakeTask, WaitSpec{MinComplete: 0}); err != nil {
			t.Fatalf("Wait(MinComplete=0): %v", err)
		}
	}
	if got := ring.registry.taskCtxCount(); got != 0 {
		t.Fatalf("taskCtxCount after Wait(MinComplete=0) = %d, want 0", got)
	}

	// Acquire, release, and confirm the entry is pruned immediately.
	fakeTask := new(kernel.Task)
	tc := ring.registry.acquireTaskCtx(fakeTask)
	if got := ring.registry.taskCtxCount(); got != 1 {
		t.Fatalf("taskCtxCount while held = %d, want 1", got)
	}
	tc.release(ring.registry)
	if got := ring.registry.taskCtxCount(); got != 0 {
		t.Fatalf("taskCtxCount after release = %d, want 0", got)
	}
}

func TestTranslateCQEErrorCoversInternalAndRestartCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int32
	}{
		{"nil", nil, 0},
		{"eof", io.EOF, 0},
		{"ErrExceedsFileSizeLimit", linuxerr.ErrExceedsFileSizeLimit, -int32(linuxerr.EFBIG.Errno())},
		{"ErrWouldBlock", linuxerr.ErrWouldBlock, -int32(linuxerr.EAGAIN.Errno())},
		{"ErrInterrupted", linuxerr.ErrInterrupted, -int32(linuxerr.EINTR.Errno())},
		{"ERESTARTSYS", linuxerr.ERESTARTSYS, -int32(linuxerr.EINTR.Errno())},
		{"ERESTARTNOINTR", linuxerr.ERESTARTNOINTR, -int32(linuxerr.EINTR.Errno())},
		{"ERESTARTNOHAND", linuxerr.ERESTARTNOHAND, -int32(linuxerr.EINTR.Errno())},
		{"ERESTART_RESTARTBLOCK", linuxerr.ERESTART_RESTARTBLOCK, -int32(linuxerr.EINTR.Errno())},
		{"EBADF", linuxerr.EBADF, -int32(linuxerr.EBADF.Errno())},
	}
	for _, tc := range cases {
		cqe := errorCQE(7, tc.err)
		if cqe.Res != tc.want {
			t.Errorf("%s: errorCQE Res = %d, want %d", tc.name, cqe.Res, tc.want)
		}
	}
}

func TestClearEnterWakeChReportsPendingRace(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-clear-wake-race")
	var params linux.IOUringParams
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)

	fakeTask := new(kernel.Task)
	tc := ring.registry.acquireTaskCtx(fakeTask)
	defer tc.release(ring.registry)

	// Mark tc.registered so enqueue skips Task.RegisterWork on fakeTask and
	// test the exact clearEnterWakeCh vs enqueue race.
	for i := range 32 {
		ch := make(chan struct{}, 1)
		tc.mu.Lock()
		tc.registered = true
		tc.enterWakeCh = ch
		tc.mu.Unlock()

		req := &Request{
			SQE:  linux.IOUringSqe{UserData: uint64(i)},
			ring: ring,
		}
		start := make(chan struct{})
		var (
			hasPending bool
			sentWake   bool
			wg         sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			hasPending, _ = tc.clearEnterWakeCh(ch)
		}()
		go func() {
			defer wg.Done()
			<-start
			tc.mu.Lock()
			tc.pending = append(tc.pending, req)
			wakeCh := tc.enterWakeCh
			tc.mu.Unlock()
			if wakeCh != nil {
				sentWake = true
				select {
				case wakeCh <- struct{}{}:
				default:
				}
			}
		}()
		close(start)
		wg.Wait()

		// Whenever enqueue saw wakeCh != nil (and would skip Task.Interrupt),
		// clearEnterWakeCh MUST have seen len(tc.pending) > 0 so Ring.Wait drains it.
		if sentWake && !hasPending {
			t.Fatalf("iter %d: enqueue sent on stale enterWakeCh but clearEnterWakeCh reported hasPending=false", i)
		}
		tc.mu.Lock()
		tc.pending = nil
		tc.registered = false
		tc.mu.Unlock()
	}
}

func TestTaskrunFlagConcurrentIncDecNoClearRace(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-taskrun-flag-race")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)
	view := mapGuestRingView(t, ctx, ringFD, params)

	// Pin one pending item while two goroutines hammer inc/dec around it;
	// IORING_SQ_TASKRUN must never drop to 0 while the pinned item exists.
	ring.incPendingTaskWork()
	const iters = 200
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range iters {
			ring.incPendingTaskWork()
			ring.decPendingTaskWork()
		}
	}()
	go func() {
		defer wg.Done()
		for range iters {
			if view.loadWord(params.SqOff.Flags)&linux.IORING_SQ_TASKRUN == 0 {
				t.Errorf("IORING_SQ_TASKRUN cleared while pendingTaskWork >= 1")
				return
			}
		}
	}()
	wg.Wait()

	if view.loadWord(params.SqOff.Flags)&linux.IORING_SQ_TASKRUN == 0 {
		t.Fatalf("IORING_SQ_TASKRUN cleared before final decrement")
	}
	ring.decPendingTaskWork()
	if view.loadWord(params.SqOff.Flags)&linux.IORING_SQ_TASKRUN != 0 {
		t.Fatalf("IORING_SQ_TASKRUN stayed set after count reached 0")
	}
}

func TestRearmPollDoesNotLoseMidRetryWake(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-n1-rearm")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)
	view := mapGuestRingView(t, ctx, ringFD, params)

	efdFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	defer efdFile.DecRef(ctx)
	efd := efdFile.Impl().(*eventfd.EventFileDescription)

	fakeTask := new(kernel.Task)
	tc := ring.registry.acquireTaskCtx(fakeTask)

	if err := ring.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	efdFile.IncRef()

	var attempts atomic.Int32
	req := &Request{
		SQE:          linux.IOUringSqe{UserData: 901},
		ring:         ring,
		file:         efdFile,
		ownerTaskCtx: tc,
		desc: OpDesc{
			Name:     "TEST_EFD_READ",
			Class:    ClassPoll,
			PollMask: waiter.ReadableEvents,
			Issue: func(_ *IssueContext, r *Request) Result {
				n := attempts.Add(1)
				var buf [8]byte
				_, err := r.file.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
				if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
					if n == 1 {
						// Real producer signals eventfd while the retry is in
						// Issue, right before rearmPoll publishes reqArmed.
						_ = efd.Signal(1)
					}
					return Result{Err: linuxerr.ErrWouldBlock}
				}
				if err != nil {
					return Result{Err: err}
				}
				return Result{Res: 8}
			},
		},
	}
	req.state.Store(reqPrepared)
	if !req.tryEnterIssuingFromPrepared() {
		t.Fatal("tryEnterIssuingFromPrepared failed")
	}
	if !ring.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}

	// 1. Arm on empty eventfd; request parks in reqArmed.
	req.armPoll(ctx)
	if got := req.state.Load(); got != reqArmed {
		t.Fatalf("state after armPoll = %d, want reqArmed (%d)", got, reqArmed)
	}

	// 2. First signal wakes req into tc.deferred; competing consumer steals it.
	if err := efd.Signal(1); err != nil {
		t.Fatalf("first Signal: %v", err)
	}
	var stolen [8]byte
	if _, err := efdFile.Read(ctx, usermem.BytesIOSequence(stolen[:]), vfs.ReadOptions{}); err != nil {
		t.Fatalf("competing consumer Read: %v", err)
	}

	// 3. Simulate runQueuedTaskWork: enter reqIssuing, clear req.woken before
	// Issue while req.waitEntry stays continuously registered on eventfd.
	// Issue returns ErrWouldBlock after the real producer calls efd.Signal(1)
	// mid-retry. rearmPoll MUST observe req.woken == 1 after publishing
	// reqArmed and re-enqueue req into tc.deferred (zero lost wakeup).
	if !req.tryEnterIssuingFromQueued() {
		t.Fatal("tryEnterIssuingFromQueued failed")
	}
	tc.mu.Lock()
	tc.deferred = nil
	tc.mu.Unlock()
	ring.decPendingTaskWork()

	req.woken.Store(0)
	res := req.desc.Issue(&IssueContext{Ctx: ctx, Ring: ring}, req)
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
		t.Fatalf("first retry Issue = %+v, want ErrWouldBlock", res)
	}
	req.rearmPoll(ctx)

	if got := req.state.Load(); got != reqQueued {
		t.Fatalf("state after rearmPoll with mid-retry Signal = %d, want reqQueued (%d) (lost wakeup)", got, reqQueued)
	}
	tc.mu.Lock()
	queuedCount := len(tc.deferred)
	tc.deferred = nil
	tc.mu.Unlock()
	if queuedCount != 1 {
		t.Fatalf("len(tc.deferred) after rearmPoll = %d, want 1", queuedCount)
	}
	ring.decPendingTaskWork()

	// 4. Retry #2 now succeeds and reads the mid-retry signal.
	if !req.tryEnterIssuingFromQueued() {
		t.Fatal("second tryEnterIssuingFromQueued failed")
	}
	req.woken.Store(0)
	res = req.desc.Issue(&IssueContext{Ctx: ctx, Ring: ring}, req)
	if res.Err != nil || res.Res != 8 {
		t.Fatalf("second retry Issue = %+v, want Res=8 Err=nil", res)
	}
	req.finishFromIssuing(ctx, res, true)
	if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 1 {
		t.Fatalf("cq.tail = %d, want 1", gotTail)
	}
	cqe := view.readCQE(0)
	if cqe.UserData != 901 || cqe.Res != 8 {
		t.Fatalf("cqe = %+v, want UserData=901 Res=8", cqe)
	}
}

func TestClearEnterWakeChNotifiesDeferredRing(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-n4-defer-clear")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)

	// Wire a real eventfd and a real cqQueue waiter on ring.
	efdFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	defer efdFile.DecRef(ctx)
	ring.tableMu.Lock()
	efdFile.IncRef()
	ring.eventFDFile = efdFile
	ring.eventFD = efdFile.Impl().(*eventfd.EventFileDescription)
	ring.tableMu.Unlock()

	entry, pollCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	ring.cqQueue.EventRegister(&entry)
	defer ring.cqQueue.EventUnregister(&entry)

	fakeTask := new(kernel.Task)
	tc := ring.registry.acquireTaskCtx(fakeTask)
	defer tc.release(ring.registry)

	// Install enterWakeCh, enqueue deferred work (which sees enterWakeCh != nil
	// and skips scheduleTaskWorkNotify), then exit Wait via clearEnterWakeCh.
	enterCh := make(chan struct{}, 1)
	tc.setEnterWakeCh(enterCh, true)
	req := &Request{
		SQE:  linux.IOUringSqe{UserData: 950},
		ring: ring,
	}
	req.state.Store(reqEnqueueing)
	tc.enqueue(req, false)

	hasPending, deferredRings := tc.clearEnterWakeCh(enterCh)
	if hasPending {
		t.Fatalf("hasPending = true, want false for deferred-only work")
	}
	if len(deferredRings) != 1 || deferredRings[0] != ring {
		t.Fatalf("deferredRings = %v, want [%p]", deferredRings, ring)
	}
	for _, dr := range deferredRings {
		dr.scheduleTaskWorkNotify()
	}

	select {
	case <-pollCh:
	case <-time.After(2 * time.Second):
		t.Fatal("cqQueue poller was not woken after clearEnterWakeCh with deferred work")
	}

	deadline := time.Now().Add(2 * time.Second)
	var efdBuf [8]byte
	for {
		_, err := efdFile.Read(ctx, usermem.BytesIOSequence(efdBuf[:]), vfs.ReadOptions{})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("registered eventfd was not signaled after clearEnterWakeCh: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	tc.mu.Lock()
	tc.deferred = nil
	tc.mu.Unlock()
	ring.decPendingTaskWork()
}

func TestTaskExitRacesNotifyEventAndRingRelease(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-m4-exit-race")
	k.IOUringEnabled = true

	const rounds = 16
	for round := range rounds {
		params := linux.IOUringParams{
			Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
		}
		ringFD, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("round %d: New: %v", round, err)
		}
		ring, _ := FromFile(ringFD)
		view := mapGuestRingView(t, ctx, ringFD, params)

		efdFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
		if err != nil {
			ringFD.DecRef(ctx)
			t.Fatalf("round %d: eventfd.New: %v", round, err)
		}
		efd := efdFile.Impl().(*eventfd.EventFileDescription)

		exitingTask := new(kernel.Task)
		tc := ring.registry.acquireTaskCtx(exitingTask)
		if err := ring.registry.tryReserveInflight(); err != nil {
			tc.release(ring.registry)
			efdFile.DecRef(ctx)
			ringFD.DecRef(ctx)
			t.Fatalf("round %d: tryReserveInflight: %v", round, err)
		}
		efdFile.IncRef()
		req := &Request{
			SQE:           linux.IOUringSqe{UserData: uint64(4100 + round)},
			ring:          ring,
			file:          efdFile,
			ownerTask:     exitingTask,
			ownerTaskCtx:  tc,
			trackInflight: true,
			desc: OpDesc{
				Name:     "TEST_EXIT_POLL",
				Class:    ClassPoll,
				PollMask: waiter.ReadableEvents,
			},
		}
		req.state.Store(reqPrepared)
		if !req.tryEnterIssuingFromPrepared() {
			t.Fatalf("round %d: tryEnterIssuingFromPrepared failed", round)
		}
		if !ring.registerInflight(req) {
			t.Fatalf("round %d: registerInflight failed", round)
		}
		req.armPoll(ctx)

		// Race real eventfd Signal (NotifyEvent -> tc.enqueue) against
		// task exit cancellation (markExitedAndDrain + cancelTaskRequests).
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = efd.Signal(1)
		}()
		go func() {
			defer wg.Done()
			<-start
			drained := tc.markExitedAndDrain()
			for _, d := range drained {
				d.ring.decPendingTaskWork()
			}
			ring.cancelTaskRequests(ctx, exitingTask, false)
			ring.registry.pruneTaskCtxIfEmpty(tc)
		}()
		close(start)
		wg.Wait()

		ring.inflightWG.Wait()
		if gotTail := view.loadWord(params.CqOff.Tail); gotTail != 1 {
			t.Fatalf("round %d: cq.tail = %d, want 1", round, gotTail)
		}
		cqe := view.readCQE(0)
		if cqe.UserData != uint64(4100+round) || cqe.Res != -int32(linuxerr.ECANCELED.Errno()) {
			t.Fatalf("round %d: cqe = %+v, want UserData=%d Res=-ECANCELED", round, cqe, 4100+round)
		}
		if got := ring.registry.taskCtxCount(); got != 0 {
			t.Fatalf("round %d: taskCtxCount after task exit = %d, want 0", round, got)
		}

		ringFD.DecRef(ctx)
		efdFile.DecRef(ctx)
		deadline := time.Now().Add(2 * time.Second)
		for ring.registry.ringCount() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := ring.registry.ringCount(); got != 0 {
			t.Fatalf("round %d: ringCount = %d, want 0", round, got)
		}
	}
}

func TestIsRWNowaitClassifiesRegularReadInline(t *testing.T) {
	sqe := linux.IOUringSqe{Opcode: linux.IORING_OP_READV}
	var raw [64]byte
	sqe.MarshalBytes(raw[:])
	// rw_flags lives at bytes 28..32 in io_uring_sqe.
	raw[28] = rwfNowaitFlag
	sqe.UnmarshalBytes(raw[:])

	if !isRWNowait(&sqe) {
		t.Fatalf("isRWNowait(READV|RWF_NOWAIT) = false, want true")
	}
	rwDesc := OpDesc{Name: "READV", Class: ClassWorker, PollMask: waiter.ReadableEvents}
	for _, tc := range []struct {
		fsName   string
		wantSite execSite
	}{
		{"tmpfs", siteInline},
		{"erofs", siteInline},
		{"overlay", siteInline},
		{"hostfs", siteWorker},
		{"ext4lite", siteWorker},
		{"rpcfs", siteWorker},
	} {
		site := classifyTarget(linux.S_IFREG, tc.fsName, rwDesc, false)
		if site == siteWorker && isRWNowait(&sqe) && isNowaitInlineFS(tc.fsName) {
			site = siteInline
		}
		if site != tc.wantSite {
			t.Fatalf("effective site for READV|RWF_NOWAIT on %s = %v, want %v", tc.fsName, site, tc.wantSite)
		}
	}
	nopSQE := linux.IOUringSqe{Opcode: linux.IORING_OP_NOP}
	if isRWNowait(&nopSQE) {
		t.Fatalf("isRWNowait(NOP) = true, want false")
	}
}

type seekableTestFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	vfsfd vfs.FileDescription
	off   int64
}

func (f *seekableTestFD) Release(context.Context) {}

func (f *seekableTestFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	switch whence {
	case linux.SEEK_SET:
		f.off = offset
	case linux.SEEK_CUR:
		f.off += offset
	}
	return f.off, nil
}

func TestRegularWriteAtFSizeLimitClassifiesInline(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-write-fsize-inline")
	vd := k.VFS().NewAnonVirtualDentry("fsize-test")
	defer vd.DecRef(ctx)
	var impl seekableTestFD
	if err := impl.vfsfd.Init(&impl, linux.O_RDWR, nil, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("vfsfd.Init: %v", err)
	}
	f := &impl.vfsfd
	defer f.DecRef(ctx)

	ls := limits.NewLimitSet()
	ls.SetUnchecked(limits.FileSize, limits.Limit{Cur: 16, Max: limits.Infinity})
	limCtx := newWorkerContext(&capturedIdentity{k: k, limits: ls})

	for _, op := range []uint8{
		linux.IORING_OP_WRITE,
		linux.IORING_OP_WRITEV,
		linux.IORING_OP_WRITE_FIXED,
		linux.IORING_OP_WRITEV_FIXED,
	} {
		atLimit := linux.IOUringSqe{Opcode: op, OffOrAddrOrCmdOp: 16}
		if !isRegularWriteAtFSizeLimit(limCtx, f, &atLimit) {
			t.Fatalf("op %d at RLIMIT_FSIZE = false, want true", op)
		}
		belowLimit := linux.IOUringSqe{Opcode: op, OffOrAddrOrCmdOp: 8}
		if isRegularWriteAtFSizeLimit(limCtx, f, &belowLimit) {
			t.Fatalf("op %d below RLIMIT_FSIZE = true, want false", op)
		}
	}

	// Current-offset write (-1) inspects the file's current seek position.
	if _, err := f.Seek(ctx, 16, linux.SEEK_SET); err != nil {
		t.Fatalf("Seek(16): %v", err)
	}
	curPosSQE := linux.IOUringSqe{Opcode: linux.IORING_OP_WRITE, OffOrAddrOrCmdOp: ^uint64(0)}
	if !isRegularWriteAtFSizeLimit(limCtx, f, &curPosSQE) {
		t.Fatalf("WRITE at current offset 16 = false, want true")
	}

	readSQE := linux.IOUringSqe{Opcode: linux.IORING_OP_READ, OffOrAddrOrCmdOp: 16}
	if isRegularWriteAtFSizeLimit(limCtx, f, &readSQE) {
		t.Fatalf("READ at RLIMIT_FSIZE = true, want false")
	}

	unlim := limits.NewLimitSet()
	unlim.SetUnchecked(limits.FileSize, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	unlimCtx := newWorkerContext(&capturedIdentity{k: k, limits: unlim})
	atLimit := linux.IOUringSqe{Opcode: linux.IORING_OP_WRITE, OffOrAddrOrCmdOp: 16}
	if isRegularWriteAtFSizeLimit(unlimCtx, f, &atLimit) {
		t.Fatalf("WRITE with RLIM_INFINITY = true, want false")
	}
}

func TestRearmPollTargetSwitchesWaitFile(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-switch-waitfile")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN,
	}
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	ring, _ := FromFile(ringFD)

	efdA, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd A: %v", err)
	}
	defer efdA.DecRef(ctx)
	efdB, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd B: %v", err)
	}
	defer efdB.DecRef(ctx)

	fakeTask := new(kernel.Task)
	tc := ring.registry.acquireTaskCtx(fakeTask)
	if err := ring.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	efdA.IncRef()
	req := &Request{
		SQE:          linux.IOUringSqe{UserData: 960},
		ring:         ring,
		file:         efdA,
		ownerTaskCtx: tc,
		desc:         OpDesc{Name: "TEST_SWITCH", Class: ClassPoll},
	}
	req.state.Store(reqPrepared)
	if !req.tryEnterIssuingFromPrepared() {
		t.Fatal("tryEnterIssuingFromPrepared failed")
	}
	if !ring.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}

	// Arm on efdA, wake via efdA, then switch wait target to efdB.
	req.armPollTarget(ctx, efdA, waiter.ReadableEvents)
	if got := req.state.Load(); got != reqArmed {
		t.Fatalf("state after armPollTarget(A) = %d, want reqArmed", got)
	}
	if err := efdA.Impl().(*eventfd.EventFileDescription).Signal(1); err != nil {
		t.Fatalf("efdA.Signal: %v", err)
	}
	tc.mu.Lock()
	tc.deferred = nil
	tc.mu.Unlock()
	if !req.tryEnterIssuingFromQueued() {
		t.Fatal("tryEnterIssuingFromQueued after efdA wake failed")
	}

	req.rearmPollTarget(ctx, efdB, waiter.ReadableEvents)
	if got := req.state.Load(); got != reqArmed {
		t.Fatalf("state after switch to efdB = %d, want reqArmed", got)
	}
	// Signaling efdA again must not wake req after switching to efdB.
	if err := efdA.Impl().(*eventfd.EventFileDescription).Signal(1); err != nil {
		t.Fatalf("second efdA.Signal: %v", err)
	}
	if got := req.state.Load(); got != reqArmed {
		t.Fatalf("state after detached efdA signal = %d, want reqArmed", got)
	}
	// Signaling efdB must wake req into reqQueued.
	if err := efdB.Impl().(*eventfd.EventFileDescription).Signal(1); err != nil {
		t.Fatalf("efdB.Signal: %v", err)
	}
	if got := req.state.Load(); got != reqQueued {
		t.Fatalf("state after efdB signal = %d, want reqQueued", got)
	}
	req.cancel(ctx)
	ring.inflightWG.Wait()
}

func TestRequestPrepBytesSurvivesSaveRestore(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-prepbytes-save")
	reg := newRegistry()
	ring := &Ring{registry: reg}
	req := &Request{ring: ring}
	const charged = 4096
	if err := req.ChargePrepBytes(charged); err != nil {
		t.Fatalf("ChargePrepBytes(%d): %v", charged, err)
	}
	if got := reg.prepCopyBytesCount(); got != charged {
		t.Fatalf("prepCopyBytesCount before save = %d, want %d", got, charged)
	}

	// Save Registry and Request independently (Ring.mem embeds unsavable UAPI
	// offset structs until full ring save lands in M13).
	req.ring = nil
	var regBuf, reqBuf bytes.Buffer
	if _, err := state.Save(ctx, &regBuf, reg); err != nil {
		t.Fatalf("state.Save(Registry): %v", err)
	}
	if _, err := state.Save(ctx, &reqBuf, req); err != nil {
		t.Fatalf("state.Save(Request): %v", err)
	}
	var restoredReg Registry
	if _, err := state.Load(ctx, &regBuf, &restoredReg); err != nil {
		t.Fatalf("state.Load(Registry): %v", err)
	}
	var restoredReq Request
	if _, err := state.Load(ctx, &reqBuf, &restoredReq); err != nil {
		t.Fatalf("state.Load(Request): %v", err)
	}
	if restoredReq.prepBytes != charged {
		t.Fatalf("restoredReq.prepBytes = %d, want %d", restoredReq.prepBytes, charged)
	}
	if got := restoredReg.prepCopyBytesCount(); got != charged {
		t.Fatalf("restoredReg.prepCopyBytesCount = %d, want %d", got, charged)
	}
	restoredReq.ring = &Ring{registry: &restoredReg}
	restoredReq.detachExternalRefs()
	if got := restoredReg.prepCopyBytesCount(); got != 0 {
		t.Fatalf("restoredReg.prepCopyBytesCount after detach = %d, want 0", got)
	}
}

func TestPinsProcessNoRaceWithWorkerTransientPins(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-pins-process-race")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	fdt := k.NewFDTable()
	defer fdt.DecRef(ctx)
	fakeTG := &kernel.ThreadGroup{}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_OPENAT, UserData: 991},
		ring: r,
		id:   capturedIdentity{tg: fakeTG},
		desc: OpDesc{Name: "OPENAT", Class: ClassWorker},
	}
	req.state.Store(reqRunning)
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}

	// Simulate an off-task worker mid-Issue appending to extraFDTables/extraMMs
	// and updating hasTransientPin while a concurrent last-task exit scan reads
	// chainPinsThreadGroupLocked under r.mu.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 200 {
			fdt.IncRef()
			req.extraFDTables = append(req.extraFDTables, fdt)
			req.hasTransientPin.Store(1)
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			r.mu.Lock()
			_ = r.chainPinsThreadGroupLocked(req, fakeTG)
			r.mu.Unlock()
		}
	}()
	wg.Wait()

	if !req.pinsProcess() {
		t.Fatal("pinsProcess() = false after worker transient pin, want true")
	}
	r.mu.Lock()
	r.removeInflightLocked(req)
	r.mu.Unlock()
	r.inflightWG.Done()
	r.decTeardownRef()
	r.registry.releaseInflight(1)
	d, _ := req.detachExternalRefs()
	releaseDroppedOne(ctx, r.registry, poolBase{k: r.k}, d)
	if req.pinsProcess() {
		t.Fatal("pinsProcess() = true after detachExternalRefs, want false")
	}
}
