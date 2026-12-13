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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

// TestSQPollReleaseOnLanePinQueuesCreatorRefs covers Ring.Release running
// inline on a lanePin worker. The SQPOLL poller already stopped and the ring
// has no fixed file, so the descriptor table release that drops the last
// ring reference runs releaseResources inline. The creator FS context and
// namespace drops must still go to laneDrop: run inline, they would hold a
// reserved lanePin slot (LC-7).
func TestSQPollReleaseOnLanePinQueuesCreatorRefs(t *testing.T) {
	entered := make(chan struct{}, 1)
	releaseHook := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseHook) }) }
	setTestReleaseCreatorRefsHook(func() {
		entered <- struct{}{}
		<-releaseHook
	})
	defer func() { setTestReleaseCreatorRefsHook(nil) }()
	defer unblock()

	ctx, k, _, _ := newTestEnv(t, "sqpoll-release-lanepin")
	reg := registryFor(k)
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL, SqThreadIdle: 1}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	ring, _ := FromFile(fd)
	sp := ring.sqPoll
	sp.mu.Lock()
	done := sp.done
	sp.mu.Unlock()
	ring.stopSQPollNoWait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		fd.DecRef(ctx)
		t.Fatal("poller did not exit after the stop")
	}

	// The descriptor table holds the last ring reference.
	k.MaxFDLimit.Store(1024)
	ls := limits.NewLimitSet()
	ls.SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 64, Max: 64})
	fdt := k.NewFDTable()
	if _, err := fdt.NewFD(newWorkerContext(&capturedIdentity{k: k, limits: ls}), 0, fd, kernel.FDFlags{}); err != nil {
		fd.DecRef(ctx)
		fdt.DecRef(ctx)
		t.Fatalf("NewFD: %v", err)
	}
	fd.DecRef(ctx)

	reg.pool.submitFDTableRelease(ctx, fdt, 1)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the creator reference release")
	}
	// While the creator release is blocked, the lanePin job must finish
	// the ring teardown.
	deadline := time.Now().Add(2 * time.Second)
	for SandboxStats(k).Rings != 0 {
		if time.Now().After(deadline) {
			unblock()
			t.Fatalf("ring teardown waited on the creator reference release, which ran inline on lanePin: stats=%+v", SandboxStats(k))
		}
		time.Sleep(time.Millisecond)
	}
	unblock()
}

// TestSQPollDoneHappensAfterTeardownRefDrop verifies that closing sp.done
// happens-after the poller drops its teardown reference, so a waiter woken by
// <-done immediately observes only the base ring reference remaining.
func TestSQPollDoneHappensAfterTeardownRefDrop(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "sqpoll-done-teardown-order")
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for i := range 32 {
		params := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL, SqThreadIdle: 1}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("iter %d: New(SQPOLL): %v", i, err)
		}
		ring, _ := FromFile(fd)
		sp := ring.sqPoll
		sp.mu.Lock()
		done := sp.done
		sp.mu.Unlock()
		ring.stopSQPollNoWait()
		timer.Reset(5 * time.Second)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			fd.DecRef(ctx)
			t.Fatalf("iter %d: poller did not exit after stop", i)
		}
		if got := ring.teardownRefs.Load(); got != 1 {
			fd.DecRef(ctx)
			t.Fatalf("iter %d: teardownRefs immediately after <-done = %d, want 1", i, got)
		}
		fd.DecRef(ctx)
		if stats := SandboxStats(k); stats.Rings != 0 || stats.SQPollRings != 0 {
			t.Fatalf("iter %d: ring did not release inline after <-done: stats=%+v", i, stats)
		}
	}
}
