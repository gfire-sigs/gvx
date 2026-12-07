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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

const poolTestWait = 5 * time.Second

// newPoolTestRegistry returns a Registry whose pool workers stay idle for
// idleTimeout. The cleanup joins every job and worker.
func newPoolTestRegistry(t *testing.T, idleTimeout time.Duration) *Registry {
	t.Helper()
	reg := newRegistry()
	reg.pool.idleTimeout = idleTimeout
	t.Cleanup(func() {
		reg.pool.beginDrain()
		reg.pool.waitIdle(blocker{})
		reg.goroutines.waitIdle(blocker{})
	})
	return reg
}

// recvWithin receives from ch or fails the test after d.
func recvWithin(t *testing.T, ch <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatalf("timed out after %v waiting for %s", d, what)
	}
}

// expectNone fails the test if ch delivers within d.
func expectNone(t *testing.T, ch <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
		t.Fatalf("%s ran, want it held back", what)
	case <-time.After(d):
	}
}

// waitPoolGoroutines waits until reg counts want live pool workers.
func waitPoolGoroutines(t *testing.T, reg *Registry, want int, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		got := reg.goroutines.count(goroutineContWorker, false) +
			reg.goroutines.count(goroutinePinWorker, false) +
			reg.goroutines.count(goroutineDropWorker, false)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("live pool workers = %d after %v, want %d (%s)", got, d, want, reg.goroutines.describe())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestLifecyclePoolIsolatesPinAndContLanesFromBlockedDrops wedges every
// laneDrop worker and six lanePin fdtQueue workers of one sandbox. It
// verifies that laneCont and the lanePin mmQueue still run, that fdtQueue
// never takes the two reserved workers, that a second sandbox's laneDrop is
// unaffected, and that beginDrain evicts idle workers at once.
func TestLifecyclePoolIsolatesPinAndContLanesFromBlockedDrops(t *testing.T) {
	// A long idle timeout makes idle workers stay parked, so only
	// beginDrain can evict them quickly.
	regA := newPoolTestRegistry(t, time.Hour)
	regB := newPoolTestRegistry(t, time.Hour)

	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()

	// Wedge every laneDrop worker of sandbox A and queue a backlog.
	dropStarted := make(chan struct{}, 2*dropMaxWorkers)
	for range dropMaxWorkers + 8 {
		regA.pool.submitDrop(nil, func(context.Context) {
			dropStarted <- struct{}{}
			<-release
		})
	}
	for range dropMaxWorkers {
		recvWithin(t, dropStarted, poolTestWait, "wedged laneDrop job")
	}
	expectNone(t, dropStarted, 50*time.Millisecond, "a laneDrop job beyond the worker cap")
	if w, q := regA.pool.lanes[laneDrop].counts(); w != dropMaxWorkers || q != 8 {
		t.Fatalf("laneDrop workers=%d queued=%d, want %d and 8", w, q, dropMaxWorkers)
	}

	// laneCont runs while laneDrop is saturated.
	contRan := make(chan struct{})
	regA.pool.submitCont(func() { close(contRan) })
	recvWithin(t, contRan, poolTestWait, "laneCont job behind a saturated laneDrop")

	// Wedge pinMaxFDTWorkers fdtQueue jobs and queue one more.
	pin := &regA.pool.lanes[lanePin]
	fdtStarted := make(chan struct{}, pinMaxWorkers)
	for range pinMaxFDTWorkers + 1 {
		pin.submit(queueLow, poolJob{fn: func() {
			fdtStarted <- struct{}{}
			<-release
		}})
	}
	for range pinMaxFDTWorkers {
		recvWithin(t, fdtStarted, poolTestWait, "wedged fdtQueue job")
	}
	expectNone(t, fdtStarted, 50*time.Millisecond, "an fdtQueue job beyond pinMaxFDTWorkers")

	// Both reserved workers serve mmQueue at once.
	mmStarted := make(chan struct{}, 2)
	mmRelease := make(chan struct{})
	for range pinMaxWorkers - pinMaxFDTWorkers {
		pin.submit(queueHigh, poolJob{fn: func() {
			mmStarted <- struct{}{}
			<-mmRelease
		}})
	}
	for range pinMaxWorkers - pinMaxFDTWorkers {
		recvWithin(t, mmStarted, poolTestWait, "mmQueue job behind wedged fdtQueue jobs")
	}
	close(mmRelease)

	// The queued fdtQueue job still waits for a wedged fdtQueue worker.
	expectNone(t, fdtStarted, 50*time.Millisecond, "an fdtQueue job on a reserved worker")

	// Sandbox B shares no lane with sandbox A.
	bRan := make(chan struct{})
	regB.pool.submitDrop(nil, func(context.Context) { close(bRan) })
	recvWithin(t, bRan, poolTestWait, "laneDrop job of a second sandbox")

	// Release everything; every queued job runs.
	close(release)
	released = true
	for range 8 {
		recvWithin(t, dropStarted, poolTestWait, "queued laneDrop job after release")
	}
	recvWithin(t, fdtStarted, poolTestWait, "queued fdtQueue job after release")
	if err := regA.pool.waitIdleUntil(nil, time.Now().Add(poolTestWait)); err != nil {
		t.Fatalf("waitIdleUntil: %v", err)
	}
	if n := regA.pool.activeJobs(); n != 0 {
		t.Fatalf("activeJobs = %d, want 0", n)
	}

	// Idle workers stay parked: one per laneCont and lanePin, two per
	// laneDrop.
	waitPoolGoroutines(t, regA, contMaxIdle+pinMaxIdle+dropMaxIdle, poolTestWait)

	// beginDrain evicts them at once, long before the idle timeout.
	regA.pool.beginDrain()
	waitPoolGoroutines(t, regA, 0, time.Second)

	// Jobs still run while draining, and their workers exit afterward.
	drained := make(chan struct{})
	regA.pool.submitCont(func() { close(drained) })
	recvWithin(t, drained, poolTestWait, "laneCont job while draining")
	waitPoolGoroutines(t, regA, 0, time.Second)

	// After endDrain, idle workers park again.
	regA.pool.endDrain()
	again := make(chan struct{})
	regA.pool.submitCont(func() { close(again) })
	recvWithin(t, again, poolTestWait, "laneCont job after endDrain")
	waitPoolGoroutines(t, regA, contMaxIdle, poolTestWait)
}

// TestLifecyclePoolIdleWorkersExitAfterTimeout verifies that an idle worker
// exits after the idle timeout without beginDrain.
func TestLifecyclePoolIdleWorkersExitAfterTimeout(t *testing.T) {
	reg := newPoolTestRegistry(t, 5*time.Millisecond)
	ran := make(chan struct{})
	reg.pool.submitDrop(nil, func(context.Context) { close(ran) })
	recvWithin(t, ran, poolTestWait, "laneDrop job")
	waitPoolGoroutines(t, reg, 0, poolTestWait)
}

// TestJobRingIsFIFOAcrossGrowthAndWraparound verifies that a lane queue
// keeps FIFO order while its ring buffer wraps and grows.
func TestJobRingIsFIFOAcrossGrowthAndWraparound(t *testing.T) {
	// Distinct table pointers identify jobs; the jobs never run.
	tables := make([]*kernel.FDTable, 128)
	for i := range tables {
		tables[i] = new(kernel.FDTable)
	}
	index := make(map[*kernel.FDTable]int, len(tables))
	for i, fdt := range tables {
		index[fdt] = i
	}
	var q jobRing
	tag := func(i int) poolJob { return poolJob{fdt: tables[i]} }
	next, want := 0, 0
	// Interleave pushes and pops so head wraps before each growth.
	for round := range 6 {
		for range 5 + 3*round {
			q.push(tag(next))
			next++
		}
		for range 3 {
			if got := index[q.pop().fdt]; got != want {
				t.Fatalf("pop = %d, want %d", got, want)
			}
			want++
		}
	}
	for q.n > 0 {
		if got := index[q.pop().fdt]; got != want {
			t.Fatalf("pop = %d, want %d", got, want)
		}
		want++
	}
	if want != next {
		t.Fatalf("popped %d jobs, pushed %d", want, next)
	}
}

// TestLaneDropJobsCountAgainstMaxInflight wedges laneDrop jobs, as drops of
// files whose release blocks in a host call do. Queued and running drop jobs
// must use up MaxInflight, so a guest cannot queue them without bound
// (Invariant LC-12). A second sandbox keeps its own budget, and a finished
// job frees its slot again.
func TestLaneDropJobsCountAgainstMaxInflight(t *testing.T) {
	reg := newPoolTestRegistry(t, time.Hour)
	const maxInflight = dropMaxWorkers + 4
	reg.mu.Lock()
	reg.limits.MaxInflight = maxInflight
	reg.mu.Unlock()

	if err := reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight with an idle pool: %v", err)
	}
	reg.releaseInflight(1)

	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	finished := make(chan struct{}, maxInflight)
	for range maxInflight {
		reg.pool.submitDrop(nil, func(context.Context) {
			<-release
			finished <- struct{}{}
		})
	}
	if err := reg.tryReserveInflight(); !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("tryReserveInflight with %d wedged drop jobs = %v, want EBUSY", maxInflight, err)
	}
	if reg.hasInflightRoom() {
		t.Fatal("hasInflightRoom = true with MaxInflight drop jobs queued")
	}
	// The charge is per sandbox: a second sandbox still reserves.
	other := newPoolTestRegistry(t, time.Hour)
	other.mu.Lock()
	other.limits.MaxInflight = maxInflight
	other.mu.Unlock()
	if err := other.tryReserveInflight(); err != nil {
		t.Fatalf("second sandbox tryReserveInflight while the first is full: %v", err)
	}
	other.releaseInflight(1)

	close(release)
	for range maxInflight {
		recvWithin(t, finished, poolTestWait, "released drop job")
	}
	deadline := time.Now().Add(poolTestWait)
	for reg.pool.dropJobs() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("dropJobs = %d after every job finished, want 0", reg.pool.dropJobs())
		}
		time.Sleep(time.Millisecond)
	}
	if err := reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight after the drop jobs finished: %v", err)
	}
	reg.releaseInflight(1)
}
