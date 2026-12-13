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
	goctx "context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
)

// TestLifecyclePoolDropsCountedPinReferences verifies that one lanePin job
// drops exactly the counted references of a real descriptor table, and
// leaves every other reference in place. A memory manager needs a platform,
// which pkg/sentry/iouring may not import, so the counted memory manager
// release runs against a real task in
// TestIOUringSQPollCreatorExitMidBatchKeepsLingerOffPoller (pkg/gvx).
func TestLifecyclePoolDropsCountedPinReferences(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-pool-pin-refs")
	reg := newPoolTestRegistry(t, time.Hour)

	fdt := k.NewFDTable()
	for range 3 {
		fdt.IncRef()
	}

	reg.pool.submitFDTableRelease(ctx, fdt, 3)
	if err := reg.pool.waitIdleUntil(goctx.Background(), time.Now().Add(poolTestWait)); err != nil {
		t.Fatalf("waitIdleUntil: %v", err)
	}
	if n := fdt.ReadRefs(); n != 1 {
		t.Fatalf("descriptor table refs after a counted release of 3 = %d, want 1", n)
	}

	// The last references drop on lanePin too.
	reg.pool.submitFDTableRelease(ctx, fdt, 1)
	if err := reg.pool.waitIdleUntil(goctx.Background(), time.Now().Add(poolTestWait)); err != nil {
		t.Fatalf("waitIdleUntil: %v", err)
	}
	if n := fdt.ReadRefs(); n != 0 {
		t.Fatalf("descriptor table refs after the final release = %d, want 0", n)
	}
}

// TestLifecyclePoolDrainAndIdleChurn submits jobs to every lane from several
// goroutines while another goroutine toggles beginDrain and endDrain, with
// an idle timeout short enough that workers keep exiting and starting. Run
// it with -race. Every job must run exactly once, and the pool must end
// with no job and no worker.
func TestLifecyclePoolDrainAndIdleChurn(t *testing.T) {
	reg := newPoolTestRegistry(t, 200*time.Microsecond)
	const (
		submitters = 4
		perLane    = 300
	)
	var ran [numPoolLanes]atomic.Int64
	stop := make(chan struct{})
	toggled := make(chan struct{})
	go func() {
		defer close(toggled)
		for {
			select {
			case <-stop:
				reg.pool.endDrain()
				return
			default:
			}
			reg.pool.beginDrain()
			time.Sleep(50 * time.Microsecond)
			reg.pool.endDrain()
			time.Sleep(50 * time.Microsecond)
		}
	}()

	var wg sync.WaitGroup
	for range submitters {
		wg.Go(func() {
			for i := range perLane {
				reg.pool.submitCont(func() { ran[laneCont].Add(1) })
				q := queueHigh
				if i%2 == 1 {
					q = queueLow
				}
				reg.pool.lanes[lanePin].submit(q, poolJob{fn: func() { ran[lanePin].Add(1) }})
				reg.pool.submitDrop(nil, func(context.Context) { ran[laneDrop].Add(1) })
				if i%64 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	<-toggled

	if err := reg.pool.waitIdleUntil(goctx.Background(), time.Now().Add(poolTestWait)); err != nil {
		t.Fatalf("waitIdleUntil: %v", err)
	}
	for lane := range numPoolLanes {
		if got, want := ran[lane].Load(), int64(submitters*perLane); got != want {
			t.Fatalf("lane %d ran %d jobs, want %d", lane, got, want)
		}
	}
	if n := reg.pool.activeJobs(); n != 0 {
		t.Fatalf("activeJobs = %d, want 0", n)
	}
	waitPoolGoroutines(t, reg, 0, poolTestWait)
}
