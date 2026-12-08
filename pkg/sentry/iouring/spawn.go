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
	"fmt"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/sync"
)

// goroutineKind names one class of engine goroutine for quiesce diagnostics.
type goroutineKind uint8

const (
	// goroutineWorker runs workerPool.runLoop.
	goroutineWorker goroutineKind = iota
	// goroutineSQPoll runs sqPoll.run.
	goroutineSQPoll
	// goroutineTaskWorkNotify runs Ring.runTaskWorkNotify.
	goroutineTaskWorkNotify
	// goroutineContWorker runs a lifecyclePool laneCont worker.
	goroutineContWorker
	// goroutinePinWorker runs a lifecyclePool lanePin worker.
	goroutinePinWorker
	// goroutineDropWorker runs a lifecyclePool laneDrop worker.
	goroutineDropWorker
	// goroutineFutexWatcher runs a Request.ParkFutexWait watcher.
	goroutineFutexWatcher

	numGoroutineKinds
)

var goroutineKindNames = [numGoroutineKinds]string{
	goroutineWorker:         "worker",
	goroutineSQPoll:         "sqpoll",
	goroutineTaskWorkNotify: "taskwork-notify",
	goroutineContWorker:     "cont-worker",
	goroutinePinWorker:      "pin-worker",
	goroutineDropWorker:     "drop-worker",
	goroutineFutexWatcher:   "futex-watcher",
}

// String implements fmt.Stringer.
func (k goroutineKind) String() string {
	if k < numGoroutineKinds {
		return goroutineKindNames[k]
	}
	return fmt.Sprintf("goroutineKind(%d)", uint8(k))
}

// goroutineTracker counts the live engine goroutines of one sandbox.
//
// Quiesce rule: every goroutine of the engine starts through
// goroutineTracker.spawn or spawnWorker, which hold the only bare go
// statements in non-test files of this package (the checkquiesce analyzer of tools/gvisorlint
// enforces this). The tracker counts a goroutine from before its go statement
// until its function returns. When QuiesceForSave returns nil, the count is
// zero, so no engine goroutine can touch ring memory, guest memory, or
// request state during Kernel.SaveTo. Shutdown waits for the same count to
// reach zero before the sandbox destroys its MemoryFile.
//
// Lock order: mu is a leaf lock.
type goroutineTracker struct {
	mu sync.Mutex
	// +checklocks:mu
	live [numGoroutineKinds]int
	// +checklocks:mu
	total int
	// idleCh closes when a count of one kind or the total count reaches zero.
	// +checklocks:mu
	idleCh chan struct{}
}

// spawn starts fn on a new goroutine counted against kind. A nil tracker
// (a Ring without a Registry, which only package tests build) starts fn
// without accounting, because no sandbox quiesce or shutdown can observe it.
//
// +checkquiesce:wrapper
// +checklocksexclude:gt.mu
func (gt *goroutineTracker) spawn(kind goroutineKind, fn func()) {
	if gt == nil {
		go fn()
		return
	}
	gt.enter(kind)
	go func() {
		defer gt.exit(kind)
		fn()
	}()
}

// spawnWorker starts wp.runLoop(req) on a goroutine counted as
// goroutineWorker. It does what spawn does without the closure that a spawn
// caller builds, so the hot worker start allocates once, as a bare go
// statement does.
//
// +checkquiesce:wrapper
// +checklocksexclude:gt.mu
func (gt *goroutineTracker) spawnWorker(wp *workerPool, req *Request) {
	if gt == nil {
		go wp.runLoop(req)
		return
	}
	gt.enter(goroutineWorker)
	go gt.runWorker(wp, req)
}

// runWorker runs wp.runLoop(req) for spawnWorker.
//
// +checklocksexclude:gt.mu
func (gt *goroutineTracker) runWorker(wp *workerPool, req *Request) {
	defer gt.exit(goroutineWorker)
	wp.runLoop(req)
}

// +checklocksexclude:gt.mu
func (gt *goroutineTracker) enter(kind goroutineKind) {
	gt.mu.Lock()
	gt.live[kind]++
	gt.total++
	gt.mu.Unlock()
}

// +checklocksexclude:gt.mu
func (gt *goroutineTracker) exit(kind goroutineKind) {
	gt.mu.Lock()
	gt.live[kind]--
	gt.total--
	if (gt.live[kind] == 0 || gt.total == 0) && gt.idleCh != nil {
		close(gt.idleCh)
		gt.idleCh = nil
	}
	gt.mu.Unlock()
}

// count returns the number of live goroutines of kind, or of all kinds when
// all is true.
//
// +checklocksexclude:gt.mu
func (gt *goroutineTracker) count(kind goroutineKind, all bool) int {
	if gt == nil {
		return 0
	}
	gt.mu.Lock()
	defer gt.mu.Unlock()
	if all {
		return gt.total
	}
	return gt.live[kind]
}

// describe returns the live counts by kind, for error messages.
//
// +checklocksexclude:gt.mu
func (gt *goroutineTracker) describe() string {
	if gt == nil {
		return ""
	}
	gt.mu.Lock()
	live := gt.live
	gt.mu.Unlock()
	var parts []string
	for k, n := range live {
		if n != 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", goroutineKind(k), n))
		}
	}
	return strings.Join(parts, " ")
}

// idleChan returns nil when the selected count is zero, or a channel that
// closes when some count reaches zero so the caller can test again.
//
// +checklocksexclude:gt.mu
func (gt *goroutineTracker) idleChan(kind goroutineKind, all bool) <-chan struct{} {
	gt.mu.Lock()
	defer gt.mu.Unlock()
	n := gt.live[kind]
	if all {
		n = gt.total
	}
	if n == 0 {
		return nil
	}
	if gt.idleCh == nil {
		gt.idleCh = make(chan struct{})
	}
	return gt.idleCh
}

// waitIdle blocks until no goroutine of any kind is live.
func (gt *goroutineTracker) waitIdle(blocker) {
	if gt == nil {
		return
	}
	for {
		ch := gt.idleChan(0, true)
		if ch == nil {
			return
		}
		<-ch
	}
}

// waitIdleUntil blocks until no goroutine of any kind is live, or returns
// ErrBusy at deadline or ctx.Err() on cancellation (D-1).
func (gt *goroutineTracker) waitIdleUntil(ctx context.Context, deadline time.Time) error {
	return gt.waitUntil(ctx, 0, true, deadline)
}

// waitKindIdleUntil is waitIdleUntil for one kind.
func (gt *goroutineTracker) waitKindIdleUntil(ctx context.Context, kind goroutineKind, deadline time.Time) error {
	return gt.waitUntil(ctx, kind, false, deadline)
}

func (gt *goroutineTracker) waitUntil(ctx context.Context, kind goroutineKind, all bool, deadline time.Time) error {
	if gt == nil {
		return nil
	}
	for {
		ch := gt.idleChan(kind, all)
		if ch == nil {
			return nil
		}
		if err := waitChanUntil(ctx, ch, deadline); err != nil {
			if gt.count(kind, all) == 0 {
				return nil
			}
			return err
		}
	}
}

// spawn starts fn on a goroutine tracked by reg. A nil reg starts fn without
// accounting (see goroutineTracker.spawn).
func (reg *Registry) spawn(kind goroutineKind, fn func()) {
	var gt *goroutineTracker
	if reg != nil {
		gt = &reg.goroutines
	}
	gt.spawn(kind, fn)
}
