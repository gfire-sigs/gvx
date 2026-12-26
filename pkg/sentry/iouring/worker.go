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
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/sync"
)

// workerPool bounds concurrent worker goroutines for one sandbox and queues
// excess requests in strict FIFO order.
//
// Lock order: leaf lock (never acquires any Ring, taskCtx, or goroutineTracker
// lock while held).
type workerPool struct {
	mu sync.Mutex

	// +checklocks:mu
	maxWorkers int

	// +checklocks:mu
	running int

	// +checklocks:mu
	runningReqs map[*Request]struct{}

	// +checklocks:mu
	gateClosed bool

	// gateClosedAtomic mirrors gateClosed for lock-free reads from ringWorkerCap.
	gateClosedAtomic atomicbitops.Uint32

	// +checklocks:mu
	idleCh chan struct{}

	// +checklocks:mu
	queue []*Request

	// goroutines tracks each runLoop goroutine (spawn.go). It is immutable
	// after newWorkerPool and nil only in package tests.
	goroutines *goroutineTracker
}

func newWorkerPool(maxWorkers int, goroutines *goroutineTracker) *workerPool {
	if maxWorkers <= 0 {
		maxWorkers = DefaultLimits().MaxWorkers
	}
	return &workerPool{
		maxWorkers:  maxWorkers,
		runningReqs: make(map[*Request]struct{}),
		goroutines:  goroutines,
	}
}

// startRunLoop starts runLoop for req on a tracked goroutine.
func (wp *workerPool) startRunLoop(req *Request) {
	wp.goroutines.spawnWorker(wp, req)
}

// +checklocksexclude:wp.mu
func (wp *workerPool) setMaxWorkers(n int) {
	if wp == nil || n <= 0 {
		return
	}
	wp.mu.Lock()
	wp.maxWorkers = n
	var toStart []*Request
	for !wp.gateClosed && wp.running < wp.maxWorkers && len(wp.queue) > 0 {
		req := wp.queue[0]
		wp.queue[0] = nil
		wp.queue = wp.queue[1:]
		if len(wp.queue) == 0 {
			wp.queue = nil
		}
		wp.running++
		if wp.runningReqs == nil {
			wp.runningReqs = make(map[*Request]struct{})
		}
		wp.runningReqs[req] = struct{}{}
		toStart = append(toStart, req)
	}
	wp.mu.Unlock()
	for _, req := range toStart {
		wp.startRunLoop(req)
	}
}

// submit starts req immediately when the gate is open and below maxWorkers, or
// appends req to the FIFO wait queue until a running worker becomes free.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) submit(req *Request) {
	if req == nil {
		return
	}
	wp.mu.Lock()
	if !wp.gateClosed && wp.running < wp.maxWorkers {
		wp.running++
		if wp.runningReqs == nil {
			wp.runningReqs = make(map[*Request]struct{})
		}
		wp.runningReqs[req] = struct{}{}
		wp.mu.Unlock()
		wp.startRunLoop(req)
		return
	}
	wp.queue = append(wp.queue, req)
	wp.mu.Unlock()
}

// compactCancelledRequests drops cancelled or already-completed requests from
// a per-ring workerCap wait queue (whose entries have not reserved a running
// slot yet), preventing unbounded queue growth under submit+cancel floods.
func compactCancelledRequests(q []*Request) []*Request {
	if len(q) == 0 {
		return q
	}
	w := 0
	for _, r := range q {
		if r == nil || r.cancelled.Load() != 0 || r.state.Load() == reqDone {
			continue
		}
		q[w] = r
		w++
	}
	for i := w; i < len(q); i++ {
		q[i] = nil
	}
	if w == 0 {
		return nil
	}
	return q[:w]
}

// requeueForSave pushes a restart-safe request back onto the sandbox worker
// queue after checkpoint quiesce interrupted its blocking wait.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) requeueForSave(req *Request) {
	if wp == nil || req == nil {
		return
	}
	wp.mu.Lock()
	wp.queue = append(wp.queue, req)
	wp.mu.Unlock()
}

// restoreQueued appends req into the closed worker queue during restore
// preparation without starting a goroutine.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) restoreQueued(req *Request) {
	if wp == nil || req == nil {
		return
	}
	wp.mu.Lock()
	wp.queue = append(wp.queue, req)
	wp.mu.Unlock()
}

// +checklocksexclude:wp.mu
func (wp *workerPool) runLoop(req *Request) {
	for {
		back := req.runOnWorker()

		wp.mu.Lock()
		delete(wp.runningReqs, req)
		if back != nil {
			// returnToPoll can hand req to another worker, whose
			// runningReqs entry this goroutine must not delete. It still
			// counts as running, so quiesce waits for the arming.
			wp.mu.Unlock()
			req.returnToPoll(back)
			wp.mu.Lock()
		}
		if wp.gateClosed || len(wp.queue) == 0 || wp.running > wp.maxWorkers {
			wp.running--
			if wp.running == 0 && wp.idleCh != nil {
				close(wp.idleCh)
				wp.idleCh = nil
			}
			wp.mu.Unlock()
			return
		}
		req = wp.queue[0]
		wp.queue[0] = nil
		wp.queue = wp.queue[1:]
		if len(wp.queue) == 0 {
			wp.queue = nil
		}
		wp.runningReqs[req] = struct{}{}
		wp.mu.Unlock()
	}
}

// interruptForQuiesce soft-interrupts every running worker whose body checkpoint
// quiesce may interrupt (Section 9.2), so a blocked body unwinds and either
// requeues with zero progress or completes before the save instead of stalling
// checkpoint (C-1).
//
// +checklocksexclude:wp.mu
func (wp *workerPool) interruptForQuiesce() {
	if wp == nil {
		return
	}
	// Read only the eligibility that each attempt published on its worker
	// context. A completing request clears its file and arguments without
	// wp.mu, so the pool never evaluates opcode predicates.
	wp.mu.Lock()
	var targets []*workerContext
	for req := range wp.runningReqs {
		if req == nil {
			continue
		}
		if wctx := req.workerCtx.Load(); wctx != nil && wctx.quiesceInterruptible() {
			targets = append(targets, wctx)
		}
	}
	wp.mu.Unlock()
	for _, wctx := range targets {
		wctx.interruptForQuiesce()
	}
}

// tagQueuedForSave stamps strict 1-based FIFO positions onto queued requests
// so Registry.StateFields stays wire-compatible with pre-M13 bundles (C-7).
//
// +checklocksexclude:wp.mu
func (wp *workerPool) tagQueuedForSave() {
	if wp == nil {
		return
	}
	wp.mu.Lock()
	for i, req := range wp.queue {
		if req != nil {
			req.workerQueueSeq = uint64(i + 1)
		}
	}
	wp.mu.Unlock()
}

// clearQueuedTags clears workerQueueSeq stamps on queued requests when a
// checkpoint attempt finishes or rolls back.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) clearQueuedTags() {
	if wp == nil {
		return
	}
	wp.mu.Lock()
	for _, req := range wp.queue {
		if req != nil {
			req.workerQueueSeq = 0
		}
	}
	wp.mu.Unlock()
}

// closeGate prevents new worker goroutines from starting and returns the
// current running count plus a channel that closes once running reaches zero.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) closeGate() (int, <-chan struct{}) {
	if wp == nil {
		return 0, nil
	}
	wp.mu.Lock()
	wp.gateClosed = true
	wp.gateClosedAtomic.Store(1)
	running := wp.running
	var ch <-chan struct{}
	if running > 0 {
		if wp.idleCh == nil {
			wp.idleCh = make(chan struct{})
		}
		ch = wp.idleCh
	}
	wp.mu.Unlock()
	return running, ch
}

// openGate re-enables worker dispatch and launches queued requests up to
// maxWorkers.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) openGate() {
	if wp == nil {
		return
	}
	wp.mu.Lock()
	wp.gateClosed = false
	wp.gateClosedAtomic.Store(0)
	var toStart []*Request
	for wp.running < wp.maxWorkers && len(wp.queue) > 0 {
		req := wp.queue[0]
		wp.queue[0] = nil
		wp.queue = wp.queue[1:]
		if len(wp.queue) == 0 {
			wp.queue = nil
		}
		wp.running++
		if wp.runningReqs == nil {
			wp.runningReqs = make(map[*Request]struct{})
		}
		wp.runningReqs[req] = struct{}{}
		toStart = append(toStart, req)
	}
	wp.mu.Unlock()
	for _, req := range toStart {
		wp.startRunLoop(req)
	}
}

// isGateClosed reports whether the worker dispatch gate is currently closed.
func (wp *workerPool) isGateClosed() bool {
	if wp == nil {
		return false
	}
	return wp.gateClosedAtomic.Load() != 0
}

// activeCount returns the total number of running and queued worker items.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) activeCount() int {
	if wp == nil {
		return 0
	}
	wp.mu.Lock()
	n := wp.running + len(wp.queue)
	wp.mu.Unlock()
	return n
}

// runningCount returns the number of active worker goroutines.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) runningCount() int {
	if wp == nil {
		return 0
	}
	wp.mu.Lock()
	n := wp.running
	wp.mu.Unlock()
	return n
}

// interruptibleCount returns the number of running workers whose body
// checkpoint quiesce may soft-interrupt now (Section 9.2).
//
// +checklocksexclude:wp.mu
func (wp *workerPool) interruptibleCount() int {
	if wp == nil {
		return 0
	}
	wp.mu.Lock()
	defer wp.mu.Unlock()
	n := 0
	for req := range wp.runningReqs {
		if req == nil {
			continue
		}
		if wctx := req.workerCtx.Load(); wctx != nil && wctx.quiesceInterruptible() {
			n++
		}
	}
	return n
}
