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
	"z.gfire.dev/gvx/pkg/sync"
)

// workerPool bounds concurrent worker goroutines for one sandbox and queues
// excess work items in strict FIFO order.
//
// Lock order: leaf lock (never acquires any Ring or taskCtx lock while held).
type workerPool struct {
	mu sync.Mutex

	// +checklocks:mu
	maxWorkers int

	// +checklocks:mu
	running int

	// +checklocks:mu
	queue []func()
}

func newWorkerPool(maxWorkers int) *workerPool {
	if maxWorkers <= 0 {
		maxWorkers = DefaultLimits().MaxWorkers
	}
	return &workerPool{
		maxWorkers: maxWorkers,
	}
}

// +checklocksexclude:wp.mu
func (wp *workerPool) setMaxWorkers(n int) {
	if wp == nil || n <= 0 {
		return
	}
	wp.mu.Lock()
	wp.maxWorkers = n
	for wp.running < wp.maxWorkers && len(wp.queue) > 0 {
		fn := wp.queue[0]
		wp.queue[0] = nil
		wp.queue = wp.queue[1:]
		wp.running++
		go wp.runLoop(fn)
	}
	wp.mu.Unlock()
}

// submit starts fn immediately when below maxWorkers, or appends fn to the
// FIFO wait queue until a running worker becomes free.
//
// +checklocksexclude:wp.mu
func (wp *workerPool) submit(fn func()) {
	wp.mu.Lock()
	if wp.running < wp.maxWorkers {
		wp.running++
		wp.mu.Unlock()
		go wp.runLoop(fn)
		return
	}
	wp.queue = append(wp.queue, fn)
	wp.mu.Unlock()
}

// +checklocksexclude:wp.mu
func (wp *workerPool) runLoop(fn func()) {
	for {
		fn()

		wp.mu.Lock()
		if len(wp.queue) == 0 || wp.running > wp.maxWorkers {
			wp.running--
			wp.mu.Unlock()
			return
		}
		fn = wp.queue[0]
		wp.queue[0] = nil
		wp.queue = wp.queue[1:]
		if len(wp.queue) == 0 {
			wp.queue = nil
		}
		wp.mu.Unlock()
	}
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
