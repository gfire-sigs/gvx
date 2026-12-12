// Copyright 2024 The gVisor Authors.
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

// Package aio provides asynchronous I/O on host file descriptors.
package aio

import (
	"fmt"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/gomaxprocs"
	"z.gfire.dev/gvx/pkg/sync"
)

// A Queue provides the ability to concurrently execute multiple read/write
// operations on host file descriptors.
//
// Queues are not safe to use concurrently in multiple goroutines.
type Queue interface {
	// Destroy cancels all inflight operations and releases resources owned by
	// the Queue. Destroy waits for cancellation, so the Queue will not access
	// memory corresponding to inflight operations after Destroy returns.
	Destroy()

	// Cap returns the Queue's capacity, which is the maximum number of
	// concurrent operations supported by the Queue.
	Cap() int

	// Add enqueues an inflight operation.
	//
	// Note that some Queue implementations may not begin execution of new
	// Requests until the following call to Wait.
	//
	// Preconditions:
	// - The current number of inflight operations < Cap().
	Add(req Request)

	// Wait blocks until at least minCompletions inflight operations have
	// completed, then appends all completed inflight operations to cs and
	// returns the updated slice.
	//
	// If Wait returns a non-nil error, no Queue methods may be subsequently
	// called except Destroy.
	//
	// Preconditions:
	// - 0 <= minCompletions <= Cap().
	Wait(cs []Completion, minCompletions int) ([]Completion, error)
}

// Request is defined in aio_unsafe.go.

// Op selects an asynchronous I/O operation.
type Op uint8

// Possible values for Request.Op.
const (
	// OpRead represents a read into addresses [Buf, Buf+Len).
	OpRead Op = iota

	// OpWrite represents a write from addresses [Buf, Buf+Len).
	OpWrite

	// OpReadv represents a read, where the destination addresses are given by
	// the struct iovec array at address Buf of length Len.
	OpReadv

	// OpWritev represents a write, where the source addresses are given by the
	// struct iovec array at address Buf of length Len.
	OpWritev
)

// Completion provides outputs from an asynchronous I/O operation.
type Completion struct {
	ID     uint64 // copied from Request.ID in the corresponding Request
	Result int64  // number of bytes or negative errno
}

// Err returns an error representing the Completion. If Err returns nil,
// c.Result is the number of bytes completed by the operation.
func (c Completion) Err() error {
	if c.Result >= 0 {
		return nil
	}
	return unix.Errno(-c.Result)
}

// GoQueue implements Queue using a pool of worker goroutines.
type GoQueue struct {
	requests    chan Request
	completions chan Completion
	shutdown    chan struct{}
	workers     sync.WaitGroup
	extraProcs  int
	limit       chan struct{}
}

// NewGoQueue returns a new GoQueue with the given capacity.
// Workers share the existing GOMAXPROCS budget.
func NewGoQueue(cap int) *GoQueue {
	return newGoQueue(cap, cap, 0 /* extraProcs */, nil /* limit */)
}

// NewLimitedGoQueue returns a new GoQueue with the given capacity. All GoQueues
// created with the same limit execute at most cap(limit) operations at a time,
// in total. Workers share the existing GOMAXPROCS budget.
//
// Preconditions:
// - cap(limit) > 0.
// - Callers never close, send to, or receive from limit.
func NewLimitedGoQueue(capacity int, limit chan struct{}) *GoQueue {
	return newGoQueue(capacity, capacity, 0 /* extraProcs */, limit)
}

// NewSerialGoQueue returns a new GoQueue with the given capacity that executes
// one operation at a time, in the order in which they are enqueued.
// When gomaxprocs is active, it increases GOMAXPROCS by one until the queue is
// destroyed so that blocking host I/O syscalls on its single worker do not
// consume the caller's GOMAXPROCS
// budget.
func NewSerialGoQueue(cap int) *GoQueue {
	return newGoQueue(cap, 1 /* workers */, 1 /* extraProcs */, nil /* limit */)
}

// newGoQueue starts workers to service a queue with the given capacity.
func newGoQueue(capacity, workers, extraProcs int, limit chan struct{}) *GoQueue {
	if limit != nil {
		// Additional workers could only wait for limit.
		workers = min(workers, cap(limit))
	}
	q := &GoQueue{
		requests:    make(chan Request, capacity),
		completions: make(chan Completion, capacity),
		shutdown:    make(chan struct{}),
		extraProcs:  extraProcs,
		limit:       limit,
	}
	q.workers.Add(workers)
	for range workers {
		go q.workerMain()
	}
	if extraProcs != 0 {
		gomaxprocs.Add(extraProcs)
	}
	return q
}

func (q *GoQueue) workerMain() {
	defer q.workers.Done()
	for {
		select {
		case <-q.shutdown:
			return
		case r := <-q.requests:
			if q.limit != nil {
				select {
				case <-q.shutdown:
					return
				case q.limit <- struct{}{}:
				}
			}
			var sysno uintptr
			switch r.Op {
			case OpRead:
				sysno = unix.SYS_PREAD64
			case OpWrite:
				sysno = unix.SYS_PWRITE64
			case OpReadv:
				sysno = unix.SYS_PREADV2
			case OpWritev:
				sysno = unix.SYS_PWRITEV2
			default:
				panic(fmt.Sprintf("unknown op %v", r.Op))
			}
			n, _, e := unix.Syscall6(sysno, uintptr(r.FD), uintptr(r.Buf), uintptr(r.Len), uintptr(r.Off), 0 /* pos_h */, 0 /* flags/unused */)
			c := Completion{
				ID:     r.ID,
				Result: int64(n),
			}
			if e != 0 {
				c.Result = -int64(e)
			}
			if q.limit != nil {
				<-q.limit
			}
			q.completions <- c
		}
	}
}

// Destroy implements Queue.Destroy.
func (q *GoQueue) Destroy() {
	close(q.shutdown)
	q.workers.Wait()
	if q.extraProcs != 0 {
		gomaxprocs.Add(-q.extraProcs)
	}
}

// Cap implements Queue.Cap.
func (q *GoQueue) Cap() int {
	return cap(q.requests)
}

// Add implements Queue.Add.
func (q *GoQueue) Add(r Request) {
	q.requests <- r
}

// Wait implements Queue.Wait.
func (q *GoQueue) Wait(cs []Completion, minCompletions int) ([]Completion, error) {
	i := 0
	for {
		if i < minCompletions {
			cs = append(cs, <-q.completions)
			i++
		} else {
			select {
			case c := <-q.completions:
				cs = append(cs, c)
				i++
			default:
				return cs, nil
			}
		}
	}
}
