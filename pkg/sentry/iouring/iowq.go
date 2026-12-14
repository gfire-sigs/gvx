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
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sync"
)

// ringWorkerCap enforces an optional per-ring worker concurrency cap layered
// above the sandbox workerPool.
//
// Lock order: leaf lock (never nests with workerPool.mu or any Ring lock).
//
// +stateify savable
type ringWorkerCap struct {
	mu sync.Mutex `state:"nosave"`

	// +checklocks:mu
	boundMax int

	// +checklocks:mu
	unboundMax int

	// +checklocks:mu
	running int `state:"nosave"`

	// +checklocks:mu
	queue []*Request
}

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_IOWQ_AFF, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerIOWQAff(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_IOWQ_AFF, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterIOWQAff(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_IOWQ_MAX_WORKERS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerIOWQMaxWorkers(t, arg, nrArgs)
	})
}

// effectiveMaxLocked returns the active per-ring worker concurrency cap.
// When both boundMax and unboundMax are set, the tighter non-zero cap governs
// the shared per-ring worker pool so neither IOWQ class can exceed its limit.
//
// +checklocks:c.mu
func (c *ringWorkerCap) effectiveMaxLocked() int {
	switch {
	case c.boundMax > 0 && c.unboundMax > 0:
		return min(c.boundMax, c.unboundMax)
	case c.boundMax > 0:
		return c.boundMax
	default:
		return c.unboundMax
	}
}

// +checklocks:c.mu
func (c *ringWorkerCap) popLiveLocked() *Request {
	for len(c.queue) > 0 {
		next := c.queue[0]
		c.queue[0] = nil
		c.queue = c.queue[1:]
		if len(c.queue) == 0 {
			c.queue = nil
		}
		if next == nil || next.cancelled.Load() != 0 || next.state.Load() == reqDone {
			continue
		}
		return next
	}
	return nil
}

// submitWorker dispatches req through r's per-ring worker cap and then onto the
// sandbox workerPool.
//
// +checklocksexclude:r.workerCap.mu
func (r *Ring) submitWorker(req *Request) {
	pool := r.registry.workers
	capGate := &r.workerCap

	capGate.mu.Lock()
	limit := capGate.effectiveMaxLocked()
	if !pool.isGateClosed() && (limit == 0 || capGate.running < limit) {
		capGate.running++
		capGate.mu.Unlock()
		pool.submit(req)
		return
	}
	capGate.queue = compactCancelledRequests(capGate.queue)
	capGate.queue = append(capGate.queue, req)
	capGate.mu.Unlock()
}

// onDone releases one per-ring worker slot and dispatches the next queued
// request when the ring remains within its cap and the sandbox worker gate is
// open.
//
// +checklocksexclude:c.mu
func (c *ringWorkerCap) onDone(pool *workerPool) {
	c.mu.Lock()
	limit := c.effectiveMaxLocked()
	if !pool.isGateClosed() && (limit == 0 || c.running <= limit) {
		if next := c.popLiveLocked(); next != nil {
			c.mu.Unlock()
			pool.submit(next)
			return
		}
	}
	if c.running > 0 {
		c.running--
	}
	c.mu.Unlock()
}

// addRestoredQueued accounts for requests restored directly into the sandbox
// workerPool queue so per-ring running counts stay exact on completion.
//
// +checklocksexclude:c.mu
func (c *ringWorkerCap) addRestoredQueued(n int) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	c.running += n
	c.mu.Unlock()
}

// drainReady dispatches queued per-ring requests up to the active cap after
// the sandbox worker dispatch gate reopens.
//
// +checklocksexclude:c.mu
func (c *ringWorkerCap) drainReady(pool *workerPool) {
	c.mu.Lock()
	limit := c.effectiveMaxLocked()
	var ready []*Request
	for limit == 0 || c.running < limit {
		req := c.popLiveLocked()
		if req == nil {
			break
		}
		c.running++
		ready = append(ready, req)
	}
	c.mu.Unlock()
	for _, req := range ready {
		pool.submit(req)
	}
}

// update applies non-zero bound and unbound caps clamped to sandboxMax, writes
// the previous effective limits into vals (matching Linux io_wq_max_workers),
// and returns queued requests newly eligible to start on the sandbox workerPool.
//
// +checklocksexclude:c.mu
func (c *ringWorkerCap) update(vals *[2]uint32, sandboxMax int, pool *workerPool) []*Request {
	if sandboxMax <= 0 {
		sandboxMax = DefaultLimits().MaxWorkers
	}

	c.mu.Lock()
	prevBound := c.boundMax
	if prevBound == 0 {
		prevBound = sandboxMax
	}
	prevUnbound := c.unboundMax
	if prevUnbound == 0 {
		prevUnbound = sandboxMax
	}

	if vals[linux.IO_WQ_BOUND] > 0 {
		c.boundMax = min(int(vals[linux.IO_WQ_BOUND]), sandboxMax)
	}
	if vals[linux.IO_WQ_UNBOUND] > 0 {
		c.unboundMax = min(int(vals[linux.IO_WQ_UNBOUND]), sandboxMax)
	}

	vals[linux.IO_WQ_BOUND] = uint32(prevBound)
	vals[linux.IO_WQ_UNBOUND] = uint32(prevUnbound)

	var ready []*Request
	limit := c.effectiveMaxLocked()
	if !pool.isGateClosed() {
		for limit == 0 || c.running < limit {
			req := c.popLiveLocked()
			if req == nil {
				break
			}
			c.running++
			ready = append(ready, req)
		}
	}
	c.mu.Unlock()
	return ready
}

// onlineCPUs returns the number of guest CPUs visible in r's kernel.
func (r *Ring) onlineCPUs() uint {
	if r.k != nil {
		if n := r.k.ApplicationCores(); n > 0 {
			return n
		}
	}
	return 1
}

// validateCPUMask trims mask to bits [0, onlineCPUs) and verifies that at
// least one online CPU bit is set.
func validateCPUMask(raw []byte, onlineCPUs uint) ([]byte, error) {
	if len(raw) == 0 || onlineCPUs == 0 {
		return nil, linuxerr.EINVAL
	}
	needBytes := int((onlineCPUs + 7) / 8)
	n := min(len(raw), needBytes)
	out := make([]byte, needBytes)
	copy(out, raw[:n])

	if rem := onlineCPUs % 8; rem != 0 {
		out[needBytes-1] &= byte((1 << rem) - 1)
	}
	anySet := false
	for _, b := range out {
		if b != 0 {
			anySet = true
			break
		}
	}
	if !anySet {
		return nil, linuxerr.EINVAL
	}
	return out, nil
}

// registerIOWQAff validates a guest CPU affinity bitmask against online guest
// CPUs and stores it on r.
//
// +checklocksexclude:r.submitMu
func (r *Ring) registerIOWQAff(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	// Linux v6.18 io_uring/register.c:__io_uring_register rejects a NULL arg
	// with -EINVAL before any copy.
	if t == nil || arg == 0 || nrArgs == 0 {
		return 0, linuxerr.EINVAL
	}
	online := r.onlineCPUs()
	needBytes := (online + 7) / 8
	copyLen := min(uint64(nrArgs), uint64(needBytes))
	raw := make([]byte, copyLen)
	if _, err := t.CopyInBytes(arg, raw); err != nil {
		return 0, err
	}
	mask, err := validateCPUMask(raw, online)
	if err != nil {
		return 0, err
	}

	r.submitMu.Lock()
	r.iowqAff = mask
	r.submitMu.Unlock()
	return 0, nil
}

// unregisterIOWQAff clears any stored worker CPU affinity mask on r.
//
// +checklocksexclude:r.submitMu
func (r *Ring) unregisterIOWQAff(_ *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if arg != 0 || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	r.submitMu.Lock()
	r.iowqAff = nil
	r.submitMu.Unlock()
	return 0, nil
}

// registerIOWQMaxWorkers queries or updates r's per-ring worker concurrency
// limits for bound and unbound worker classes.
//
// +checklocksexclude:r.workerCap.mu
func (r *Ring) registerIOWQMaxWorkers(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	// Linux v6.18 io_uring/register.c:__io_uring_register rejects a NULL arg
	// with -EINVAL before any copy.
	if t == nil || arg == 0 || nrArgs != 2 {
		return 0, linuxerr.EINVAL
	}

	var buf [8]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	vals := [2]uint32{
		hostarch.ByteOrder.Uint32(buf[0:4]),
		hostarch.ByteOrder.Uint32(buf[4:8]),
	}
	if vals[0] > math.MaxInt32 || vals[1] > math.MaxInt32 {
		return 0, linuxerr.EINVAL
	}

	sandboxMax := r.registry.maxWorkersLimit()
	pool := r.registry.workers
	ready := r.workerCap.update(&vals, sandboxMax, pool)
	for _, req := range ready {
		pool.submit(req)
	}

	hostarch.ByteOrder.PutUint32(buf[0:4], vals[0])
	hostarch.ByteOrder.PutUint32(buf[4:8], vals[1])
	if _, err := t.CopyOutBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	return 0, nil
}
