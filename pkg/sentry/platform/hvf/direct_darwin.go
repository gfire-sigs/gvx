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

//go:build darwin

package hvf

import (
	"errors"
	"runtime"
	"runtime/metrics"
	"sync/atomic"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// A Switch call runs the guest on the OS thread that calls it, when that thread
// owns a vCPU. The call then needs no hand-off to a worker, which costs two
// thread switches when the worker sleeps.
//
// The Go scheduler moves goroutines between threads, so a vCPU belongs to the
// thread and not to the task. A thread creates its vCPU at its first Switch call
// and keeps it. A thread-specific slot points to the vCPU of the thread.
//
// Only the owner may destroy a vCPU, and hv_vm_destroy fails while any vCPU
// exists. A thread that exits destroys its vCPU in the destructor of the slot.
// For the other threads, drainDirect sends a goroutine to each one.
//
// The number of threads has no fixed limit, but the number of vCPUs has one. The
// worker pool keeps directReserve vCPUs and serves each thread without a vCPU.
// The first Switch call of a VM starts a worker, so the pool can always serve.

// directDrainTimeout bounds the time that stop waits for threads that own a
// vCPU. A thread in a long host system call runs no goroutine before it returns,
// and the main thread never does after a goroutine exits while it locks the
// thread. The next Platform uses the VM of such a thread again.
const directDrainTimeout = 250 * time.Millisecond

// directRetryInterval is the time between two attempts of threads without a vCPU
// to create one, after an attempt failed.
const directRetryInterval = 10 * time.Millisecond

var directRetryTicks = spinTicks(directRetryInterval, readCounterFreq())

// drainRound starts directDrainBatch goroutines at a time and at most
// directDrainLimit in total.
const (
	directDrainBatch = 4
	directDrainLimit = 1024
)

// directDrainPause is the time between two rounds. A thread that is busy in one
// round can be idle in the next one.
const directDrainPause = 100 * time.Millisecond

// errThreadsKeepVCPUs reports that a blocked thread still owns a vCPU.
var errThreadsKeepVCPUs = errors.New("hvf: a blocked thread still owns a vCPU")

// directRecord describes the vCPU of one thread. The destructor in
// direct_darwin_arm64.s reads id and destroy, and sets exited.
type directRecord struct {
	id      uint64
	destroy uintptr
	exited  atomic.Uint32
	// inUse orders the goroutines that use the vCPU one after the other on its
	// thread. The Go memory model does not order them by thread.
	inUse atomic.Uint32
	w     atomic.Pointer[vcpuWorker]
}

// directRecords holds one record for each CommPage. It is a global variable, so
// a thread-specific slot can hold the address of a record.
var directRecords [kernelCommPages]directRecord

// threadSlot reads the thread-specific slot at a byte offset from the thread
// pointer.
func threadSlot(offset uintptr) uintptr

func addrOfVCPUDestructor() uintptr

// currentDirectRecord returns the record of the calling thread, or nil. The
// caller holds runtime.LockOSThread.
func currentDirectRecord(s *hvSymbols) *directRecord {
	addr := threadSlot(s.vcpuSlotOffset)
	if addr == 0 {
		return nil
	}
	i := (addr - uintptr(unsafe.Pointer(&directRecords[0]))) / unsafe.Sizeof(directRecord{})
	return &directRecords[i]
}

// setThreadSlot sets the thread-specific slot and reports whether threadSlot
// reads the new value.
func setThreadSlot(s *hvSymbols, val uintptr) bool {
	r1, _, _ := darwinSyscall6(s.pthreadSetspecific, s.vcpuSlotKey, val, 0, 0, 0, 0)
	return uint32(r1) == 0 && threadSlot(s.vcpuSlotOffset) == val
}

// directVCPU returns the record of the vCPU of the calling thread and creates it
// at the first call. It returns nil when the caller must use the pool. The caller
// holds runtime.LockOSThread.
func (p *workerPool) directVCPU() *directRecord {
	if p.startFn != nil {
		return nil
	}
	s, err := loadSymbols()
	if err != nil || s.vcpuSlotOffset == 0 {
		return nil
	}
	if rec := currentDirectRecord(s); rec != nil {
		if w := rec.w.Load(); w == nil || w.vm != p.vm {
			return nil
		}
		return rec
	}
	if t := p.directRetry.Load(); t != 0 && readSystemCounter() < t {
		return nil
	}
	return p.startDirect(s)
}

func (p *workerPool) startDirect(s *hvSymbols) *directRecord {
	p.mu.Lock()
	if p.started == 0 {
		p.mu.Unlock()
		return nil
	}
	if len(p.freeSlots) <= p.directReserve {
		p.reapExitedLocked()
	}
	n := len(p.freeSlots)
	if n <= p.directReserve || p.stopping.Load() {
		p.directRetry.Store(readSystemCounter() + directRetryTicks)
		p.mu.Unlock()
		return nil
	}
	slot := p.freeSlots[n-1]
	p.freeSlots = p.freeSlots[:n-1]
	p.starting++
	// stop waits for the creation, so the VM exists during hv_vcpu_create.
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()

	w := &vcpuWorker{vm: p.vm, slot: slot, comm: &p.vm.kernel.comm[slot], wake: make(chan struct{}, 1), direct: true}
	w.busy.Store(true)
	rec := &directRecords[slot]
	err := w.initVCPU()
	if err == nil {
		rec.id, rec.destroy = w.id, s.vcpuDestroy
		rec.exited.Store(0)
		rec.w.Store(w)
		if !setThreadSlot(s, uintptr(unsafe.Pointer(rec))) {
			setThreadSlot(s, 0)
			rec.w.Store(nil)
			w.destroyed.Store(true)
			err = errors.Join(errors.New("hvf: set the thread slot of a vCPU"), hvVCPUDestroy(w.id))
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.starting--
	if err != nil {
		p.freeSlots = append(p.freeSlots, slot)
		p.retryWaiterLocked()
		p.directRetry.Store(readSystemCounter() + directRetryTicks)
		log.Debugf("hvf: a thread without a vCPU uses the worker pool: %v", err)
		return nil
	}
	p.direct++
	p.slots[slot].Store(w)
	p.raiseHighSlot(slot)
	if p.stopping.Load() {
		// stop scanned the slots before this vCPU appeared.
		w.quit.Store(true)
	}
	return rec
}

// reapExitedLocked returns the slots of exited threads. Their destructors
// destroyed the vCPUs.
func (p *workerPool) reapExitedLocked() {
	for i := range directRecords[:p.max] {
		rec := &directRecords[i]
		if w := rec.w.Load(); w != nil && w.vm == p.vm && rec.exited.Load() != 0 {
			p.freeDirectLocked(rec, w)
		}
	}
}

func (p *workerPool) freeDirectLocked(rec *directRecord, w *vcpuWorker) {
	w.destroyed.Store(true)
	rec.w.Store(nil)
	p.slots[w.slot].Store(nil)
	p.freeSlots = append(p.freeSlots, w.slot)
	p.direct--
	p.directRetry.Store(0)
	p.retryWaiterLocked()
}

// releaseThreadVCPU destroys the direct vCPU of the calling thread, if any. The
// caller holds runtime.LockOSThread.
func releaseThreadVCPU() error {
	s, err := loadSymbols()
	if err != nil || s.vcpuSlotOffset == 0 {
		return err
	}
	rec := currentDirectRecord(s)
	if rec == nil {
		return nil
	}
	rec.inUse.Swap(1)
	defer rec.inUse.Store(0)
	w := rec.w.Load()
	if err := hvVCPUDestroy(w.id); err != nil {
		return err
	}
	setThreadSlot(s, 0)
	p := &w.vm.pool
	p.mu.Lock()
	p.freeDirectLocked(rec, w)
	p.mu.Unlock()
	return nil
}

func (p *workerPool) directCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reapExitedLocked()
	return p.direct
}

// drainDirect destroys the direct vCPUs. Go cannot send a goroutine to a given
// thread. drainDirect therefore starts goroutines that lock their threads and
// keep them, so the scheduler must use the other idle threads for the next ones.
func (p *workerPool) drainDirect(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		p.drainRound(deadline)
		if p.directCount() == 0 {
			return nil
		}
		if time.Until(deadline) <= directDrainPause {
			return errThreadsKeepVCPUs
		}
		time.Sleep(directDrainPause)
	}
}

// drainRound visits idle threads until no direct vCPU remains or no idle thread
// remains. The scheduler reuses the thread that became idle last, so each visitor
// keeps its thread until the round ends. The scheduler normally
// starts a new thread only when none is idle, so the round also ends when the
// number of threads rises. Blocked threads then probably own the other vCPUs.
func (p *workerPool) drainRound(deadline time.Time) {
	leave := make(chan struct{})
	defer close(leave)
	var (
		ended   atomic.Bool
		visited atomic.Int64
	)
	defer ended.Store(true)
	first := threadCount()
	for started := int64(0); started < directDrainLimit; {
		if p.directCount() == 0 || threadCount() > first || !time.Now().Before(deadline) {
			return
		}
		for range directDrainBatch {
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				if ended.Load() {
					return
				}
				if err := releaseThreadVCPU(); err != nil {
					log.Warningf("hvf: destroy the vCPU of a thread: %v", err)
				}
				visited.Add(1)
				<-leave
			}()
		}
		started += directDrainBatch
		for pause := 20 * time.Microsecond; visited.Load() < started; pause = min(2*pause, time.Millisecond) {
			if !time.Now().Before(deadline) {
				return
			}
			// The timer also wakes the thread that waits in the network poller.
			time.Sleep(pause)
		}
	}
}

// threadCount returns the number of threads of the Go runtime.
func threadCount() uint64 {
	threads := []metrics.Sample{{Name: "/sched/threads/total:threads"}}
	metrics.Read(threads)
	if threads[0].Value.Kind() != metrics.KindUint64 {
		return 0 // directDrainLimit alone then ends a round.
	}
	return threads[0].Value.Uint64()
}

// switchDirect runs r on the vCPU of the calling thread. It returns false when
// the thread has none.
func (v *vmState) switchDirect(c *Context, r *switchReq) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rec := v.pool.directVCPU()
	if rec == nil {
		return false
	}
	rec.inUse.Swap(1)
	defer rec.inUse.Store(0)
	w := rec.w.Load()
	// Publish the vCPU before the run. Interrupt then either cancels it or sets
	// the flag that runLoop tests before it enters the guest.
	c.hw.worker.Store(w)
	r.info, r.at, r.err = w.runSwitch(r)
	c.hw.worker.Store(nil)
	// A mark that outlives this run would lend the vCPU at a later interrupt
	// that is no preemption.
	preempted := c.preempted.Load() && c.preempted.Swap(false)
	if preempted && r.err == platform.ErrContextInterrupt && v.pool.waiterCount.Load() > 0 {
		v.pool.lend(c, w)
	}
	return true
}

// directLendSlice is the time that a guest may use the vCPU of a preempted task.
// It equals one tick of the kernel CPU clock.
const directLendSlice = 10 * time.Millisecond

// lend runs one request of a parked waiter on w, the direct vCPU of the calling
// thread. A preempted guest calls it, so guests that own a vCPU and guests that
// wait for one take turns. The waiter leaves p.lendSlice after its request, or at
// once when an Interrupt of c arrives.
func (p *workerPool) lend(c *Context, w *vcpuWorker) {
	p.mu.Lock()
	if len(p.waiters) == 0 || p.stopping.Load() {
		p.mu.Unlock()
		return
	}
	waiter := p.popWaiterLocked()
	p.mu.Unlock()

	// A waiter always submits a request after a grant, also when the pool stops.
	w.asleep.Store(true)
	waiter.ch <- workerGrant{w: w}
	r := w.req.Swap(nil)
	for ; r == nil; r = w.req.Swap(nil) {
		<-w.wake
	}
	w.asleep.Store(false)

	// Interrupt sets the flag of c before it reads borrower, so one side always
	// sees the other. An extra interrupt only makes the waiter call Switch again.
	c.hw.borrower.Store(r.c)
	if c.interrupted.Load() {
		r.c.Interrupt()
	}
	slice := time.AfterFunc(p.lendSlice, r.c.Interrupt)
	r.info, r.at, r.err = w.runSwitch(r)
	slice.Stop()
	c.hw.borrower.Store(nil)
	r.finish()
}
