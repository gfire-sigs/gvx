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
	"fmt"
	"math"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// Hypervisor.framework binds a vCPU to the OS thread that creates it. Only
// that thread may run, read, write, or destroy the vCPU, and hv_vm_destroy
// fails while any vCPU exists. Go moves goroutines between threads freely, so
// this backend gives every vCPU a dedicated goroutine that holds
// runtime.LockOSThread for its whole life. That goroutine is a vCPU worker.
// A Switch call borrows an idle worker, hands it the request, and waits.
//
// The hand-off spins briefly before it parks. A guest system call costs a few
// microseconds, so a channel hand-off, which wakes a parked locked thread in
// about 15 microseconds, would dominate the round trip. A worker that served
// a request a moment ago still spins and takes the next request in well under
// a microsecond. Spinning ends after a bounded budget, so an idle backend
// burns no CPU.
//
// The hand-off spin loops do not call runtime.Gosched. That call moves the
// goroutine to the global run queue, and wakep can then wake an idle thread
// with pthread_cond_signal. On the locked thread of a worker, the call also
// parks that thread until another thread hands a P back. Either costs more
// than the round trip that the spin protects.
//
// A hot caller and a hot worker can thus keep two Ps for a long time. The Go
// scheduler then runs no timer and no other goroutine on those Ps before
// sysmon preempts them, which takes 10 milliseconds or more. So each hot side
// yields one time in each handoffYieldInterval.

const (
	// workerSpin bounds how long a hot idle worker polls for a request.
	workerSpin = 40 * time.Microsecond
	// workerColdSpin is the short probe budget after an idle gap.
	workerColdSpin = 4 * time.Microsecond
	// callerSpin bounds how long Switch polls a hot worker before it parks.
	callerSpin = 40 * time.Microsecond
	// callerColdSpin is the short probe budget after an idle gap or long slice.
	callerColdSpin = 4 * time.Microsecond
	// handoffBurstWindow is the recency window for consecutive requests to count
	// toward promoting a waking worker or Switch caller to the 40us hot spin
	// budget. It covers cold-wake scheduling (~15us) plus mid-latency Sentry
	// syscalls (4us..40us) while staying well below multi-millisecond idle gaps.
	handoffBurstWindow = 250 * time.Microsecond
	// handoffBurstThreshold is the number of consecutive in-window hand-offs
	// required to promote from the 4us cold spin to the 40us hot spin. Setting
	// this above a typical periodic-wakeup mini-burst (a few epoll/read/write
	// calls) keeps idle heartbeat workloads cold while promoting sustained
	// syscall bursts within ~0.2ms.
	handoffBurstThreshold = 16
	// handoffYieldInterval is the longest time that a hot side keeps its P
	// without a pass through the Go scheduler. One yield of each side costs
	// about 25 microseconds together, so this interval keeps the cost near 2%.
	handoffYieldInterval = time.Millisecond
	// handoffPolicyRefresh is the interval between two reads of GOMAXPROCS.
	handoffPolicyRefresh = 10 * time.Millisecond
)

type handoffPolicy struct {
	workerSpin  uint64
	workerCold  uint64
	callerSpin  uint64
	callerCold  uint64
	burstWindow uint64
	// yieldInterval is handoffYieldInterval in counter ticks. Zero means that
	// a hot side never yields.
	yieldInterval uint64
}

var (
	// spinHandoffPolicy applies when the Go runtime has two or more Ps, and
	// parkHandoffPolicy applies when it has one.
	spinHandoffPolicy = newHandoffPolicy(readCounterFreq(), 2)
	parkHandoffPolicy = newHandoffPolicy(readCounterFreq(), 1)
	// activeHandoffPolicy points to one of the two policies.
	activeHandoffPolicy atomic.Pointer[handoffPolicy]
	// handoffPolicyChecked is the counter value at the last read of GOMAXPROCS.
	handoffPolicyChecked atomic.Uint64
	handoffRefreshTicks  = spinTicks(handoffPolicyRefresh, readCounterFreq())
)

func init() {
	activeHandoffPolicy.Store(handoffPolicyFor(runtime.GOMAXPROCS(0)))
}

func handoffPolicyFor(procs int) *handoffPolicy {
	if procs < 2 {
		return &parkHandoffPolicy
	}
	return &spinHandoffPolicy
}

// refreshHandoffPolicy follows a change of GOMAXPROCS. runtime.GOMAXPROCS takes
// the scheduler lock, so only one caller in each handoffPolicyRefresh reads it.
// A caller can read the counter before another caller refreshes. Its now is
// then older than the refresh time, and it must not move that time back.
func refreshHandoffPolicy(now uint64) {
	last := handoffPolicyChecked.Load()
	if now <= last || now-last < handoffRefreshTicks || !handoffPolicyChecked.CompareAndSwap(last, now) {
		return
	}
	if p := handoffPolicyFor(runtime.GOMAXPROCS(0)); activeHandoffPolicy.Load() != p {
		activeHandoffPolicy.Store(p)
	}
}

// newHandoffPolicy converts the budgets into counter ticks for a Go runtime
// with procs Ps. One P never runs the two sides of a hand-off together. A spin
// then only delays the other side, so the policy has no spin budget.
func newHandoffPolicy(freqHz uint64, procs int) handoffPolicy {
	p := handoffPolicy{
		burstWindow:   spinTicks(handoffBurstWindow, freqHz),
		yieldInterval: spinTicks(handoffYieldInterval, freqHz),
	}
	if procs < 2 {
		return p
	}
	p.workerSpin = spinTicks(workerSpin, freqHz)
	p.workerCold = spinTicks(workerColdSpin, freqHz)
	p.callerSpin = spinTicks(callerSpin, freqHz)
	p.callerCold = spinTicks(callerColdSpin, freqHz)
	return p
}

// spinTicks converts a short spin budget into CNTPCT_EL0 counter ticks.
func spinTicks(d time.Duration, freqHz uint64) uint64 {
	if d <= 0 || freqHz == 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(d), freqHz)
	if hi >= uint64(time.Second) {
		return math.MaxUint64
	}
	ticks, _ := bits.Div64(hi, lo, uint64(time.Second))
	return max(ticks, 1)
}

// switchReq carries one Switch call to a worker and the result back. A
// Context owns one and reuses it: its Switch calls never overlap.
type switchReq struct {
	ctx context.Context
	mm  platform.MemoryManager
	c   *Context
	as  *AddressSpace
	ac  *arch.Context64

	info *linux.SignalInfo
	at   hostarch.AccessType
	err  error

	done   atomic.Uint32
	parked atomic.Uint32
	// burstStreak and lastDoneTick count consecutive fast guest slices within
	// handoffBurstWindow; owned solely by the goroutine executing Switch.
	burstStreak  uint8
	lastDoneTick uint64
	// hotSince is the counter value when the caller last was cold, parked, or
	// yielded. The goroutine that executes Switch owns it.
	hotSince uint64
	wake     chan struct{}
}

// contextHW is the per-Context backend state.
type contextHW struct {
	// worker is the vcpuWorker currently executing this Context, or nil.
	worker atomic.Pointer[vcpuWorker]
	// borrower is the Context that runs on the direct vCPU of this Context, or
	// nil. See workerPool.lend.
	borrower atomic.Pointer[Context]
	// lastWorker is the sticky worker hint owned solely by the goroutine
	// executing Switch on this Context.
	lastWorker *vcpuWorker
	// waitIntr wakes a Switch that waits for a free worker.
	waitIntr chan struct{}
	req      switchReq
}

func (h *contextHW) init() {
	h.waitIntr = make(chan struct{}, 1)
	h.req.wake = make(chan struct{}, 1)
}

// cancel forces the worker that runs the Context out of the guest and wakes a
// Switch that still waits for a worker.
func (h *contextHW) cancel() {
	if w := h.worker.Load(); w != nil {
		w.cancel()
	}
	if b := h.borrower.Load(); b != nil {
		b.Interrupt()
	}
	select {
	case h.waitIntr <- struct{}{}:
	default:
	}
}

// vcpuWorker owns one vCPU and its thread.
type vcpuWorker struct {
	vm   *vmState
	slot int
	comm *kernelComm

	// id and exit are set by the worker thread before it reports ready, and
	// never change.
	id   uint64
	exit *hvVCPUExit

	// Request hand-off.
	req    atomic.Pointer[switchReq]
	asleep atomic.Bool
	// burstStreak counts consecutive requests arriving within
	// handoffBurstWindow; owned solely by the worker thread.
	burstStreak uint8
	// hotSince is the counter value when the worker last was cold, parked, or
	// yielded. The worker thread owns it.
	hotSince uint64
	wake     chan struct{}
	quit     atomic.Bool
	// exited is set when the worker thread stops reading requests.
	exited atomic.Bool

	// State that other goroutines read to stop a vCPU that runs a table.
	curPT atomic.Pointer[stage1Tables]
	// runner is the last Context that ran on this vCPU. It runs now when curPT
	// is set. See preemptNext.
	runner  atomic.Pointer[Context]
	inGuest atomic.Bool
	// exits counts the returns of hv_vcpu_run. memoryBarrier waits on it.
	exits     atomic.Uint64
	enterTLB  atomic.Uint64
	cancelErr atomic.Pointer[error]
	destroyed atomic.Bool
	// busy is true while an active Switch call or waiter channel owns this
	// worker, and false while idle in the pool. Claiming changes false to true
	// via CompareAndSwap; releasing changes true to false via Swap before
	// reading workerPool.waiterCount.
	busy atomic.Bool
	// direct marks the vCPU of a thread that is not a worker. It stays busy.
	direct bool
	// lastPT records the last stage1Tables.id executed by this worker.
	// lastUse stores the release CNTPCT_EL0 tick for LRU fallback on a miss.
	lastPT     atomic.Uint64
	lastUse    atomic.Uint64
	archWorker // Fields that only the worker thread touches.
}

// cancel makes a running vCPU exit. When the vCPU does not run, the next
// hv_vcpu_run returns at once without entering the guest.
func (w *vcpuWorker) cancel() {
	if w.vm == nil {
		return
	}
	if err := hvVCPUsExit(w.id); err != nil && !w.destroyed.Load() {
		log.Warningf("hvf: cancel vCPU %d: %v", w.id, err)
		w.cancelErr.CompareAndSwap(nil, &err)
	}
}

// quiesce returns when the vCPU no longer runs guest code that entered before
// the table generation reached target.
func (w *vcpuWorker) quiesce(pt *stage1Tables, target uint64) {
	cancelled := false
	for i := 1; ; i++ {
		if w.curPT.Load() != pt || !w.inGuest.Load() || w.enterTLB.Load() >= target {
			return
		}
		if !cancelled || i&0x3ff == 0 {
			w.cancel()
			cancelled = true
		}
		runtime.Gosched()
	}
}

// awaitExit returns when the vCPU leaves the guest. The caller read exits
// while the vCPU ran guest code. awaitExit sends the cancel again at
// intervals, because a cancel that arrives between two entries ends only the
// next run.
func (w *vcpuWorker) awaitExit(exits uint64) {
	for i := 1; w.inGuest.Load() && w.exits.Load() == exits; i++ {
		if i&0x3ff == 0 {
			w.cancel()
		}
		runtime.Gosched()
	}
}

// submit hands a request to an idle worker and reports whether it had to wake
// a parked worker thread. A worker that already stopped fails the request, so
// Switch never waits for a thread that is gone.
func (w *vcpuWorker) submit(r *switchReq) bool {
	w.req.Store(r)
	if w.exited.Load() {
		w.failPending()
		return false
	}
	if w.asleep.Load() {
		w.poke()
		return true
	}
	return false
}

// failPending completes a request that no worker thread will run. The worker
// thread and submit both call it; the swap gives the request to one of them.
func (w *vcpuWorker) failPending() {
	if r := w.req.Swap(nil); r != nil {
		r.err = errPlatformClosed
		r.finish()
	}
}

func (w *vcpuWorker) poke() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// spinWaitRequest polls w.req and w.quit directly for up to budget counter
// ticks, avoiding closure and libc clock overhead on the hot path.
func (w *vcpuWorker) spinWaitRequest(budget uint64) bool {
	if budget == 0 {
		return w.req.Load() != nil || w.quit.Load()
	}
	return w.spinWaitRequestFrom(readSystemCounter(), budget)
}

func (w *vcpuWorker) spinWaitRequestFrom(start, budget uint64) bool {
	if budget == 0 {
		return w.req.Load() != nil || w.quit.Load()
	}
	for i := 1; ; i++ {
		if w.req.Load() != nil || w.quit.Load() {
			return true
		}
		cpuYield()
		if i&63 == 0 && readSystemCounter()-start >= budget {
			return false
		}
	}
}

// nextRequest waits for a request. It returns nil when the worker must exit.
// After an idle gap (> handoffBurstWindow), burstStreak resets and the worker
// uses workerColdSpin (4us) so periodic heartbeat mini-bursts do not burn
// 40us before parking. Once handoffBurstThreshold consecutive requests arrive
// within handoffBurstWindow (including mid-latency 4us..40us bursts or
// cold-wake transitions), it promotes to workerSpin (40us).
func (w *vcpuWorker) nextRequest() *switchReq {
	return w.nextRequestWith(*activeHandoffPolicy.Load())
}

func (w *vcpuWorker) nextRequestWith(p handoffPolicy) *switchReq {
	var waitStart uint64
	for {
		if r := w.req.Swap(nil); r != nil {
			if waitStart == 0 || readSystemCounter()-waitStart <= p.burstWindow {
				if w.burstStreak < handoffBurstThreshold {
					w.burstStreak++
				}
			} else {
				w.burstStreak = 0
			}
			return r
		}
		if w.quit.Load() {
			return nil
		}
		now := readSystemCounter()
		if waitStart == 0 {
			waitStart = now
		}
		budget := p.workerCold
		if w.burstStreak >= handoffBurstThreshold {
			budget = p.workerSpin
			if p.yieldInterval != 0 && now-w.hotSince >= p.yieldInterval {
				// The budget still counts from now, so a slow yield parks
				// the worker.
				w.hotSince = now
				runtime.Gosched()
			}
		} else {
			w.hotSince = now
		}
		if w.spinWaitRequestFrom(now, budget) {
			waitStart = 0
			continue
		}
		w.asleep.Store(true)
		if w.req.Load() == nil && !w.quit.Load() {
			<-w.wake
		}
		w.asleep.Store(false)
		w.hotSince = readSystemCounter()
	}
}

// spinWaitDone polls r.done directly for up to budget counter ticks.
func (r *switchReq) spinWaitDone(budget uint64) bool {
	if budget == 0 {
		return r.done.Load() != 0
	}
	return r.spinWaitDoneFrom(readSystemCounter(), budget)
}

func (r *switchReq) spinWaitDoneFrom(start, budget uint64) bool {
	if budget == 0 {
		return r.done.Load() != 0
	}
	for i := 1; ; i++ {
		if r.done.Load() != 0 {
			return true
		}
		cpuYield()
		if i&63 == 0 && readSystemCounter()-start >= budget {
			return false
		}
	}
}

// await waits for the worker to finish a request. When submit had to wake a
// parked worker OS thread on a cold Context (wokeWorker && !hot), await parks
// immediately instead of spinning while the host kernel schedules the worker
// thread. Once handoffBurstThreshold consecutive quick slices complete within
// handoffBurstWindow, it promotes to callerSpin (40us) so sustained syscall
// bursts and multi-thread ping-pong avoid caller-side wakeups.
//
// A hot caller yields before it spins in two cases. In the first case it woke
// the worker: the wake-up usually put the worker goroutine in the run queue of
// the P of the caller, and the yield hands that P over. In the second case the
// caller was hot for handoffYieldInterval without a park.
func (r *switchReq) await(wokeWorker bool) {
	r.awaitWith(wokeWorker, *activeHandoffPolicy.Load())
}

func (r *switchReq) awaitWith(wokeWorker bool, p handoffPolicy) {
	now := readSystemCounter()
	refreshHandoffPolicy(now)
	if r.burstStreak > 0 && now-r.lastDoneTick > p.burstWindow {
		r.burstStreak = 0
	}
	hot := r.burstStreak >= handoffBurstThreshold
	if !hot {
		r.hotSince = now
	}
	if wokeWorker && !hot {
		if r.done.Load() != 0 {
			if r.burstStreak < handoffBurstThreshold {
				r.burstStreak++
			}
			r.lastDoneTick = now
			return
		}
		r.parked.Store(1)
		for r.done.Load() == 0 {
			<-r.wake
		}
		r.parked.Store(0)
		end := readSystemCounter()
		if end-now <= p.burstWindow {
			if r.burstStreak < handoffBurstThreshold {
				r.burstStreak++
			}
		} else {
			r.burstStreak = 0
		}
		r.lastDoneTick = end
		r.hotSince = end
		return
	}
	budget := p.callerCold
	if hot {
		budget = p.callerSpin
		if wokeWorker || (p.yieldInterval != 0 && now-r.hotSince >= p.yieldInterval) {
			// The budget still counts from now, so a slow yield parks the
			// caller.
			r.hotSince = now
			runtime.Gosched()
		}
	}
	if r.spinWaitDoneFrom(now, budget) {
		if r.burstStreak < handoffBurstThreshold {
			r.burstStreak++
		}
		r.lastDoneTick = now
		return
	}
	parkStart := readSystemCounter()
	r.parked.Store(1)
	for r.done.Load() == 0 {
		<-r.wake
	}
	r.parked.Store(0)
	end := readSystemCounter()
	if end-parkStart <= p.burstWindow {
		if r.burstStreak < handoffBurstThreshold {
			r.burstStreak++
		}
	} else {
		r.burstStreak = 0
	}
	r.lastDoneTick = end
	r.hotSince = end
}

// finish publishes the result of a request.
func (r *switchReq) finish() {
	r.done.Store(1)
	if r.parked.Load() != 0 {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// run is the worker goroutine.
func (w *vcpuWorker) run(ready chan<- error, wg *sync.WaitGroup, record func(error)) {
	defer wg.Done()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := w.initVCPU(); err != nil {
		ready <- err
		return
	}
	ready <- nil
	for {
		r := w.nextRequest()
		if r == nil {
			break
		}
		r.info, r.at, r.err = w.runSwitch(r)
		r.finish()
	}
	w.exited.Store(true)
	w.failPending()
	w.destroyed.Store(true)
	if err := hvVCPUDestroy(w.id); err != nil {
		record(fmt.Errorf("hvf: destroy vCPU %d: %w", w.id, err))
	}
}

// errInterruptedWait reports that an interrupt ended a wait for a worker.
var errInterruptedWait = errors.New("hvf: interrupted while waiting for a vCPU")

type workerGrant struct {
	w     *vcpuWorker
	err   error
	retry bool
}

type workerWaiter struct {
	ch   chan workerGrant
	ptID uint64
}

// workerPool owns the vCPU workers of a VM.
//
// When runnable guest threads do not exceed vCPUs (waiterCount == 0), acquire
// and release never lock mu. Acquire claims the Context's sticky lastWorker or
// an idle slot with one busy CAS; release swaps busy to false and reads
// waiterCount.
//
// A Dekker barrier prevents lost wakeups between release and acquire-wait:
//   - release:      (R1) w.busy.Swap(false), then (R2) p.waiterCount.Load().
//   - acquire-wait: (A1) p.waiterCount.Add(1) under mu, then (A2) drainWaitersLocked().
//
// Either A2 sees w idle and wakes waiters[0], or R2 sees waiterCount > 0 and
// wakeWaiters acquires mu to drain waiters.
type workerPool struct {
	vm  *vmState
	max int
	// slots[i] is the worker with CommPage i. Readers need no lock.
	slots [kernelCommPages]atomic.Pointer[vcpuWorker]

	// fence is the target of the full barrier that memoryBarrier runs first.
	fence atomic.Uint64

	// Read-mostly hot atomics padded away from mu to avoid false sharing on
	// 128-byte Apple Silicon cache lines.
	_           [128]byte
	stopping    atomic.Bool
	waiterCount atomic.Int32
	highSlot    atomic.Int32
	// directRetry is the counter value at which a thread may again try to
	// create a direct vCPU. Zero means now.
	directRetry atomic.Uint64
	// serving is set while the pool has a worker. Direct vCPUs run only then, so
	// a guest without a vCPU always has a worker to wait for.
	serving atomic.Bool
	_       [128]byte

	mu        sync.Mutex
	freeSlots []int
	// directReserve is the number of slots that only pool workers use, and
	// direct counts the vCPUs of direct_darwin.go.
	directReserve int
	// nextVictim is the slot where preemptNext starts its search.
	nextVictim int
	lendSlice  time.Duration
	waitSlice  time.Duration // See preemptNext.
	direct     int
	started    int  // Workers that finished startup and run.
	starting   int  // Workers currently executing start or startFn.
	clamped    bool // Framework returned hvErrNoRes; limit tracks started.
	limit      int  // vCPU limit that ConcurrencyCount reports.
	waiters    []workerWaiter
	errs       []error
	wg         sync.WaitGroup

	// startFn overrides worker creation in unit tests; nil in production.
	startFn func(slot int) (*vcpuWorker, error)
}

func (p *workerPool) init(vm *vmState, max int) {
	p.vm = vm
	p.max = max
	p.limit = max
	p.directReserve = min(max/2, runtime.GOMAXPROCS(0))
	p.lendSlice = directLendSlice
	p.waitSlice = directLendSlice
	for i := max - 1; i >= 0; i-- {
		p.freeSlots = append(p.freeSlots, i)
	}
}

func (p *workerPool) record(err error) {
	p.mu.Lock()
	p.errs = append(p.errs, err)
	p.mu.Unlock()
}

func (p *workerPool) raiseHighSlot(slot int) {
	want := int32(slot + 1)
	for {
		cur := p.highSlot.Load()
		if cur >= want {
			return
		}
		if p.highSlot.CompareAndSwap(cur, want) {
			return
		}
	}
}

// tryClaimForPT claims an idle worker without locking mu. It prefers a worker
// whose lastPT matches ptID to keep TTBR0 and TLB entries warm, and otherwise
// picks the least recently used idle worker.
func (p *workerPool) tryClaimForPT(ptID uint64) *vcpuWorker {
	n := int(p.highSlot.Load())
	var (
		fallback    *vcpuWorker
		fallbackUse uint64
	)
	for i := range n {
		w := p.slots[i].Load()
		if w == nil || w.busy.Load() {
			continue
		}
		if w.lastPT.Load() == ptID {
			if w.busy.CompareAndSwap(false, true) {
				return w
			}
			continue
		}
		use := w.lastUse.Load()
		if fallback == nil || use < fallbackUse {
			fallback = w
			fallbackUse = use
		}
	}
	if fallback == nil {
		return nil
	}
	if fallback.busy.CompareAndSwap(false, true) {
		return fallback
	}
	for i := range n {
		w := p.slots[i].Load()
		if w != nil && !w.busy.Load() && w.busy.CompareAndSwap(false, true) {
			return w
		}
	}
	return nil
}

// tryClaimFast tries the Context's sticky lastWorker first before scanning
// started slots. When sticky hits, only that worker's cache line is written.
func (p *workerPool) tryClaimFast(c *Context, ptID uint64) *vcpuWorker {
	if w := c.hw.lastWorker; w != nil && !w.busy.Load() && w.lastPT.Load() == ptID {
		if w.busy.CompareAndSwap(false, true) {
			return w
		}
	}
	return p.tryClaimForPT(ptID)
}

// drainWaitersLocked hands idle workers to waiting callers in strict FIFO order.
//
// Preconditions: p.mu is held.
func (p *workerPool) drainWaitersLocked() {
	for len(p.waiters) > 0 && !p.stopping.Load() {
		w := p.tryClaimForPT(p.waiters[0].ptID)
		if w == nil {
			return
		}
		p.popWaiterLocked().ch <- workerGrant{w: w}
	}
}

// popWaiterLocked removes the oldest waiter. The queue is not empty.
func (p *workerPool) popWaiterLocked() workerWaiter {
	waiter := p.waiters[0]
	p.waiters[0] = workerWaiter{}
	p.waiters = p.waiters[1:]
	if len(p.waiters) == 0 {
		p.waiters = nil
	}
	p.waiterCount.Add(-1)
	return waiter
}

// retryWaiterLocked wakes one parked waiter so it can use a returned slot.
func (p *workerPool) retryWaiterLocked() {
	if len(p.waiters) == 0 || p.stopping.Load() {
		return
	}
	p.popWaiterLocked().ch <- workerGrant{retry: true}
}

func (p *workerPool) wakeWaiters() {
	p.mu.Lock()
	p.drainWaitersLocked()
	p.mu.Unlock()
}

// acquire returns an idle worker, preferring c's sticky lastWorker or one whose
// lastPT matches ptID. If no idle worker exists, acquire starts one while slots
// remain or waits in FIFO order. An interrupt returns errInterruptedWait.
func (p *workerPool) acquire(c *Context, ptID uint64) (*vcpuWorker, error) {
	for {
		if p.stopping.Load() {
			return nil, errPlatformClosed
		}
		// Lock-free fast path when no waiters are queued.
		if p.waiterCount.Load() == 0 {
			if w := p.tryClaimFast(c, ptID); w != nil {
				if p.stopping.Load() {
					w.busy.Swap(false)
					return nil, errPlatformClosed
				}
				return w, nil
			}
		}

		p.mu.Lock()
		if p.stopping.Load() {
			p.mu.Unlock()
			return nil, errPlatformClosed
		}
		p.drainWaitersLocked()
		if len(p.waiters) == 0 {
			if w := p.tryClaimFast(c, ptID); w != nil {
				p.mu.Unlock()
				return w, nil
			}
		}
		if n := len(p.freeSlots); n > 0 {
			slot := p.freeSlots[n-1]
			p.freeSlots = p.freeSlots[:n-1]
			// Register the worker before the lock ends: stop waits for it, so
			// the VM cannot disappear under hv_vcpu_create. This call counts too.
			// A failed worker ends first, and a restart must not free its slot
			// before this call does.
			p.starting++
			p.wg.Add(2)
			p.mu.Unlock()
			var (
				w   *vcpuWorker
				err error
			)
			if p.startFn != nil {
				w, err = p.startFn(slot)
			} else {
				w, err = p.start(slot)
			}
			if err == nil {
				regErr := p.registerStarted(slot, w)
				p.wg.Done()
				if regErr != nil {
					return nil, regErr
				}
				return w, nil
			}
			p.mu.Lock()
			p.wg.Done() // stop cannot pass restart before this lock ends.
			p.starting--
			code, isHV := hvCode(err)
			if isHV && code == hvErrNoRes && (p.started > 0 || p.starting > 0) {
				// The framework refused another vCPU while other workers exist
				// or are starting. Stop creating workers and wait for a release.
				p.freeSlots = nil
				p.clamped = true
				if p.started > 0 {
					p.limit = p.started
				}
				p.mu.Unlock()
				continue
			}
			p.freeSlots = append(p.freeSlots, slot)
			if p.started == 0 && p.starting == 0 && len(p.waiters) > 0 {
				// No workers exist or remain in flight, so fail parked waiters.
				for i, waiter := range p.waiters {
					waiter.ch <- workerGrant{err: err}
					p.waiters[i] = workerWaiter{}
				}
				p.waiters = nil
				p.waiterCount.Store(0)
			} else {
				p.retryWaiterLocked()
			}
			p.mu.Unlock()
			return nil, err
		}
		if p.started == 0 && p.starting == 0 {
			p.mu.Unlock()
			return nil, errPlatformClosed
		}
		ch := make(chan workerGrant, 1)
		p.waiters = append(p.waiters, workerWaiter{ch: ch, ptID: ptID})
		p.waiterCount.Add(1)
		// Dekker re-scan paired with release's Swap(false) and waiterCount.Load().
		p.drainWaitersLocked()
		p.mu.Unlock()

		tick := time.NewTicker(p.waitSlice)
		var g workerGrant
		granted, interrupted := false, false
		for !granted && !interrupted {
			select {
			case g = <-ch:
				granted = true
			case <-c.hw.waitIntr:
				interrupted = true
			case <-tick.C:
				p.preemptNext(ch)
			}
		}
		tick.Stop()
		if granted {
			if g.retry {
				continue
			}
			if g.err != nil {
				return nil, g.err
			}
			if g.w == nil {
				return nil, errPlatformClosed
			}
			return g.w, nil
		}
		if p.cancelWait(ch) {
			if c.interrupted.CompareAndSwap(true, false) {
				return nil, errInterruptedWait
			}
			continue // A stale wake token: wait again.
		}
		// A grant was delivered before cancellation: honor it.
		g = <-ch
		if g.retry {
			if c.interrupted.CompareAndSwap(true, false) {
				return nil, errInterruptedWait
			}
			continue
		}
		if g.err != nil {
			return nil, g.err
		}
		if g.w != nil {
			return g.w, nil
		}
		return nil, errPlatformClosed
	}
}

// preemptNext preempts one running guest if ch belongs to the oldest waiter. Each
// waiter calls it after each time slice without a vCPU, and only the head of the
// queue has an effect. The preempted guest may just have left the vCPU. Its next
// Switch call then returns early, which the platform interface allows. A kernel
// preempts only its own tasks, so without this step the guests of one kernel could
// hold every vCPU while a guest of another kernel waits.
func (p *workerPool) preemptNext(ch chan workerGrant) {
	p.mu.Lock()
	if len(p.waiters) == 0 || p.waiters[0].ch != ch || p.stopping.Load() {
		p.mu.Unlock()
		return
	}
	var victim *Context
	for range p.max {
		w := p.slots[p.nextVictim].Load()
		p.nextVictim = (p.nextVictim + 1) % p.max
		if w != nil && w.curPT.Load() != nil {
			if victim = w.runner.Load(); victim != nil {
				break
			}
		}
	}
	p.mu.Unlock()
	if victim != nil {
		victim.Preempt()
	}
}

// cancelWait removes ch from the waiter list. It reports false when release
// or stop already removed it.
func (p *workerPool) cancelWait(ch chan workerGrant) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, w := range p.waiters {
		if w.ch == ch {
			copy(p.waiters[i:], p.waiters[i+1:])
			p.waiters[len(p.waiters)-1] = workerWaiter{}
			p.waiters = p.waiters[:len(p.waiters)-1]
			if len(p.waiters) == 0 {
				p.waiters = nil
			}
			p.waiterCount.Add(-1)
			return true
		}
	}
	return false
}

// release returns a worker to the idle state and wakes the longest-waiting
// Switch in FIFO order when waiters are queued.
func (p *workerPool) release(w *vcpuWorker, ptID uint64) {
	if w.direct {
		return // Its thread lent it. See lend.
	}
	w.lastPT.Store(ptID)
	w.lastUse.Store(readSystemCounter())
	w.busy.Swap(false)
	if p.waiterCount.Load() > 0 && !p.stopping.Load() {
		p.wakeWaiters()
	}
}

// registerStarted publishes a newly started busy worker into slot.
func (p *workerPool) registerStarted(slot int, w *vcpuWorker) error {
	p.slots[slot].Store(w)
	p.raiseHighSlot(slot)
	p.mu.Lock()
	p.starting--
	p.started++
	p.serving.Store(true)
	if p.clamped || p.limit < p.started {
		p.limit = p.started
	}
	stopping := p.stopping.Load()
	p.mu.Unlock()
	if stopping {
		// stop scanned the slots before this worker appeared.
		w.quit.Store(true)
		w.poke()
		return errPlatformClosed
	}
	return nil
}

// start creates a worker and its vCPU on a new locked thread. The caller has
// added the worker to the wait group and registers it via registerStarted.
func (p *workerPool) start(slot int) (*vcpuWorker, error) {
	w := &vcpuWorker{
		vm:   p.vm,
		slot: slot,
		comm: &p.vm.kernel.comm[slot],
		wake: make(chan struct{}, 1),
	}
	w.busy.Store(true)
	ready := make(chan error, 1)
	go w.run(ready, &p.wg, p.record)
	if err := <-ready; err != nil {
		return nil, err
	}
	return w, nil
}

// stop ends every worker and waits until each destroyed its vCPU. It returns
// errThreadsKeepVCPUs when threads keep direct vCPUs. None of them runs a guest.
func (p *workerPool) stop() error {
	p.mu.Lock()
	p.stopping.Store(true)
	for i, waiter := range p.waiters {
		waiter.ch <- workerGrant{err: errPlatformClosed}
		p.waiters[i] = workerWaiter{}
	}
	p.waiters = nil
	p.waiterCount.Store(0)
	p.reapExitedLocked()
	p.mu.Unlock()

	for i := range p.slots[:p.max] {
		if w := p.slots[i].Load(); w != nil {
			w.quit.Store(true)
			w.cancel()
			w.poke()
		}
	}
	p.wg.Wait()

	p.mu.Lock()
	err := errors.Join(p.errs...)
	p.mu.Unlock()
	if err != nil {
		return err
	}
	// The quit flag ends the Switch calls on direct vCPUs.
	p.awaitIdle()
	if p.directCount() > 0 {
		return errThreadsKeepVCPUs
	}
	return nil
}

// awaitIdle returns when no vCPU of a stopped pool runs a Switch call.
func (p *workerPool) awaitIdle() {
	for i := range p.slots[:p.max] {
		w := p.slots[i].Load()
		for w != nil && !w.destroyed.Load() && w.curPT.Load() != nil {
			w.cancel()
			runtime.Gosched()
		}
	}
}

// restart makes a stopped pool usable again. Threads that kept their direct
// vCPUs continue to own them.
func (p *workerPool) restart() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reapExitedLocked()
	p.freeSlots = p.freeSlots[:0]
	for i := p.max - 1; i >= 0; i-- {
		if w := directRecords[i].w.Load(); w != nil && w.vm == p.vm {
			w.quit.Store(false)
			continue
		}
		p.slots[i].Store(nil)
		p.freeSlots = append(p.freeSlots, i)
	}
	p.started, p.limit, p.clamped = 0, p.max, false
	p.serving.Store(false)
	p.directRetry.Store(0)
	p.stopping.Store(false)
}

// quiesce stops every vCPU that runs pt with a translation older than the
// current generation.
func (p *workerPool) quiesce(pt *stage1Tables) {
	target := pt.tlbGen.Load()
	for i := range p.slots[:p.max] {
		if w := p.slots[i].Load(); w != nil {
			w.quiesce(pt, target)
		}
	}
}

// memoryBarrier returns after every vCPU that runs guest code has left the
// guest at least once. A vCPU outside the guest needs no kick: its next entry
// comes after the call began.
//
// WHY: Hypervisor.framework documents no memory ordering for hv_vcpus_exit, so
// the ordering comes from the atomics around hv_vcpu_run. A vCPU that exits
// runs exits.Add after hv_vcpu_run returned, and the program order of that
// thread covers its guest accesses. A vCPU that enters runs inGuest.Swap before
// hv_vcpu_run, and a read-modify-write with acquire and release ordering keeps
// the guest accesses after it. The caller runs a full barrier before it reads
// any vCPU state. Per vCPU, either the caller reads inGuest as false before the
// entry swap, so the entry orders the guest after the call began, or it reads
// true and waits for an exit that follows its barrier.
func (p *workerPool) memoryBarrier() {
	p.fence.Add(1)
	type pending struct {
		w     *vcpuWorker
		exits uint64
	}
	var buf [kernelCommPages]pending
	waits := buf[:0]
	for i := range p.slots[:p.max] {
		w := p.slots[i].Load()
		if w == nil {
			continue
		}
		exits := w.exits.Load()
		if !w.inGuest.Load() {
			continue
		}
		w.cancel()
		waits = append(waits, pending{w, exits})
	}
	for _, c := range waits {
		c.w.awaitExit(c.exits)
	}
}

// memoryBarrier implements Platform.GlobalMemoryBarrier.
func (v *vmState) memoryBarrier() {
	v.pool.memoryBarrier()
}

// quiesce implements the Unmap guarantee: after it returns, no vCPU
// translates through a descriptor that was valid before the call.
func (v *vmState) quiesce(pt *stage1Tables) {
	v.pool.quiesce(pt)
}

// retire frees a page table after no vCPU can run it.
func (v *vmState) retire(pt *stage1Tables) {
	pt.markDead()
	v.pool.quiesce(pt)
	pt.release()
}

// concurrency returns the number of vCPUs that any thread can use. An idle thread
// can keep each other vCPU.
func (v *vmState) concurrency() int {
	v.pool.mu.Lock()
	defer v.pool.mu.Unlock()
	return min(v.pool.limit, v.pool.directReserve)
}

func (p *workerPool) startedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.started
}

// switchContext runs one guest slice of c on a pooled vCPU.
func (v *vmState) switchContext(ctx context.Context, mm platform.MemoryManager, c *Context, as *AddressSpace, ac *arch.Context64) (*linux.SignalInfo, hostarch.AccessType, error) {
	r := &c.hw.req
	r.ctx, r.mm, r.c, r.as, r.ac = ctx, mm, c, as, ac
	defer r.clear()
	if v.switchDirect(c, r) {
		return r.info, r.at, r.err
	}
	// Only a direct vCPU is lent. See switchDirect.
	defer c.takeInterruptKind()
	ptID := as.pt.id
	w, err := v.pool.acquire(c, ptID)
	if err != nil {
		if errors.Is(err, errInterruptedWait) {
			return nil, hostarch.NoAccess, platform.ErrContextInterrupt
		}
		return nil, hostarch.NoAccess, err
	}
	// Publish the worker before the request. Interrupt then either cancels this
	// worker or sets the flag that the worker tests before it enters the guest.
	c.hw.lastWorker = w
	c.hw.worker.Store(w)

	r.done.Store(0)
	woke := w.submit(r)
	r.await(woke)

	c.hw.worker.Store(nil)
	v.pool.release(w, ptID)

	return r.info, r.at, r.err
}

// clear drops the references of a finished request.
func (r *switchReq) clear() {
	r.ctx, r.mm, r.c, r.as, r.ac, r.info, r.err = nil, nil, nil, nil, nil, nil, nil
}
