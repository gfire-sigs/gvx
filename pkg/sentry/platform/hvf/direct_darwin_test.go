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
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// startPool runs one Switch, which starts the first pool worker. Later Switch
// calls create direct vCPUs.
func startPool(t *testing.T, plat *Platform) {
	t.Helper()
	// A busy host can need more than directDrainTimeout to visit each thread, and
	// Close then keeps the VM.
	plat.vm.pool.drainTimeout = 10 * time.Second
	g := newGuest(t, plat, insnSVC0)
	if sig, _, err := g.switchOnce(); sig != nil || err != nil {
		t.Fatalf("first Switch = (%v, %v), want a syscall", sig, err)
	}
	if started, direct := plat.vm.pool.startedCount(), plat.vm.pool.directCount(); started != 1 || direct != 0 {
		t.Fatalf("after the first Switch: %d workers and %d direct vCPUs, want 1 and 0", started, direct)
	}
}

// syscallOnce runs the system call of a newGuest(insnSVC0) guest again.
func syscallOnce(g *guest) error {
	g.regs().Pc = uint64(guestCodeAddr)
	if sig, _, err := g.switchOnce(); sig != nil || err != nil {
		return fmt.Errorf("Switch = (%v, %w), want a syscall", sig, err)
	}
	return nil
}

func TestSwitchRunsOnTheVCPUOfItsThread(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	g := newGuest(t, plat, insnSVC0)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i := range 100 {
		if err := syscallOnce(g); err != nil {
			t.Fatalf("Switch %d: %v", i, err)
		}
	}
	if started, direct := plat.vm.pool.startedCount(), plat.vm.pool.directCount(); started != 1 || direct != 1 {
		t.Errorf("%d workers and %d direct vCPUs, want 1 and 1", started, direct)
	}
}

func TestThreadExitDestroysItsVCPU(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	g := newGuest(t, plat, insnSVC0)
	// More threads than vCPUs exit, so a leaked vCPU exhausts the slots.
	for i := range 2 * kernelCommPages {
		done := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			for onMainThread() {
				// Go parks the main thread and does not end it.
				runtime.UnlockOSThread()
				time.Sleep(time.Millisecond)
				runtime.LockOSThread()
			}
			err := syscallOnce(g)
			if err == nil && currentDirectRecord(mustSymbols(t)) == nil {
				err = errors.New("the thread has no vCPU")
			}
			done <- err
			// No unlock: the thread exits.
		}()
		if err := <-done; err != nil {
			t.Fatalf("thread %d: %v", i, err)
		}
		waitDirectCount(t, plat, 0)
	}
}

func onMainThread() bool {
	const rtldDefault = ^uintptr(1) // (void *)-2
	name := []byte("pthread_main_np\x00")
	fn, _, _ := darwinSyscall6(addrOfDlsym(), rtldDefault, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0, 0)
	r1, _, _ := darwinSyscall6(fn, 0, 0, 0, 0, 0, 0)
	return uint32(r1) == 1
}

func mustSymbols(t *testing.T) *hvSymbols {
	s, err := loadSymbols()
	if err != nil {
		t.Error(err)
	}
	return s
}

func waitDirectCount(t *testing.T, plat *Platform, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for plat.vm.pool.directCount() != want {
		if time.Now().After(deadline) {
			t.Fatalf("directCount() = %d, want %d", plat.vm.pool.directCount(), want)
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// More guests than vCPUs run at the same time. Close must find each thread that
// owns a vCPU, and the next Platform needs all of them destroyed.
func TestCloseDestroysTheVCPUsOfAllThreads(t *testing.T) {
	requireHypervisor(t)
	for i := range 5 {
		plat, err := New()
		if err != nil {
			t.Fatalf("iteration %d: New: %v", i, err)
		}
		startPool(t, plat)
		var wg sync.WaitGroup
		guests := make([]*guest, 2*kernelCommPages)
		for j := range guests {
			guests[j] = newGuest(t, plat, insnSVC0)
		}
		for j := range guests {
			wg.Go(func() {
				for range 200 {
					if err := syscallOnce(guests[j]); err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
		wg.Wait()
		if plat.vm.pool.directCount() == 0 {
			t.Errorf("iteration %d: no thread owns a vCPU", i)
		}
		for _, g := range guests {
			g.as.Release()
		}
		if err := plat.Close(); err != nil {
			t.Fatalf("iteration %d: Close: %v", i, err)
		}
		if vmGlobal.idle != nil {
			t.Fatalf("iteration %d: Close left the VM alive", i)
		}
	}
}

func TestCloseStopsGuestsOnDirectVCPUs(t *testing.T) {
	requireHypervisor(t)
	plat, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, plat)
	results := make([]<-chan switchResult, 0, 4)
	for range cap(results) {
		g := newGuest(t, plat, insnBSelf)
		results = append(results, g.switchAsync())
		waitInGuest(t, g.ctx)
	}
	if err := plat.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, r := range results {
		if got := receive(t, r); !errors.Is(got.err, errPlatformClosed) {
			t.Errorf("Switch = (%v, %v), want errPlatformClosed", got.sig, got.err)
		}
	}
}

// A blocked thread keeps its vCPU, so the VM outlives Close. The next Platform
// uses that VM, and its Close destroys the VM when the thread is free.
func TestBlockedThreadKeepsTheVMForTheNextPlatform(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	first.vm.pool.drainTimeout = directDrainTimeout
	g := newGuest(t, first, insnSVC0)
	ran, leave, left := make(chan error, 1), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(left)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ran <- syscallOnce(g)
		<-leave
	}()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	old := g.as // It stays alive after Close.
	mem := alignedMem(hostPageSize)
	fr := memmap.FileRange{Start: 0, End: hostPageSize}
	if err := first.Close(); err != nil {
		t.Errorf("Close with a blocked thread = %v, want nil", err)
	}
	if err := old.MapFile(guestDataAddr, &testFile{mem: mem}, fr, hostarch.Read, false); err == nil {
		t.Error("MapFile after Close succeeded")
	}
	if as, err := first.NewAddressSpace(platform.AddressSpaceOptions{}); err == nil {
		t.Errorf("NewAddressSpace after Close = %v, want an error", as)
	}
	if n := first.vm.regions.regionCount(); n != 0 {
		t.Errorf("%d Stage-2 regions remain after Close, want 0", n)
	}
	if err := syscallOnce(g); !errors.Is(err, errPlatformClosed) {
		t.Errorf("Switch after Close = %v, want errPlatformClosed", err)
	}

	next, err := New()
	if err != nil {
		t.Fatalf("New with a blocked thread: %v", err)
	}
	if next.vm != first.vm {
		t.Error("New did not use the VM of the blocked thread")
	}
	h := newGuest(t, next, insnSVC0)
	for i := range 100 {
		if err := syscallOnce(h); err != nil {
			t.Fatalf("Switch %d on the second Platform: %v", i, err)
		}
	}
	// The tables of the old address space name memory of the first Platform.
	if err := syscallOnce(g); !errors.Is(err, errPlatformClosed) {
		t.Errorf("Switch of an old address space = %v, want errPlatformClosed", err)
	}
	if err := old.MapFile(guestDataAddr, &testFile{mem: mem}, fr, hostarch.Read, false); err == nil {
		t.Error("MapFile of an old address space succeeded")
	}
	old.Release()
	close(leave)
	<-left
	h.as.Release()
	if err := next.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if vmGlobal.idle != nil {
		t.Error("Close left the VM alive after the thread was free")
	}
}

// holdDirectVCPUs creates direct vCPUs on n threads that then stay blocked. The
// returned function lets the threads exit or continue.
func holdDirectVCPUs(t *testing.T, plat *Platform, n int) (leave func(exit bool)) {
	t.Helper()
	ran, cont := make(chan error), make(chan bool)
	var wg sync.WaitGroup
	for range n {
		g := newGuest(t, plat, insnSVC0)
		wg.Go(func() {
			runtime.LockOSThread()
			for onMainThread() {
				runtime.UnlockOSThread()
				time.Sleep(time.Millisecond)
				runtime.LockOSThread()
			}
			ran <- syscallOnce(g)
			if !<-cont {
				runtime.UnlockOSThread()
			}
		})
	}
	for range n {
		if err := <-ran; err != nil {
			t.Fatal(err)
		}
	}
	return func(exit bool) {
		for range n {
			cont <- exit
		}
		wg.Wait()
	}
}

// limitDirect leaves n slots for direct vCPUs and reserve slots for the pool.
func limitDirect(t *testing.T, plat *Platform, n, reserve int) {
	t.Helper()
	p := &plat.vm.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started != 1 || p.direct != 0 {
		t.Fatalf("%d workers and %d direct vCPUs, want 1 and 0", p.started, p.direct)
	}
	p.freeSlots = p.freeSlots[len(p.freeSlots)-n-reserve+1:]
	p.directReserve = reserve - 1 // One reserved slot already has a worker.
}

func TestSlotsOfExitedThreadsServeNewThreads(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	limitDirect(t, plat, 2, 2)
	leave := holdDirectVCPUs(t, plat, 4) // Two threads get no vCPU of their own.
	if got := plat.vm.pool.directCount(); got != 2 {
		t.Fatalf("directCount() = %d, want 2", got)
	}
	leave(true)
	g := newGuest(t, plat, insnSVC0)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	deadline := time.Now().Add(10 * time.Second)
	for currentDirectRecord(mustSymbols(t)) == nil {
		if time.Now().After(deadline) {
			t.Fatal("a new thread got no vCPU after the owners exited")
		}
		if err := syscallOnce(g); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
}

// Blocked threads own every direct vCPU. More guests than workers then spin, and
// the preemption of the kernel must let each one run.
func TestPreemptionServesGuestsBesideIdleOwners(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	limitDirect(t, plat, 3, 3)
	leave := holdDirectVCPUs(t, plat, 3)
	defer leave(false)
	const guests = 6
	if n := plat.ConcurrencyCount(); n >= guests || n > 3 {
		t.Fatalf("ConcurrencyCount() = %d, want at most the 3 vCPUs of the pool", n)
	}
	var runs [guests]atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	spinners := make([]*guest, guests)
	for i := range spinners {
		g := newGuest(t, plat, insnBSelf)
		spinners[i] = g
		wg.Go(func() {
			for !stop.Load() {
				if _, _, err := g.switchOnce(); !errors.Is(err, platform.ErrContextInterrupt) {
					t.Errorf("Switch = %v, want ErrContextInterrupt", err)
					return
				}
				runs[i].Add(1)
			}
		})
	}
	served := func() bool {
		for i := range runs {
			if runs[i].Load() < 3 {
				return false
			}
		}
		return true
	}
	for deadline := time.Now().Add(10 * time.Second); !served(); {
		if time.Now().After(deadline) {
			t.Error("a guest did not run beside idle owners of vCPUs")
			break
		}
		time.Sleep(time.Millisecond)
		for _, g := range spinners {
			if g.ctx.hw.worker.Load() != nil {
				g.ctx.Preempt()
			}
		}
	}
	stop.Store(true)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			for _, g := range spinners {
				g.ctx.Interrupt()
			}
		}
	}
}

// The only vCPUs beside one worker belong to threads that spin in the guest. A
// preempted owner must run the waiting guests, not only its own.
func TestPreemptedOwnersLendTheirVCPUs(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	limitDirect(t, plat, 2, 1)
	hog := newGuest(t, plat, insnBSelf)
	owner := make([]*guest, 2)
	owned := make([]<-chan switchResult, 2)
	for i := range owner {
		owner[i] = newGuest(t, plat, insnBSelf)
		owned[i] = owner[i].switchAsync()
		waitInGuest(t, owner[i].ctx)
	}
	hogged := hog.switchAsync() // It takes the worker.
	waitInGuest(t, hog.ctx)

	waiter := newGuest(t, plat, insnSVC0)
	res := waiter.switchAsync()
	waitForWaiter(t, plat)
	owner[0].ctx.Preempt()
	if got := receive(t, res); got.sig != nil || got.err != nil {
		t.Errorf("Switch of the waiter = (%v, %v), want a syscall", got.sig, got.err)
	}
	owner[1].ctx.Interrupt()
	hog.ctx.Interrupt()
	for _, r := range append(owned, hogged) {
		if got := receive(t, r); !errors.Is(got.err, platform.ErrContextInterrupt) {
			t.Errorf("Switch = (%v, %v), want ErrContextInterrupt", got.sig, got.err)
		}
	}
}

// The guest that borrows a vCPU never leaves by itself. The owner must get its
// vCPU back after a time slice, and at once when it receives an interrupt.
func TestOwnerOfALentVCPUStaysInterruptible(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	limitDirect(t, plat, 1, 1)
	owner, hog := newGuest(t, plat, insnBSelf), newGuest(t, plat, insnBSelf)
	rounds := []bool{false, true, false, true} // Whether an interrupt follows.

	// The owner stays on the thread of its vCPU for all rounds.
	next, owned := make(chan struct{}), make(chan switchResult, 1)
	defer close(next)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for range next {
			sig, at, err := owner.switchOnce()
			owned <- switchResult{sig: sig, at: at, err: err}
		}
	}()
	next <- struct{}{}
	waitInGuest(t, owner.ctx)
	hogged := hog.switchAsync()
	waitInGuest(t, hog.ctx)

	for i, interrupt := range rounds {
		// A guest of an earlier round can hold a stale wake token. It then leaves
		// the queue for a moment, and this test preempts the owner only once.
		borrower := newGuest(t, plat, insnBSelf)
		borrowed := borrower.switchAsync()
		waitForWaiter(t, plat)
		// Only the interrupt can end the loan of an interrupt round.
		plat.vm.pool.lendSlice = directLendSlice
		if interrupt {
			plat.vm.pool.lendSlice = time.Hour
		}
		owner.ctx.Preempt()
		if interrupt {
			waitInGuest(t, borrower.ctx)
			owner.ctx.Interrupt()
		}
		for name, res := range map[string]<-chan switchResult{"owner": owned, "borrower": borrowed} {
			if got := receive(t, res); !errors.Is(got.err, platform.ErrContextInterrupt) {
				t.Fatalf("round %d: Switch of the %s = (%v, %v), want ErrContextInterrupt", i, name, got.sig, got.err)
			}
		}
		// An interrupt that came during the loan is still pending.
		next <- struct{}{}
		if interrupt {
			if got := receive(t, owned); !errors.Is(got.err, platform.ErrContextInterrupt) {
				t.Fatalf("round %d: Switch after the interrupt = (%v, %v), want ErrContextInterrupt", i, got.sig, got.err)
			}
			next <- struct{}{}
		}
		waitInGuest(t, owner.ctx)
	}
	owner.ctx.Interrupt()
	hog.ctx.Interrupt()
	receive(t, owned)
	receive(t, hogged)
}

// waitForWaiter returns when a guest waits for a vCPU.
func waitForWaiter(t *testing.T, plat *Platform) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); plat.vm.pool.waiterCount.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the guest did not wait for a vCPU")
		}
		runtime.Gosched()
	}
}

// A signal must reach its task at once, so only a preemption lends the vCPU.
func TestInterruptDoesNotLendTheVCPU(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(fmt.Sprintf("stale=%t", stale), func(t *testing.T) {
			plat := newTestPlatform(t)
			startPool(t, plat)
			limitDirect(t, plat, 1, 1)
			plat.vm.pool.lendSlice = time.Hour
			owner, hog, waiter := newGuest(t, plat, insnBSelf), newGuest(t, plat, insnBSelf), newGuest(t, plat, insnBSelf)
			if stale {
				// This preemption ends before the guest runs.
				owner.ctx.Preempt()
				if _, _, err := owner.switchOnce(); !errors.Is(err, platform.ErrContextInterrupt) {
					t.Fatalf("Switch = %v, want ErrContextInterrupt", err)
				}
			}
			owned := owner.switchAsync()
			waitInGuest(t, owner.ctx)
			hogged := hog.switchAsync()
			waitInGuest(t, hog.ctx)
			waited := waiter.switchAsync()
			waitForWaiter(t, plat)

			owner.ctx.Interrupt()
			if got := receive(t, owned); !errors.Is(got.err, platform.ErrContextInterrupt) {
				t.Errorf("Switch = (%v, %v), want ErrContextInterrupt", got.sig, got.err)
			}
			waiter.ctx.Interrupt()
			hog.ctx.Interrupt()
			receive(t, waited)
			receive(t, hogged)
		})
	}
}

// The interrupt of the owner arrives before the owner knows its borrower.
func TestPendingInterruptEndsALoan(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	limitDirect(t, plat, 1, 1)
	plat.vm.pool.lendSlice = time.Hour
	owner, hog, borrower := newGuest(t, plat, insnSVC0), newGuest(t, plat, insnBSelf), newGuest(t, plat, insnBSelf)
	syms := mustSymbols(t)
	next, ran, lent := make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ran <- syscallOnce(owner)
		<-next
		rec := currentDirectRecord(syms)
		rec.inUse.Swap(1)
		owner.ctx.interrupted.Store(true)
		plat.vm.pool.lend(owner.ctx, rec.w.Load())
		rec.inUse.Store(0)
		close(lent)
	}()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	hogged := hog.switchAsync()
	waitInGuest(t, hog.ctx)
	borrowed := borrower.switchAsync()
	waitForWaiter(t, plat)
	close(next)
	if got := receive(t, borrowed); !errors.Is(got.err, platform.ErrContextInterrupt) {
		t.Errorf("Switch of the borrower = (%v, %v), want ErrContextInterrupt", got.sig, got.err)
	}
	<-lent
	hog.ctx.Interrupt()
	receive(t, hogged)
}

func TestInterruptReachesADirectVCPU(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	for range 200 {
		g := newGuest(t, plat, insnBSelf)
		r := g.switchAsync()
		waitInGuest(t, g.ctx)
		g.ctx.Interrupt()
		if got := receive(t, r); !errors.Is(got.err, platform.ErrContextInterrupt) {
			t.Fatalf("Switch = (%v, %v), want ErrContextInterrupt", got.sig, got.err)
		}
	}
}

// The scheduler reuses the thread that became idle last, so the owner of the vCPU
// is the last idle thread that a new goroutine gets.
func TestCloseReachesTheThreadThatIsIdleLongest(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	leave := holdDirectVCPUs(t, plat, 1)
	const others = 400
	var ready, done sync.WaitGroup
	ready.Add(others)
	release := make(chan struct{})
	for range others {
		done.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ready.Done()
			<-release
		})
	}
	ready.Wait()
	leave(false)
	time.Sleep(20 * time.Millisecond) // The owner becomes idle first.
	close(release)
	done.Wait()
	time.Sleep(20 * time.Millisecond)
	if err := plat.vm.pool.drainDirect(directDrainTimeout); err != nil {
		t.Errorf("drainDirect = %v, want each idle thread to give up its vCPU", err)
	}
}

// One owner stays blocked, so each Close searches all idle threads. The search
// must not add many threads to a process with many busy ones.
func TestCloseAddsFewThreadsBesideABlockedOwner(t *testing.T) {
	requireHypervisor(t)
	const pinned, closes = 300, 8
	var ready, done sync.WaitGroup
	ready.Add(pinned)
	release := make(chan struct{})
	for range pinned {
		done.Go(func() {
			// These threads are in a blocking call, as host I/O is.
			var p [2]int
			if err := syscall.Pipe(p[:]); err != nil {
				t.Error(err)
				ready.Done()
				return
			}
			go func() {
				<-release
				_ = syscall.Close(p[1])
			}()
			ready.Done()
			_, _ = syscall.Read(p[0], make([]byte, 1))
			_ = syscall.Close(p[0])
		})
	}
	ready.Wait()
	time.Sleep(20 * time.Millisecond)

	var leave func(bool)
	first := uint64(0)
	var counts []uint64
	for i := range closes {
		plat, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			startPool(t, plat)
			plat.vm.pool.drainTimeout = directDrainTimeout
			leave = holdDirectVCPUs(t, plat, 1)
			first = threadCount()
		}
		start := time.Now()
		if err := plat.Close(); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 4*directDrainTimeout {
			t.Errorf("Close %d took %v", i, d)
		}
		counts = append(counts, threadCount())
	}
	if vmGlobal.idle == nil {
		t.Error("Close destroyed the VM of a blocked owner")
	}
	added := int64(threadCount() - first)
	t.Logf("%d threads at first, then after each Close: %d", first, counts)
	if most := int64(closes * 3 * 3 * directDrainBatch); added > most {
		t.Errorf("%d closes added %d threads, want at most %d", closes, added, most)
	}
	leave(true)
	close(release)
	done.Wait()
	last, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := last.Close(); err != nil {
		t.Error(err)
	}
}

func TestDrainAfterTheDeadlineStartsNoVisitor(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	leave := holdDirectVCPUs(t, plat, 1)
	defer leave(false)
	before := runtime.NumGoroutine()
	plat.vm.pool.drainRound(time.Now())
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("drainRound started %d goroutines after its deadline", after-before)
	}
}

// failingUnmap reports an error for each Stage-2 region that it unmaps.
type failingUnmap struct{ hvBackend }

var errUnmapForTest = errors.New("unmap refused by the test")

func (b failingUnmap) unmapIPA(gpa uint64, size uintptr) error {
	return errors.Join(errUnmapForTest, b.hvBackend.unmapIPA(gpa, size))
}

// A blocked thread keeps the VM, and the VM may still map guest memory. No later
// Platform may use it.
func TestVMThatKeepsMappingsIsNotUsedAgain(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	first.vm.pool.drainTimeout = directDrainTimeout
	leave := holdDirectVCPUs(t, first, 1)
	first.vm.regions.setBackend(failingUnmap{})
	if err := first.Close(); !errors.Is(err, errUnmapForTest) {
		t.Errorf("Close = %v, want the unmap error", err)
	}
	if next, err := New(); err == nil {
		t.Error("New used a VM that still maps guest memory")
		_ = next.Close()
	} else if !errors.Is(err, errUnmapForTest) {
		t.Errorf("New = %v, want the unmap error", err)
	}
	leave(true)

	// The backend did unmap the regions, so later tests can use the VM.
	vmGlobal.Lock()
	vmGlobal.deathErr, vmGlobal.idle = nil, first.vm
	vmGlobal.Unlock()
	last, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := last.Close(); err != nil {
		t.Error(err)
	}
}
