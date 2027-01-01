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
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// keepVM closes plat while a blocked thread owns a vCPU and opens the next
// Platform on the same VM.
func keepVM(t *testing.T, plat *Platform) *Platform {
	t.Helper()
	if err := plat.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	next, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if next.vm != plat.vm {
		t.Fatal("New did not use the kept VM")
	}
	return next
}

// A stopped vCPU can hold the registers of a guest that Close ended between two
// entries. The next Platform must not continue that guest.
func TestKeptVCPUDoesNotContinueTheOldGuest(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	old := newGuest(t, first, insnBSelf)
	const oldValue, newValue = 0x01d, 0x9e3
	old.regs().Regs[9] = oldValue
	step, done := make(chan *guest), make(chan error)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for g := range step {
			_, _, err := g.switchOnce()
			done <- err
		}
	}()
	defer close(step)
	warm := newGuest(t, first, insnSVC0)
	step <- warm
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// A cancellation that no one asked for leaves the guest mid-flight. When quit
	// comes before the next entry, the Switch call ends with the guest in the vCPU.
	var w *vcpuWorker
	for try := 0; w == nil; try++ {
		if try == 200000 {
			t.Fatal("no Switch ended with the guest in the vCPU")
		}
		step <- old
		waitInGuest(t, old.ctx)
		cur := old.ctx.hw.worker.Load()
		if !cur.direct {
			t.Fatal("the guest did not run on a direct vCPU")
		}
		cur.cancel()
		for range try % 2000 {
			cpuYield()
		}
		cur.quit.Store(true)
		cur.cancel()
		if err := <-done; !errors.Is(err, errPlatformClosed) {
			t.Fatalf("Switch = %v, want errPlatformClosed", err)
		}
		if cur.resume == resumeMidFlight {
			w = cur
			if !w.needsReset {
				t.Error("the vCPU would continue with the registers of the old guest")
			}
		}
		cur.quit.Store(false)
	}

	next := keepVM(t, first)
	g := newGuest(t, next, movz(3, 7), insnSVC0)
	g.regs().Regs[9] = newValue
	starter := newGuest(t, next, insnSVC0)
	if _, _, err := starter.switchOnce(); err != nil {
		t.Fatal(err)
	}
	step <- g
	select {
	case err := <-done:
		if x3, x9 := g.regs().Regs[3], g.regs().Regs[9]; err != nil || x3 != 7 || x9 != newValue {
			t.Errorf("Switch = %v with X3 = %d and X9 = %#x, want a syscall with 7 and %#x", err, x3, x9, newValue)
		}
	case <-time.After(2 * time.Second):
		t.Error("the vCPU continues the guest of the closed Platform")
		g.ctx.Interrupt()
		<-done
	}
	if err := next.Close(); err != nil {
		t.Error(err)
	}
}

// refusingUnmap leaves every Stage-2 region in place and records it.
type refusingUnmap struct {
	hvBackend
	kept map[uint64]uintptr
}

func (b refusingUnmap) unmapIPA(gpa uint64, size uintptr) error {
	b.kept[gpa] = size
	return errUnmapForTest
}

// unmapAgain removes the recorded regions from Stage-2.
func (b refusingUnmap) unmapAgain() error {
	var errs []error
	for gpa, size := range b.kept {
		errs = append(errs, hvVMUnmap(gpa, size))
	}
	return errors.Join(errs...)
}

// unmapFails removes the code and data pages of a guest while the backend refuses
// to, and closes plat. The refusal ends before Close when repaired is set.
func unmapFails(t *testing.T, plat *Platform, repaired bool) (refusingUnmap, error) {
	t.Helper()
	g := newGuest(t, plat, insnSVC0)
	be := refusingUnmap{kept: make(map[uint64]uintptr)}
	plat.vm.regions.setBackend(be)
	g.as.Unmap(guestCodeAddr, 2*pageSize4K)
	if len(be.kept) != 1 {
		t.Fatalf("Unmap tried to remove %d regions, want 1", len(be.kept))
	}
	if repaired {
		plat.vm.regions.setBackend(hvBackend{})
	}
	return be, plat.Close()
}

// A region that failed to unmap during the run still maps memory of its guest.
// Close removes it before another Platform uses the VM.
func TestCloseRepeatsAFailedUnmap(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	leave := holdDirectVCPUs(t, first, 1)
	defer leave(true)
	be, err := unmapFails(t, first, true)
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := hvVMMap(uintptr(unsafe.Pointer(unsafe.SliceData(alignedMem(hostPageSize)))), firstKey(be.kept), hostPageSize, hvMemoryRead); err != nil {
		t.Errorf("the guest physical range is still in use after Close: %v", err)
	} else if err := hvVMUnmap(firstKey(be.kept), hostPageSize); err != nil {
		t.Error(err)
	}
}

func firstKey(m map[uint64]uintptr) uint64 {
	for k := range m {
		return k
	}
	return 0
}

// When the region cannot be removed at all, no later Platform may use the VM.
func TestEarlierUnmapFailureKeepsTheVMFromReuse(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	leave := holdDirectVCPUs(t, first, 1)
	defer leave(true)
	be, err := unmapFails(t, first, false)
	if !errors.Is(err, errUnmapForTest) {
		t.Errorf("Close = %v, want the unmap error", err)
	}
	if next, err := New(); !errors.Is(err, errUnmapForTest) {
		t.Errorf("New = %v, want the unmap error", err)
		if err == nil {
			_ = next.Close()
		}
	}
	// Empty the VM, so later tests can use it.
	if err := be.unmapAgain(); err != nil {
		t.Error(err)
	}
	vmGlobal.Lock()
	vmGlobal.deathErr, vmGlobal.idle = nil, first.vm
	vmGlobal.Unlock()
}

// A closed Platform stays closed when another Platform uses its VM.
func TestClosedPlatformCreatesNoAddressSpace(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	leave := holdDirectVCPUs(t, first, 1)
	next := keepVM(t, first)
	if as, err := first.NewAddressSpace(platform.AddressSpaceOptions{}); !errors.Is(err, errPlatformClosed) {
		t.Errorf("NewAddressSpace = %v, want errPlatformClosed", err)
		if err == nil {
			as.Release()
		}
	}
	// NewAddressSpace can also race with Close and the next New.
	if _, err := newAddressSpace(next.vm, first.epoch); !errors.Is(err, errPlatformClosed) {
		t.Errorf("newAddressSpace for the former use of the VM = %v, want errPlatformClosed", err)
	}
	leave(true)
	if err := next.Close(); err != nil {
		t.Error(err)
	}
}

// The VM stays open for another Platform, but not for the closed one.
func TestClosedPlatformDoesNotUseASharedVM(t *testing.T) {
	first, other := newTestPlatform(t), newTestPlatform(t)
	g := newGuest(t, first, insnSVC0)
	if err := syscallOnce(g); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.NewAddressSpace(platform.AddressSpaceOptions{}); !errors.Is(err, errPlatformClosed) {
		t.Errorf("NewAddressSpace = %v, want errPlatformClosed", err)
	}
	if err := syscallOnce(g); !errors.Is(err, errPlatformClosed) {
		t.Errorf("Switch = %v, want errPlatformClosed", err)
	}
	if err := syscallOnce(newGuest(t, other, insnSVC0)); err != nil {
		t.Errorf("Switch on the open Platform: %v", err)
	}
}

// A loan can hand its request to the vCPU after the VM was opened again. The page
// tables of that request belong to the former use of the VM.
func TestLateRequestOfAnOldAddressSpaceFails(t *testing.T) {
	requireHypervisor(t)
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	startPool(t, first)
	old := newGuest(t, first, insnSVC0)
	ran, next, late := make(chan error), make(chan struct{}), make(chan error)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ran <- syscallOnce(old)
		<-next
		rec := currentDirectRecord(mustSymbols(t))
		rec.inUse.Swap(1)
		defer rec.inUse.Store(0)
		_, _, err := rec.w.Load().runSwitch(&switchReq{c: old.ctx, as: old.as, ac: old.ac})
		late <- err
	}()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	reopened := keepVM(t, first)
	close(next)
	if err := <-late; !errors.Is(err, errPlatformClosed) {
		t.Errorf("runSwitch = %v, want errPlatformClosed", err)
	}
	if err := reopened.Close(); err != nil {
		t.Error(err)
	}
}

// Close and the next New can run while a Switch call handles a worker that failed
// to start. The slot of that worker must become free once.
func TestFailedStartDuringRestartFreesItsSlotOnce(t *testing.T) {
	var p workerPool
	p.init(nil, 4)
	restarted := make(chan error, 1)
	p.startFn = func(int) (*vcpuWorker, error) {
		p.wg.Done()
		go func() {
			err := p.stop()
			p.restart()
			restarted <- err
		}()
		// A stop that does not wait can end before this loop sees it.
		for start := time.Now(); !p.stopping.Load() && time.Since(start) < time.Second; {
			runtime.Gosched()
		}
		time.Sleep(50 * time.Millisecond) // Time for a stop that does not wait.
		return nil, errors.New("no vCPU")
	}
	if _, err := p.acquire(newContext(nil), 1); err == nil {
		t.Error("acquire succeeded without a worker")
	}
	if err := <-restarted; err != nil {
		t.Error(err)
	}
	seen := make(map[int]bool)
	for _, slot := range p.freeSlots {
		if seen[slot] {
			t.Errorf("slot %d is free twice: %v", slot, p.freeSlots)
		}
		seen[slot] = true
	}
	if len(seen) != 4 {
		t.Errorf("free slots = %v, want 4", p.freeSlots)
	}
}

// A signal that arrives with a preemption must not wait for the end of a loan.
func TestSignalBesidePreemptionDoesNotLend(t *testing.T) {
	for _, signalFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("signalFirst=%t", signalFirst), func(t *testing.T) {
			plat := newTestPlatform(t)
			startPool(t, plat)
			limitDirect(t, plat, 1, 1)
			plat.vm.pool.lendSlice = time.Hour
			owner, hog, waiter := newGuest(t, plat, insnBSelf), newGuest(t, plat, insnBSelf), newGuest(t, plat, insnBSelf)
			owned := owner.switchAsync()
			waitInGuest(t, owner.ctx)
			hogged := hog.switchAsync()
			waitInGuest(t, hog.ctx)
			waited := waiter.switchAsync()
			waitForWaiter(t, plat)
			// Both arrive before the vCPU leaves the guest.
			if signalFirst {
				owner.ctx.signaled.Store(true)
				owner.ctx.interrupted.Store(true)
				owner.ctx.Preempt()
			} else {
				owner.ctx.preempted.Store(true)
				owner.ctx.Interrupt()
			}
			select {
			case <-owned:
			case <-time.After(2 * time.Second):
				t.Error("the signal waits for the borrower")
				owner.ctx.Interrupt()
				<-owned
			}
			waiter.ctx.Interrupt()
			hog.ctx.Interrupt()
			receive(t, waited)
			receive(t, hogged)
		})
	}
}

// The guests of one Platform hold every vCPU, and its kernel sees no reason to
// preempt them. A guest of another Platform must run anyway.
func TestGuestsOfTwoPlatformsShareTheVCPUs(t *testing.T) {
	busy, other := newTestPlatform(t), newTestPlatform(t)
	startPool(t, busy)
	limitDirect(t, busy, 1, 1)
	busy.vm.pool.waitSlice = directLendSlice
	hogs := make([]*guest, 2)
	var wg sync.WaitGroup
	var stop atomic.Bool
	var turns [2]atomic.Int64
	for i := range hogs {
		hogs[i] = newGuest(t, busy, insnBSelf)
		wg.Go(func() {
			for !stop.Load() {
				if _, _, err := hogs[i].switchOnce(); !errors.Is(err, platform.ErrContextInterrupt) {
					t.Errorf("Switch of guest %d = %v, want ErrContextInterrupt", i, err)
					return
				}
				turns[i].Add(1)
			}
		})
		waitInGuest(t, hogs[i].ctx)
	}
	// Only completed system calls count as progress.
	done := make(chan error, 1)
	var calls atomic.Int64
	g := newGuest(t, other, insnSVC0)
	go func() {
		for calls.Load() < 20 && !stop.Load() {
			if err := syscallOnce(g); err == nil {
				calls.Add(1)
			} else if !errors.Is(err, platform.ErrContextInterrupt) {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Errorf("the guest of the other Platform made %d system calls, want 20", calls.Load())
		stop.Store(true)
		g.ctx.Interrupt()
		<-done
	}
	stop.Store(true)
	for i := range hogs {
		hogs[i].ctx.Interrupt()
	}
	wg.Wait()
}

// Signals and preemptions arrive together while guests wait for a vCPU. No guest
// may stall. TestSignalBesidePreemptionDoesNotLend checks the effect of each.
func TestSignalsArriveBesidePreemptions(t *testing.T) {
	plat := newTestPlatform(t)
	startPool(t, plat)
	limitDirect(t, plat, 1, 1)
	plat.vm.pool.lendSlice = time.Millisecond
	stop, stopped := make(chan struct{}), make(chan struct{})
	guests := make([]*guest, 4)
	returns := make([]atomic.Int64, len(guests))
	var wg sync.WaitGroup
	var ended atomic.Bool
	for i := range guests {
		guests[i] = newGuest(t, plat, insnBSelf)
		wg.Go(func() {
			for !ended.Load() {
				if _, _, err := guests[i].switchOnce(); !errors.Is(err, platform.ErrContextInterrupt) {
					t.Errorf("Switch = %v, want ErrContextInterrupt", err)
					return
				}
				returns[i].Add(1)
			}
		})
	}
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, g := range guests {
				g.ctx.Preempt()
			}
			time.Sleep(50 * time.Microsecond)
		}
	}()
	for round := range 2000 {
		i := round % len(guests)
		before := returns[i].Load()
		guests[i].ctx.Interrupt()
		for deadline := time.Now().Add(5 * time.Second); returns[i].Load() == before; runtime.Gosched() {
			if time.Now().After(deadline) {
				t.Fatalf("round %d: the signal did not end a Switch call", round)
			}
		}
	}
	close(stop)
	<-stopped
	ended.Store(true)
	for _, g := range guests {
		g.ctx.Interrupt()
	}
	wg.Wait()
}
