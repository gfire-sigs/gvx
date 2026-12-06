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

//go:build windows

package whpx

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// These tests run guest code in a real partition. They skip when the host has
// no hypervisor. Other hosts never run them.

const guestCodeAddr = 0x400000

func init() {
	// arch.New builds the floating-point state of the host. On amd64 that
	// reads the CPUID feature set, which must exist before the first test.
	cpuid.Initialize()
}

// realMem holds the host memory that the guest of each real platform maps.
var (
	realMemMu sync.Mutex
	realMem   = map[*Platform][][]byte{}
)

func newRealPlatform(t *testing.T) *Platform {
	t.Helper()
	p, err := New()
	if errors.Is(err, ErrUnsupported) {
		t.Skipf("no Windows Hypervisor Platform: %v", err)
	}
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		realMemMu.Lock()
		defer realMemMu.Unlock()
		for _, mem := range realMem[p] {
			if err := p.be.freeHost(mem); err != nil {
				t.Error(err)
			}
		}
		delete(realMem, p)
	})
	return p
}

// realGuest maps code at guestCodeAddr and returns a context that runs it.
func realGuest(t *testing.T, p *Platform, code []byte) (*Context, *fakeMM, *arch.Context64) {
	t.Helper()
	as := newTestAS(t, p)
	mem, err := p.be.allocHost(ptSlabSize)
	if err != nil {
		t.Fatal(err)
	}
	// The partition keeps the mapping of mem until Close, so newRealPlatform
	// frees the memory after Close.
	realMemMu.Lock()
	realMem[p] = append(realMem[p], mem)
	realMemMu.Unlock()
	copy(mem, code)
	if err := as.mapHost(guestCodeAddr, mem[:pageSize], hostarch.AccessType{Read: true, Execute: true}); err != nil {
		t.Fatal(err)
	}
	c := p.NewContext(nil).(*Context)
	t.Cleanup(c.Release)
	deadline := time.AfterFunc(5*time.Second, c.Interrupt)
	t.Cleanup(func() { deadline.Stop() })
	ac := arch.New(arch.Host)
	setGuestEntry(ac, guestCodeAddr)
	return c, &fakeMM{as: as}, ac
}

func TestRealPlatformLifecycle(t *testing.T) {
	p := newRealPlatform(t)
	if p.ConcurrencyCount() < 1 || p.MapUnit() != 2<<20 {
		t.Errorf("concurrency %d, map unit %d", p.ConcurrencyCount(), p.MapUnit())
	}
	if runtime.GOARCH == "arm64" && !p.arm64 {
		t.Error("an arm64 build runs the amd64 path")
	}
}

func TestRealSyscallRoundTrip(t *testing.T) {
	p := newRealPlatform(t)
	c, mm, ac := realGuest(t, p, guestSyscallCode)
	for range 3 {
		sig, _, err := c.Switch(nil, mm, ac, -1)
		if err != nil || sig != nil {
			t.Fatalf("Switch returned %v, %v", sig, err)
		}
		checkSyscallExit(t, ac)
		// Run the same instruction again.
		setGuestEntry(ac, guestCodeAddr)
	}
}

func TestRealPageFault(t *testing.T) {
	p := newRealPlatform(t)
	c, mm, ac := realGuest(t, p, guestFaultCode)
	sig, at, err := c.Switch(nil, mm, ac, -1)
	if !errors.Is(err, platform.ErrContextSignal) || sig == nil {
		t.Fatalf("Switch returned %v, %v", sig, err)
	}
	if sig.Signo != int32(linux.SIGSEGV) || sig.Code != hvcommon.SegvMapErr || !at.Read {
		t.Errorf("signal %d code %d access %+v", sig.Signo, sig.Code, at)
	}
}

func TestRealInterruptStopsALoop(t *testing.T) {
	p := newRealPlatform(t)
	c, mm, ac := realGuest(t, p, guestLoopCode)
	done := make(chan error, 1)
	go func() {
		_, _, err := c.Switch(nil, mm, ac, -1)
		done <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			if !errors.Is(err, platform.ErrContextInterrupt) {
				t.Fatalf("Switch returned %v", err)
			}
			return
		default:
			c.Interrupt()
			runtime.Gosched()
		}
	}
	t.Fatal("Interrupt did not stop a spinning WHPX guest within 10s")
}

func TestRealConcurrentAcquireSerializesVPCreation(t *testing.T) {
	for iter := range 10 {
		t.Run(fmt.Sprintf("iter_%d", iter), func(t *testing.T) {
			p := newRealPlatform(t)
			workers := min(p.ConcurrencyCount(), 8)
			if workers < 2 {
				t.Skip("at least two virtual processors are required")
			}
			type guestRunner struct {
				c  *Context
				mm *fakeMM
				ac *arch.Context64
			}
			runners := make([]guestRunner, workers)
			for i := range workers {
				c, mm, ac := realGuest(t, p, guestSyscallCode)
				runners[i] = guestRunner{c: c, mm: mm, ac: ac}
			}

			start := make(chan struct{})
			errs := make([]error, workers)
			var wg sync.WaitGroup
			for i := range workers {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					sig, _, err := runners[i].c.Switch(nil, runners[i].mm, runners[i].ac, -1)
					if err != nil {
						errs[i] = err
						return
					}
					if sig != nil {
						errs[i] = fmt.Errorf("unexpected guest signal %+v", sig)
					}
				}(i)
			}
			close(start)
			wg.Wait()

			for i, err := range errs {
				if err != nil {
					t.Fatalf("worker %d Switch: %v", i, err)
				}
				checkSyscallExit(t, runners[i].ac)
			}
		})
	}
}

func TestRealCounterCalibration(t *testing.T) {
	p := newRealPlatform(t)
	off, gen, ok := p.GuestCounterState()
	st := p.counterState.Load()
	var driftCycles uint64
	var exactOffset bool
	if st != nil {
		driftCycles = st.driftCycles
		exactOffset = st.exactOffset
	}
	t.Logf("WHPX counter calibration: SupportsHostVDSO=%v offset=%d gen=%d ok=%v exact=%v driftCycles=%d reason=%q",
		p.SupportsHostVDSO(), off, gen, ok, exactOffset, driftCycles, p.counterCalibReason())
	if !ok {
		return
	}
	v, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatalf("acquire VP: %v", err)
	}
	h, g, br, sampled := p.sampleVPCounter(v)
	p.release(v)
	if !sampled {
		t.Fatal("sampleVPCounter failed on calibrated partition")
	}
	measured := int64(g - h)
	diff := absDiffInt64(measured, off)
	t.Logf("WHPX counter spot-check: host=%d guest=%d bracket=%d measuredOffset=%d diff=%d",
		h, g, br, measured, diff)
	// Allow up to 2 ms of jitter (~40x the 50 us drift budget) on shared CI VMs.
	if diff > driftCycles*40+br {
		t.Errorf("guest counter offset drifted by %d cycles immediately after startup", diff)
	}

	// Verify the actual Ring-3 RDTSC (amd64) or EL0 MRS CNTVCT_EL0 (arm64)
	// instruction executed inside a real guest agrees with hostCounter + offset.
	c, mm, ac := realGuest(t, p, guestReadCounterCode)
	hostBefore := p.readHostTicks()
	sig, _, err := c.Switch(nil, mm, ac, -1)
	hostAfter := p.readHostTicks()
	if err != nil || sig != nil {
		t.Fatalf("guestReadCounterCode Switch: sig=%v err=%v", sig, err)
	}
	guestInsn := guestCounterResult(ac)
	slack := driftCycles*40 + (hostAfter - hostBefore)
	wantLo := int64(hostBefore) + off - int64(slack)
	wantHi := int64(hostAfter) + off + int64(slack)
	if int64(guestInsn) < wantLo || int64(guestInsn) > wantHi {
		t.Errorf("real guest counter instruction read %d, outside host+offset [%d, %d] (offset=%d)",
			guestInsn, wantLo, wantHi, off)
	}
}
