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

package whpx

import (
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/arch"
)

func setupCounterFake(fb *fakeBackend, host *atomic.Uint64, guestFn func(index uint32, h uint64) uint64, voffFn func() (uint64, bool)) {
	fb.getErr = func(index uint32) error {
		h := host.Add(100)
		g := guestFn(index, h)
		vp := fb.vps[index]
		if vp != nil {
			vp.mu.Lock()
			if runtime.GOARCH == "arm64" {
				vp.regs[a64RegCntvct] = [2]uint64{g, 0}
			} else {
				vp.regs[x64RegTsc] = [2]uint64{g, 0}
				if voffFn != nil {
					if voff, ok := voffFn(); ok {
						vp.regs[x64RegTscVirtualOffset] = [2]uint64{voff, 0}
					}
				}
			}
			vp.mu.Unlock()
		}
		return nil
	}
}

func TestCounterCalibrationSucceedsWithConstantOffset(t *testing.T) {
	const wantOffset int64 = -1_000_000_000_000
	fb := newFakeBackend()
	var host atomic.Uint64
	host.Store(2_000_000_000_000)

	setupCounterFake(fb, &host, func(_ uint32, h uint64) uint64 {
		return uint64(int64(h) + wantOffset)
	}, func() (uint64, bool) {
		v := wantOffset
		return uint64(v), true
	})

	opts := testOptions()
	opts.skipCounterCalib = false
	opts.hostCounter = func() uint64 { return host.Add(10) }
	opts.counterCalibWait = func() { host.Add(10_000_000) }

	p, err := newPlatform(fb, opts)
	if err != nil {
		t.Fatalf("newPlatform: %v", err)
	}
	defer func() {
		if err := p.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	if !p.SupportsHostVDSO() {
		t.Fatal("SupportsHostVDSO() = false, want true")
	}
	off, gen, ok := p.GuestCounterState()
	if !ok || gen != 1 {
		t.Fatalf("GuestCounterState() = (%d, %d, %v), want ok=true gen=1", off, gen, ok)
	}
	if absDiffInt64(off, wantOffset) > 1000 {
		t.Fatalf("calibrated offset = %d, want ~%d", off, wantOffset)
	}
}

func TestCounterCalibrationFailsClosedOnScaledFrequency(t *testing.T) {
	fb := newFakeBackend()
	var host atomic.Uint64
	host.Store(5_000_000_000)
	base := host.Load()

	// Guest counter advances at 0.90x host rate (10% frequency scaling).
	setupCounterFake(fb, &host, func(_ uint32, h uint64) uint64 {
		return (h - base) * 9 / 10
	}, nil)

	opts := testOptions()
	opts.skipCounterCalib = false
	opts.hostCounter = func() uint64 { return host.Add(10) }
	opts.counterCalibWait = func() { host.Add(10_000_000) }

	p, err := newPlatform(fb, opts)
	if err != nil {
		t.Fatalf("newPlatform: %v", err)
	}
	defer func() {
		if err := p.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	if p.SupportsHostVDSO() {
		t.Fatal("SupportsHostVDSO() = true on 0.90x scaled counter, want false")
	}
	if _, _, ok := p.GuestCounterState(); ok {
		t.Fatal("GuestCounterState() ok = true on scaled counter, want false")
	}
}

func TestCounterCalibrationFailsClosedOnErrorAndUnsafeRange(t *testing.T) {
	t.Run("getRegs_error", func(t *testing.T) {
		fb := newFakeBackend()
		var inCalib atomic.Bool
		fb.getErr = func(uint32) error {
			if inCalib.Load() {
				return errors.New("access denied")
			}
			return nil
		}
		opts := testOptions()
		opts.skipCounterCalib = false
		opts.hostCounter = func() uint64 {
			inCalib.Store(true)
			return 1000
		}
		opts.counterCalibWait = func() {}
		p, err := newPlatform(fb, opts)
		if err != nil {
			t.Fatalf("newPlatform: %v", err)
		}
		defer p.Close()
		if p.SupportsHostVDSO() {
			t.Fatal("SupportsHostVDSO() = true when getRegs fails, want false")
		}
	})

	t.Run("near_int64_wrap", func(t *testing.T) {
		fb := newFakeBackend()
		var host atomic.Uint64
		host.Store(1_000_000_000)
		// Place guest counter near math.MaxInt64 so signed delta wrap could occur.
		nearWrap := uint64(math.MaxInt64 - 1000)
		setupCounterFake(fb, &host, func(_ uint32, h uint64) uint64 {
			return nearWrap + (h - 1_000_000_000)
		}, nil)
		opts := testOptions()
		opts.skipCounterCalib = false
		opts.hostCounter = func() uint64 { return host.Add(10) }
		opts.counterCalibWait = func() { host.Add(10_000_000) }
		p, err := newPlatform(fb, opts)
		if err != nil {
			t.Fatalf("newPlatform: %v", err)
		}
		defer p.Close()
		if p.SupportsHostVDSO() {
			t.Fatal("SupportsHostVDSO() = true near int64 wrap, want false")
		}
	})
}

func TestCounterCalibrationRejectsNoisyBracket(t *testing.T) {
	const wantOffset int64 = -1_000_000_000_000
	fb := newFakeBackend()
	var host atomic.Uint64
	host.Store(2_000_000_000_000)

	// Each getRegs takes 1,000,000 ticks out of a 10,000,000-tick calibration
	// span (10% > 1/20 cap), so calibration must fail closed.
	fb.getErr = func(index uint32) error {
		h := host.Add(1_000_000)
		g := uint64(int64(h) + wantOffset)
		vp := fb.vps[index]
		if vp != nil {
			vp.mu.Lock()
			if runtime.GOARCH == "arm64" {
				vp.regs[a64RegCntvct] = [2]uint64{g, 0}
			} else {
				vp.regs[x64RegTsc] = [2]uint64{g, 0}
			}
			vp.mu.Unlock()
		}
		return nil
	}

	opts := testOptions()
	opts.skipCounterCalib = false
	opts.hostCounter = func() uint64 { return host.Add(10) }
	opts.counterCalibWait = func() { host.Add(10_000_000) }

	p, err := newPlatform(fb, opts)
	if err != nil {
		t.Fatalf("newPlatform: %v", err)
	}
	defer p.Close()

	if p.SupportsHostVDSO() {
		t.Fatal("SupportsHostVDSO() = true with 10% bracket noise, want false")
	}
	if reason := p.counterCalibReason(); reason == "" || reason == "ok" {
		t.Fatalf("counterCalibReason() = %q, want non-empty failure reason", reason)
	}
}

func TestSecondaryVPUnsynchronizedCounterDisablesVDSO(t *testing.T) {
	t.Run("vp1_fails_closed_at_startup", func(t *testing.T) {
		const vp0Offset int64 = -500_000_000_000
		// 1 ms skew at 24 MHz (24,000 cycles) or 1 ms at 2 GHz (2,000,000 cycles):
		// must fail closed on both architectures during newPlatform before VDSO
		// parameters can ever be published.
		vp1Skew := int64(2_000_000)
		if runtime.GOARCH == "arm64" {
			vp1Skew = 24_000
		}
		fb := newFakeBackend()
		var host atomic.Uint64
		host.Store(1_000_000_000_000)

		setupCounterFake(fb, &host, func(index uint32, h uint64) uint64 {
			off := vp0Offset
			if index > 0 {
				off += vp1Skew
			}
			return uint64(int64(h) + off)
		}, nil)

		opts := testOptions()
		opts.processors = 2
		opts.skipCounterCalib = false
		opts.hostCounter = func() uint64 { return host.Add(10) }
		opts.counterCalibWait = func() { host.Add(10_000_000) }

		p, err := newPlatform(fb, opts)
		if err != nil {
			t.Fatalf("newPlatform: %v", err)
		}
		defer p.Close()

		if p.SupportsHostVDSO() {
			t.Fatal("SupportsHostVDSO() = true with unsynchronized VP 1 at startup, want false")
		}
		_, gen, ok := p.GuestCounterState()
		if ok || gen < 2 {
			t.Fatalf("GuestCounterState() = (_, %d, %v), want gen >= 2 and ok = false", gen, ok)
		}
	})

	t.Run("vp2_fails_closed_on_lazy_create", func(t *testing.T) {
		const vp0Offset int64 = -500_000_000_000
		const vp2Skew int64 = 50_000_000
		fb := newFakeBackend()
		var host atomic.Uint64
		host.Store(1_000_000_000_000)

		setupCounterFake(fb, &host, func(index uint32, h uint64) uint64 {
			off := vp0Offset
			if index >= 2 {
				off += vp2Skew
			}
			return uint64(int64(h) + off)
		}, nil)

		opts := testOptions()
		opts.processors = 3
		opts.skipCounterCalib = false
		opts.hostCounter = func() uint64 { return host.Add(10) }
		opts.counterCalibWait = func() { host.Add(10_000_000) }

		p, err := newPlatform(fb, opts)
		if err != nil {
			t.Fatalf("newPlatform: %v", err)
		}
		defer p.Close()
		if !p.SupportsHostVDSO() {
			t.Fatal("SupportsHostVDSO() = false when VP 0 and VP 1 match, want true")
		}

		v0, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		defer p.release(v0)
		v1, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		defer p.release(v1)
		v2, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		defer p.release(v2)

		if p.SupportsHostVDSO() {
			t.Fatal("SupportsHostVDSO() remained true after creating unsynchronized VP 2, want false")
		}
		_, gen, ok := p.GuestCounterState()
		if ok || gen < 2 {
			t.Fatalf("GuestCounterState() = (_, %d, %v), want gen >= 2 and ok = false", gen, ok)
		}
	})

	if runtime.GOARCH == "amd64" {
		t.Run("x64_virtual_offset_mismatch", func(t *testing.T) {
			const vp0Offset int64 = -500_000_000_000
			fb := newFakeBackend()
			var host atomic.Uint64
			host.Store(1_000_000_000_000)
			fb.getErr = func(index uint32) error {
				h := host.Add(100)
				vp := fb.vps[index]
				if vp != nil {
					vp.mu.Lock()
					vp.regs[x64RegTsc] = [2]uint64{uint64(int64(h) + vp0Offset), 0}
					voff := vp0Offset
					if index > 0 {
						voff += 500 // small mismatch caught only by exact register check
					}
					vp.regs[x64RegTscVirtualOffset] = [2]uint64{uint64(voff), 0}
					vp.mu.Unlock()
				}
				return nil
			}
			opts := testOptions()
			opts.processors = 2
			opts.skipCounterCalib = false
			opts.hostCounter = func() uint64 { return host.Add(10) }
			opts.counterCalibWait = func() { host.Add(10_000_000) }

			p, err := newPlatform(fb, opts)
			if err != nil {
				t.Fatalf("newPlatform: %v", err)
			}
			defer p.Close()
			if p.SupportsHostVDSO() {
				t.Fatal("SupportsHostVDSO() = true despite VP 1 TSC virtual offset mismatch, want false")
			}
		})
	}
}

func TestCheckCounterDriftDetectsHostSleepShift(t *testing.T) {
	var offset atomic.Int64
	offset.Store(-200_000_000_000)
	var host atomic.Uint64
	host.Store(500_000_000_000)

	fb := newFakeBackend()
	setupCounterFake(fb, &host, func(_ uint32, h uint64) uint64 {
		return uint64(int64(h) + offset.Load())
	}, nil)

	opts := testOptions()
	opts.processors = 1
	opts.skipCounterCalib = false
	opts.hostCounter = func() uint64 { return host.Add(10) }
	opts.counterCalibWait = func() { host.Add(10_000_000) }

	p, err := newPlatform(fb, opts)
	if err != nil {
		t.Fatalf("newPlatform: %v", err)
	}
	defer p.Close()

	off1, gen1, ok1 := p.GuestCounterState()
	if !ok1 || gen1 != 1 {
		t.Fatalf("initial GuestCounterState = (%d, %d, %v), want gen=1 ok=true", off1, gen1, ok1)
	}

	// Simulate host sleep shifting offset by +100,000,000 cycles (~50 ms).
	newOff := offset.Add(100_000_000)
	p.CheckCounterDrift()

	off2, gen2, ok2 := p.GuestCounterState()
	if !ok2 || gen2 != 2 {
		t.Fatalf("post-shift GuestCounterState = (%d, %d, %v), want gen=2 ok=true", off2, gen2, ok2)
	}
	if absDiffInt64(off2, newOff) > 1000 {
		t.Fatalf("shifted offset = %d, want ~%d", off2, newOff)
	}

	// When the only VP is busy, CheckCounterDrift arms counterCheckDue instead of blocking.
	v0, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	p.CheckCounterDrift()
	if !p.counterCheckDue.Load() {
		t.Error("counterCheckDue = false when all VPs busy, want true")
	}
	p.release(v0)
}

func TestCounterCalibrationIndependentAcrossPlatforms(t *testing.T) {
	makePlat := func(wantOff int64) *Platform {
		fb := newFakeBackend()
		var host atomic.Uint64
		host.Store(4_000_000_000_000)
		setupCounterFake(fb, &host, func(_ uint32, h uint64) uint64 {
			return uint64(int64(h) + wantOff)
		}, nil)
		opts := testOptions()
		opts.skipCounterCalib = false
		opts.hostCounter = func() uint64 { return host.Add(10) }
		opts.counterCalibWait = func() { host.Add(10_000_000) }
		p, err := newPlatform(fb, opts)
		if err != nil {
			t.Fatalf("newPlatform: %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}

	pA := makePlat(-1_000_000_000_000)
	pB := makePlat(-3_000_000_000_000)

	offA, _, okA := pA.GuestCounterState()
	offB, _, okB := pB.GuestCounterState()
	if !okA || !okB {
		t.Fatalf("platforms ok = (%v, %v), want both true", okA, okB)
	}
	if absDiffInt64(offA, -1_000_000_000_000) > 1000 || absDiffInt64(offB, -3_000_000_000_000) > 1000 {
		t.Fatalf("offsets leaked across platforms: pA=%d pB=%d", offA, offB)
	}
}

func newCounterTestArchContext(p *Platform) *arch.Context64 {
	if p.arm64 {
		return arch.New(arch.ARM64)
	}
	ac := arch.New(arch.AMD64)
	img := make([]byte, max(p.fpSize, xsaveLegacySize))
	copy(img, acImage(ac))
	if len(img) >= xsaveOffXstateBV+8 {
		binary.LittleEndian.PutUint64(img[xsaveOffXstateBV:], xcr0Legacy)
	}
	*ac.FloatingPointData() = img
	return ac
}

// TestCheckCounterDriftPreservesFPOwnership verifies that CheckCounterDrift
// prefers unowned idle VPs and evicts foreign FP owners under p.mu -> fpMu
// before touching v.regs, preventing both Switch loadFP failures on multi-VP
// partitions and data races with concurrent Context.PullFullState.
func TestCheckCounterDriftPreservesFPOwnership(t *testing.T) {
	const wantOffset int64 = -250_000_000_000
	var host atomic.Uint64
	host.Store(1_000_000_000_000)

	fb := newFakeBackend()
	setupCounterFake(fb, &host, func(_ uint32, h uint64) uint64 {
		return uint64(int64(h) + wantOffset)
	}, nil)

	opts := testOptions()
	opts.processors = 2
	opts.skipCounterCalib = false
	opts.hostCounter = func() uint64 { return host.Add(10) }
	opts.counterCalibWait = func() { host.Add(10_000_000) }

	p, err := newPlatform(fb, opts)
	if err != nil {
		t.Fatalf("newPlatform: %v", err)
	}
	defer func() {
		if err := p.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	owner := newContext(p)
	ac := newCounterTestArchContext(p)
	defer owner.Release()

	// Part 1: When v0 has resident FP state and v1 is idle without FP owner,
	// CheckCounterDrift must prefer v1 and leave owner's FP state on v0.
	v0, err := p.acquire(owner)
	if err != nil {
		t.Fatalf("acquire v0: %v", err)
	}
	if err := owner.ensureFP(v0, ac); err != nil {
		p.release(v0)
		t.Fatalf("ensureFP(v0): %v", err)
	}
	p.release(v0)

	p.CheckCounterDrift()
	if fpWhere(owner.fpWhere.Load()) != fpOnVP || owner.fpVP.Load() != v0 {
		t.Fatalf("CheckCounterDrift evicted owner from v0 despite idle unowned v1")
	}

	// Part 2: Run CheckCounterDrift concurrently with owner acquiring a VP,
	// calling ensureFP (which fails fatally if fpOnVP points to another VP),
	// and calling PullFullState (which reads v.regs on arm64 under owner.fpMu).
	// Also hold a second context busy intermittently so CheckCounterDrift must
	// evict owner's FP state from v0.
	blocker := newContext(p)
	defer blocker.Release()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	errCh := make(chan error, 4)

	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				p.CheckCounterDrift()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 200 {
			if i%3 == 0 {
				vb, err := p.acquire(blocker)
				if err != nil {
					errCh <- err
					return
				}
				p.CheckCounterDrift()
				p.release(vb)
			}
			v, err := p.acquire(owner)
			if err != nil {
				errCh <- err
				return
			}
			if err := owner.ensureFP(v, ac); err != nil {
				p.release(v)
				errCh <- err
				return
			}
			p.release(v)
			if err := owner.PullFullState(nil, ac); err != nil {
				errCh <- err
				return
			}
		}
		close(stop)
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent CheckCounterDrift/ensureFP/PullFullState failed: %v", err)
	}
}
