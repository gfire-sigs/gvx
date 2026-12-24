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

package kernel

import (
	"encoding/binary"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

var (
	_ clockResetCounter   = (*sentrytime.PrimedCalibratedClocks)(nil)
	_ clockUpdatePreparer = (*sentrytime.PrimedCalibratedClocks)(nil)
)

func newTestVDSOParamPage(t *testing.T) *VDSOParamPage {
	t.Helper()
	fd, err := memutil.CreateMemFD("timekeeper-s2idle-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	f := os.NewFile(uintptr(fd), "timekeeper-s2idle-test")
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		_ = f.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	paramsRange, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	t.Cleanup(func() { mf.DecRef(paramsRange) })
	return NewVDSOParamPage(mf, paramsRange)
}

func readVDSOPage(t *testing.T, tk *Timekeeper, v *VDSOParamPage) (uint64, vdsoParams) {
	t.Helper()
	tk.updateMu.Lock()
	defer tk.updateMu.Unlock()
	blk, err := v.access()
	if err != nil {
		t.Fatalf("VDSOParamPage.access: %v", err)
	}
	raw := blk.ToSlice()
	var p vdsoParams
	seq := binary.LittleEndian.Uint64(raw[:8])
	p.UnmarshalUnsafe(raw[8 : 8+p.SizeBytes()])
	return seq, p
}

// syntheticGuestDomain drives real PrimedCalibratedClocks with a controlled
// hardware cycle counter so tests can inject s2idle cycle jumps without
// advancing host CLOCK_MONOTONIC.
type syntheticGuestDomain struct {
	start       time.Time
	baseCycles  int64
	freq        uint64
	extraCycles atomic.Int64
	gen         atomic.Uint64
	ok          atomic.Bool
}

func newSyntheticGuestDomain(freq uint64) *syntheticGuestDomain {
	d := &syntheticGuestDomain{
		start:      time.Now(),
		baseCycles: 10_000_000,
		freq:       freq,
	}
	d.gen.Store(1)
	d.ok.Store(true)
	return d
}

func (d *syntheticGuestDomain) GuestCounterState() (int64, uint64, bool) {
	return 0, d.gen.Load(), d.ok.Load()
}

func (d *syntheticGuestDomain) CheckCounterDrift() {}

func (d *syntheticGuestDomain) GuestCycles() (int64, bool) {
	if !d.ok.Load() {
		return 0, false
	}
	elapsedNS := max(time.Since(d.start).Nanoseconds(), 0)
	// Split seconds and nanoseconds to avoid uint64 multiplication overflow.
	sec := uint64(elapsedNS) / 1_000_000_000
	rem := uint64(elapsedNS) % 1_000_000_000
	delta := sec*d.freq + (rem*d.freq)/1_000_000_000
	return d.baseCycles + int64(delta) + d.extraCycles.Load(), true
}

func archKnownOrSyntheticFreq() (freq uint64, known bool) {
	if runtime.GOARCH == "arm64" {
		probe := sentrytime.NewPrimedCalibratedClocks(false)
		if res := probe.Update(true); res.MonotonicOk && res.Monotonic.Frequency > 0 {
			return res.Monotonic.Frequency, true
		}
	}
	return 1_000_000_000, false
}

type vdsoSnapshot struct {
	seq    uint64
	params vdsoParams
}

func assertVDSORefreshedAfterS2Idle(t *testing.T, before, after vdsoSnapshot, known bool, freq uint64) {
	t.Helper()
	if after.seq%2 != 0 || after.seq <= before.seq {
		t.Fatalf("VDSO seq did not advance cleanly: before=%d after=%d", before.seq, after.seq)
	}
	if known && after.params.monotonicReady != 1 {
		t.Fatalf("known-freq VDSO monotonicReady = %d after refresh, want 1", after.params.monotonicReady)
	}
	if after.params.monotonicReady != 1 {
		return
	}
	minExpectedCycles := before.params.monotonicBaseCycles + int64(3500*freq)
	if after.params.monotonicBaseCycles < minExpectedCycles {
		t.Fatalf("VDSO monotonicBaseCycles stale after refresh: before=%d after=%d want>=%d",
			before.params.monotonicBaseCycles, after.params.monotonicBaseCycles, minExpectedCycles)
	}
	if refJump := time.Duration(after.params.monotonicBaseRef - before.params.monotonicBaseRef); refJump > 10*time.Second {
		t.Fatalf("VDSO monotonicBaseRef jumped by %v, want paused monotonic ref", refJump)
	}
}

func TestTimekeeperRealPrimedClocksS2IdleRefreshesVDSOPage(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	freq, known := archKnownOrSyntheticFreq()
	dom := newSyntheticGuestDomain(freq)
	clocks := sentrytime.NewPrimedCalibratedClocksForDomain(false, dom)
	if !known {
		// Allow > 2 ms so boot-sample priming meets maxBootRelSpreadDiv on amd64.
		time.Sleep(10 * time.Millisecond)
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)

	tBefore, err := tk.GetTime(sentrytime.Monotonic)
	if err != nil {
		t.Fatalf("GetTime before jump: %v", err)
	}
	seqBefore, paramsBefore := readVDSOPage(t, tk, vdsoPage)
	if seqBefore == 0 || seqBefore%2 != 0 || paramsBefore.monotonicReady != 1 {
		t.Fatalf("initial VDSO state = (seq=%d, ready=%d), want positive even seq and ready=1",
			seqBefore, paramsBefore.monotonicReady)
	}

	// Simulate a 1-hour Linux s2idle suspend where guest cycles jump ahead
	// while host CLOCK_MONOTONIC stays paused.
	const sleepSec = 3600
	jumpCycles := int64(sleepSec * freq)
	resetsBefore := clocks.ResetCount()
	dom.extraCycles.Add(jumpCycles)

	tWake, err := tk.GetTime(sentrytime.Monotonic)
	if err != nil {
		t.Fatalf("GetTime after s2idle jump: %v", err)
	}
	if delta := time.Duration(tWake - tBefore); delta > 10*time.Second {
		t.Fatalf("monotonic jumped across s2idle: before=%d wake=%d delta=%v", tBefore, tWake, delta)
	}
	if clocks.ResetCount() <= resetsBefore {
		t.Fatalf("ResetCount did not advance after s2idle jump: before=%d after=%d", resetsBefore, clocks.ResetCount())
	}

	seqAfter, paramsAfter := readVDSOPage(t, tk, vdsoPage)
	assertVDSORefreshedAfterS2Idle(t, vdsoSnapshot{seq: seqBefore, params: paramsBefore}, vdsoSnapshot{seq: seqAfter, params: paramsAfter}, known, freq)

	// Verify monotonicLowerBound did not latch ahead.
	time.Sleep(15 * time.Millisecond)
	tAfter, err := tk.GetTime(sentrytime.Monotonic)
	if err != nil {
		t.Fatalf("GetTime after wake sleep: %v", err)
	}
	if advance := time.Duration(tAfter - tWake); advance < 5*time.Millisecond {
		t.Fatalf("monotonic advance after wake = %v, want >= 5ms (lower bound latched?)", advance)
	}
}

// controlledResetClocks simulates cycle-based GetTime and synchronizes Update
// hooks under mu to deterministically exercise Timekeeper refresh races.
type controlledResetClocks struct {
	mu            sync.Mutex
	cycles        sentrytime.TSCValue
	monoNS        sentrytime.ReferenceNS
	realNS        sentrytime.ReferenceNS
	freq          uint64
	baseCycles    sentrytime.TSCValue
	baseMonoNS    sentrytime.ReferenceNS
	resets        atomic.Uint64
	updates       atomic.Int64
	prepares      atomic.Int64
	clears        atomic.Int64
	onPrepare     func()
	onUpdate      func(call int64)
	onAfterUpdate func(call int64)
	injectReset   bool
	disableVDSO   bool
}

func (c *controlledResetClocks) setHooks(onUpdate, onAfterUpdate func(call int64)) {
	c.mu.Lock()
	c.onUpdate = onUpdate
	c.onAfterUpdate = onAfterUpdate
	c.mu.Unlock()
}

func (c *controlledResetClocks) setPrepareHook(fn func()) {
	c.mu.Lock()
	c.onPrepare = fn
	c.mu.Unlock()
}

func (c *controlledResetClocks) PrepareUpdate() {
	c.prepares.Add(1)
	c.mu.Lock()
	fn := c.onPrepare
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *controlledResetClocks) ClearPreparedUpdate() {
	c.clears.Add(1)
}

func (c *controlledResetClocks) VDSOEnabled() bool {
	return !c.disableVDSO
}

func (c *controlledResetClocks) Update(bool) sentrytime.UpdateResult {
	call := c.updates.Add(1)
	c.mu.Lock()
	beforeFn := c.onUpdate
	c.mu.Unlock()
	if beforeFn != nil {
		beforeFn(call)
	}

	c.mu.Lock()
	c.baseCycles = c.cycles
	c.baseMonoNS = c.monoNS
	afterFn := c.onAfterUpdate
	res := sentrytime.UpdateResult{
		Monotonic: sentrytime.Parameters{
			BaseCycles: c.cycles,
			BaseRef:    c.monoNS,
			Frequency:  c.freq,
		},
		MonotonicOk: true,
		Realtime: sentrytime.Parameters{
			BaseCycles: c.cycles,
			BaseRef:    c.realNS,
			Frequency:  c.freq,
		},
		RealtimeOk: true,
	}
	c.mu.Unlock()
	if afterFn != nil {
		afterFn(call)
	}
	return res
}

func (c *controlledResetClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.injectReset {
		c.injectReset = false
		c.resets.Add(1)
		if id == sentrytime.Realtime {
			return int64(c.realNS), nil
		}
		return int64(c.monoNS), nil
	}
	if id == sentrytime.Realtime {
		return int64(c.realNS), nil
	}
	diffCycles := uint64(c.cycles - c.baseCycles)
	deltaNS := (diffCycles * uint64(time.Second.Nanoseconds())) / c.freq
	return int64(c.baseMonoNS) + int64(deltaNS), nil
}

func (*controlledResetClocks) MonotonicRawEnabled() bool { return false }

func (*controlledResetClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

func (c *controlledResetClocks) ResetCount() uint64 { return c.resets.Load() }

func TestTimekeeperMidUpdateClockResetNotLost(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	const freq = 1_000_000_000
	var postSleepCycles sentrytime.TSCValue = 5_000_000_000_000
	clocks := &controlledResetClocks{
		cycles: 10_000_000,
		monoNS: 5_000_000_000,
		realNS: 1_700_000_000_000_000_000,
		freq:   freq,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)
	stopAfterFuncScheduler(tk)

	// On the next manual update, clocks.Update captures pre-sleep cycles, then
	// a concurrent GetTime reset fires before params.Write finishes. Because
	// update records resetsAtStart (0), the refresh path must keep the reset.
	var injected atomic.Bool
	clocks.setHooks(nil, func(int64) {
		if injected.CompareAndSwap(false, true) {
			clocks.mu.Lock()
			clocks.cycles = postSleepCycles
			clocks.resets.Add(1)
			clocks.mu.Unlock()
		}
	})

	tk.updateMu.Lock()
	tk.update(false)
	tk.updateMu.Unlock()

	_, paramsMid := readVDSOPage(t, tk, vdsoPage)
	if paramsMid.monotonicBaseCycles != 10_000_000 {
		t.Fatalf("mid-update VDSO monotonicBaseCycles = %d, want pre-sleep 10000000", paramsMid.monotonicBaseCycles)
	}
	if got := tk.lastRefreshResets.Load(); got != 0 {
		t.Fatalf("lastRefreshResets = %d after mid-update reset, want 0", got)
	}

	updatesBefore := clocks.updates.Load()
	if _, err := tk.GetTime(sentrytime.Monotonic); err != nil {
		t.Fatalf("GetTime after mid-update reset: %v", err)
	}
	if clocks.updates.Load() <= updatesBefore {
		t.Fatalf("mid-update reset was lost: updates before=%d after=%d", updatesBefore, clocks.updates.Load())
	}
	if got := tk.lastRefreshResets.Load(); got != 1 {
		t.Fatalf("lastRefreshResets = %d after follow-up refresh, want 1", got)
	}
	_, paramsAfter := readVDSOPage(t, tk, vdsoPage)
	if paramsAfter.monotonicBaseCycles != int64(postSleepCycles) {
		t.Fatalf("VDSO monotonicBaseCycles = %d, want %d", paramsAfter.monotonicBaseCycles, postSleepCycles)
	}
}

func TestTimekeeperConcurrentGetTimeWaitsForVDSORefresh(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	const freq = 1_000_000_000
	var postSleepCycles sentrytime.TSCValue = 9_000_000_000_000
	clocks := &controlledResetClocks{
		cycles: 10_000_000,
		monoNS: 5_000_000_000,
		realNS: 1_700_000_000_000_000_000,
		freq:   freq,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)
	stopAfterFuncScheduler(tk)

	enteredRefresh := make(chan struct{})
	releaseRefresh := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(releaseRefresh) })

	var blockOnce sync.Once
	clocks.setHooks(func(int64) {
		if clocks.resets.Load() > 0 {
			blockOnce.Do(func() {
				close(enteredRefresh)
				<-releaseRefresh
			})
		}
	}, nil)

	clocks.mu.Lock()
	clocks.cycles = postSleepCycles
	clocks.injectReset = true
	clocks.mu.Unlock()

	g1Done := make(chan error, 1)
	go func() {
		_, err := tk.GetTime(sentrytime.Monotonic)
		g1Done <- err
	}()
	// Register after tk.Destroy so LIFO cleanup unblocks and joins G1 before teardown.
	var g1Err error
	joinG1 := sync.OnceFunc(func() {
		releaseOnce()
		g1Err = <-g1Done
	})
	t.Cleanup(joinG1)

	<-enteredRefresh

	// While G1 is refreshing [vvar], G2 calls GetTime concurrently. G2 must
	// block until G1 finishes updating [vvar], never returning while VDSO still
	// publishes stale pre-sleep parameters.
	g2Done := make(chan struct{})
	var g2Err atomic.Pointer[error]
	go func() {
		if _, err := tk.GetTime(sentrytime.Monotonic); err != nil {
			g2Err.Store(&err)
		}
		close(g2Done)
	}()
	joinG2 := sync.OnceFunc(func() {
		joinG1()
		<-g2Done
	})
	t.Cleanup(joinG2)

	select {
	case <-g2Done:
		t.Fatalf("concurrent GetTime returned before VDSO refresh completed (err=%v)", g2Err.Load())
	case <-time.After(30 * time.Millisecond):
	}

	joinG2()
	if g1Err != nil {
		t.Fatalf("G1 GetTime: %v", g1Err)
	}
	if errPtr := g2Err.Load(); errPtr != nil {
		t.Fatalf("G2 GetTime: %v", *errPtr)
	}

	_, paramsAfter := readVDSOPage(t, tk, vdsoPage)
	if paramsAfter.monotonicBaseCycles != int64(postSleepCycles) {
		t.Fatalf("VDSO monotonicBaseCycles = %d, want %d", paramsAfter.monotonicBaseCycles, postSleepCycles)
	}
}

func TestTimekeeperEndRestoreRecordsClockResets(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	const freq = 1_000_000_000
	clocks := &controlledResetClocks{
		cycles: 10_000_000,
		monoNS: 5_000_000_000,
		realNS: 1_700_000_000_000_000_000,
		freq:   freq,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)

	// Simulate Pause, state restore, a pre-restore clock reset, and Resume.
	// Hold a reference across Resume so startUpdater transitions directly to
	// updaterActive and Resume's GetTime cannot mask a missing endRestore record
	// via updaterParked.
	tk.Pause()
	tk.saveMonotonic = 123_000_000
	tk.saveRealtime = 1_700_000_000_000_000_000
	tk.restoring.Store(true)
	clocks.updates.Store(0)
	clocks.resets.Store(0)
	tk.lastRefreshResets.Store(0)
	clocks.mu.Lock()
	clocks.cycles = 77_000_000
	clocks.mu.Unlock()

	// Bump resets to 4 after startUpdater's Update(true) captures resetsAtStart
	// (0) so only endRestore observes and records reset count 4.
	var bumpOnce atomic.Bool
	clocks.setHooks(nil, func(call int64) {
		if call == 1 && bumpOnce.CompareAndSwap(false, true) {
			clocks.resets.Store(4)
		}
	})

	tk.addRef()
	defer tk.release()
	tk.Resume(vdsoPage)

	// Expect exactly 2 updates: startUpdater (call 1) and endRestore (call 2).
	// If endRestore failed to record resetsAtStart (4), Resume's GetTime would
	// run a redundant 3rd refresh via maybeRefreshAfterClockReset.
	if got := clocks.updates.Load(); got != 2 {
		t.Fatalf("Update calls across Resume = %d, want 2 (endRestore did not record resets)", got)
	}
	if got := tk.lastRefreshResets.Load(); got != 4 {
		t.Fatalf("lastRefreshResets after endRestore = %d, want 4", got)
	}
	_, paramsAfter := readVDSOPage(t, tk, vdsoPage)
	if paramsAfter.monotonicReady != 1 || paramsAfter.monotonicBaseCycles != 77_000_000 {
		t.Fatalf("VDSO params after endRestore = %+v, want ready with baseCycles=77000000", paramsAfter)
	}
}

func TestTimekeeperSkipsVDSOWriteWhenVDSODisabled(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	clocks := &controlledResetClocks{
		cycles:      10_000_000,
		monoNS:      5_000_000_000,
		realNS:      1_700_000_000_000_000_000,
		freq:        1_000_000_000,
		disableVDSO: true,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)

	if _, err := tk.GetTime(sentrytime.Monotonic); err != nil {
		t.Fatalf("GetTime: %v", err)
	}
	seq, params := readVDSOPage(t, tk, vdsoPage)
	if seq != 0 || params.monotonicReady != 0 || params.realtimeReady != 0 {
		t.Fatalf("VDSO page modified when VDSOEnabled() == false: seq=%d params=%+v", seq, params)
	}
	if clocks.prepares.Load() != 0 || clocks.updates.Load() == 0 {
		t.Fatalf("expected Update without PrepareUpdate when VDSO disabled: prepares=%d updates=%d",
			clocks.prepares.Load(), clocks.updates.Load())
	}
}

func stopAfterFuncScheduler(tk *Timekeeper) {
	tk.mu.Lock()
	tk.stopAfterFuncSchedulerLocked()
	tk.mu.Unlock()
	tk.updateMu.Lock()
	if tk.timer != nil {
		tk.timer.Reset(time.Hour)
	}
	tk.updateMu.Unlock()
}

func TestTimekeeperPrepareUpdateResetBlocksConcurrentGetTime(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	const freq = 1_000_000_000
	var postSleepCycles sentrytime.TSCValue = 7_000_000_000_000
	clocks := &controlledResetClocks{
		cycles: 10_000_000,
		monoNS: 5_000_000_000,
		realNS: 1_700_000_000_000_000_000,
		freq:   freq,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)
	stopAfterFuncScheduler(tk)

	// Simulate PrepareUpdate detecting a suspend reset (bumping resets) and
	// pausing before VDSOParamPage.Write begins. A concurrent GetTime caller
	// must block on updateMu until the refresh finishes publishing [vvar].
	enteredPrepare := make(chan struct{})
	releasePrepare := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(releasePrepare) })
	var pauseOnce sync.Once
	clocks.setPrepareHook(func() {
		pauseOnce.Do(func() {
			clocks.mu.Lock()
			clocks.cycles = postSleepCycles
			clocks.mu.Unlock()
			clocks.resets.Add(1)
			close(enteredPrepare)
			<-releasePrepare
		})
	})

	uDone := make(chan struct{})
	go func() {
		tk.updateMu.Lock()
		tk.update(false)
		tk.updateMu.Unlock()
		close(uDone)
	}()
	joinU := sync.OnceFunc(func() {
		releaseOnce()
		<-uDone
	})
	t.Cleanup(joinU)

	<-enteredPrepare

	gDone := make(chan struct{})
	var gErr atomic.Pointer[error]
	go func() {
		if _, err := tk.GetTime(sentrytime.Monotonic); err != nil {
			gErr.Store(&err)
		}
		close(gDone)
	}()
	joinG := sync.OnceFunc(func() {
		joinU()
		<-gDone
	})
	t.Cleanup(joinG)

	select {
	case <-gDone:
		t.Fatalf("GetTime returned before PrepareUpdate refresh published VDSO (err=%v)", gErr.Load())
	case <-time.After(30 * time.Millisecond):
	}

	updatesBeforeRelease := clocks.updates.Load()
	joinG()
	if errPtr := gErr.Load(); errPtr != nil {
		t.Fatalf("concurrent GetTime: %v", *errPtr)
	}
	if got := tk.lastRefreshResets.Load(); got != 1 {
		t.Fatalf("lastRefreshResets = %d, want 1", got)
	}
	// Expect exactly 1 update (the one already in progress), with no redundant
	// second refresh triggered by the unblocked GetTime.
	if got := clocks.updates.Load(); got != updatesBeforeRelease+1 {
		t.Fatalf("Update calls = %d, want %d (redundant refresh after PrepareUpdate)", got, updatesBeforeRelease+1)
	}
	_, paramsAfter := readVDSOPage(t, tk, vdsoPage)
	if paramsAfter.monotonicBaseCycles != int64(postSleepCycles) {
		t.Fatalf("VDSO monotonicBaseCycles = %d, want %d", paramsAfter.monotonicBaseCycles, postSleepCycles)
	}
}

func TestTimekeeperEndRestoreSkipsVDSOWriteWhenVDSODisabled(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)

	clocks := &controlledResetClocks{
		cycles:      10_000_000,
		monoNS:      5_000_000_000,
		realNS:      1_700_000_000_000_000_000,
		freq:        1_000_000_000,
		disableVDSO: true,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)

	tk.Pause()
	tk.saveMonotonic = 123_000_000
	tk.saveRealtime = 1_700_000_000_000_000_000
	tk.restoring.Store(true)
	clocks.updates.Store(0)
	clocks.resets.Store(0)
	tk.lastRefreshResets.Store(0)

	var bumpOnce atomic.Bool
	clocks.setHooks(nil, func(call int64) {
		if call == 1 && bumpOnce.CompareAndSwap(false, true) {
			clocks.resets.Store(2)
		}
	})

	tk.addRef()
	defer tk.release()
	tk.Resume(vdsoPage)

	seq, params := readVDSOPage(t, tk, vdsoPage)
	if seq != 0 || params.monotonicReady != 0 || params.realtimeReady != 0 {
		t.Fatalf("endRestore modified VDSO page when VDSOEnabled() == false: seq=%d params=%+v", seq, params)
	}
	if got := clocks.updates.Load(); got != 2 {
		t.Fatalf("Update calls across disabled-VDSO Resume = %d, want 2", got)
	}
	if got := tk.lastRefreshResets.Load(); got != 2 {
		t.Fatalf("lastRefreshResets after disabled-VDSO endRestore = %d, want 2", got)
	}
}

func TestTimekeeperMaybeRefreshWhileUpdaterParked(t *testing.T) {
	vdsoPage := newTestVDSOParamPage(t)
	const postSleepCycles = sentrytime.TSCValue(10_000_000 + 3600*1_000_000_000)

	clocks := &controlledResetClocks{
		cycles: 10_000_000,
		monoNS: 5_000_000_000,
		realNS: 1_700_000_000_000_000_000,
		freq:   1_000_000_000,
	}

	tk := NewTimekeeper()
	tk.SetClocks(clocks, vdsoPage)
	t.Cleanup(tk.Destroy)
	stopAfterFuncScheduler(tk)

	// SetClocks calls GetTime during initialization, leaving the updater active.
	// Stop the timer and transition to updaterParked without mutating tk.timer
	// itself (which the updater goroutine reads). maybeRefreshAfterClockReset
	// must then refresh VDSO via update(true) without calling timer.Reset.
	tk.updateMu.Lock()
	tk.timer.Stop()
	tk.updaterState.Store(updaterParked)
	tk.updateMu.Unlock()

	clocks.mu.Lock()
	clocks.cycles = postSleepCycles
	clocks.mu.Unlock()
	clocks.resets.Add(1)

	updatesBefore := clocks.updates.Load()
	tk.maybeRefreshAfterClockReset(time.Millisecond)
	time.Sleep(25 * time.Millisecond)

	if got := tk.updaterState.Load(); got != updaterParked {
		t.Fatalf("updaterState = %d, want updaterParked (%d)", got, updaterParked)
	}
	if got := clocks.updates.Load(); got != updatesBefore+1 {
		t.Fatalf("Update calls while parked = %d, want %d (timer reset unexpectedly?)", got, updatesBefore+1)
	}
	if got := tk.lastRefreshResets.Load(); got != 1 {
		t.Fatalf("lastRefreshResets = %d, want 1", got)
	}
	_, paramsAfter := readVDSOPage(t, tk, vdsoPage)
	if paramsAfter.monotonicBaseCycles != int64(postSleepCycles) {
		t.Fatalf("VDSO monotonicBaseCycles = %d, want %d", paramsAfter.monotonicBaseCycles, postSleepCycles)
	}
}
