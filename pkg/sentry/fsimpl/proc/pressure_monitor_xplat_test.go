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

package proc

import (
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// pressureManualTicks replaces the ticker of the sandbox of f with a channel
// that the test sends on. The monitor of the sandbox reads its ticks from that
// channel. Tests that call sample directly never send on it.
func pressureManualTicks(f *pxFixture) chan time.Time {
	ticks := make(chan time.Time)
	pressureStateOf(f.k).newTicker = func() (<-chan time.Time, func()) {
		return ticks, func() {}
	}
	return ticks
}

// pressureOpenRaw opens path under root with flags. The caller releases the
// description.
func pressureOpenRaw(t *testing.T, ctx context.Context, f *pxFixture, root vfs.VirtualDentry, path string, flags uint32) *vfs.FileDescription {
	t.Helper()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := f.k.VFS().OpenAt(ctx, f.creds, pop, &vfs.OpenOptions{Flags: flags})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", path, err)
	}
	return fd
}

// pressureRunTicks feeds count samples, each one interval after the previous
// one, to the monitor of f. It returns, for each description in fds, the sample
// numbers where that description reports EventPri. Each report consumes the
// event.
func pressureRunTicks(f *pxFixture, base time.Time, count int, fds ...*vfs.FileDescription) [][]int {
	fired := make([][]int, len(fds))
	for i := 1; i <= count; i++ {
		pressureStateOf(f.k).sample(base.Add(time.Duration(i) * pressureSampleInterval))
		for j, fd := range fds {
			if fd.Readiness(waiter.EventPri)&waiter.EventPri != 0 {
				fired[j] = append(fired[j], i)
			}
		}
	}
	return fired
}

// pressureMonitorRunning reports whether the monitor of s runs.
func pressureMonitorRunning(s *pressureState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// pressureWaitExited waits until every monitor goroutine of s has exited. It
// fails the test after ten seconds.
func pressureWaitExited(t *testing.T, s *pressureState) {
	t.Helper()
	exited := make(chan struct{})
	go func() {
		s.runners.Wait()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("monitor goroutine did not exit")
	}
}

// TestPressureTriggerFiresFromCommittedMemory verifies the path from the memory
// accounting of the sandbox to a trigger. The total memory is set below the
// committed memory, so the fill is above 1 and both stalls grow at full rate.
// The memory trigger fires at sample 6 and again at sample 16, one window
// later. The io trigger never fires.
func TestPressureTriggerFiresFromCommittedMemory(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	used, _ := memoryFill(f.k)
	if used < 2 {
		t.Fatalf("fixture commits %d bytes; the test needs committed memory", used)
	}
	f.k.SetReportedMemory(used / 2)

	memFD := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	defer memFD.DecRef(ctx)
	ioFD := pressureOpenRaw(t, ctx, f, root, "/pressure/io", linux.O_RDWR)
	defer ioFD.DecRef(ctx)
	if _, err := pressureWrite(ctx, memFD, "some 500000 1000000"); err != nil {
		t.Fatalf("memory trigger write: %v", err)
	}
	if _, err := pressureWrite(ctx, ioFD, "some 500000 1000000"); err != nil {
		t.Fatalf("io trigger write: %v", err)
	}

	fired := pressureRunTicks(f, time.Now(), 16, memFD, ioFD)
	if got := fired[0]; len(got) != 2 || got[0] != 6 || got[1] != 16 {
		t.Errorf("memory trigger fired at samples %v, want [6 16]", got)
	}
	if got := fired[1]; len(got) != 0 {
		t.Errorf("io trigger fired at samples %v, want none", got)
	}
}

// TestPressureNoEventBelowEightyPercentOfSandbox verifies that a sandbox at 10%
// of its total memory records no stall and fires no trigger.
func TestPressureNoEventBelowEightyPercentOfSandbox(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	used, _ := memoryFill(f.k)
	if used == 0 {
		t.Fatal("fixture commits no memory")
	}
	f.k.SetReportedMemory(used * 10)

	fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	defer fd.DecRef(ctx)
	if _, err := pressureWrite(ctx, fd, "some 1 500000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}
	if got := pressureRunTicks(f, time.Now(), 30, fd)[0]; len(got) != 0 {
		t.Errorf("trigger fired at samples %v below 80%% fill, want none", got)
	}
	if got := pressureStateOf(f.k).snapshot().some.totalUS(); got != 0 {
		t.Errorf("some stall = %d below 80%% fill, want 0", got)
	}
}

// TestPressureTriggerIsPerSandbox verifies that a trigger in one sandbox does
// not fire for another sandbox in the same process. The first sandbox is over
// its total memory, and the second sandbox is at 10%.
func TestPressureTriggerIsPerSandbox(t *testing.T) {
	fa, ctxA, rootA := pressureAndroid(t)
	fb, ctxB, rootB := pressureAndroid(t)
	pressureManualTicks(fa)
	pressureManualTicks(fb)
	usedA, _ := memoryFill(fa.k)
	usedB, _ := memoryFill(fb.k)
	if usedA < 2 || usedB == 0 {
		t.Fatalf("fixtures commit %d and %d bytes; the test needs committed memory", usedA, usedB)
	}
	fa.k.SetReportedMemory(usedA / 2)
	fb.k.SetReportedMemory(usedB * 10)

	fdA := pressureOpenRaw(t, ctxA, fa, rootA, "/pressure/memory", linux.O_RDWR)
	defer fdA.DecRef(ctxA)
	fdB := pressureOpenRaw(t, ctxB, fb, rootB, "/pressure/memory", linux.O_RDWR)
	defer fdB.DecRef(ctxB)
	if _, err := pressureWrite(ctxA, fdA, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write in sandbox A: %v", err)
	}
	if _, err := pressureWrite(ctxB, fdB, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write in sandbox B: %v", err)
	}

	if got := pressureRunTicks(fa, time.Now(), 16, fdA)[0]; len(got) != 2 {
		t.Errorf("sandbox A fired at samples %v, want two events", got)
	}
	if got := pressureRunTicks(fb, time.Now(), 16, fdB)[0]; len(got) != 0 {
		t.Errorf("sandbox B fired at samples %v, want none", got)
	}
}

// TestPressureReadShowsMonitorStall verifies that a read of memory shows the
// stall of the monitor, and that cpu and io show zero. After 16 samples, the
// monitor has integrated 1.5 s of full stall, so avg10 is
// 100 * (1 - e^(-1.5/10)), which is 13.93.
func TestPressureReadShowsMonitorStall(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	used, _ := memoryFill(f.k)
	if used < 2 {
		t.Fatalf("fixture commits %d bytes; the test needs committed memory", used)
	}
	f.k.SetReportedMemory(used / 2)

	fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	defer fd.DecRef(ctx)
	if _, err := pressureWrite(ctx, fd, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}
	pressureRunTicks(f, time.Now(), 16, fd)

	const zero = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	memory := readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/pressure/memory")
	for _, want := range []string{
		"some avg10=13.93 ",
		"total=1500000\n",
		"full avg10=13.93 ",
	} {
		if !strings.Contains(memory, want) {
			t.Errorf("memory = %q, want it to contain %q", memory, want)
		}
	}
	if got := readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/pressure/cpu"); got != zero {
		t.Errorf("cpu = %q, want %q", got, zero)
	}
	if got := readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/pressure/io"); !strings.HasPrefix(got, zero) {
		t.Errorf("io = %q, want a first line of %q", got, zero)
	}
}

// TestPressureMonitorStopsWhenLastTriggerCloses verifies that the monitor runs
// while a trigger exists and stops when the last trigger closes. The test sends
// a tick after the stop. A running monitor would receive it.
func TestPressureMonitorStopsWhenLastTriggerCloses(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	ticks := pressureManualTicks(f)
	s := pressureStateOf(f.k)
	if pressureMonitorRunning(s) {
		t.Fatal("monitor runs before any trigger exists")
	}

	a := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	b := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	if _, err := pressureWrite(ctx, a, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write a: %v", err)
	}
	if _, err := pressureWrite(ctx, b, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write b: %v", err)
	}
	if !pressureMonitorRunning(s) {
		t.Fatal("monitor does not run after a trigger write")
	}

	a.DecRef(ctx)
	if !pressureMonitorRunning(s) {
		t.Fatal("monitor stopped while a trigger is still open")
	}
	select {
	case ticks <- time.Now():
	case <-time.After(10 * time.Second):
		t.Fatal("monitor does not read ticks while a trigger is open")
	}

	b.DecRef(ctx)
	if pressureMonitorRunning(s) {
		t.Error("monitor still runs after the last trigger closed")
	}
	pressureWaitExited(t, s)
	select {
	case ticks <- time.Now():
		t.Error("monitor goroutine still reads ticks after the last trigger closed")
	default:
	}
}

// TestPressureStopMonitorWaitsForSample verifies that StopPressureMonitor
// returns only after a sample in progress has finished. No tick after the
// return reaches the monitor. The fill blocks the sample until the test
// releases it.
func TestPressureStopMonitorWaitsForSample(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	ticks := pressureManualTicks(f)
	s := pressureStateOf(f.k)
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	s.fill = func(*kernel.Kernel) (uint64, uint64) {
		entered <- struct{}{}
		<-release
		return 0, 1
	}

	fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	defer fd.DecRef(ctx)
	if _, err := pressureWrite(ctx, fd, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}
	ticks <- time.Now()
	<-entered

	stopped := make(chan struct{})
	go func() {
		StopPressureMonitor(f.k)
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Error("StopPressureMonitor returned while a sample was in progress")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("StopPressureMonitor did not return after the sample ended")
	}

	select {
	case ticks <- time.Now():
		t.Error("a tick after StopPressureMonitor reached the monitor")
	default:
	}
	if got := len(entered); got != 0 {
		t.Errorf("%d more samples started after StopPressureMonitor, want 0", got)
	}
}

// TestPressureArmAfterStopStartsNoMonitor verifies that a trigger armed after
// StopPressureMonitor starts no monitor goroutine. Closing a trigger that was
// armed before the stop does not close the stop channel a second time.
func TestPressureArmAfterStopStartsNoMonitor(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	ticks := pressureManualTicks(f)
	s := pressureStateOf(f.k)

	first := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	if _, err := pressureWrite(ctx, first, "some 500000 1000000"); err != nil {
		t.Fatalf("first trigger write: %v", err)
	}
	if !pressureMonitorRunning(s) {
		t.Fatal("monitor does not run after a trigger write")
	}
	StopPressureMonitor(f.k)
	if pressureMonitorRunning(s) {
		t.Fatal("monitor runs after StopPressureMonitor")
	}
	first.DecRef(ctx)

	later := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	defer later.DecRef(ctx)
	if _, err := pressureWrite(ctx, later, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write after the stop: %v", err)
	}
	if pressureMonitorRunning(s) {
		t.Error("a trigger armed after StopPressureMonitor started a monitor")
	}
	select {
	case ticks <- time.Now():
		t.Error("a goroutine reads ticks after a trigger armed on a closed state")
	default:
	}
}

// pressureStopReturns calls StopPressureMonitor for k and fails the test when
// the call does not return within ten seconds.
func pressureStopReturns(t *testing.T, k *kernel.Kernel) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		StopPressureMonitor(k)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("StopPressureMonitor does not return")
	}
}

// TestPressureStopMonitorWithoutState verifies that StopPressureMonitor returns
// at once for a kernel without a pressure state and for a nil kernel. A kernel
// that runs an Android guest gets a closed state when it has none, so a later
// trigger starts no monitor.
func TestPressureStopMonitorWithoutState(t *testing.T) {
	plain := newPxFixture(t)
	pressureStopReturns(t, plain.k)
	pressureStopReturns(t, nil)
	if _, ok := pressureStates.Load(plain.k); ok {
		t.Error("StopPressureMonitor created a state for a kernel that is not Android")
	}

	android := newPxFixture(t)
	android.k.SetAndroidGuest()
	pressureStopReturns(t, android.k)
	s, ok := pressureStates.Load(android.k)
	if !ok {
		t.Fatal("StopPressureMonitor created no state for an Android kernel")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if !closed {
		t.Error("state of an Android kernel is open after StopPressureMonitor")
	}
}

// pressureArmAll opens n descriptions of the memory file of f and writes a
// valid trigger to each one. The caller releases the descriptions.
func pressureArmAll(t *testing.T, ctx context.Context, f *pxFixture, root vfs.VirtualDentry, n int) []*vfs.FileDescription {
	t.Helper()
	fds := make([]*vfs.FileDescription, 0, n)
	for i := range n {
		fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
		fds = append(fds, fd)
		if _, err := pressureWrite(ctx, fd, "some 500000 1000000"); err != nil {
			t.Fatalf("trigger %d of %d: %v", i+1, n, err)
		}
	}
	return fds
}

// pressureReleaseAll releases each description of fds.
func pressureReleaseAll(ctx context.Context, fds []*vfs.FileDescription) {
	for _, fd := range fds {
		fd.DecRef(ctx)
	}
}

// TestPressureTriggerLimitPerSandbox verifies that one sandbox arms at most
// pressureMaxTriggers triggers. The write after the limit fails with ENOMEM,
// and the description stays without a trigger. Releasing one trigger frees its
// slot, so the next write succeeds.
func TestPressureTriggerLimitPerSandbox(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	fds := pressureArmAll(t, ctx, f, root, pressureMaxTriggers)
	defer func() {
		for _, fd := range fds {
			if fd != nil {
				fd.DecRef(ctx)
			}
		}
	}()

	extra := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_WRONLY)
	defer extra.DecRef(ctx)
	if _, err := pressureWrite(ctx, extra, "some 500000 1000000"); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("trigger %d write err = %v, want ENOMEM", pressureMaxTriggers+1, err)
	}
	pri := waiter.EventPri | waiter.EventErr
	if got := extra.Readiness(pri); got != pri {
		t.Errorf("description after ENOMEM: Readiness = %#x, want %#x (no trigger)", got, pri)
	}

	fds[0].DecRef(ctx)
	fds[0] = nil
	if _, err := pressureWrite(ctx, extra, "some 500000 1000000"); err != nil {
		t.Errorf("write after a release: %v", err)
	}
}

// TestPressureTriggerLimitIsPerSandbox verifies that the limit counts the
// triggers of one sandbox. A full sandbox does not block a second sandbox in
// the same process.
func TestPressureTriggerLimitIsPerSandbox(t *testing.T) {
	fa, ctxA, rootA := pressureAndroid(t)
	fb, ctxB, rootB := pressureAndroid(t)
	pressureManualTicks(fa)
	pressureManualTicks(fb)

	fullA := pressureArmAll(t, ctxA, fa, rootA, pressureMaxTriggers)
	defer pressureReleaseAll(ctxA, fullA)
	extra := pressureOpenRaw(t, ctxA, fa, rootA, "/pressure/memory", linux.O_WRONLY)
	defer extra.DecRef(ctxA)
	if _, err := pressureWrite(ctxA, extra, "some 500000 1000000"); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("sandbox A trigger %d write err = %v, want ENOMEM", pressureMaxTriggers+1, err)
	}

	fdsB := pressureArmAll(t, ctxB, fb, rootB, pressureMaxTriggers)
	defer pressureReleaseAll(ctxB, fdsB)
}

// pressureCountScans counts the scan requests of the monitor of f. The memory
// file can skip the scan of a request that comes soon after another scan.
func pressureCountScans(f *pxFixture) *int {
	scans := new(int)
	pressureStateOf(f.k).scan = func(k *kernel.Kernel) (uint64, uint64) {
		*scans++
		return memoryFill(k)
	}
	return scans
}

// pressureLargeTotal returns ten times the sum of the known use and the size of
// the memory file of f. No scan can find a fill above 10% of this total.
func pressureLargeTotal(f *pxFixture) uint64 {
	known, _ := memoryFill(f.k)
	return 10 * (known + f.k.MemoryFile().TotalSize())
}

// pressureSomeRate takes one sample of f at time now, one interval after the
// previous sample. It returns the rate of the some stall in that interval.
func pressureSomeRate(f *pxFixture, now time.Time) float64 {
	s := pressureStateOf(f.k)
	before := s.snapshot().some.stallUS
	s.sample(now)
	return (s.snapshot().some.stallUS - before) / float64(pressureSampleInterval.Microseconds())
}

// pressureWritePages allocates size bytes of mf and writes each page. The
// known use does not contain these pages until a scan finds them. The caller
// releases the range.
func pressureWritePages(mf *pgalloc.MemoryFile, size uint64) (memmap.FileRange, error) {
	fr, err := mf.Allocate(size, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		return memmap.FileRange{}, err
	}
	blocks, err := mf.MapInternal(fr, hostarch.Write)
	if err != nil {
		mf.DecRef(fr)
		return memmap.FileRange{}, err
	}
	for ; !blocks.IsEmpty(); blocks = blocks.Tail() {
		mem := blocks.Head().ToSlice()
		for i := 0; i < len(mem); i += int(hostarch.PageSize) {
			mem[i] = 1
		}
	}
	return fr, nil
}

// TestPressureNoScanFarBelowStallStart verifies that the monitor makes no scan
// when the known use and the whole memory file fit into 10% of the total
// memory. The samples record no stall.
func TestPressureNoScanFarBelowStallStart(t *testing.T) {
	f := newPxFixture(t)
	scans := pressureCountScans(f)
	f.k.SetReportedMemory(pressureLargeTotal(f))

	pressureRunTicks(f, time.Now(), 30)
	if *scans != 0 {
		t.Errorf("30 samples made %d scans, want 0", *scans)
	}
	if got := pressureStateOf(f.k).snapshot().some.totalUS(); got != 0 {
		t.Errorf("some stall = %d, want 0", got)
	}
}

// TestPressureScanOnEachSampleOfFullSandbox verifies that the monitor asks for
// one scan in each sample when the known use fills the total memory. The memory
// trigger fires at sample 6 and again at sample 16, one window later.
func TestPressureScanOnEachSampleOfFullSandbox(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	scans := pressureCountScans(f)
	known, _ := memoryFill(f.k)
	f.k.SetReportedMemory(known)

	fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	defer fd.DecRef(ctx)
	if _, err := pressureWrite(ctx, fd, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}
	fired := pressureRunTicks(f, time.Now(), 16, fd)[0]
	if len(fired) != 2 || fired[0] != 6 || fired[1] != 16 {
		t.Errorf("memory trigger fired at samples %v, want [6 16]", fired)
	}
	if *scans != 16 {
		t.Errorf("16 samples made %d scans, want 16", *scans)
	}
}

// TestPressureScanStartsAboveStallStart verifies the exact limit of the scan.
// The monitor makes no scan when the known use plus the size of the memory file
// is 80% of the total memory. It makes a scan when the total is one byte less.
func TestPressureScanStartsAboveStallStart(t *testing.T) {
	f := newPxFixture(t)
	scans := pressureCountScans(f)
	known, _ := memoryFill(f.k)
	limit := (known + f.k.MemoryFile().TotalSize()) / 4 * 5
	now := time.Now()
	for i, tc := range []struct {
		name  string
		total uint64
		scans int
	}{
		{name: "at the limit", total: limit, scans: 0},
		{name: "above the limit", total: limit - 1, scans: 1},
	} {
		f.k.SetReportedMemory(tc.total)
		*scans = 0
		pressureSomeRate(f, now.Add(time.Duration(i)*pressureSampleInterval))
		if *scans != tc.scans {
			t.Errorf("%s: the sample made %d scans, want %d", tc.name, *scans, tc.scans)
		}
	}
}

// TestPressureScanFindsUnknownPages verifies that the monitor makes a scan when
// only pages outside the known use fill the sandbox. The known use is at most
// 67% of the total memory. The written pages are twice the rest, because the
// host can trim some of them before the scan, and a scan misses a trimmed page.
func TestPressureScanFindsUnknownPages(t *testing.T) {
	f := newPxFixture(t)
	scans := pressureCountScans(f)
	mf := f.k.MemoryFile()
	base := time.Now()
	// The first sample starts the clock of the meter and adds no stall.
	pressureStateOf(f.k).sample(base)

	known, _ := memoryFill(f.k)
	written := max(64<<20, known)
	fr, err := pressureWritePages(mf, written)
	if err != nil {
		t.Fatalf("write %d bytes of the memory file: %v", written, err)
	}
	defer mf.DecRef(fr)
	if _, got := mf.Accounting().Copy(); got != known {
		t.Fatalf("known use = %d after the writes, want %d", got, known)
	}
	f.k.SetReportedMemory(known + written/2)
	// UpdateUsage makes no scan before the delay ends.
	for delay := mf.CommitScanDelay(); delay > 0; delay = mf.CommitScanDelay() {
		time.Sleep(delay)
	}

	*scans = 0
	rate := pressureSomeRate(f, base.Add(pressureSampleInterval))
	if *scans != 1 {
		t.Errorf("the sample made %d scans, want 1", *scans)
	}
	if rate <= 0 {
		t.Errorf("some stall rate = %v, want above 0", rate)
	}
}

// TestPressureNoScanDuringAllocations verifies that the monitor makes no scan
// far below the stall start while two goroutines allocate, write, and free
// memory. After they stop, the monitor and a full scan give the same stall rate
// for a large total and for a full sandbox.
func TestPressureNoScanDuringAllocations(t *testing.T) {
	const samples = 30
	f := newPxFixture(t)
	scans := pressureCountScans(f)
	mf := f.k.MemoryFile()
	large := pressureLargeTotal(f)
	f.k.SetReportedMemory(large)

	stop := make(chan struct{})
	wrote := make(chan error)
	var writers sync.WaitGroup
	stopWriters := sync.OnceFunc(func() {
		close(stop)
		writers.Wait()
	})
	defer stopWriters()
	for range 2 {
		writers.Go(func() {
			// Each pass writes 4 MiB to 64 MiB and holds the pages until a sample
			// starts.
			for n, running := uint64(0), true; running; n++ {
				fr, err := pressureWritePages(mf, (n%16+1)*(4<<20))
				select {
				case wrote <- err:
					running = err == nil
				case <-stop:
					running = false
				}
				if err == nil {
					mf.DecRef(fr)
				}
			}
		})
	}

	base := time.Now()
	for i := range samples {
		if err := <-wrote; err != nil {
			t.Fatalf("write the memory file: %v", err)
		}
		if rate := pressureSomeRate(f, base.Add(time.Duration(i)*pressureSampleInterval)); rate != 0 {
			t.Errorf("sample %d: some stall rate = %v, want 0", i+1, rate)
		}
	}
	stopWriters()
	if *scans != 0 {
		t.Errorf("%d samples made %d scans, want 0", samples, *scans)
	}

	mf.FlushCommitScan()
	_, known := mf.Accounting().Copy()
	for i, tc := range []struct {
		name  string
		total uint64
		scans int
	}{
		{name: "large total", total: large, scans: 0},
		{name: "full sandbox", total: known, scans: 1},
	} {
		f.k.SetReportedMemory(tc.total)
		*scans = 0
		rate := pressureSomeRate(f, base.Add(time.Duration(samples+i)*pressureSampleInterval))
		if *scans != tc.scans {
			t.Errorf("%s: the sample made %d scans, want %d", tc.name, *scans, tc.scans)
		}
		if want := someStallRate(memoryFill(f.k)); rate != want {
			t.Errorf("%s: some stall rate = %v, want %v as after a full scan", tc.name, rate, want)
		}
	}
}

func assertEpollEventOnce(t *testing.T, ep *vfs.EpollInstance, label string) {
	t.Helper()
	events := ep.ReadEvents(nil, 4)
	if len(events) != 1 || events[0].Events&linux.EPOLLPRI == 0 {
		t.Fatalf("ReadEvents after %s = %+v, want 1 EPOLLPRI event", label, events)
	}
	if again := ep.ReadEvents(nil, 4); len(again) != 0 {
		t.Fatalf("second ReadEvents after %s = %+v, want 0 events", label, again)
	}
}

// TestPressureEpollDeliversEventFiredBeforeAddAndMod verifies that a trigger
// event fired before EPOLL_CTL_ADD or EPOLL_CTL_MOD is not consumed and lost
// during interest registration, and that epoll_wait delivers it exactly once.
func TestPressureEpollDeliversEventFiredBeforeAddAndMod(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	used, _ := memoryFill(f.k)
	if used < 2 {
		t.Fatalf("fixture commits %d bytes; the test needs committed memory", used)
	}
	f.k.SetReportedMemory(used / 2)

	fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	defer fd.DecRef(ctx)
	if _, err := pressureWrite(ctx, fd, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}

	base := time.Now()
	sampleRange := func(from, to int) {
		for i := from; i <= to; i++ {
			pressureStateOf(f.k).sample(base.Add(time.Duration(i) * pressureSampleInterval))
		}
	}

	// Fire the trigger before adding fd to an epoll instance.
	sampleRange(1, 6)
	epFD, err := f.k.VFS().NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD: %v", err)
	}
	defer epFD.DecRef(ctx)
	ep := epFD.Impl().(*vfs.EpollInstance)

	ev := linux.EpollEvent{Events: linux.EPOLLPRI, Data: [2]int32{42, 0}}
	if err := ep.AddInterest(fd, 1, ev); err != nil {
		t.Fatalf("AddInterest: %v", err)
	}
	assertEpollEventOnce(t, ep, "fire-before-ADD")

	// Fire a second trigger before EPOLL_CTL_MOD and verify delivery.
	sampleRange(7, 16)
	if err := ep.ModifyInterest(fd, 1, ev); err != nil {
		t.Fatalf("ModifyInterest: %v", err)
	}
	assertEpollEventOnce(t, ep, "fire-before-MOD")

	// Fire a third trigger with epoll interest already registered.
	sampleRange(17, 26)
	assertEpollEventOnce(t, ep, "normal fire")
}

// TestPressurePollRegisterUnregisterConsumesOnce verifies the poll(2) sequence
// (EventRegister, Readiness, EventUnregister) consumes the event once and does
// not drop a concurrent event fired before EventUnregister.
func TestPressurePollRegisterUnregisterConsumesOnce(t *testing.T) {
	f, ctx, root := pressureAndroid(t)
	pressureManualTicks(f)
	fd := pressureOpenRaw(t, ctx, f, root, "/pressure/memory", linux.O_RDWR)
	defer fd.DecRef(ctx)
	if _, err := pressureWrite(ctx, fd, "some 500000 1000000"); err != nil {
		t.Fatalf("trigger write: %v", err)
	}
	pfd := fd.Impl().(*pressureFD)

	pfd.fire()
	e, _ := waiter.NewChannelEntry(waiter.EventPri)
	if err := fd.EventRegister(&e); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	if got := fd.Readiness(waiter.EventPri); got != waiter.EventPri {
		t.Fatalf("poll Readiness = %#x, want EventPri", got)
	}
	fd.EventUnregister(&e)
	if got := fd.Readiness(waiter.EventPri); got != 0 {
		t.Fatalf("Readiness after poll unregister = %#x, want 0", got)
	}

	// A concurrent fire between Readiness and EventUnregister must survive.
	pfd.fire()
	if err := fd.EventRegister(&e); err != nil {
		t.Fatalf("EventRegister 2: %v", err)
	}
	if got := fd.Readiness(waiter.EventPri); got != waiter.EventPri {
		t.Fatalf("poll Readiness 2 = %#x, want EventPri", got)
	}
	pfd.fire()
	fd.EventUnregister(&e)
	if got := fd.Readiness(waiter.EventPri); got != waiter.EventPri {
		t.Fatalf("Readiness after concurrent fire = %#x, want EventPri", got)
	}
}
