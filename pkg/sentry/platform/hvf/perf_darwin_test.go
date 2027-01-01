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

//go:build darwin && arm64

package hvf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

type immutableROTestFile struct {
	testFile
}

func (*immutableROTestFile) ImmutableReadOnly() bool { return true }

func totalWorkerFlushes(vm *vmState) (tlb, ic uint64) {
	for i := range vm.pool.slots[:vm.pool.max] {
		if w := vm.pool.slots[i].Load(); w != nil {
			tlb += w.tlbFlushCount.Load()
			ic += w.icFlushCount.Load()
		}
	}
	return tlb, ic
}

func TestImmutableReadOnlyFileReusesStage2CopyAcrossAddressSpacesOnARealVM(t *testing.T) {
	plat := newTestPlatform(t)
	counter := &countingBackend{stage2Backend: hvBackend{}}
	plat.vm.regions.setBackend(counter)

	f, err := os.CreateTemp(t.TempDir(), "erofs-sim")
	if err != nil {
		t.Fatal(err)
	}
	content := make([]byte, hostPageSize)
	binary.LittleEndian.PutUint64(content[0:], 0x1122334455667788)
	if _, err := f.WriteAt(content, 0); err != nil {
		t.Fatal(err)
	}
	f.Close()

	ro, err := os.Open(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	mem, err := unix.Mmap(int(ro.Fd()), 0, hostPageSize, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(mem)

	file := &immutableROTestFile{testFile: testFile{mem: mem}}
	fr := memmap.FileRange{Start: 0, End: pageSize4K}
	const va = guestDataAddr + 0x30000

	// First AddressSpace: maps read-only file (triggers copy) and releases.
	g1 := newGuest(t, plat, insnLdrX1X0, insnSVC0)
	if err := g1.as.MapFile(va, file, fr, hostarch.Read, false); err != nil {
		t.Fatalf("g1 MapFile: %v", err)
	}
	if got, sig, err := g1.read64(va); sig != nil || err != nil || got != 0x1122334455667788 {
		t.Fatalf("g1 read (%#x, %v, %v), want 0x1122334455667788", got, sig, err)
	}
	_, unmapsBeforeRelease := counter.counts()
	g1.as.Release()

	// Release drops g1's own arena region (1 unmap), while keeping file's copy cached.
	_, unmapsAfterRelease := counter.counts()
	if unmapsAfterRelease != unmapsBeforeRelease+1 {
		t.Fatalf("g1 Release unmaps = %d, want 1 (arena only)", unmapsAfterRelease-unmapsBeforeRelease)
	}
	if plat.vm.regions.inner.IdleCopyBytes() < hostPageSize {
		t.Fatalf("IdleCopyBytes after g1 Release = %d, want >= %d", plat.vm.regions.inner.IdleCopyBytes(), hostPageSize)
	}

	// Second AddressSpace: mapping the same immutable file must hit cache with
	// zero extra hv_vm_map calls for the read-only file.
	g2 := newGuest(t, plat, insnLdrX1X0, insnSVC0)
	mapsBeforeG2, _ := counter.counts()
	if err := g2.as.MapFile(va, file, fr, hostarch.Read, false); err != nil {
		t.Fatalf("g2 MapFile: %v", err)
	}
	mapsAfterG2, _ := counter.counts()
	if mapsAfterG2 != mapsBeforeG2 {
		t.Fatalf("g2 MapFile made %d hv_vm_map calls, want 0 (cache hit)", mapsAfterG2-mapsBeforeG2)
	}
	if got, sig, err := g2.read64(va); sig != nil || err != nil || got != 0x1122334455667788 {
		t.Fatalf("g2 read (%#x, %v, %v), want 0x1122334455667788", got, sig, err)
	}
}

func TestCodeReplacementInvalidatesICacheAcrossContextsOnARealVM(t *testing.T) {
	plat := newTestPlatform(t)

	// Allocate one anonymous host page we will rewrite with new instructions
	// after unmapping to verify VM-wide icGen triggers IC IALLUIS.
	codeMem, err := unix.Mmap(-1, 0, hostPageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(codeMem)

	writeProg := func(imm uint32) {
		binary.LittleEndian.PutUint32(codeMem[0:4], movz(0, imm))
		binary.LittleEndian.PutUint32(codeMem[4:8], insnSVC0)
	}

	codeFile := &testFile{mem: codeMem}
	fr := memmap.FileRange{Start: 0, End: pageSize4K}
	const dynCodeAddr = guestCodeAddr + 0x20000

	g1 := newGuest(t, plat, insnSVC0)
	g2 := newGuest(t, plat, insnSVC0)

	writeProg(11)
	if err := g1.as.MapFile(dynCodeAddr, codeFile, fr, hostarch.ReadExecute, false); err != nil {
		t.Fatalf("g1 MapFile v1: %v", err)
	}
	if err := g2.as.MapFile(dynCodeAddr, codeFile, fr, hostarch.ReadExecute, false); err != nil {
		t.Fatalf("g2 MapFile v1: %v", err)
	}

	runAt := func(g *guest) uint64 {
		t.Helper()
		g.regs().Pc = uint64(dynCodeAddr)
		g.regs().Regs[0] = 0
		if sig, _, err := g.switchOnce(); sig != nil || err != nil {
			t.Fatalf("guest switchOnce = (%v, %v), want syscall exit", sig, err)
		}
		return g.regs().Regs[0]
	}

	if got := runAt(g1); got != 11 {
		t.Fatalf("g1 v1 X0 = %d, want 11", got)
	}
	if got := runAt(g2); got != 11 {
		t.Fatalf("g2 v1 X0 = %d, want 11", got)
	}

	// Unmap from both guests, rewrite the same physical backing page with new
	// instructions, remap executable, and verify both guests execute v2.
	g1.as.Unmap(dynCodeAddr, pageSize4K)
	g2.as.Unmap(dynCodeAddr, pageSize4K)
	writeProg(22)
	if err := g1.as.MapFile(dynCodeAddr, codeFile, fr, hostarch.ReadExecute, false); err != nil {
		t.Fatalf("g1 MapFile v2: %v", err)
	}
	if err := g2.as.MapFile(dynCodeAddr, codeFile, fr, hostarch.ReadExecute, false); err != nil {
		t.Fatalf("g2 MapFile v2: %v", err)
	}

	if got := runAt(g1); got != 22 {
		t.Fatalf("g1 v2 X0 = %d, want 22", got)
	}
	if got := runAt(g2); got != 22 {
		t.Fatalf("g2 v2 X0 = %d, want 22", got)
	}
	if flushed, gen := plat.vm.icFlushed.Load(), plat.vm.icGen.Load(); flushed < gen {
		t.Fatalf("vm.icFlushed = %d < vm.icGen = %d after guest execution", flushed, gen)
	}
}

func TestAddressSpaceSwitchSkipsICacheFlushAndPreservesWorkerAffinityOnARealVM(t *testing.T) {
	plat := newTestPlatform(t)
	limitWorkers(t, plat, 4)

	g1 := newGuest(t, plat, movz(0, 1), insnSVC0)
	g2 := newGuest(t, plat, movz(0, 2), insnSVC0)

	runOnce := func(g *guest, want uint64) error {
		g.regs().Pc = uint64(guestCodeAddr)
		g.regs().Regs[0] = 0
		if sig, _, err := g.switchOnce(); sig != nil || err != nil {
			return fmt.Errorf("guest switchOnce = (%v, %v), want syscall exit", sig, err)
		}
		if got := g.regs().Regs[0]; got != want {
			return fmt.Errorf("X0 = %d, want %d", got, want)
		}
		return nil
	}

	// Hold a spinning guest on one worker while running g2 so the pool
	// deterministically starts at least 2 workers when max >= 2.
	if plat.vm.pool.max >= 2 {
		spinner := newGuest(t, plat, insnBSelf)
		spinDone := make(chan error, 1)
		go func() {
			_, _, err := spinner.switchOnce()
			spinDone <- err
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := runOnce(g2, 2); err != nil {
				spinner.ctx.Interrupt()
				<-spinDone
				t.Fatal(err)
			}
			if plat.vm.pool.startedCount() >= 2 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		spinner.ctx.Interrupt()
		if err := <-spinDone; !errors.Is(err, platform.ErrContextInterrupt) {
			t.Fatalf("spinner exit = %v, want ErrContextInterrupt", err)
		}
		if got := plat.vm.pool.startedCount(); got < 2 {
			t.Fatalf("pool startedCount = %d, want >= 2", got)
		}
	}

	// Warm both guests sequentially so each owns a distinct idle worker tagged
	// with its stage1Tables.id.
	if err := runOnce(g1, 1); err != nil {
		t.Fatal(err)
	}
	if err := runOnce(g2, 2); err != nil {
		t.Fatal(err)
	}

	tlbBefore, icBefore := totalWorkerFlushes(plat.vm)
	for range 20 {
		if err := runOnce(g1, 1); err != nil {
			t.Fatal(err)
		}
		if err := runOnce(g2, 2); err != nil {
			t.Fatal(err)
		}
	}
	tlbAfter, icAfter := totalWorkerFlushes(plat.vm)

	if icAfter != icBefore {
		t.Fatalf("address-space switches issued %d IC IALLUIS flushes, want 0", icAfter-icBefore)
	}
	if plat.vm.pool.max >= 2 && tlbAfter != tlbBefore {
		t.Fatalf("with %d workers idle, alternating two address spaces issued %d TLB flushes, want 0 (affinity miss)",
			plat.vm.pool.startedCount(), tlbAfter-tlbBefore)
	}
}

// TestMidFlightUnknownExitDoesNotPoisonICFlushed verifies that a spurious
// hvExitReasonUnknown or stale cancellation mid-flight does not mark a newly
// bumped vm.icGen as flushed without re-entering the EL1 reload stub.
func TestMidFlightUnknownExitDoesNotPoisonICFlushed(t *testing.T) {
	vm := &vmState{}
	vm.icGen.Store(1)
	vm.icFlushed.Store(1)

	comm := &CommPage{}
	w := &vcpuWorker{
		vm:   vm,
		comm: &kernelComm{view: comm},
		exit: &hvVCPUExit{reason: hvExitReasonUnknown},
	}
	w.entry = entryState{pt: 1, tlb: 1, ic: 1, flushedTLB: false, flushedIC: false}

	pt := &stage1Tables{id: 1}
	pt.tlbGen.Store(1)
	c := &Context{}
	ac := arch.New(arch.Host)

	// Another goroutine maps executable code while this vCPU is at EL0.
	vm.icGen.Store(2)

	done, _, _, err := w.dispatchExit(c, pt, ac)
	if done || err != nil {
		t.Fatalf("dispatchExit(unknown) = (done=%v, err=%v), want mid-flight resume", done, err)
	}
	if w.resume != resumeMidFlight {
		t.Fatalf("w.resume = %v, want resumeMidFlight", w.resume)
	}
	// When the guest subsequently completes its slice at EL0 and reaches HVC,
	// guestRan() must commit only the original entry (ic=1, flushedIC=false),
	// leaving vm.icFlushed at 1 so the next reload entry still runs IC IALLUIS.
	w.guestRan()
	if got := vm.icFlushed.Load(); got != 1 {
		t.Fatalf("vm.icFlushed = %d after mid-flight resume without IC IALLUIS, want 1", got)
	}
}
