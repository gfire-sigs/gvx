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

package systrap

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func newAccountedRig(t *testing.T) (*rig, *usage.MemoryLocked) {
	t.Helper()
	acct := usage.NewMemoryLocked()
	mf, err := pgalloc.NewDefaultMemoryFile(pgalloc.MemoryFileOpts{
		SharedSection: true,
		Accounting:    acct,
	})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return newRigOn(t, newPlatform(t), mf), acct
}

func TestStubResidencyAccounting(t *testing.T) {
	t.Run("counts_only_guest_touched_pages", func(t *testing.T) {
		r, acct := newAccountedRig(t)
		const cgID = uint32(7)
		fr, err := r.mf.Allocate(2*blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		defer r.mf.DecRef(fr)

		// Map into the stub without reading or writing via Sentry MapInternal.
		r.mapRange(dataVA, fr, hostarch.ReadWrite)
		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != 0 {
			t.Fatalf("TotalPerCg before guest touch = %d, want 0", got)
		}

		r.program(gStoreTo(dataVA, 0x1122334455667788), gSyscall(93))
		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)

		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != blockSize {
			t.Fatalf("TotalPerCg after touching page 0 = %d, want %d", got, blockSize)
		}

		r.program(gStoreTo(dataVA+blockSize, 0x8877665544332211), gSyscall(94))
		si, _, err = r.run()
		mustSyscall(t, si, err, 94, r.ac)

		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != 2*blockSize {
			t.Fatalf("TotalPerCg after touching page 1 = %d, want %d", got, 2*blockSize)
		}
	})

	t.Run("survives_unmap_before_scan", func(t *testing.T) {
		r, acct := newAccountedRig(t)
		const cgID = uint32(8)
		fr, err := r.mf.Allocate(blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		defer r.mf.DecRef(fr)

		r.mapRange(dataVA, fr, hostarch.ReadWrite)
		r.program(gStoreTo(dataVA, 0x42), gSyscall(93))
		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)

		r.as.Unmap(dataVA, blockSize)
		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != blockSize {
			t.Fatalf("TotalPerCg after Unmap = %d, want %d", got, blockSize)
		}
	})

	t.Run("survives_release_before_scan", func(t *testing.T) {
		r, acct := newAccountedRig(t)
		const cgID = uint32(9)
		fr, err := r.mf.Allocate(blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		defer r.mf.DecRef(fr)

		r.mapRange(dataVA, fr, hostarch.ReadWrite)
		r.program(gStoreTo(dataVA, 0x43), gSyscall(93))
		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)

		r.ctx.Release()
		r.as.Release()
		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != blockSize {
			t.Fatalf("TotalPerCg after Release = %d, want %d", got, blockSize)
		}
	})

	t.Run("unmap_decommit_decref_resets_residency", func(t *testing.T) {
		r, acct := newAccountedRig(t)
		const cgID = uint32(10)
		fr, err := r.mf.Allocate(4*blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}

		r.mapRange(dataVA, fr, hostarch.ReadWrite)
		r.program(gStoreTo(dataVA, 0x44), gSyscall(93))
		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)

		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != blockSize {
			t.Fatalf("TotalPerCg before release = %d, want %d", got, blockSize)
		}

		r.as.Unmap(dataVA, 4*blockSize)
		r.mf.Decommit(fr)
		r.mf.DecRef(fr)
		if got := acct.TotalPerCg(cgID); got != 0 {
			t.Fatalf("TotalPerCg after Decommit+DecRef = %d, want 0", got)
		}

		fr2, err := r.mf.Allocate(blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("second Allocate: %v", err)
		}
		defer r.mf.DecRef(fr2)
		r.mapRange(dataVA, fr2, hostarch.ReadWrite)
		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != 0 {
			t.Fatalf("TotalPerCg for untouched reallocation = %d, want 0", got)
		}
	})

	t.Run("partial_unmap_splits_view", func(t *testing.T) {
		r, acct := newAccountedRig(t)
		const cgID = uint32(11)
		fr, err := r.mf.Allocate(4*blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		defer r.mf.DecRef(fr)

		r.mapRange(dataVA, fr, hostarch.ReadWrite)
		r.as.Unmap(dataVA+blockSize, 2*blockSize)

		r.program(
			gStoreTo(dataVA, 0x55),
			gStoreTo(dataVA+3*blockSize, 0x66),
			gSyscall(93),
		)
		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)

		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != 2*blockSize {
			t.Fatalf("TotalPerCg after split view stores = %d, want %d", got, 2*blockSize)
		}
	})

	t.Run("coalesced_adjacent_mappings_preserve_residency", func(t *testing.T) {
		r, acct := newAccountedRig(t)
		const cgID = uint32(12)
		fr, err := r.mf.Allocate(3*blockSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		defer r.mf.DecRef(fr)

		// Map outer blocks first, then bridge the middle to exercise merging
		// with both predecessor and successor views.
		r.mapRange(dataVA, memmap.FileRange{Start: fr.Start, End: fr.Start + blockSize}, hostarch.ReadWrite)
		r.mapRange(dataVA+2*blockSize, memmap.FileRange{Start: fr.Start + 2*blockSize, End: fr.End}, hostarch.ReadWrite)
		r.mapRange(dataVA+blockSize, memmap.FileRange{Start: fr.Start + blockSize, End: fr.Start + 2*blockSize}, hostarch.ReadWrite)

		r.as.mu.Lock()
		viewCount := len(r.as.memViews)
		r.as.mu.Unlock()
		if viewCount != 1 {
			t.Fatalf("len(memViews) after bridging three adjacent blocks = %d, want 1", viewCount)
		}

		r.program(
			gStoreTo(dataVA, 0x11),
			gStoreTo(dataVA+blockSize, 0x22),
			gStoreTo(dataVA+2*blockSize, 0x33),
			gSyscall(93),
		)
		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)

		r.mf.FlushCommitScan()
		if got := acct.TotalPerCg(cgID); got != 3*blockSize {
			t.Fatalf("TotalPerCg after bridged stores = %d, want %d", got, 3*blockSize)
		}
	})

	t.Run("fast_slot_lookup_unblocked_while_as_mu_held", func(t *testing.T) {
		as := &addressSpace{
			islands: make(map[uint64]*island),
			epochs:  newSlotEpochs(),
		}
		const base = uint64(0x20000000)
		isl := &island{base: base}
		off, ok := isl.alloc(winSlotSize)
		if !ok {
			t.Fatal("island.alloc failed")
		}
		const site = uint64(0x10001000)
		isl.record(off, islandSlot{site: site, size: winSlotSize, resume: site + 4})
		as.islands[base] = isl
		slotVA := base + uint64(off)

		// Hold as.mu (as scanResidency does during K32QueryWorkingSetEx) and
		// confirm fast-path slot decoders finish without blocking on as.mu.
		as.mu.Lock()
		done := make(chan error, 1)
		go func() {
			if gotSite, ok := as.slotAtTail(slotVA + winSlotTailOffset); !ok || gotSite != site {
				done <- fmt.Errorf("slotAtTail = (%#x, %v), want (%#x, true)", gotSite, ok, site)
				return
			}
			if _, ok := as.slotStart(slotVA); !ok {
				done <- fmt.Errorf("slotStart(%#x) = false, want true", slotVA)
				return
			}
			if _, va, ok := as.slotContaining(slotVA + 1); !ok || va != slotVA {
				done <- fmt.Errorf("slotContaining(%#x) = (%#x, %v), want (%#x, true)", slotVA+1, va, ok, slotVA)
				return
			}
			if !as.inIsland(slotVA) {
				done <- fmt.Errorf("inIsland(%#x) = false, want true", slotVA)
				return
			}
			done <- nil
		}()

		select {
		case err := <-done:
			as.mu.Unlock()
			if err != nil {
				t.Fatalf("fast-path slot lookup failed while as.mu held: %v", err)
			}
		case <-time.After(2 * time.Second):
			as.mu.Unlock()
			t.Fatal("fast-path slot lookup deadlocked waiting on as.mu")
		}
	})

	t.Run("fast_slot_lookup_concurrent_with_mutations", func(t *testing.T) {
		as := &addressSpace{
			islands: make(map[uint64]*island),
			epochs:  newSlotEpochs(),
		}
		const base = uint64(0x20000000)
		isl := &island{base: base}
		as.islands[base] = isl

		// Pin one persistent slot while a writer concurrently allocates,
		// records, discards, retires, and reclaims sibling slots in the same
		// island so -race exercises every islandsMu reader/writer pair.
		off0, ok := isl.alloc(winSlotSize)
		if !ok {
			t.Fatal("initial island.alloc failed")
		}
		const site0 = uint64(0x10002000)
		isl.record(off0, islandSlot{site: site0, size: winSlotSize, resume: site0 + 4})
		slotVA0 := base + uint64(off0)

		stop := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, 4)
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if got, ok := as.slotAtTail(slotVA0 + winSlotTailOffset); !ok || got != site0 {
						errCh <- fmt.Errorf("slotAtTail = (%#x, %v), want (%#x, true)", got, ok, site0)
						return
					}
					if _, ok := as.slotStart(slotVA0); !ok {
						errCh <- fmt.Errorf("slotStart(%#x) missed live slot", slotVA0)
						return
					}
					if _, va, ok := as.slotContaining(slotVA0 + 4); !ok || va != slotVA0 {
						errCh <- fmt.Errorf("slotContaining(%#x) = (%#x, %v), want (%#x, true)", slotVA0+4, va, ok, slotVA0)
						return
					}
					if !as.inIsland(slotVA0) {
						errCh <- fmt.Errorf("inIsland(%#x) = false", slotVA0)
						return
					}
				}
			}()
		}

		for i := range 200 {
			as.islandsMu.Lock()
			off, allocated := isl.alloc(winSlotSize)
			if allocated {
				site := site0 + uint64((i+1)*16)
				isl.record(off, islandSlot{site: site, size: winSlotSize, resume: site + 4})
			}
			as.islandsMu.Unlock()
			if !allocated {
				continue
			}
			ref := winSlotRef{isl: isl, off: off, size: winSlotSize}
			if i%2 == 0 {
				as.discardSlotRefs([]winSlotRef{ref})
			} else {
				as.mu.Lock()
				as.retireSlotsLocked([]winSlotRef{ref})
				as.reclaimSlotsLocked()
				as.mu.Unlock()
			}
		}
		close(stop)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})
}
