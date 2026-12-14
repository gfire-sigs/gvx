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
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// The memory manager maps a whole mapping at each fault, so it maps a page
// again that the guest already runs. The page must keep its patch. A reset
// leaves a thread that already trapped at a patched SYSCALL without its site.
// The guest then receives a SIGTRAP that it did not raise.
func TestMapAgainKeepsAPatchedBlock(t *testing.T) {
	r := newRig(t, newPlatform(t))
	fr, _ := r.allocFrames(2, gSyscall(93, 42, 7), gSyscall(94, 1, 2, 3, 4, 5, 6))
	r.mapRange(codeVA, memmap.FileRange{Start: fr.Start, End: fr.Start + blockSize}, execAccess)
	r.mapPage(stackVA, hostarch.ReadWrite)
	r.ac.SetIP(codeVA)
	r.ac.SetStack(stackVA + blockSize - 0x100)

	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)
	if got := r.as.PatchedBlocks(); got != 1 {
		t.Fatalf("patched blocks = %d after the first system call, want 1", got)
	}

	// A fault in the second page maps both pages again.
	r.mapRange(codeVA, fr, execAccess)

	setRet(r.ac, 1000)
	si, _, err = r.run()
	mustSyscall(t, si, err, 94, r.ac)
	if got := r.as.PatchedBlocks(); got != 1 {
		t.Errorf("patched blocks = %d after the mapping of both pages, want 1: the second mapping reset the patched page", got)
	}
}

// A page that the memory manager maps from another frame is new code, and the
// engine must patch it again.
func TestMapAnotherFrameReplacesAPatchedBlock(t *testing.T) {
	r := newRig(t, newPlatform(t))
	first, _ := r.allocFrames(1, gSyscall(93, 1))
	second, _ := r.allocFrames(1, gSyscall(77, 2))
	r.mapRange(codeVA, first, execAccess)
	r.mapPage(stackVA, hostarch.ReadWrite)
	r.ac.SetIP(codeVA)
	r.ac.SetStack(stackVA + blockSize - 0x100)

	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)

	r.mapRange(codeVA, second, execAccess)
	r.ac.SetIP(codeVA)
	si, _, err = r.run()
	mustSyscall(t, si, err, 77, r.ac)
	if got := r.as.PatchedBlocks(); got != 2 {
		t.Errorf("patched blocks = %d, want 2: the new frame needs its own patch", got)
	}
}

// dropExecBlock returns an executable block at base to blockData under as.mu.
func dropExecBlock(t *testing.T, as *addressSpace, base uint64) {
	t.Helper()
	as.mu.Lock()
	defer as.mu.Unlock()
	blk := as.blocks[base]
	if blk == nil || blk.state != blockExec {
		t.Fatalf("block at %#x is not executable before drop", base)
	}
	if err := as.returnToDataLocked(blk); err != nil {
		t.Fatalf("returnToDataLocked(%#x): %v", base, err)
	}
}

// TestStalePatchedTrapRetriesAfterBlockDrop verifies that a patched trap
// retries instead of raising SIGTRAP or SIGILL when returnToDataLocked drops
// its copy concurrently. Genuine guest breakpoints and illegal instructions
// still raise their signals after a block drop.
func TestStalePatchedTrapRetriesAfterBlockDrop(t *testing.T) {
	prev := fastPathMode
	fastPathMode = fastPathOff
	t.Cleanup(func() { fastPathMode = prev })

	p := newPlatform(t)

	t.Run("queued_trap_after_drop", func(t *testing.T) {
		r := newRig(t, p)
		r.mapPage(codeVA, hostarch.AnyAccess, gSyscall(172), gSyscall(93))
		r.mapPage(stackVA, hostarch.ReadWrite)
		r.ac.SetIP(codeVA)
		r.ac.SetStack(stackVA + blockSize - 0x100)

		si, _, err := r.run()
		mustSyscall(t, si, err, 172, r.ac)
		if got := r.as.PatchedBlocks(); got != 1 {
			t.Fatalf("patched blocks = %d after syscall 172, want 1", got)
		}

		// Resume the stub thread so it queues the patched trap for syscall 93
		// before dropping the block.
		th := r.ctx.th.Load()
		if err := th.start(r.ac, false); err != nil {
			t.Fatalf("th.start: %v", err)
		}
		if err := th.run(); err != nil {
			t.Fatalf("th.run: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for th.evQueued.Load() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("patched syscall trap raised no debug event")
			}
			runtime.Gosched()
		}

		dropExecBlock(t, r.as, codeVA)

		// Dispatching the queued stale trap must retry, fault to re-patch,
		// and complete syscall 93 without raising SIGTRAP or SIGILL.
		var completed bool
		var events int
		for events < 8 {
			ev, trapped, err := th.waitNext()
			if err != nil {
				t.Fatalf("waitNext (event %d): %v", events, err)
			}
			if trapped {
				t.Fatalf("event %d entered fast trap with fastPathOff", events)
			}
			events++
			out := r.ctx.handleEvent(r.rctx, r.mm, r.as, th, r.ac, ev)
			if out.done {
				r.ctx.fpInStub = true
				mustSyscall(t, out.si, out.err, 93, r.ac)
				completed = true
				break
			}
		}
		if !completed {
			t.Fatalf("stale trap did not finish syscall 93 within %d events", events)
		}
		if events < 3 {
			t.Fatalf("completed in %d events, want >= 3 (stale retry, fault repatch, active trap)", events)
		}
		if got := r.as.PatchedBlocks(); got < 2 {
			t.Fatalf("patched blocks = %d after stale retry, want >= 2", got)
		}
	})

	t.Run("genuine_breakpoint_after_drop", func(t *testing.T) {
		r := newRig(t, p)
		r.mapPage(codeVA, hostarch.AnyAccess, gSyscall(172), gTraceBreak())
		r.mapPage(stackVA, hostarch.ReadWrite)
		r.ac.SetIP(codeVA)
		r.ac.SetStack(stackVA + blockSize - 0x100)

		si, _, err := r.run()
		mustSyscall(t, si, err, 172, r.ac)

		dropped, err := r.as.restoreData(codeVA)
		if err != nil || !dropped {
			t.Fatalf("restoreData = (%v, %v), want (true, nil)", dropped, err)
		}
		si, _, err = r.run()
		wantSignal(t, si, err, linux.SIGTRAP)
	})

	t.Run("genuine_illegal_after_drop", func(t *testing.T) {
		r := newRig(t, p)
		r.mapPage(codeVA, hostarch.AnyAccess, gSyscall(172), gIllegal())
		r.mapPage(stackVA, hostarch.ReadWrite)
		r.ac.SetIP(codeVA)
		r.ac.SetStack(stackVA + blockSize - 0x100)

		si, _, err := r.run()
		mustSyscall(t, si, err, 172, r.ac)

		dropped, err := r.as.restoreData(codeVA)
		if err != nil || !dropped {
			t.Fatalf("restoreData = (%v, %v), want (true, nil)", dropped, err)
		}
		si, _, err = r.run()
		wantSignal(t, si, err, linux.SIGILL)
	})
}
