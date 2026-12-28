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

//go:build darwin || windows

package systrap

import "testing"

func TestIslandSlotRewindPCAndInTrapEntry(t *testing.T) {
	const (
		slotVA = uint64(0x7ff0_1100_0040)
		site   = uint64(0x7ff0_1000_0108)
		jmpVA  = uint64(0x7ff0_1000_0100)
	)

	t.Run("post_window_syscall_slot", func(t *testing.T) {
		slot := plainSlot(site, winSlotSize)
		if got, ok := slot.rewindPC(slotVA, slotVA); !ok || got != site {
			t.Fatalf("rewindPC(slotVA) = (%#x, %v), want (%#x, true)", got, ok, site)
		}
		if slot.inTrapEntry(slotVA, slotVA) {
			t.Fatal("inTrapEntry(slotVA) = true, want false at rewindable start")
		}
		for off := uint64(1); off < winSlotTailOffset; off++ {
			if _, ok := slot.rewindPC(slotVA, slotVA+off); ok {
				t.Errorf("rewindPC(slotVA+%d) = true, want false", off)
			}
			if !slot.inTrapEntry(slotVA, slotVA+off) {
				t.Errorf("inTrapEntry(slotVA+%d) = false, want true", off)
			}
		}
		for off := uint64(winSlotTailOffset); off < winSlotSize; off++ {
			if _, ok := slot.rewindPC(slotVA, slotVA+off); ok {
				t.Errorf("rewindPC(tail+%d) = true, want false", off)
			}
			if slot.inTrapEntry(slotVA, slotVA+off) {
				t.Errorf("inTrapEntry(tail+%d) = true, want false", off)
			}
		}
	})

	t.Run("pre_window_syscall_slot", func(t *testing.T) {
		slot := islandSlot{
			site:  site,
			size:  winSlotSize,
			jmpVA: jmpVA,
			insn:  []uint8{0, 1, 3},
		}
		for _, off := range []uint64{0, 1, 3} {
			want := jmpVA + off
			if got, ok := slot.rewindPC(slotVA, slotVA+off); !ok || got != want {
				t.Errorf("rewindPC(reloc+%d) = (%#x, %v), want (%#x, true)", off, got, ok, want)
			}
			if slot.inTrapEntry(slotVA, slotVA+off) {
				t.Errorf("inTrapEntry(reloc+%d) = true, want false", off)
			}
		}
		// Start of slotEntry right after the 8-byte relocated window rewinds to site.
		entryOff := site - jmpVA
		if got, ok := slot.rewindPC(slotVA, slotVA+entryOff); !ok || got != site {
			t.Fatalf("rewindPC(entry) = (%#x, %v), want (%#x, true)", got, ok, site)
		}
		if slot.inTrapEntry(slotVA, slotVA+entryOff) {
			t.Fatal("inTrapEntry(entry) = true, want false at rewindable boundary")
		}
		for off := entryOff + 1; off < winSlotTailOffset; off++ {
			if _, ok := slot.rewindPC(slotVA, slotVA+off); ok {
				t.Errorf("rewindPC(entryBody+%d) = true, want false", off)
			}
			if !slot.inTrapEntry(slotVA, slotVA+off) {
				t.Errorf("inTrapEntry(entryBody+%d) = false, want true", off)
			}
		}
		if slot.inTrapEntry(slotVA, slotVA+winSlotTailOffset) {
			t.Error("inTrapEntry(tail) = true, want false")
		}
	})

	t.Run("non_syscall_slot", func(t *testing.T) {
		slot := plainSlot(site, winTLSSlotSize)
		if got, ok := slot.rewindPC(slotVA, slotVA); !ok || got != site {
			t.Fatalf("rewindPC(tlsStart) = (%#x, %v), want (%#x, true)", got, ok, site)
		}
		for off := uint64(0); off < winTLSSlotSize; off++ {
			if slot.inTrapEntry(slotVA, slotVA+off) {
				t.Errorf("inTrapEntry(tls+%d) = true, want false", off)
			}
		}
	})
}
