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

package bpfmap

import (
	"runtime"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// idRange returns the four byte keys of the identifiers lo up to hi, not included.
func idRange(lo, hi int) [][]byte {
	keys := make([][]byte, 0, hi-lo)
	for i := lo; i < hi; i++ {
		keys = append(keys, le32(uint32(i)))
	}
	return keys
}

// fillRange inserts the identifiers lo up to hi, not included, with their own
// identifiers as values.
func fillRange(t *testing.T, m Map, lo, hi int) {
	t.Helper()
	for i := lo; i < hi; i++ {
		checkErr(t, "Update", m.Update(le32(uint32(i)), le32(uint32(i)), UpdateAny), nil)
	}
}

// deleteRange deletes the identifiers lo up to hi, not included.
func deleteRange(t *testing.T, m Map, lo, hi int) {
	t.Helper()
	for i := lo; i < hi; i++ {
		checkErr(t, "Delete", m.Delete(le32(uint32(i))), nil)
	}
}

// checkWalk fails the test when the keys of m in NextKey order differ from want.
func checkWalk(t *testing.T, m Map, want [][]byte) {
	t.Helper()
	same := func(a, b []byte) bool { return string(a) == string(b) }
	if got := walkKeys(t, m); !slices.EqualFunc(got, want, same) {
		t.Fatalf("NextKey walk gives %d keys, want the %d expected keys in order", len(got), len(want))
	}
}

// TestMapRebuildReleasesBuckets verifies that a hash map gives back the memory of its
// deleted entries. A Go map keeps its buckets after a delete, so the map copies its
// live entries when few remain.
func TestMapRebuildReleasesBuckets(t *testing.T) {
	const entries = 200000
	keys := poolKeys(4, entries)
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: entries})
	before := liveHeap()
	for _, k := range keys {
		checkErr(t, "Update", m.Update(k, le32(1), UpdateAny), nil)
	}
	for _, k := range keys {
		checkErr(t, "Delete", m.Delete(k), nil)
	}
	after := liveHeap()
	runtime.KeepAlive(keys)
	runtime.KeepAlive(m)
	if grown := int64(after) - int64(before); grown >= 2<<20 {
		t.Fatalf("live heap grew by %d bytes after every entry was deleted, want less than %d", grown, 2<<20)
	}
	if peak := m.(*hashMap).peak; peak > peakFloor {
		t.Fatalf("peak = %d after every entry was deleted, want at most %d", peak, peakFloor)
	}
}

// TestMapRebuildKeepsHashOrder verifies that NextKey and the values stay correct after a
// hash map copies its entries. The copy happens when 249 of 1000 entries remain.
func TestMapRebuildKeepsHashOrder(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1000})
	fillRange(t, m, 0, 1000)
	deleteRange(t, m, 0, 800)
	if got := m.(*hashMap).peak; got != 249 {
		t.Fatalf("peak = %d after the copy, want 249", got)
	}
	checkWalk(t, m, idRange(800, 1000))
	for i := 800; i < 1000; i++ {
		expectValue(t, m, le32(uint32(i)), le32(uint32(i)))
	}
	fillRange(t, m, 1000, 1100)
	checkWalk(t, m, idRange(800, 1100))
}

// TestMapRebuildKeepsLRUOrder verifies that the least recently used entry stays the
// eviction victim after a copy. The lookup makes 900 the most recently used entry.
// The eviction then takes 800 and 801, the least recently used entries.
func TestMapRebuildKeepsLRUOrder(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 1000})
	fillRange(t, m, 0, 1000)
	deleteRange(t, m, 0, 800)
	if got := m.(*hashMap).peak; got != 249 {
		t.Fatalf("peak = %d after the copy, want 249", got)
	}
	if _, err := m.Lookup(le32(900)); err != nil {
		t.Fatalf("Lookup(900) = %v, want nil", err)
	}
	fillRange(t, m, 1000, 1800)
	checkErr(t, "Update that evicts 800", m.Update(le32(1800), le32(1800), UpdateAny), nil)
	checkErr(t, "Update that evicts 801", m.Update(le32(1801), le32(1801), UpdateAny), nil)
	for _, i := range []uint32{800, 801} {
		if _, err := m.Lookup(le32(i)); err != linuxerr.ENOENT {
			t.Fatalf("Lookup(%d) = %v after its eviction, want ENOENT", i, err)
		}
	}
	expectValue(t, m, le32(900), le32(900))
	checkWalk(t, m, idRange(802, 1802))
}

// TestMapRebuildKeepsLPMOrder verifies that the walk and the lookups of an LPM trie stay
// correct after the table of a prefix length copies its entries.
func TestMapRebuildKeepsLPMOrder(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 1000, Flags: FlagNoPrealloc})
	for i := range 1000 {
		checkErr(t, "Update", m.Update(lpmKeyAddr(32, uint32(i)), le32(uint32(i)), UpdateAny), nil)
	}
	for i := range 800 {
		checkErr(t, "Delete", m.Delete(lpmKeyAddr(32, uint32(i))), nil)
	}
	if got := m.(*lpmTrie).byLength[32].peak; got != 249 {
		t.Fatalf("peak of the length table = %d after the copy, want 249", got)
	}
	var want [][]byte
	for i := 800; i < 1000; i++ {
		want = append(want, lpmKeyAddr(32, uint32(i)))
	}
	checkWalk(t, m, want)
	expectValue(t, m, lpmKeyAddr(32, 850), le32(850))
	if _, err := m.Lookup(lpmKeyAddr(32, 10)); err != linuxerr.ENOENT {
		t.Fatalf("Lookup of a deleted prefix = %v, want ENOENT", err)
	}
}
