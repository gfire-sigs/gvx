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
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// presentIDs returns the sorted indexes of the keys of m. It does not change the
// LRU order, because it uses NextKey only.
func presentIDs(t *testing.T, m Map) []uint32 {
	t.Helper()
	var ids []uint32
	for _, k := range walkKeys(t, m) {
		ids = append(ids, binary.LittleEndian.Uint32(k))
	}
	slices.Sort(ids)
	return ids
}

// wantIDs fails the test when the keys of m are not the sorted indexes in want.
func wantIDs(t *testing.T, m Map, want ...uint32) {
	t.Helper()
	if got := presentIDs(t, m); !slices.Equal(got, want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
}

func TestMapHashUpdateFlags(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 8})
	k := le32(1)
	v1 := []byte{1, 1, 1, 1}
	v2 := []byte{2, 2, 2, 2}

	checkErr(t, "exist on an absent key", m.Update(k, v1, UpdateExist), linuxerr.ENOENT)
	checkErr(t, "any on an absent key", m.Update(k, v1, UpdateAny), nil)
	checkErr(t, "no-exist on a present key", m.Update(k, v2, UpdateNoExist), linuxerr.EEXIST)
	checkErr(t, "exist on a present key", m.Update(k, v2, UpdateExist), nil)
	expectValue(t, m, k, v2)
	for _, flags := range []uint64{3, 4, 1 << 32} {
		checkErr(t, "invalid flags", m.Update(k, v1, flags), linuxerr.EINVAL)
	}
	checkErr(t, "short value", m.Update(k, []byte{1}, UpdateAny), linuxerr.EINVAL)
	checkErr(t, "short key", m.Update([]byte{1}, v1, UpdateAny), linuxerr.EINVAL)
	_, err := m.Lookup([]byte{1, 2, 3})
	checkErr(t, "Lookup with a short key", err, linuxerr.EINVAL)
	_, err = m.Lookup(le32(9))
	checkErr(t, "Lookup of an absent key", err, linuxerr.ENOENT)
	checkErr(t, "Delete of an absent key", m.Delete(le32(9)), linuxerr.ENOENT)
	checkErr(t, "Delete of a present key", m.Delete(k), nil)
	checkErr(t, "Delete of a deleted key", m.Delete(k), linuxerr.ENOENT)
}

func TestMapHashFull(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 2})
	v := []byte{1, 2, 3, 4}
	checkErr(t, "insert 1", m.Update(le32(1), v, UpdateAny), nil)
	checkErr(t, "insert 2", m.Update(le32(2), v, UpdateAny), nil)
	checkErr(t, "insert 3 when full", m.Update(le32(3), v, UpdateAny), linuxerr.E2BIG)
	checkErr(t, "no-exist insert 3 when full", m.Update(le32(3), v, UpdateNoExist), linuxerr.E2BIG)
	checkErr(t, "exist insert 3 when full", m.Update(le32(3), v, UpdateExist), linuxerr.ENOENT)
	checkErr(t, "update 1 when full", m.Update(le32(1), []byte{5, 5, 5, 5}, UpdateAny), nil)
	expectValue(t, m, le32(1), []byte{5, 5, 5, 5})
	checkErr(t, "delete 2", m.Delete(le32(2)), nil)
	checkErr(t, "insert 3 after a delete", m.Update(le32(3), v, UpdateAny), nil)
	wantIDs(t, m, 1, 3)
}

func TestMapLRUEvictsLeastRecent(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 3})
	v := []byte{9, 9, 9, 9}
	for _, id := range []uint32{1, 2, 3} {
		checkErr(t, "insert", m.Update(le32(id), v, UpdateAny), nil)
	}
	// Recency, most recent first: 3 2 1.
	_, err := m.Lookup(le32(1)) // 1 3 2
	checkErr(t, "Lookup 1", err, nil)
	checkErr(t, "insert 4", m.Update(le32(4), v, UpdateAny), nil) // Evicts 2. Order 4 1 3.
	wantIDs(t, m, 1, 3, 4)

	checkErr(t, "update 3", m.Update(le32(3), v, UpdateAny), nil) // Order 3 4 1.
	checkErr(t, "insert 5", m.Update(le32(5), v, UpdateAny), nil) // Evicts 1. Order 5 3 4.
	wantIDs(t, m, 3, 4, 5)

	// A failed call does not evict and does not change the order.
	checkErr(t, "exist on an absent key", m.Update(le32(9), v, UpdateExist), linuxerr.ENOENT)
	checkErr(t, "no-exist on a present key", m.Update(le32(3), v, UpdateNoExist), linuxerr.EEXIST)
	checkErr(t, "insert 6", m.Update(le32(6), v, UpdateAny), nil) // Evicts 4. Order 6 5 3.
	wantIDs(t, m, 3, 5, 6)
}

func TestMapHashNextKey(t *testing.T) {
	v := []byte{1, 2, 3, 4}
	for _, typ := range []Type{TypeHash, TypeLRUHash} {
		m := mustNew(t, Spec{Type: typ, KeySize: 4, ValueSize: 4, MaxEntries: 8})
		for _, id := range []uint32{5, 1, 9, 3} {
			checkErr(t, "Update", m.Update(le32(id), v, UpdateAny), nil)
		}
		// A lookup changes the LRU order, but not the NextKey order.
		expectValue(t, m, le32(1), v)
		want := [][]byte{le32(5), le32(1), le32(9), le32(3)}
		if got := walkKeys(t, m); !slices.EqualFunc(got, want, bytes.Equal) {
			t.Fatalf("type %d: walk = %x, want %x", typ, got, want)
		}

		// An absent key gives the first key. The last key gives ENOENT.
		next, err := m.NextKey(le32(42))
		checkErr(t, "NextKey of an absent key", err, nil)
		if !bytes.Equal(next, le32(5)) {
			t.Fatalf("type %d: NextKey(absent) = %x, want %x", typ, next, le32(5))
		}
		_, err = m.NextKey(le32(3))
		checkErr(t, "NextKey after the last key", err, linuxerr.ENOENT)
		_, err = m.NextKey([]byte{1})
		checkErr(t, "NextKey with a short key", err, linuxerr.EINVAL)

		// Deleting a key keeps the order of the others. An update keeps the position.
		checkErr(t, "Delete", m.Delete(le32(1)), nil)
		checkErr(t, "Update of a present key", m.Update(le32(5), []byte{9, 9, 9, 9}, UpdateAny), nil)
		want = [][]byte{le32(5), le32(9), le32(3)}
		if got := walkKeys(t, m); !slices.EqualFunc(got, want, bytes.Equal) {
			t.Fatalf("type %d after a delete: walk = %x, want %x", typ, got, want)
		}
	}

	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 2})
	_, err := m.NextKey(nil)
	checkErr(t, "NextKey of an empty map", err, linuxerr.ENOENT)
}

func TestMapHashLookupAndDelete(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 4})
	v := []byte{4, 3, 2, 1}
	checkErr(t, "Update", m.Update(le32(1), v, UpdateAny), nil)
	got, err := m.LookupAndDelete(le32(1))
	checkErr(t, "LookupAndDelete", err, nil)
	if !bytes.Equal(got, v) {
		t.Fatalf("LookupAndDelete = %x, want %x", got, v)
	}
	_, err = m.Lookup(le32(1))
	checkErr(t, "Lookup after LookupAndDelete", err, linuxerr.ENOENT)
	_, err = m.LookupAndDelete(le32(1))
	checkErr(t, "LookupAndDelete of an absent key", err, linuxerr.ENOENT)
	_, err = m.LookupAndDelete([]byte{1})
	checkErr(t, "LookupAndDelete with a short key", err, linuxerr.EINVAL)
}

func TestMapHashBytes(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 8})
	perEntry := int64(4 + 8 + hashEntryOverhead)
	if got := m.Bytes(); got != 0 {
		t.Fatalf("empty Bytes() = %d, want 0", got)
	}
	v := make([]byte, 8)
	checkErr(t, "Update 1", m.Update(le32(1), v, UpdateAny), nil)
	checkErr(t, "Update 2", m.Update(le32(2), v, UpdateAny), nil)
	if got := m.Bytes(); got != 2*perEntry {
		t.Fatalf("Bytes() = %d with 2 entries, want %d", got, 2*perEntry)
	}
	checkErr(t, "Delete 1", m.Delete(le32(1)), nil)
	if got := m.Bytes(); got != perEntry {
		t.Fatalf("Bytes() = %d with 1 entry, want %d", got, perEntry)
	}
}

func TestMapPerCPUHashSlots(t *testing.T) {
	for _, typ := range []Type{TypePerCPUHash, TypeLRUPerCPUHash} {
		m := mustNew(t, Spec{Type: typ, KeySize: 4, ValueSize: 5, MaxEntries: 4, NumCPU: 3})
		if got := m.ValueBytes(); got != 24 {
			t.Fatalf("type %d: ValueBytes() = %d, want 24", typ, got)
		}
		value := make([]byte, 24)
		for i := range value {
			value[i] = byte(i + 1)
		}
		checkErr(t, "Update with one slot", m.Update(le32(1), value[:8], UpdateAny), linuxerr.EINVAL)
		checkErr(t, "Update with all slots", m.Update(le32(1), value, UpdateAny), nil)
		expectValue(t, m, le32(1), value)
	}
}

func TestMapHashMemoryLimit(t *testing.T) {
	// A 65536 byte value makes each entry about 64 KiB, so about 1021 entries reach the limit.
	for _, typ := range []Type{TypeHash, TypeLRUHash} {
		perEntry := 4 + 65536 + hashEntryOverhead
		if typ == TypeLRUHash {
			perEntry += listElementBytes
		}
		limit := maxMemory / perEntry
		m := mustNew(t, Spec{Type: typ, KeySize: 4, ValueSize: 65536, MaxEntries: 1 << 20})
		value := make([]byte, 65536)
		inserted := 0
		// The loop stops at the first ENOMEM. The bound stops a map that has no limit.
		for i := range limit + 2 {
			err := m.Update(le32(uint32(i)), value, UpdateAny)
			if err == linuxerr.ENOMEM {
				break
			}
			checkErr(t, "Update", err, nil)
			inserted++
		}
		if inserted != limit {
			t.Fatalf("type %d: %d entries fit, want %d", typ, inserted, limit)
		}
		if got, want := m.Bytes(), int64(limit*perEntry); got != want {
			t.Fatalf("type %d: Bytes() = %d, want %d", typ, got, want)
		}
		// An update of a stored key does not grow the map.
		checkErr(t, "Update of a stored key at the limit", m.Update(le32(0), value, UpdateAny), nil)
		// A new key gives ENOMEM, and the map keeps its entries.
		checkErr(t, "Update of a new key at the limit", m.Update(le32(uint32(limit)), value, UpdateAny), linuxerr.ENOMEM)
		if got, want := m.Bytes(), int64(limit*perEntry); got != want {
			t.Fatalf("type %d: Bytes() = %d after ENOMEM, want %d", typ, got, want)
		}
		expectValue(t, m, le32(0), value)
	}
}

func TestMapLRUFullEvictsAtLimit(t *testing.T) {
	// 1000 entries of about 64 KiB stay below the limit, so the map is full first.
	const entries = 1000
	m := mustNew(t, Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 65536, MaxEntries: entries})
	value := make([]byte, 65536)
	for i := range entries {
		checkErr(t, "Update", m.Update(le32(uint32(i)), value, UpdateAny), nil)
	}
	perEntry := int64(4 + 65536 + hashEntryOverhead + listElementBytes)
	before := m.Bytes()
	if before != entries*perEntry {
		t.Fatalf("Bytes() = %d, want %d", before, entries*perEntry)
	}
	// A new key in a full LRU map evicts the oldest entry. The memory does not grow.
	checkErr(t, "Update of a new key in a full map", m.Update(le32(entries), value, UpdateAny), nil)
	if got := m.Bytes(); got != before {
		t.Fatalf("Bytes() = %d after an eviction, want %d", got, before)
	}
	var want []uint32
	for i := 1; i <= entries; i++ {
		want = append(want, uint32(i))
	}
	if got := presentIDs(t, m); !slices.Equal(got, want) {
		t.Fatalf("keys after an eviction differ from the expected keys")
	}
}

func TestMapDevmapHashRules(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 8, MaxEntries: 4})
	value := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	checkErr(t, "Update with 8 bytes", m.Update(le32(3), value, UpdateAny), nil)
	expectValue(t, m, le32(3), value)
	checkErr(t, "Update with 4 bytes", m.Update(le32(4), value[:4], UpdateAny), linuxerr.EINVAL)
	_, err := m.Lookup(value)
	checkErr(t, "Lookup with an 8 byte key", err, linuxerr.EINVAL)
	if got := m.Spec().Flags; got != FlagRDOnlyProg {
		t.Fatalf("Spec().Flags = %d, want %d", got, FlagRDOnlyProg)
	}
}
