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
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// lpmKey returns an LPM key with a prefix length and four address bytes. The
// address bytes are stored in the order given.
func lpmKey(prefixLen uint32, a, b, c, d byte) []byte {
	k := make([]byte, 8)
	binary.LittleEndian.PutUint32(k, prefixLen)
	copy(k[4:], []byte{a, b, c, d})
	return k
}

// lpmKeyAddr returns an LPM key with a prefix length and a big endian address.
func lpmKeyAddr(prefixLen, addr uint32) []byte {
	k := make([]byte, 8)
	binary.LittleEndian.PutUint32(k, prefixLen)
	binary.BigEndian.PutUint32(k[4:], addr)
	return k
}

func TestMapLPMRules(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4, Flags: FlagNoPrealloc})
	val := func(b byte) []byte { return []byte{b, b, b, b} }

	_, err := m.Lookup(lpmKey(32, 10, 1, 2, 3))
	checkErr(t, "Lookup in an empty trie", err, linuxerr.ENOENT)

	checkErr(t, "insert 10/8", m.Update(lpmKey(8, 10, 0, 0, 0), val(1), UpdateAny), nil)
	checkErr(t, "insert 10.1/16", m.Update(lpmKey(16, 10, 1, 0, 0), val(2), UpdateAny), nil)
	checkErr(t, "insert 10.1.2/24", m.Update(lpmKey(24, 10, 1, 2, 0), val(3), UpdateAny), nil)

	// The longest stored prefix that matches wins.
	expectValue(t, m, lpmKey(32, 10, 1, 2, 3), val(3))
	// The prefix length of the lookup key limits the match.
	expectValue(t, m, lpmKey(16, 10, 1, 2, 3), val(2))
	expectValue(t, m, lpmKey(8, 10, 1, 2, 3), val(1))
	_, err = m.Lookup(lpmKey(32, 11, 0, 0, 1))
	checkErr(t, "Lookup without a match", err, linuxerr.ENOENT)

	// Update flags.
	checkErr(t, "no-exist on a stored prefix", m.Update(lpmKey(8, 10, 0, 0, 0), val(9), UpdateNoExist), linuxerr.EEXIST)
	checkErr(t, "exist on an absent prefix", m.Update(lpmKey(12, 10, 16, 0, 0), val(9), UpdateExist), linuxerr.ENOENT)
	checkErr(t, "flag 3", m.Update(lpmKey(8, 10, 0, 0, 0), val(9), 3), linuxerr.EINVAL)
	checkErr(t, "short value", m.Update(lpmKey(8, 10, 0, 0, 0), []byte{1}, UpdateAny), linuxerr.EINVAL)

	// A prefix length above 32 bits is invalid.
	checkErr(t, "prefix 33 update", m.Update(lpmKey(33, 10, 0, 0, 0), val(1), UpdateAny), linuxerr.EINVAL)
	_, err = m.Lookup(lpmKey(33, 10, 0, 0, 0))
	checkErr(t, "prefix 33 lookup", err, linuxerr.EINVAL)
	checkErr(t, "prefix 33 delete", m.Delete(lpmKey(33, 10, 0, 0, 0)), linuxerr.EINVAL)

	// Delete is exact. The bits after the prefix length are ignored.
	checkErr(t, "delete 10.1.2/24 with an address inside it", m.Delete(lpmKey(24, 10, 1, 2, 99)), nil)
	expectValue(t, m, lpmKey(32, 10, 1, 2, 3), val(2))
	checkErr(t, "delete 10.1.2/24 again", m.Delete(lpmKey(24, 10, 1, 2, 0)), linuxerr.ENOENT)

	// The map holds four prefixes. A fifth gives E2BIG, but a stored prefix can change.
	checkErr(t, "insert 10.1.2/24", m.Update(lpmKey(24, 10, 1, 2, 0), val(3), UpdateAny), nil)
	checkErr(t, "insert 10.1.2.3/32", m.Update(lpmKey(32, 10, 1, 2, 3), val(4), UpdateAny), nil)
	checkErr(t, "insert 10.1.2.4/32 when full", m.Update(lpmKey(32, 10, 1, 2, 4), val(5), UpdateAny), linuxerr.E2BIG)
	checkErr(t, "overwrite 10.1.2.3/32 when full", m.Update(lpmKey(32, 10, 1, 2, 3), val(6), UpdateAny), nil)
	expectValue(t, m, lpmKey(32, 10, 1, 2, 3), val(6))

	// LookupAndDelete is not supported.
	_, err = m.LookupAndDelete(lpmKey(32, 10, 1, 2, 3))
	checkErr(t, "LookupAndDelete", err, linuxerr.EOPNOTSUPP)

	// NextKey walks the four prefixes in insertion order.
	keys := walkKeys(t, m)
	want := [][]byte{
		lpmKey(8, 10, 0, 0, 0),
		lpmKey(16, 10, 1, 0, 0),
		lpmKey(24, 10, 1, 2, 0),
		lpmKey(32, 10, 1, 2, 3),
	}
	if !slices.EqualFunc(keys, want, bytes.Equal) {
		t.Fatalf("NextKey walk = %x, want %x", keys, want)
	}
	_, err = m.NextKey(keys[3])
	checkErr(t, "NextKey after the last prefix", err, linuxerr.ENOENT)
	next, err := m.NextKey(lpmKey(20, 1, 2, 3, 4))
	checkErr(t, "NextKey of an absent prefix", err, nil)
	if !bytes.Equal(next, keys[0]) {
		t.Fatalf("NextKey of an absent prefix = %x, want %x", next, keys[0])
	}
	_, err = m.NextKey(lpmKey(40, 10, 0, 0, 0))
	checkErr(t, "NextKey with prefix 40", err, linuxerr.EINVAL)
}

func TestMapLPMStoresMaskedPrefix(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 2, Flags: FlagNoPrealloc})
	checkErr(t, "Update", m.Update(lpmKey(12, 10, 255, 0, 1), []byte{1, 2, 3, 4}, UpdateAny), nil)
	got, err := m.NextKey(nil)
	checkErr(t, "NextKey", err, nil)
	// Twelve prefix bits keep 10 and the high nibble of 255. The other bits are zero.
	if want := lpmKey(12, 10, 240, 0, 0); !bytes.Equal(got, want) {
		t.Fatalf("NextKey(nil) = %x, want %x", got, want)
	}
	checkErr(t, "Delete of the same prefix", m.Delete(lpmKey(12, 10, 240, 0, 0)), nil)
}

// prefixMask returns the mask of the first n bits of a big endian address.
func prefixMask(n uint32) uint32 {
	return uint32(0xffffffff) << (32 - n)
}

// lpmRef is one stored prefix of the linear search model.
type lpmRef struct {
	n, addr, val uint32
}

// linearLookup returns the value of the longest prefix of ref that matches addr
// within the first n bits. It reports false when no prefix matches.
func linearLookup(ref []lpmRef, n, addr uint32) (uint32, bool) {
	var best uint32
	bestLen := -1
	for _, p := range ref {
		if p.n > n || addr&prefixMask(p.n) != p.addr {
			continue
		}
		if int(p.n) > bestLen {
			bestLen = int(p.n)
			best = p.val
		}
	}
	return best, bestLen >= 0
}

// lpmLongKey returns an LPM key of 4 + 256 bytes. It holds the prefix length and the
// 256 data bytes.
func lpmLongKey(prefixLen uint32, data []byte) []byte {
	k := make([]byte, 4+256)
	binary.LittleEndian.PutUint32(k, prefixLen)
	copy(k[4:], data)
	return k
}

// lpmIndexKey returns a key with prefix length 2048 whose data starts with i. Each
// index gives a different prefix.
func lpmIndexKey(i uint32) []byte {
	data := make([]byte, 256)
	binary.BigEndian.PutUint32(data, i)
	return lpmLongKey(2048, data)
}

// liveHeap returns the live heap bytes after a garbage collection.
func liveHeap() uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

func TestMapLPMKeyLengths(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 4 + 256, ValueSize: 4, MaxEntries: 4, Flags: FlagNoPrealloc})
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	checkErr(t, "prefix 2048", m.Update(lpmLongKey(2048, data), le32(7), UpdateAny), nil)
	expectValue(t, m, lpmLongKey(2048, data), le32(7))
	checkErr(t, "prefix 2049 update", m.Update(lpmLongKey(2049, data), le32(7), UpdateAny), linuxerr.EINVAL)
	_, err := m.Lookup(lpmLongKey(2049, data))
	checkErr(t, "prefix 2049 lookup", err, linuxerr.EINVAL)
	checkErr(t, "prefix 2049 delete", m.Delete(lpmLongKey(2049, data)), linuxerr.EINVAL)
	_, err = m.NextKey(lpmLongKey(2049, data))
	checkErr(t, "prefix 2049 NextKey", err, linuxerr.EINVAL)
	_, err = m.Lookup(lpmLongKey(2048, data)[:259])
	checkErr(t, "key of 259 bytes", err, linuxerr.EINVAL)
}

func TestMapLPMDeleteAllLeavesNothing(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 16, Flags: FlagNoPrealloc})
	for _, k := range [][]byte{
		lpmKey(0, 0, 0, 0, 0),
		lpmKey(8, 10, 0, 0, 0),
		lpmKey(16, 10, 1, 0, 0),
		lpmKey(24, 10, 1, 2, 0),
		lpmKey(32, 10, 1, 2, 3),
	} {
		checkErr(t, "Update", m.Update(k, le32(1), UpdateAny), nil)
	}
	if got := m.Bytes(); got == 0 {
		t.Fatalf("Bytes() = 0 with five prefixes")
	}
	for _, k := range walkKeys(t, m) {
		checkErr(t, "Delete", m.Delete(k), nil)
	}
	if got := m.Bytes(); got != 0 {
		t.Fatalf("Bytes() = %d after every delete, want 0", got)
	}
	lpm := m.(*lpmTrie)
	if len(lpm.byLength) != 0 || len(lpm.lengths) != 0 || lpm.order.Len() != 0 {
		t.Fatalf("%d tables, %d lengths, and %d entries remain", len(lpm.byLength), len(lpm.lengths), lpm.order.Len())
	}
	_, err := m.NextKey(nil)
	checkErr(t, "NextKey of an empty trie", err, linuxerr.ENOENT)
}

// The old node-per-bit trie allocated about two million nodes for 1000 prefixes of
// 2048 bits. The tables of this map keep one entry for each prefix.
func TestMapLPMLongPrefixesMemory(t *testing.T) {
	const (
		count    = 1000
		dataSize = 256
	)
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 4 + dataSize, ValueSize: 4, MaxEntries: 1 << 10, Flags: FlagNoPrealloc})
	rng := rand.New(rand.NewPCG(5, 6))
	keys := make([][]byte, count)
	for i := range keys {
		data := make([]byte, dataSize)
		for j := range data {
			data[j] = byte(rng.Uint32())
		}
		// The first 20 bits are shared, so the prefixes differ after bit 20.
		data[0], data[1] = 0xab, 0xcd
		data[2] = 0xe0 | data[2]&0x0f
		keys[i] = lpmLongKey(2048, data)
	}

	before := liveHeap()
	for i, k := range keys {
		checkErr(t, "Update", m.Update(k, le32(uint32(i)), UpdateAny), nil)
	}
	growth := int64(liveHeap()) - int64(before)
	t.Logf("heap growth %d bytes, Bytes() %d", growth, m.Bytes())
	if growth >= 2<<20 {
		t.Fatalf("heap grew by %d bytes, want less than 2 MiB", growth)
	}
	if growth < count*dataSize {
		t.Fatalf("heap grew by %d bytes, want at least the %d data bytes", growth, count*dataSize)
	}
	wantBytes := int64(count*(dataSize+4+lpmEntryOverhead) + lengthTableBytes)
	if got := m.Bytes(); got != wantBytes || got >= 2<<20 {
		t.Fatalf("Bytes() = %d, want %d, and less than 2 MiB", got, wantBytes)
	}
	for i, k := range keys {
		expectValue(t, m, k, le32(uint32(i)))
	}
	if got := len(walkKeys(t, m)); got != count {
		t.Fatalf("NextKey walk has %d keys, want %d", got, count)
	}
}

func TestMapLPMMemoryLimit(t *testing.T) {
	// Each entry is about 64 KiB. One table takes lengthTableBytes once.
	const dataSize = 256
	perEntry := dataSize + 65536 + lpmEntryOverhead
	limit := (maxMemory - lengthTableBytes) / perEntry
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 4 + dataSize, ValueSize: 65536, MaxEntries: 1 << 20, Flags: FlagNoPrealloc})
	value := make([]byte, 65536)
	inserted := 0
	// The loop stops at the first ENOMEM. The bound stops a map that has no limit.
	for i := range limit + 2 {
		err := m.Update(lpmIndexKey(uint32(i)), value, UpdateAny)
		if err == linuxerr.ENOMEM {
			break
		}
		checkErr(t, "Update", err, nil)
		inserted++
	}
	if inserted != limit {
		t.Fatalf("%d prefixes fit, want %d", inserted, limit)
	}
	wantBytes := int64(limit*perEntry + lengthTableBytes)
	if got := m.Bytes(); got != wantBytes {
		t.Fatalf("Bytes() = %d, want %d", got, wantBytes)
	}
	// An update of a stored prefix does not grow the map.
	checkErr(t, "Update of a stored prefix at the limit", m.Update(lpmIndexKey(0), value, UpdateAny), nil)
	// A new prefix gives ENOMEM, and the map keeps its entries.
	checkErr(t, "Update of a new prefix at the limit", m.Update(lpmIndexKey(uint32(limit)), value, UpdateAny), linuxerr.ENOMEM)
	if got := m.Bytes(); got != wantBytes {
		t.Fatalf("Bytes() = %d after ENOMEM, want %d", got, wantBytes)
	}
	expectValue(t, m, lpmIndexKey(0), value)
}

func TestMapLPMAgainstLinearSearch(t *testing.T) {
	const (
		prefixes = 2000
		lookups  = 20000
	)
	m := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4096, Flags: FlagNoPrealloc})
	rng := rand.New(rand.NewPCG(11, 22))

	var ref []lpmRef
	seen := make(map[[2]uint32]bool)
	for len(ref) < prefixes {
		n := uint32(rng.IntN(33))
		addr := rng.Uint32() & prefixMask(n)
		if seen[[2]uint32{n, addr}] {
			continue
		}
		seen[[2]uint32{n, addr}] = true
		val := rng.Uint32()
		checkErr(t, "Update", m.Update(lpmKeyAddr(n, addr), le32(val), UpdateAny), nil)
		ref = append(ref, lpmRef{n: n, addr: addr, val: val})
	}

	check := func(phase string) {
		for range lookups {
			n := uint32(rng.IntN(33))
			addr := rng.Uint32()
			if rng.IntN(2) == 0 {
				// Half of the addresses match a stored prefix, so long matches occur.
				p := ref[rng.IntN(len(ref))]
				addr = p.addr | (rng.Uint32() &^ prefixMask(p.n))
			}
			want, found := linearLookup(ref, n, addr)
			got, err := m.Lookup(lpmKeyAddr(n, addr))
			if !found {
				checkErr(t, phase+": Lookup without a match", err, linuxerr.ENOENT)
				continue
			}
			checkErr(t, phase+": Lookup", err, nil)
			if !bytes.Equal(got, le32(want)) {
				t.Fatalf("%s: Lookup(%d, %08x) = %x, want %x", phase, n, addr, got, le32(want))
			}
		}
	}
	check("before delete")

	for range 1000 {
		i := rng.IntN(len(ref))
		p := ref[i]
		checkErr(t, "Delete", m.Delete(lpmKeyAddr(p.n, p.addr)), nil)
		ref = slices.Delete(ref, i, i+1)
	}
	check("after delete")
}
