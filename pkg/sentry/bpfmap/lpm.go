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
	"container/list"
	"encoding/binary"
	"slices"
	"sync"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// lpmTrie is a longest prefix match map of the LPMTrie type. A key holds a prefix
// length as a little endian uint32, followed by the data bytes.
//
// The map keeps one table for each prefix length that it holds. A table maps the
// masked data of a prefix to its entry. The lengths are kept in ascending order. A
// lookup starts at the longest length that does not exceed the key length, and it
// returns the first table hit, which is the longest match. Memory grows with the
// entries and with the lengths. It does not grow with the number of prefix bits.
type lpmTrie struct {
	mu         sync.Mutex
	spec       Spec
	keySize    int
	dataBytes  int
	valueBytes int
	charge     func(delta int64) error // Nil when the map has no charge function.
	byLength   map[uint32]*lpmTable    // One table for each length in use.
	lengths    []uint32                // The lengths in use, in ascending order.
	order      list.List               // The stored prefixes, in insertion order.
}

// lpmTable holds the stored prefixes of one length.
type lpmTable struct {
	// entries maps the masked data of each prefix to its entry. A Go map keeps its
	// buckets after a delete, so compactMap copies the entries when the table is
	// sparse. peak is the largest entry count since the last copy.
	entries map[string]*lpmEntry
	peak    int
}

// lpmEntry is one stored prefix.
type lpmEntry struct {
	prefixLen uint32
	data      string // The masked data. The table key and this field share the string.
	value     []byte
	elem      *list.Element
}

var _ Map = (*lpmTrie)(nil)

// newLPMTrie creates an empty trie. The caller validates s. The trie calls charge when
// it grows or shrinks.
func newLPMTrie(s Spec, valueBytes int, charge func(delta int64) error) *lpmTrie {
	return &lpmTrie{
		spec:       s,
		keySize:    int(s.KeySize),
		dataBytes:  int(s.KeySize) - lpmPrefixBytes,
		valueBytes: valueBytes,
		charge:     charge,
		byLength:   make(map[uint32]*lpmTable),
	}
}

// entryOf returns the stored prefix with prefix length n and masked data. It returns
// nil when no table holds that prefix. The caller holds mu.
func (t *lpmTrie) entryOf(n uint32, data string) *lpmEntry {
	table := t.byLength[n]
	if table == nil {
		return nil
	}
	return table.entries[data]
}

// Spec returns the spec of the map.
func (t *lpmTrie) Spec() Spec {
	return t.spec
}

// ValueBytes returns the bytes of one value for user space.
func (t *lpmTrie) ValueBytes() int {
	return t.valueBytes
}

// entryBytes returns the memory of one stored prefix: the data, the value, and the
// overhead.
func (t *lpmTrie) entryBytes() int {
	return t.dataBytes + t.valueBytes + lpmEntryOverhead
}

// prefixOf returns the prefix length of key. It returns EINVAL when the length is
// above the number of data bits.
func (t *lpmTrie) prefixOf(key []byte) (uint32, error) {
	if err := checkLen(key, t.keySize); err != nil {
		return 0, err
	}
	n := binary.LittleEndian.Uint32(key)
	if n > uint32(8*t.dataBytes) {
		return 0, linuxerr.EINVAL
	}
	return n, nil
}

// prefixData returns the masked data of key for the prefix length n. The caller
// ensures that key has the key size and that n is valid.
func (t *lpmTrie) prefixData(key []byte, n uint32) string {
	buf := make([]byte, t.dataBytes)
	maskInto(buf, key[lpmPrefixBytes:], n)
	return string(buf)
}

// Lookup returns a copy of the value of the longest stored prefix that matches the
// first bits of key. A stored prefix matches when it is not longer than the prefix
// length of key.
func (t *lpmTrie) Lookup(key []byte) ([]byte, error) {
	n, err := t.prefixOf(key)
	if err != nil {
		return nil, err
	}
	data := key[lpmPrefixBytes:]
	buf := make([]byte, t.dataBytes)
	t.mu.Lock()
	defer t.mu.Unlock()
	var found *lpmEntry
	i, exact := slices.BinarySearch(t.lengths, n)
	if !exact {
		i--
	}
	// Try the lengths from the longest one. The first table hit is the longest match.
	for ; i >= 0; i-- {
		l := t.lengths[i]
		maskInto(buf, data, l)
		if e := t.entryOf(l, string(buf)); e != nil {
			found = e
			break
		}
	}
	if found == nil {
		return nil, linuxerr.ENOENT
	}
	return slices.Clone(found.value), nil
}

// Update sets the value of the exact prefix of key. The bits after the prefix length
// are ignored. An update of a stored prefix never grows the map. A new prefix in a
// full map gives E2BIG, the same error that the hash maps give. A new prefix gives
// ENOMEM when the prefix would take the map above the memory limit.
func (t *lpmTrie) Update(key, value []byte, flags uint64) error {
	n, err := t.prefixOf(key)
	if err != nil {
		return err
	}
	if err = checkLen(value, t.valueBytes); err != nil {
		return err
	}
	if err = checkUpdateFlags(flags); err != nil {
		return err
	}
	data := t.prefixData(key, n)
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entryOf(n, data)
	switch {
	case e != nil && flags == UpdateNoExist:
		return linuxerr.EEXIST
	case e == nil && flags == UpdateExist:
		return linuxerr.ENOENT
	case e != nil:
		e.value = slices.Clone(value)
		return nil
	}
	if t.order.Len() >= int(t.spec.MaxEntries) {
		return linuxerr.E2BIG
	}
	extra := int64(t.entryBytes())
	if _, ok := t.byLength[n]; !ok {
		extra += lengthTableBytes
	}
	if !fitsLimit(t.bytesLocked(), extra) {
		return linuxerr.ENOMEM
	}
	if err = grow(t.charge, extra); err != nil {
		return err
	}
	t.insert(n, data, value)
	return nil
}

// Delete removes the exact prefix of key. The bits after the prefix length are
// ignored.
func (t *lpmTrie) Delete(key []byte) error {
	n, err := t.prefixOf(key)
	if err != nil {
		return err
	}
	data := t.prefixData(key, n)
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entryOf(n, data)
	if e == nil {
		return linuxerr.ENOENT
	}
	before := t.bytesLocked()
	t.remove(e)
	// A shrink can also drop a length table, so the freed bytes come from Bytes.
	shrink(t.charge, before-t.bytesLocked())
	return nil
}

// NextKey returns the stored prefix after key in insertion order. A nil key or an
// absent prefix gives the first stored prefix. The last prefix gives ENOENT.
func (t *lpmTrie) NextKey(key []byte) ([]byte, error) {
	var (
		n      uint32
		data   string
		hasKey bool
	)
	if len(key) != 0 {
		var err error
		if n, err = t.prefixOf(key); err != nil {
			return nil, err
		}
		data = t.prefixData(key, n)
		hasKey = true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	next := t.order.Front()
	if hasKey {
		if e := t.entryOf(n, data); e != nil {
			next = e.elem.Next()
		}
	}
	if next == nil {
		return nil, linuxerr.ENOENT
	}
	e := next.Value.(*lpmEntry)
	out := make([]byte, t.keySize)
	binary.LittleEndian.PutUint32(out, e.prefixLen)
	copy(out[lpmPrefixBytes:], e.data)
	return out, nil
}

// LookupAndDelete is not supported on an LPM trie. It gives EOPNOTSUPP.
func (t *lpmTrie) LookupAndDelete(key []byte) ([]byte, error) {
	return nil, linuxerr.EOPNOTSUPP
}

// Bytes returns the memory of the stored prefixes and of the tables. Each stored
// prefix counts as described in entryBytes. Each table counts lengthTableBytes.
func (t *lpmTrie) Bytes() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.bytesLocked()
}

// bytesLocked returns the memory of the stored prefixes and of the tables. The caller
// holds mu.
func (t *lpmTrie) bytesLocked() int64 {
	return int64(t.order.Len())*int64(t.entryBytes()) + int64(len(t.lengths))*lengthTableBytes
}

// insert stores a new prefix. The caller holds mu, and the prefix must be absent. The
// data must already be masked.
func (t *lpmTrie) insert(n uint32, data string, value []byte) {
	table := t.byLength[n]
	if table == nil {
		table = &lpmTable{entries: make(map[string]*lpmEntry)}
		t.byLength[n] = table
		i, _ := slices.BinarySearch(t.lengths, n)
		t.lengths = slices.Insert(t.lengths, i, n)
	}
	e := &lpmEntry{prefixLen: n, data: data, value: slices.Clone(value)}
	e.elem = t.order.PushBack(e)
	table.entries[data] = e
	if len(table.entries) > table.peak {
		table.peak = len(table.entries)
	}
}

// remove deletes e. When the table of its length becomes empty, remove deletes the
// table and the length. Otherwise it compacts the table when few entries remain. The
// caller holds mu.
func (t *lpmTrie) remove(e *lpmEntry) {
	t.order.Remove(e.elem)
	table := t.byLength[e.prefixLen]
	delete(table.entries, e.data)
	if len(table.entries) == 0 {
		delete(t.byLength, e.prefixLen)
		i, _ := slices.BinarySearch(t.lengths, e.prefixLen)
		t.lengths = slices.Delete(t.lengths, i, i+1)
		return
	}
	table.entries, table.peak = compactMap(table.entries, table.peak)
}

// maskInto copies data into dst and sets every bit after the first n bits to zero.
// Both slices have the same length, and n is at most 8 * len(dst).
func maskInto(dst, data []byte, n uint32) {
	copy(dst, data)
	whole := int(n / 8)
	if whole < len(dst) && n%8 != 0 {
		dst[whole] &= ^(byte(0xff) >> (n % 8))
		whole++
	}
	clear(dst[min(whole, len(dst)):])
}
