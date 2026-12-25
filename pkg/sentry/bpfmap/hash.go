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
	"slices"
	"sync"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// hashMap is a map of the hash types: Hash, PerCPUHash, LRUHash, LRUPerCPUHash, and
// DevmapHash. NextKey walks the keys in insertion order. An LRU map also keeps the
// recency order, so that it can evict its least recently used entry. Every operation
// takes O(1) time on average.
//
// Each key is stored once. The entries map and the entry share one key string.
type hashMap struct {
	mu         sync.Mutex
	spec       Spec
	keySize    int
	valueBytes int
	lru        bool
	charge     func(delta int64) error // Nil when the map has no charge function.
	// entries maps each key to its entry. A Go map keeps its buckets after a delete,
	// so compactMap copies the entries when the map is sparse. peak is the largest
	// entry count since the last copy.
	entries   map[string]*hashEntry
	peak      int
	insertion list.List // Every entry, in insertion order.
	recency   list.List // LRU maps only: the most recently used entry first.
}

// hashEntry is one key and its value.
type hashEntry struct {
	key   string
	value []byte
	ins   *list.Element
	use   *list.Element // Nil for a map that is not an LRU map.
}

var _ Map = (*hashMap)(nil)

// newHash creates an empty hash map. The caller validates s. The map calls charge
// when it grows or shrinks.
func newHash(s Spec, valueBytes int, charge func(delta int64) error) *hashMap {
	return &hashMap{
		spec:       s,
		keySize:    int(s.KeySize),
		valueBytes: valueBytes,
		lru:        isLRU(s.Type),
		charge:     charge,
		entries:    make(map[string]*hashEntry),
	}
}

// Spec returns the spec of the map.
func (m *hashMap) Spec() Spec {
	return m.spec
}

// ValueBytes returns the bytes of one value for user space.
func (m *hashMap) ValueBytes() int {
	return m.valueBytes
}

// entryBytes returns the memory of one entry. The memory is the key, the value, and
// the overhead. An LRU entry adds one recency element.
func (m *hashMap) entryBytes() int {
	n := m.keySize + m.valueBytes + hashEntryOverhead
	if m.lru {
		n += listElementBytes
	}
	return n
}

// Lookup returns a copy of the value of key. On an LRU map, the lookup makes key the
// most recently used key.
func (m *hashMap) Lookup(key []byte) ([]byte, error) {
	if err := checkLen(key, m.keySize); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[string(key)]
	if e == nil {
		return nil, linuxerr.ENOENT
	}
	m.touch(e)
	return slices.Clone(e.value), nil
}

// Update sets the value of key. A new key in a full map gives E2BIG. A full LRU map
// evicts its least recently used entry instead. A new key in a map that is not full
// gives ENOMEM when the entry would take the map above the memory limit. An update
// of a stored key never grows the map.
func (m *hashMap) Update(key, value []byte, flags uint64) error {
	if err := checkLen(key, m.keySize); err != nil {
		return err
	}
	if err := checkLen(value, m.valueBytes); err != nil {
		return err
	}
	if err := checkUpdateFlags(flags); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[string(key)]
	switch {
	case e != nil && flags == UpdateNoExist:
		return linuxerr.EEXIST
	case e == nil && flags == UpdateExist:
		return linuxerr.ENOENT
	case e != nil:
		e.value = slices.Clone(value)
		m.touch(e)
		return nil
	}
	if len(m.entries) >= int(m.spec.MaxEntries) {
		if !m.lru {
			return linuxerr.E2BIG
		}
		// The entry count stays the same, so the memory does not grow. The eviction
		// and the insert have the same size, so they cancel out and the map charges
		// nothing for them.
		m.remove(m.recency.Back().Value.(*hashEntry))
	} else {
		if !fitsLimit(m.bytesLocked(), int64(m.entryBytes())) {
			return linuxerr.ENOMEM
		}
		if err := grow(m.charge, int64(m.entryBytes())); err != nil {
			return err
		}
	}
	m.insert(key, value)
	return nil
}

// Delete removes key.
func (m *hashMap) Delete(key []byte) error {
	if err := checkLen(key, m.keySize); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[string(key)]
	if e == nil {
		return linuxerr.ENOENT
	}
	m.remove(e)
	shrink(m.charge, int64(m.entryBytes()))
	return nil
}

// NextKey returns the key after key in insertion order. A nil key or an absent key
// gives the first key. The last key gives ENOENT.
func (m *hashMap) NextKey(key []byte) ([]byte, error) {
	if len(key) != 0 {
		if err := checkLen(key, m.keySize); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// No stored key is empty, because the key size is at least 1. So a nil key is
	// absent and gives the first key.
	next := m.insertion.Front()
	if e := m.entries[string(key)]; e != nil {
		next = e.ins.Next()
	}
	if next == nil {
		return nil, linuxerr.ENOENT
	}
	return []byte(next.Value.(*hashEntry).key), nil
}

// LookupAndDelete returns a copy of the value of key, and then removes key.
func (m *hashMap) LookupAndDelete(key []byte) ([]byte, error) {
	if err := checkLen(key, m.keySize); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[string(key)]
	if e == nil {
		return nil, linuxerr.ENOENT
	}
	value := slices.Clone(e.value)
	m.remove(e)
	shrink(m.charge, int64(m.entryBytes()))
	return value, nil
}

// Bytes returns the memory of the entries. Each entry counts its key, its value, and
// its overhead, as described in entryBytes.
func (m *hashMap) Bytes() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bytesLocked()
}

// bytesLocked returns the memory of the entries. The caller holds mu.
func (m *hashMap) bytesLocked() int64 {
	return int64(len(m.entries)) * int64(m.entryBytes())
}

// touch makes e the most recently used entry. Only an LRU map keeps this order. The
// caller holds mu.
func (m *hashMap) touch(e *hashEntry) {
	if m.lru {
		m.recency.MoveToFront(e.use)
	}
}

// insert adds a new entry. The entry goes to the end of the insertion order and to
// the front of the recency order. The caller holds mu, and the key must be absent.
func (m *hashMap) insert(key, value []byte) {
	e := &hashEntry{key: string(key), value: slices.Clone(value)}
	e.ins = m.insertion.PushBack(e)
	if m.lru {
		e.use = m.recency.PushFront(e)
	}
	m.entries[e.key] = e
	if len(m.entries) > m.peak {
		m.peak = len(m.entries)
	}
}

// remove deletes e from the map and from both orders. It then compacts the map when
// few entries remain. The insertion and recency orders are not changed by a compaction.
// The caller holds mu.
func (m *hashMap) remove(e *hashEntry) {
	delete(m.entries, e.key)
	m.insertion.Remove(e.ins)
	if m.lru {
		m.recency.Remove(e.use)
	}
	m.entries, m.peak = compactMap(m.entries, m.peak)
}
