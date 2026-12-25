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
	"encoding/binary"
	"slices"
	"sync"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// arrayMap is a map of the array types: Array and PerCPUArray. Every index below
// MaxEntries exists. An element that was never written reads as zero.
type arrayMap struct {
	mu         sync.Mutex
	spec       Spec
	valueBytes int
	data       []byte // The values, one after another.
}

var _ Map = (*arrayMap)(nil)

// newArray creates an array with zero values. The caller validates s.
func newArray(s Spec, valueBytes int) *arrayMap {
	return &arrayMap{
		spec:       s,
		valueBytes: valueBytes,
		data:       make([]byte, int(s.MaxEntries)*valueBytes),
	}
}

// Spec returns the spec of the map.
func (m *arrayMap) Spec() Spec {
	return m.spec
}

// ValueBytes returns the bytes of one value for user space.
func (m *arrayMap) ValueBytes() int {
	return m.valueBytes
}

// arrayIndex returns the index of a four byte key. The caller verifies the length.
func arrayIndex(key []byte) uint32 {
	return binary.LittleEndian.Uint32(key)
}

// arrayKey returns idx as a four byte key.
func arrayKey(idx uint32) []byte {
	key := make([]byte, arrayKeySize)
	binary.LittleEndian.PutUint32(key, idx)
	return key
}

// slot returns the value at idx. The caller holds mu and ensures that idx is below
// MaxEntries. The returned slice aliases the map data.
func (m *arrayMap) slot(idx uint32) []byte {
	start := int(idx) * m.valueBytes
	return m.data[start : start+m.valueBytes]
}

// Lookup returns a copy of the value at the index of key. An index at or above
// MaxEntries gives ENOENT.
func (m *arrayMap) Lookup(key []byte) ([]byte, error) {
	if err := checkLen(key, arrayKeySize); err != nil {
		return nil, err
	}
	idx := arrayIndex(key)
	if idx >= m.spec.MaxEntries {
		return nil, linuxerr.ENOENT
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.slot(idx)), nil
}

// Update copies value to the element at the index of key. An index at or above
// MaxEntries gives E2BIG. The no-exist flag gives EEXIST, because every element
// exists.
func (m *arrayMap) Update(key, value []byte, flags uint64) error {
	if err := checkLen(key, arrayKeySize); err != nil {
		return err
	}
	if err := checkLen(value, m.valueBytes); err != nil {
		return err
	}
	if err := checkUpdateFlags(flags); err != nil {
		return err
	}
	idx := arrayIndex(key)
	if idx >= m.spec.MaxEntries {
		return linuxerr.E2BIG
	}
	if flags == UpdateNoExist {
		return linuxerr.EEXIST
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	copy(m.slot(idx), value)
	return nil
}

// Delete is not allowed on an array. It always gives EINVAL.
func (m *arrayMap) Delete(key []byte) error {
	return linuxerr.EINVAL
}

// NextKey returns the index after the index of key. A nil key gives index 0. An
// index at or above MaxEntries gives index 0. The last index gives ENOENT.
func (m *arrayMap) NextKey(key []byte) ([]byte, error) {
	if len(key) == 0 {
		return arrayKey(0), nil
	}
	if err := checkLen(key, arrayKeySize); err != nil {
		return nil, err
	}
	idx := arrayIndex(key)
	switch {
	case idx >= m.spec.MaxEntries:
		return arrayKey(0), nil
	case idx+1 >= m.spec.MaxEntries:
		return nil, linuxerr.ENOENT
	default:
		return arrayKey(idx + 1), nil
	}
}

// LookupAndDelete is not supported on an array. It gives EOPNOTSUPP.
func (m *arrayMap) LookupAndDelete(key []byte) ([]byte, error) {
	return nil, linuxerr.EOPNOTSUPP
}

// Bytes returns the memory of all elements, as arrayBytes computes it.
func (m *arrayMap) Bytes() int64 {
	return arrayBytes(m.spec, m.valueBytes)
}

// arrayBytes returns the memory of an array of spec with valueBytes bytes for each
// value. Each element counts arrayKeySize bytes for its key and valueBytes bytes for
// its value, so the result is MaxEntries * (arrayKeySize + valueBytes).
func arrayBytes(s Spec, valueBytes int) int64 {
	return int64(s.MaxEntries) * int64(arrayKeySize+valueBytes)
}
