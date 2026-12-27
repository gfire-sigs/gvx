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

// Package bpfmap implements the map types of the bpf(2) system call. It keeps all
// map data in Go memory. It does not import the Sentry.
package bpfmap

import (
	"maps"
	"math"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// Type is a BPF map type number. The numbers have the values of the kernel.
type Type uint32

// The supported map types.
const (
	TypeHash          Type = 1
	TypeArray         Type = 2
	TypePerCPUHash    Type = 5
	TypePerCPUArray   Type = 6
	TypeLRUHash       Type = 9
	TypeLRUPerCPUHash Type = 10
	TypeLPMTrie       Type = 11
	TypeDevmapHash    Type = 25
)

// Create flags. They have the values of the BPF_F_ flags of bpf(2).
const (
	FlagNoPrealloc uint32 = 1   // BPF_F_NO_PREALLOC
	FlagRDOnly     uint32 = 8   // BPF_F_RDONLY
	FlagWROnly     uint32 = 16  // BPF_F_WRONLY
	FlagRDOnlyProg uint32 = 128 // BPF_F_RDONLY_PROG
	FlagWROnlyProg uint32 = 256 // BPF_F_WRONLY_PROG
)

// Update flags. They have the values of BPF_ANY, BPF_NOEXIST, and BPF_EXIST.
const (
	UpdateAny     uint64 = 0
	UpdateNoExist uint64 = 1
	UpdateExist   uint64 = 2
)

// Size limits of the maps.
const (
	maxKeySize     = 512
	maxValueSize   = 65536
	maxEntries     = 1 << 20
	maxMemory      = 64 << 20 // The memory limit of one map, in bytes.
	arrayKeySize   = 4        // The key size of the array types and of the devmap type.
	lpmPrefixBytes = 4        // The size of the prefix length at the start of an LPM key.
	lpmMaxData     = 256      // The largest number of data bytes of an LPM key.
)

// Heap estimates, in bytes. Bytes uses them to count the memory of a map.
const (
	// listElementBytes estimates one container/list element.
	listElementBytes = 40
	// mapSlotBytes estimates one slot of a Go map with a string key and a pointer value.
	// A Go map keeps its slots in groups of eight. Depending on the load, a slot with a
	// string key and a pointer value costs about 30 to 60 bytes of table memory. The
	// estimate uses 56 bytes, the upper part of that range, so it does not undercount.
	mapSlotBytes = 56
	// peakFloor is the peak entry count below which a map keeps its Go map. A Go map
	// with fewer entries holds few buckets, so the buckets cost little memory.
	peakFloor = 64
	// entryStructBytes estimates the struct of one hash entry or one LPM entry.
	entryStructBytes = 56
	// hashEntryOverhead is the fixed overhead of one hash entry. It holds the map slot,
	// the entry struct, and the insertion element. An LRU entry also holds a recency
	// element, which costs listElementBytes more.
	hashEntryOverhead = mapSlotBytes + entryStructBytes + listElementBytes
	// lpmEntryOverhead is the fixed overhead of one LPM entry. It holds the slot in its
	// table, the entry struct, and the insertion element.
	lpmEntryOverhead = mapSlotBytes + entryStructBytes + listElementBytes
	// lengthTableBytes estimates one LPM table. It holds the map header and the slot in
	// the list of lengths.
	lengthTableBytes = 64
)

// Spec describes a map to create.
type Spec struct {
	// Type is the map type.
	Type Type
	// KeySize is the size of one key in bytes.
	KeySize uint32
	// ValueSize is the size of one value in bytes.
	ValueSize uint32
	// MaxEntries is the largest number of entries.
	MaxEntries uint32
	// Flags are the create flags.
	Flags uint32
	// NumCPU is the number of CPUs. Only the per-CPU types use it.
	NumCPU int
}

// Map is a BPF map. Every method is safe for concurrent use. A returned slice is a
// copy, so the caller can change it.
type Map interface {
	// Spec returns the spec of the map. Its flags are the flags that the kernel reports.
	Spec() Spec
	// ValueBytes returns the bytes of one value for user space.
	ValueBytes() int
	// Lookup returns the value of key.
	Lookup(key []byte) ([]byte, error)
	// Update sets the value of key. The flags are UpdateAny, UpdateNoExist, or UpdateExist.
	Update(key, value []byte, flags uint64) error
	// Delete removes key.
	Delete(key []byte) error
	// NextKey returns the key after key. A nil key gives the first key.
	NextKey(key []byte) ([]byte, error)
	// LookupAndDelete returns the value of key, and then removes key.
	LookupAndDelete(key []byte) ([]byte, error)
	// Bytes returns the memory that the map accounts for.
	Bytes() int64
}

// Option changes how New creates a map.
type Option func(*options)

// options holds the settings that New reads from its options.
type options struct {
	charge func(delta int64) error
}

// WithCharge sets the charge function of the map. The map calls charge with a
// positive delta before it grows. It grows only when charge returns nil, and it
// returns the error of charge otherwise. The map calls charge with a negative delta
// after it shrinks, and it ignores the result. The sum of the accepted deltas equals
// Bytes. The map calls charge under its own lock, so charge must not wait for a lock
// that a call of the map can hold. An array charges its full size once, in New.
func WithCharge(charge func(delta int64) error) Option {
	return func(o *options) {
		o.charge = charge
	}
}

// New creates a map from s. It returns EINVAL for a bad type, size, or flag. It
// returns ENOMEM when an array does not fit in the memory limit, or when the value of
// a per-CPU map is too large for an int. New returns the error of a charge function
// as it is. New calls the charge function for an array before it allocates the array.
func New(s Spec, opts ...Option) (Map, error) {
	s, valueBytes, err := checkSpec(s)
	if err != nil {
		return nil, err
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	switch {
	case isArray(s.Type):
		if err := grow(o.charge, arrayBytes(s, valueBytes)); err != nil {
			return nil, err
		}
		return newArray(s, valueBytes), nil
	case s.Type == TypeLPMTrie:
		return newLPMTrie(s, valueBytes, o.charge), nil
	default:
		return newHash(s, valueBytes, o.charge), nil
	}
}

// grow asks charge for delta bytes before a map grows. A nil charge accepts every
// growth.
func grow(charge func(delta int64) error, delta int64) error {
	if charge == nil {
		return nil
	}
	return charge(delta)
}

// shrink reports delta freed bytes to charge. The map ignores the result, because
// a shrink does not fail. A nil charge does nothing.
func shrink(charge func(delta int64) error, delta int64) {
	if charge != nil {
		_ = charge(-delta)
	}
}

// compactMap returns m and peak unchanged, unless peak is above peakFloor and m holds
// fewer than a quarter of the peak entries. In that case it returns a copy of m in a
// new Go map, and the new peak, which is the entry count of the copy. A Go map keeps
// its buckets after a delete, so the copy releases them. The callers keep the
// insertion and recency orders in their own lists, so the copy does not change them.
func compactMap[K comparable, V any](m map[K]V, peak int) (map[K]V, int) {
	if peak <= peakFloor || 4*len(m) >= peak {
		return m, peak
	}
	fresh := make(map[K]V, len(m))
	maps.Copy(fresh, m)
	return fresh, len(fresh)
}

// checkSpec validates s. It returns the spec to report and the bytes of one value.
func checkSpec(s Spec) (Spec, int, error) {
	if !isKnownType(s.Type) || !keySizeOK(s.Type, s.KeySize) || !valueSizeOK(s.Type, s.ValueSize) {
		return s, 0, linuxerr.EINVAL
	}
	if s.MaxEntries < 1 || s.MaxEntries > maxEntries {
		return s, 0, linuxerr.EINVAL
	}
	if isPerCPU(s.Type) && s.NumCPU < 1 {
		return s, 0, linuxerr.EINVAL
	}
	if err := checkCreateFlags(s); err != nil {
		return s, 0, err
	}
	valueBytes, err := valueBytesOf(s)
	if err != nil {
		return s, 0, err
	}
	// An array allocates all of its elements at create time. The code multiplies the
	// sizes only after one element fits, so the product cannot overflow.
	entryBytes := uint64(s.KeySize) + uint64(valueBytes)
	if isArray(s.Type) && (entryBytes > maxMemory || uint64(s.MaxEntries)*entryBytes > maxMemory) {
		return s, 0, linuxerr.ENOMEM
	}
	if s.Type == TypeDevmapHash {
		s.Flags |= FlagRDOnlyProg
	}
	return s, valueBytes, nil
}

// isKnownType reports whether t is a map type of this package.
func isKnownType(t Type) bool {
	switch t {
	case TypeHash, TypeArray, TypePerCPUHash, TypePerCPUArray, TypeLRUHash, TypeLRUPerCPUHash, TypeLPMTrie, TypeDevmapHash:
		return true
	}
	return false
}

// isArray reports whether t is an array type.
func isArray(t Type) bool {
	return t == TypeArray || t == TypePerCPUArray
}

// isPerCPU reports whether t keeps one value slot for each CPU.
func isPerCPU(t Type) bool {
	return t == TypePerCPUHash || t == TypePerCPUArray || t == TypeLRUPerCPUHash
}

// isLRU reports whether t evicts its least recently used entry when it is full.
func isLRU(t Type) bool {
	return t == TypeLRUHash || t == TypeLRUPerCPUHash
}

// keySizeOK reports whether keySize suits the type t.
func keySizeOK(t Type, keySize uint32) bool {
	switch {
	case isArray(t) || t == TypeDevmapHash:
		return keySize == arrayKeySize
	case t == TypeLPMTrie:
		return keySize > lpmPrefixBytes && keySize <= lpmPrefixBytes+lpmMaxData
	default:
		return keySize >= 1 && keySize <= maxKeySize
	}
}

// valueSizeOK reports whether valueSize suits the type t.
func valueSizeOK(t Type, valueSize uint32) bool {
	if t == TypeDevmapHash {
		return valueSize == 4 || valueSize == 8
	}
	return valueSize >= 1 && valueSize <= maxValueSize
}

// checkCreateFlags returns EINVAL for a flag that the type of s does not allow. Read
// access and write access exclude each other, both for maps and for programs. The
// LPM type requires the no-prealloc flag. The devmap type always reports read-only
// program access, so it refuses the write-only program flag.
func checkCreateFlags(s Spec) error {
	allowed := FlagRDOnly | FlagWROnly | FlagRDOnlyProg | FlagWROnlyProg
	if !isArray(s.Type) {
		allowed |= FlagNoPrealloc
	}
	if s.Flags&^allowed != 0 {
		return linuxerr.EINVAL
	}
	if s.Flags&(FlagRDOnly|FlagWROnly) == FlagRDOnly|FlagWROnly ||
		s.Flags&(FlagRDOnlyProg|FlagWROnlyProg) == FlagRDOnlyProg|FlagWROnlyProg {
		return linuxerr.EINVAL
	}
	if s.Type == TypeLPMTrie && s.Flags&FlagNoPrealloc == 0 {
		return linuxerr.EINVAL
	}
	if s.Type == TypeDevmapHash && s.Flags&FlagWROnlyProg != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// valueBytesOf returns the bytes of one value for user space. A per-CPU value has one
// slot for each CPU, and each slot holds the value size rounded up to 8 bytes. The
// guard keeps the product inside int with room for a key and an overhead. A larger
// value gives ENOMEM. A map that holds the value still refuses the entry with ENOMEM
// when the entry exceeds the memory limit.
func valueBytesOf(s Spec) (int, error) {
	if !isPerCPU(s.Type) {
		return int(s.ValueSize), nil
	}
	slot := roundUp8(uint64(s.ValueSize))
	if uint64(s.NumCPU) > uint64(math.MaxInt/4)/slot {
		return 0, linuxerr.ENOMEM
	}
	return int(slot) * s.NumCPU, nil
}

// roundUp8 returns n rounded up to a multiple of 8.
func roundUp8(n uint64) uint64 {
	return (n + 7) &^ 7
}

// fitsLimit reports whether a map that accounts for used bytes can take extra more
// bytes without going above maxMemory. The caller ensures that used is at most
// maxMemory.
func fitsLimit(used, extra int64) bool {
	return extra <= maxMemory-used
}

// checkLen returns EINVAL when b does not have n bytes.
func checkLen(b []byte, n int) error {
	if len(b) != n {
		return linuxerr.EINVAL
	}
	return nil
}

// checkUpdateFlags returns EINVAL for a flag other than UpdateAny, UpdateNoExist, or
// UpdateExist.
func checkUpdateFlags(flags uint64) error {
	if flags > UpdateExist {
		return linuxerr.EINVAL
	}
	return nil
}
