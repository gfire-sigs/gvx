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
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// le32 returns v as four little endian bytes.
func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// poolKeys returns n keys of keySize bytes. The first four bytes of key i hold i.
func poolKeys(keySize, n int) [][]byte {
	keys := make([][]byte, n)
	for i := range keys {
		k := make([]byte, keySize)
		binary.LittleEndian.PutUint32(k, uint32(i))
		keys[i] = k
	}
	return keys
}

// mustNew creates a map from s. It fails the test on error.
func mustNew(t *testing.T, s Spec) Map {
	t.Helper()
	m, err := New(s)
	if err != nil {
		t.Fatalf("New(%+v) = %v, want nil", s, err)
	}
	return m
}

// checkErr fails the test when got is not want.
func checkErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: error = %v, want %v", what, got, want)
	}
}

// expectValue fails the test when Lookup of key does not return want.
func expectValue(t *testing.T, m Map, key, want []byte) {
	t.Helper()
	got, err := m.Lookup(key)
	checkErr(t, "Lookup", err, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("Lookup(%x) = %x, want %x", key, got, want)
	}
}

// walkKeys returns every key of m in NextKey order. It fails when a key repeats
// or when the walk gives more keys than MaxEntries.
func walkKeys(t *testing.T, m Map) [][]byte {
	t.Helper()
	limit := int(m.Spec().MaxEntries)
	seen := make(map[string]bool)
	var keys [][]byte
	var key []byte
	for {
		next, err := m.NextKey(key)
		if err == linuxerr.ENOENT {
			return keys
		}
		checkErr(t, "NextKey", err, nil)
		if seen[string(next)] {
			t.Fatalf("NextKey repeats key %x", next)
		}
		seen[string(next)] = true
		keys = append(keys, next)
		if len(keys) > limit {
			t.Fatalf("NextKey gives more than %d keys", limit)
		}
		key = next
	}
}

func TestMapNewRejectsBadSpec(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		want error
	}{
		{"unknown type", Spec{Type: 3, KeySize: 4, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"zero type", Spec{KeySize: 4, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"hash key of zero bytes", Spec{Type: TypeHash, KeySize: 0, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"hash key above 512 bytes", Spec{Type: TypeHash, KeySize: 513, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"hash value of zero bytes", Spec{Type: TypeHash, KeySize: 4, ValueSize: 0, MaxEntries: 1}, linuxerr.EINVAL},
		{"hash value above 65536 bytes", Spec{Type: TypeHash, KeySize: 4, ValueSize: 65537, MaxEntries: 1}, linuxerr.EINVAL},
		{"no entries", Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 0}, linuxerr.EINVAL},
		{"entries above 1048576", Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1<<20 + 1}, linuxerr.EINVAL},
		{"hash flag 2", Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: 2}, linuxerr.EINVAL},
		{"hash unknown flag bit", Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: 1 << 10}, linuxerr.EINVAL},
		{"array key of 8 bytes", Spec{Type: TypeArray, KeySize: 8, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"array key of 3 bytes", Spec{Type: TypeArray, KeySize: 3, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"array with no-prealloc", Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: FlagNoPrealloc}, linuxerr.EINVAL},
		{"array above 64 MiB", Spec{Type: TypeArray, KeySize: 4, ValueSize: 61, MaxEntries: 1 << 20}, linuxerr.ENOMEM},
		{"per-CPU array above 64 MiB", Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 1 << 20, NumCPU: 16}, linuxerr.ENOMEM},
		{"per-CPU hash without CPUs", Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"LRU per-CPU hash with negative CPUs", Spec{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 4, MaxEntries: 1, NumCPU: -1}, linuxerr.EINVAL},
		{"per-CPU value that overflows int", Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 65536, MaxEntries: 1, NumCPU: 1 << 50}, linuxerr.ENOMEM},
		{"LPM without no-prealloc", Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"LPM key of 4 bytes", Spec{Type: TypeLPMTrie, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: FlagNoPrealloc}, linuxerr.EINVAL},
		{"LPM key of 265 bytes", Spec{Type: TypeLPMTrie, KeySize: 265, ValueSize: 4, MaxEntries: 1, Flags: FlagNoPrealloc}, linuxerr.EINVAL},
		{"devmap key of 8 bytes", Spec{Type: TypeDevmapHash, KeySize: 8, ValueSize: 4, MaxEntries: 1}, linuxerr.EINVAL},
		{"devmap value of 2 bytes", Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 2, MaxEntries: 1}, linuxerr.EINVAL},
		{"devmap value of 16 bytes", Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 16, MaxEntries: 1}, linuxerr.EINVAL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.spec)
			checkErr(t, "New", err, tc.want)
		})
	}
}

func TestMapNewAcceptsEachType(t *testing.T) {
	specs := []Spec{
		{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Type: TypeLRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Type: TypePerCPUHash, KeySize: 4, ValueSize: 4, MaxEntries: 4, NumCPU: 2},
		{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 4, MaxEntries: 4, NumCPU: 2},
		{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 4},
		{Type: TypePerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 4, NumCPU: 2},
		{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4, Flags: FlagNoPrealloc},
		{Type: TypeDevmapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4},
	}
	for _, s := range specs {
		m := mustNew(t, s)
		if got := m.Spec().Type; got != s.Type {
			t.Fatalf("Spec().Type = %d, want %d", got, s.Type)
		}
	}
}

func TestMapValueBytes(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		want int
	}{
		{"hash", Spec{Type: TypeHash, KeySize: 4, ValueSize: 5, MaxEntries: 1}, 5},
		{"array", Spec{Type: TypeArray, KeySize: 4, ValueSize: 7, MaxEntries: 1}, 7},
		{"per-CPU hash, 5 bytes and 3 CPUs", Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 5, MaxEntries: 1, NumCPU: 3}, 24},
		{"LRU per-CPU hash, 8 bytes and 2 CPUs", Spec{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 8, MaxEntries: 1, NumCPU: 2}, 16},
		{"per-CPU array, 1 byte and 4 CPUs", Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 1, MaxEntries: 1, NumCPU: 4}, 32},
		{"LPM", Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 1, Flags: FlagNoPrealloc}, 4},
		{"devmap", Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 8, MaxEntries: 1}, 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := mustNew(t, tc.spec)
			if got := m.ValueBytes(); got != tc.want {
				t.Fatalf("ValueBytes() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestMapCreateFlags(t *testing.T) {
	hashFlags := []uint32{FlagNoPrealloc, FlagRDOnly, FlagWROnly, FlagRDOnlyProg, FlagWROnlyProg}
	for _, typ := range []Type{TypeHash, TypeLRUHash, TypePerCPUHash, TypeLRUPerCPUHash} {
		for _, flag := range hashFlags {
			m, err := New(Spec{Type: typ, KeySize: 4, ValueSize: 4, MaxEntries: 4, NumCPU: 2, Flags: flag})
			if err != nil {
				t.Fatalf("type %d flag %d: New = %v, want nil", typ, flag, err)
			}
			if got := m.Spec().Flags; got != flag {
				t.Fatalf("type %d flag %d: Spec().Flags = %d, want %d", typ, flag, got, flag)
			}
		}
		_, err := New(Spec{Type: typ, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: 4})
		checkErr(t, "unknown flag 4", err, linuxerr.EINVAL)
		_, err = New(Spec{Type: typ, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagRDOnly | FlagWROnly})
		checkErr(t, "read-only with write-only", err, linuxerr.EINVAL)
		_, err = New(Spec{Type: typ, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagRDOnlyProg | FlagWROnlyProg})
		checkErr(t, "read-only program with write-only program", err, linuxerr.EINVAL)
	}

	for _, flag := range []uint32{FlagRDOnly, FlagWROnly, FlagRDOnlyProg, FlagWROnlyProg} {
		_, err := New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: flag})
		checkErr(t, "array flag", err, nil)
	}
	_, err := New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagNoPrealloc})
	checkErr(t, "array no-prealloc", err, linuxerr.EINVAL)
	_, err = New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagRDOnly | FlagWROnly})
	checkErr(t, "array read-only with write-only", err, linuxerr.EINVAL)
	_, err = New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagRDOnlyProg | FlagWROnlyProg})
	checkErr(t, "array read-only program with write-only program", err, linuxerr.EINVAL)

	_, err = New(Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4, Flags: FlagNoPrealloc | FlagRDOnly})
	checkErr(t, "LPM no-prealloc with read-only", err, nil)
	_, err = New(Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4, Flags: FlagRDOnly})
	checkErr(t, "LPM without no-prealloc", err, linuxerr.EINVAL)
	_, err = New(Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 4, Flags: FlagNoPrealloc | FlagRDOnly | FlagWROnly})
	checkErr(t, "LPM read-only with write-only", err, linuxerr.EINVAL)

	m := mustNew(t, Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4})
	if got := m.Spec().Flags; got != FlagRDOnlyProg {
		t.Fatalf("devmap Spec().Flags = %d, want %d", got, FlagRDOnlyProg)
	}
	m = mustNew(t, Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagRDOnlyProg})
	if got := m.Spec().Flags; got != FlagRDOnlyProg {
		t.Fatalf("devmap Spec().Flags = %d, want %d", got, FlagRDOnlyProg)
	}
	_, err = New(Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4, Flags: FlagWROnlyProg})
	checkErr(t, "devmap with write-only program flag", err, linuxerr.EINVAL)
}

func TestMapKeyAndValueSizeLimits(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeHash, KeySize: 512, ValueSize: 65536, MaxEntries: 4})
	key := make([]byte, 512)
	key[511] = 7
	value := make([]byte, 65536)
	value[65535] = 9
	checkErr(t, "Update", m.Update(key, value, UpdateAny), nil)
	expectValue(t, m, key, value)
	if got, want := m.Bytes(), int64(512+65536+hashEntryOverhead); got != want {
		t.Fatalf("Bytes() = %d, want %d", got, want)
	}
}

func TestMapReturnedSlicesAreCopies(t *testing.T) {
	hash := mustNew(t, Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 4})
	value := []byte{1, 2, 3, 4}
	checkErr(t, "Update", hash.Update(le32(7), value, UpdateAny), nil)
	value[0] = 99 // The map keeps its own copy of the input.
	got, err := hash.Lookup(le32(7))
	checkErr(t, "Lookup", err, nil)
	got[0] = 55 // A returned slice does not alias the map.
	expectValue(t, hash, le32(7), []byte{1, 2, 3, 4})
	key, err := hash.NextKey(nil)
	checkErr(t, "NextKey", err, nil)
	key[0] = 0xff
	expectValue(t, hash, le32(7), []byte{1, 2, 3, 4})
	again, err := hash.NextKey(nil)
	checkErr(t, "NextKey", err, nil)
	if !bytes.Equal(again, le32(7)) {
		t.Fatalf("NextKey(nil) = %x after a change of a returned key, want %x", again, le32(7))
	}

	arr := mustNew(t, Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 2})
	checkErr(t, "Update", arr.Update(le32(1), []byte{1, 2, 3, 4}, UpdateAny), nil)
	got, err = arr.Lookup(le32(1))
	checkErr(t, "Lookup", err, nil)
	got[1] = 7
	expectValue(t, arr, le32(1), []byte{1, 2, 3, 4})

	lpm := mustNew(t, Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 2, Flags: FlagNoPrealloc})
	checkErr(t, "Update", lpm.Update(lpmKey(8, 10, 0, 0, 0), []byte{1, 2, 3, 4}, UpdateAny), nil)
	got, err = lpm.Lookup(lpmKey(32, 10, 1, 1, 1))
	checkErr(t, "Lookup", err, nil)
	got[0] = 9
	expectValue(t, lpm, lpmKey(32, 10, 1, 1, 1), []byte{1, 2, 3, 4})
	prefix, err := lpm.NextKey(nil)
	checkErr(t, "NextKey", err, nil)
	prefix[4] = 0xff
	again, err = lpm.NextKey(nil)
	checkErr(t, "NextKey", err, nil)
	if !bytes.Equal(again, lpmKey(8, 10, 0, 0, 0)) {
		t.Fatalf("NextKey(nil) = %x after a change of a returned key", again)
	}
}

// concurrentCall makes one random call on m. It fails the test on an error that
// the rules do not allow.
func concurrentCall(t *testing.T, m Map, rng *rand.Rand, vb int) {
	key := le32(rng.Uint32N(128))
	value := make([]byte, vb)
	for i := range value {
		value[i] = byte(rng.Uint32())
	}
	var err error
	switch rng.IntN(5) {
	case 0:
		_, err = m.Lookup(key)
	case 1:
		err = m.Update(key, value, uint64(rng.IntN(3)))
	case 2:
		err = m.Delete(key)
	case 3:
		_, err = m.NextKey(key)
	default:
		_, err = m.LookupAndDelete(key)
	}
	switch err {
	case nil, linuxerr.ENOENT, linuxerr.EEXIST, linuxerr.E2BIG:
	default:
		t.Errorf("unexpected error %v", err)
	}
}

func TestMapConcurrentCalls(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
	}{
		{"hash", Spec{Type: TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 64}},
		{"LRU hash", Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 64}},
		{"LRU per-CPU hash", Spec{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 3, MaxEntries: 64, NumCPU: 2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := mustNew(t, tc.spec)
			vb := m.ValueBytes()
			deadline := time.Now().Add(time.Second)
			var wg sync.WaitGroup
			for g := range 8 {
				wg.Go(func() {
					rng := rand.New(rand.NewPCG(uint64(g), 99))
					for time.Now().Before(deadline) {
						concurrentCall(t, m, rng, vb)
					}
				})
			}
			wg.Wait()

			keys := walkKeys(t, m)
			for _, k := range keys {
				_, err := m.Lookup(k)
				checkErr(t, "Lookup of a walked key", err, nil)
			}
			perEntry := int(tc.spec.KeySize) + vb + hashEntryOverhead
			if isLRU(tc.spec.Type) {
				perEntry += listElementBytes
			}
			want := int64(len(keys)) * int64(perEntry)
			if got := m.Bytes(); got != want {
				t.Fatalf("Bytes() = %d, want %d for %d keys", got, want, len(keys))
			}
		})
	}
}

// refMap is a plain model of a map. It applies the rules of each Map operation to Go values.
type refMap interface {
	lookup(key []byte) ([]byte, error)
	update(key, value []byte, flags uint64) error
	del(key []byte) error
	next(key []byte) ([]byte, error)
	lookupAndDelete(key []byte) ([]byte, error)
}

// callResult is the result of one call of a map or of a model. A call without a value has a
// nil val.
type callResult struct {
	val []byte
	err error
}

// resultOf returns the result of a call that gives a value and an error.
func resultOf(val []byte, err error) callResult {
	return callResult{val: val, err: err}
}

// compareCall fails the test when a call of the map and a call of the model differ.
func compareCall(t *testing.T, step int, call string, key []byte, got, want callResult) {
	t.Helper()
	if got.err != want.err {
		t.Fatalf("step %d: %s(%x) error = %v, want %v", step, call, key, got.err, want.err)
	}
	if !bytes.Equal(got.val, want.val) {
		t.Fatalf("step %d: %s(%x) = %x, want %x", step, call, key, got.val, want.val)
	}
}

// modelRun is one run of random calls that go to a map and to its model.
type modelRun struct {
	m   Map
	ref refMap
	// keys holds the keys of the calls.
	keys [][]byte
	// vb is the size of a value in bytes.
	vb int
	// seed selects the random sequence of the run.
	seed uint64
	// calls is the number of calls.
	calls int
}

// run applies random calls to r.m and to r.ref, and compares every result.
func (r modelRun) run(t *testing.T) {
	t.Helper()
	rng := rand.New(rand.NewPCG(r.seed, 0x5eed))
	for step := range r.calls {
		key := r.keys[rng.IntN(len(r.keys))]
		if rng.IntN(40) == 0 {
			key = key[:len(key)-1] // A key of the wrong length.
		}
		value := make([]byte, r.vb)
		for i := range value {
			value[i] = byte(rng.Uint32())
		}
		if rng.IntN(40) == 0 {
			value = value[:r.vb-1] // A value of the wrong length.
		}
		r.compareRandomCall(t, step, rng, key, value)
	}
}

// compareRandomCall makes one random call with key and value on r.m and on r.ref, and compares
// the results.
func (r modelRun) compareRandomCall(t *testing.T, step int, rng *rand.Rand, key, value []byte) {
	t.Helper()
	m, ref := r.m, r.ref
	switch op := rng.IntN(20); {
	case op < 3:
		compareCall(t, step, "Lookup", key, resultOf(m.Lookup(key)), resultOf(ref.lookup(key)))
	case op < 10:
		flags := uint64(rng.IntN(4)) // Flag 3 is not valid.
		gotErr := m.Update(key, value, flags)
		wantErr := ref.update(key, value, flags)
		compareCall(t, step, "Update", key, callResult{err: gotErr}, callResult{err: wantErr})
	case op < 13:
		compareCall(t, step, "Delete", key, callResult{err: m.Delete(key)}, callResult{err: ref.del(key)})
	case op < 16:
		probe := key
		if rng.IntN(8) == 0 {
			probe = nil
		}
		compareCall(t, step, "NextKey", probe, resultOf(m.NextKey(probe)), resultOf(ref.next(probe)))
	case op < 18:
		compareCall(t, step, "LookupAndDelete", key, resultOf(m.LookupAndDelete(key)), resultOf(ref.lookupAndDelete(key)))
	default:
		gotErr := m.Update(key, value, UpdateAny)
		wantErr := ref.update(key, value, UpdateAny)
		compareCall(t, step, "Update", key, callResult{err: gotErr}, callResult{err: wantErr})
	}
}

// hashRef models the hash types. It keeps the keys in insertion order for NextKey
// and in recency order for LRU eviction.
type hashRef struct {
	limit   int
	keySize int
	vb      int
	lru     bool
	vals    map[string][]byte
	ins     []string // Keys in insertion order.
	recent  []string // LRU types only: the most recently used key first.
}

func newHashRef(s Spec, vb int) *hashRef {
	return &hashRef{
		limit:   int(s.MaxEntries),
		keySize: int(s.KeySize),
		vb:      vb,
		lru:     s.Type == TypeLRUHash || s.Type == TypeLRUPerCPUHash,
		vals:    make(map[string][]byte),
	}
}

func (r *hashRef) lookup(key []byte) ([]byte, error) {
	if len(key) != r.keySize {
		return nil, linuxerr.EINVAL
	}
	k := string(key)
	v, ok := r.vals[k]
	if !ok {
		return nil, linuxerr.ENOENT
	}
	r.use(k)
	return slices.Clone(v), nil
}

func (r *hashRef) update(key, value []byte, flags uint64) error {
	if len(key) != r.keySize || len(value) != r.vb || flags > 2 {
		return linuxerr.EINVAL
	}
	k := string(key)
	_, exists := r.vals[k]
	switch {
	case exists && flags == 1:
		return linuxerr.EEXIST
	case !exists && flags == 2:
		return linuxerr.ENOENT
	case exists:
		r.vals[k] = slices.Clone(value)
		r.use(k)
		return nil
	}
	if len(r.vals) >= r.limit {
		if !r.lru {
			return linuxerr.E2BIG
		}
		r.drop(r.recent[len(r.recent)-1])
	}
	r.vals[k] = slices.Clone(value)
	r.ins = append(r.ins, k)
	if r.lru {
		r.recent = append([]string{k}, r.recent...)
	}
	return nil
}

func (r *hashRef) del(key []byte) error {
	if len(key) != r.keySize {
		return linuxerr.EINVAL
	}
	k := string(key)
	if _, ok := r.vals[k]; !ok {
		return linuxerr.ENOENT
	}
	r.drop(k)
	return nil
}

func (r *hashRef) next(key []byte) ([]byte, error) {
	if len(key) != 0 && len(key) != r.keySize {
		return nil, linuxerr.EINVAL
	}
	pos := 0 // An absent key or a nil key gives the first key.
	if i := slices.Index(r.ins, string(key)); i >= 0 {
		pos = i + 1
	}
	if pos >= len(r.ins) {
		return nil, linuxerr.ENOENT
	}
	return []byte(r.ins[pos]), nil
}

func (r *hashRef) lookupAndDelete(key []byte) ([]byte, error) {
	v, err := r.lookup(key)
	if err != nil {
		return nil, err
	}
	r.drop(string(key))
	return v, nil
}

// use marks k as the most recently used key.
func (r *hashRef) use(k string) {
	if !r.lru {
		return
	}
	i := slices.Index(r.recent, k)
	r.recent = slices.Delete(r.recent, i, i+1)
	r.recent = append([]string{k}, r.recent...)
}

// drop removes k from the model.
func (r *hashRef) drop(k string) {
	delete(r.vals, k)
	r.ins = slices.DeleteFunc(r.ins, func(s string) bool { return s == k })
	r.recent = slices.DeleteFunc(r.recent, func(s string) bool { return s == k })
}

// arrayRef models the array types. Every index below the limit exists.
type arrayRef struct {
	limit uint32
	vb    int
	vals  [][]byte
}

func newArrayRef(s Spec, vb int) *arrayRef {
	r := &arrayRef{limit: s.MaxEntries, vb: vb, vals: make([][]byte, s.MaxEntries)}
	for i := range r.vals {
		r.vals[i] = make([]byte, vb)
	}
	return r
}

func (r *arrayRef) lookup(key []byte) ([]byte, error) {
	if len(key) != 4 {
		return nil, linuxerr.EINVAL
	}
	idx := binary.LittleEndian.Uint32(key)
	if idx >= r.limit {
		return nil, linuxerr.ENOENT
	}
	return slices.Clone(r.vals[idx]), nil
}

func (r *arrayRef) update(key, value []byte, flags uint64) error {
	if len(key) != 4 || len(value) != r.vb || flags > 2 {
		return linuxerr.EINVAL
	}
	idx := binary.LittleEndian.Uint32(key)
	if idx >= r.limit {
		return linuxerr.E2BIG
	}
	if flags == 1 {
		return linuxerr.EEXIST
	}
	r.vals[idx] = slices.Clone(value)
	return nil
}

func (r *arrayRef) del(key []byte) error {
	return linuxerr.EINVAL
}

func (r *arrayRef) next(key []byte) ([]byte, error) {
	if len(key) == 0 {
		return le32(0), nil
	}
	if len(key) != 4 {
		return nil, linuxerr.EINVAL
	}
	idx := binary.LittleEndian.Uint32(key)
	switch {
	case idx >= r.limit:
		return le32(0), nil
	case idx+1 >= r.limit:
		return nil, linuxerr.ENOENT
	}
	return le32(idx + 1), nil
}

func (r *arrayRef) lookupAndDelete(key []byte) ([]byte, error) {
	return nil, linuxerr.EOPNOTSUPP
}

func TestMapModelHashTypes(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		vb   int
	}{
		{"hash", Spec{Type: TypeHash, KeySize: 8, ValueSize: 16, MaxEntries: 16}, 16},
		{"per-CPU hash", Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 5, MaxEntries: 12, NumCPU: 3}, 24},
		{"LRU hash", Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 10}, 8},
		{"LRU per-CPU hash", Spec{Type: TypeLRUPerCPUHash, KeySize: 4, ValueSize: 3, MaxEntries: 10, NumCPU: 2}, 16},
		{"devmap hash", Spec{Type: TypeDevmapHash, KeySize: 4, ValueSize: 4, MaxEntries: 8}, 4},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := mustNew(t, tc.spec)
			if got := m.ValueBytes(); got != tc.vb {
				t.Fatalf("ValueBytes() = %d, want %d", got, tc.vb)
			}
			keys := poolKeys(int(tc.spec.KeySize), 2*int(tc.spec.MaxEntries)+1)
			modelRun{m: m, ref: newHashRef(tc.spec, tc.vb), keys: keys, vb: tc.vb, seed: uint64(i) + 1, calls: 20000}.run(t)
		})
	}
}

func TestMapModelArrayTypes(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		vb   int
	}{
		{"array", Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 10}, 8},
		{"per-CPU array", Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 3, MaxEntries: 6, NumCPU: 2}, 16},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := mustNew(t, tc.spec)
			if got := m.ValueBytes(); got != tc.vb {
				t.Fatalf("ValueBytes() = %d, want %d", got, tc.vb)
			}
			keys := poolKeys(4, int(tc.spec.MaxEntries)+3)
			modelRun{m: m, ref: newArrayRef(tc.spec, tc.vb), keys: keys, vb: tc.vb, seed: uint64(i) + 100, calls: 20000}.run(t)
		})
	}
}
