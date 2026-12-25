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
	"math/rand/v2"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// chargeLedger is the charge function of a test map. It keeps the sum of the
// deltas that the map reports. The refuse function can refuse a growth.
type chargeLedger struct {
	sum      int64
	grows    int
	shrinks  int
	refusals int
	// refuse decides whether to refuse a growth. Nil accepts every growth.
	refuse func() bool
}

// charge implements the charge function of a map. An accepted growth adds its
// delta to sum. A refused growth leaves sum unchanged and returns ENOMEM.
func (l *chargeLedger) charge(delta int64) error {
	if delta < 0 {
		l.shrinks++
		l.sum += delta
		return nil
	}
	if l.refuse != nil && l.refuse() {
		l.refusals++
		return linuxerr.ENOMEM
	}
	l.grows++
	l.sum += delta
	return nil
}

// chargeCase is one map kind of the random charge tests.
type chargeCase struct {
	name string
	spec Spec
	// mutable is false for a map whose size does not change after New.
	mutable bool
	// key returns a random key of the map.
	key func(rng *rand.Rand) []byte
}

// chargeCases lists the map kinds that the random charge tests cover.
func chargeCases() []chargeCase {
	smallKey := func(rng *rand.Rand) []byte { return le32(uint32(rng.IntN(64))) }
	lpmKeyOf := func(rng *rand.Rand) []byte {
		a := uint32(rng.IntN(8)) << 24
		return lpmKeyAddr(uint32(rng.IntN(33)), a)
	}
	return []chargeCase{
		{
			name:    "hash",
			spec:    Spec{Type: TypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 48},
			mutable: true,
			key:     smallKey,
		},
		{
			name:    "lru hash",
			spec:    Spec{Type: TypeLRUHash, KeySize: 4, ValueSize: 8, MaxEntries: 48},
			mutable: true,
			key:     smallKey,
		},
		{
			name:    "per-cpu hash",
			spec:    Spec{Type: TypePerCPUHash, KeySize: 4, ValueSize: 5, MaxEntries: 48, NumCPU: 2},
			mutable: true,
			key:     smallKey,
		},
		{
			name:    "lpm trie",
			spec:    Spec{Type: TypeLPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 48, Flags: FlagNoPrealloc},
			mutable: true,
			key:     lpmKeyOf,
		},
		{
			name: "array",
			spec: Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 64},
			key:  smallKey,
		},
	}
}

// randomValue returns a value of n bytes with random content.
func randomValue(rng *rand.Rand, n int) []byte {
	v := make([]byte, n)
	for i := range v {
		v[i] = byte(rng.UintN(256))
	}
	return v
}

// runChargeOps runs random calls on a new map of c. The charge function is the
// ledger of the test. When refuse is true, the ledger refuses about one third of
// the growths. After every call, the sum of the charges must equal Bytes. After
// every failed Update, the map must keep its bytes and its keys.
func runChargeOps(t *testing.T, c chargeCase, seed uint64, refuse bool) *chargeLedger {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 1))
	led := &chargeLedger{}
	if refuse {
		led.refuse = func() bool { return rng.IntN(3) == 0 }
	}
	m, err := New(c.spec, WithCharge(led.charge))
	if err != nil {
		// A refused array gives the error of the charge function. Accepted
		// charges never fail, so this test ends for the array kind only.
		if !refuse {
			t.Fatalf("New(%s) = %v, want nil", c.name, err)
		}
		return led
	}
	if led.sum != m.Bytes() {
		t.Fatalf("%s: after New the charges sum to %d, Bytes() = %d", c.name, led.sum, m.Bytes())
	}
	for step := range 4000 {
		before := m.Bytes()
		keysBefore := walkKeys(t, m)
		update, err := randomChargeCall(m, c.key(rng), rng)
		if led.sum != m.Bytes() {
			t.Fatalf("%s step %d: the charges sum to %d, Bytes() = %d", c.name, step, led.sum, m.Bytes())
		}
		if !update || err == nil {
			continue
		}
		if got := m.Bytes(); got != before {
			t.Fatalf("%s step %d: failed Update (%v) changed Bytes() from %d to %d", c.name, step, err, before, got)
		}
		if got := walkKeys(t, m); !slices.EqualFunc(got, keysBefore, bytes.Equal) {
			t.Fatalf("%s step %d: failed Update (%v) changed the keys", c.name, step, err)
		}
	}
	return led
}

// randomChargeCall makes one random call on m with key. It reports whether the call is an
// Update, and it returns the error of the call.
func randomChargeCall(m Map, key []byte, rng *rand.Rand) (update bool, err error) {
	switch rng.IntN(8) {
	case 0, 1, 2:
		return true, m.Update(key, randomValue(rng, m.ValueBytes()), uint64(rng.IntN(3)))
	case 3, 4:
		return false, m.Delete(key)
	case 5:
		_, err = m.LookupAndDelete(key)
	case 6:
		_, err = m.Lookup(key)
	case 7:
		_, err = m.NextKey(key)
	}
	return false, err
}

// TestMapChargeSumsMatchBytes verifies that the charges of each map kind sum to
// Bytes after random calls. It also verifies that shrinks are reported.
func TestMapChargeSumsMatchBytes(t *testing.T) {
	for _, c := range chargeCases() {
		t.Run(c.name, func(t *testing.T) {
			for seed := uint64(1); seed <= 3; seed++ {
				led := runChargeOps(t, c, seed, false)
				if c.mutable && led.shrinks == 0 {
					t.Fatalf("seed %d: the map reported no shrink", seed)
				}
				if c.mutable && led.grows == 0 {
					t.Fatalf("seed %d: the map reported no growth", seed)
				}
			}
		})
	}
}

// TestMapChargeRefusalLeavesMapUnchanged verifies that a refused growth gives the
// error of the charge function and leaves the map unchanged.
func TestMapChargeRefusalLeavesMapUnchanged(t *testing.T) {
	for _, c := range chargeCases() {
		t.Run(c.name, func(t *testing.T) {
			for seed := uint64(1); seed <= 3; seed++ {
				led := runChargeOps(t, c, seed, true)
				if c.mutable && led.refusals == 0 {
					t.Fatalf("seed %d: the ledger refused no growth", seed)
				}
			}
		})
	}
}

// TestMapChargeRefusedInsert verifies the error of a refused insert in one map.
func TestMapChargeRefusedInsert(t *testing.T) {
	refuse := func(int64) error { return linuxerr.E2BIG }
	m, err := New(Spec{Type: TypeHash, KeySize: 4, ValueSize: 4, MaxEntries: 8}, WithCharge(refuse))
	if err != nil {
		t.Fatalf("New() = %v, want nil", err)
	}
	checkErr(t, "Update with a refused charge", m.Update(le32(1), le32(1), UpdateAny), linuxerr.E2BIG)
	if got := m.Bytes(); got != 0 {
		t.Fatalf("Bytes() = %d after a refused insert, want 0", got)
	}
	if got := walkKeys(t, m); len(got) != 0 {
		t.Fatalf("NextKey lists %d keys after a refused insert, want none", len(got))
	}
}

// TestMapChargeArrayAtNew verifies that an array charges its full size in New.
// A refused charge gives the error of the charge function and no map.
func TestMapChargeArrayAtNew(t *testing.T) {
	led := &chargeLedger{}
	m, err := New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1000}, WithCharge(led.charge))
	checkErr(t, "New of an array", err, nil)
	if led.sum != m.Bytes() || led.sum != 1000*12 {
		t.Fatalf("charges sum to %d, Bytes() = %d, want %d", led.sum, m.Bytes(), 1000*12)
	}

	refuse := func(int64) error { return linuxerr.ENOMEM }
	m, err = New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 1020, MaxEntries: 65536}, WithCharge(refuse))
	checkErr(t, "New of a refused array", err, linuxerr.ENOMEM)
	if m != nil {
		t.Fatalf("New of a refused array returned a map, want nil")
	}
}
