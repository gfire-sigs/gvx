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
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

func TestMapArrayRules(t *testing.T) {
	m := mustNew(t, Spec{Type: TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 4})
	v := []byte{7, 8, 9, 10}

	// An absent element reads as zero.
	expectValue(t, m, le32(3), []byte{0, 0, 0, 0})
	// An index at or above MaxEntries is absent.
	_, err := m.Lookup(le32(4))
	checkErr(t, "Lookup above MaxEntries", err, linuxerr.ENOENT)
	_, err = m.Lookup(le32(0xffffffff))
	checkErr(t, "Lookup of the largest index", err, linuxerr.ENOENT)
	checkErr(t, "Update above MaxEntries", m.Update(le32(4), v, UpdateAny), linuxerr.E2BIG)
	checkErr(t, "Update above MaxEntries with no-exist", m.Update(le32(4), v, UpdateNoExist), linuxerr.E2BIG)
	// Every element exists, so the no-exist flag always fails.
	checkErr(t, "Update with no-exist", m.Update(le32(1), v, UpdateNoExist), linuxerr.EEXIST)
	checkErr(t, "Update with exist", m.Update(le32(1), v, UpdateExist), nil)
	checkErr(t, "Update with flag 3", m.Update(le32(1), v, 3), linuxerr.EINVAL)
	checkErr(t, "Update with a short value", m.Update(le32(1), v[:3], UpdateAny), linuxerr.EINVAL)
	checkErr(t, "Update with a short key", m.Update([]byte{1, 0, 0}, v, UpdateAny), linuxerr.EINVAL)
	expectValue(t, m, le32(1), v)
	// Delete is not allowed.
	checkErr(t, "Delete of an element", m.Delete(le32(1)), linuxerr.EINVAL)
	checkErr(t, "Delete above MaxEntries", m.Delete(le32(9)), linuxerr.EINVAL)
	// LookupAndDelete is not supported.
	_, err = m.LookupAndDelete(le32(1))
	checkErr(t, "LookupAndDelete", err, linuxerr.EOPNOTSUPP)
	_, err = m.LookupAndDelete(le32(9))
	checkErr(t, "LookupAndDelete above MaxEntries", err, linuxerr.EOPNOTSUPP)
	// A lookup needs a four byte key.
	_, err = m.Lookup([]byte{1, 0, 0})
	checkErr(t, "Lookup with a short key", err, linuxerr.EINVAL)

	// NextKey walks the indexes once, then gives ENOENT.
	want := [][]byte{le32(0), le32(1), le32(2), le32(3)}
	if got := walkKeys(t, m); !slices.EqualFunc(got, want, bytes.Equal) {
		t.Fatalf("walk = %x, want %x", got, want)
	}
	for _, tc := range []struct {
		key  []byte
		want []byte
		err  error
	}{
		{nil, le32(0), nil},
		{le32(0), le32(1), nil},
		{le32(2), le32(3), nil},
		{le32(3), nil, linuxerr.ENOENT},
		{le32(4), le32(0), nil},
		{le32(0xffffffff), le32(0), nil},
		{[]byte{1, 2}, nil, linuxerr.EINVAL},
	} {
		got, err := m.NextKey(tc.key)
		checkErr(t, "NextKey", err, tc.err)
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("NextKey(%x) = %x, want %x", tc.key, got, tc.want)
		}
	}

	// The map accounts for every element.
	if got, want := m.Bytes(), int64(4*(4+4)); got != want {
		t.Fatalf("Bytes() = %d, want %d", got, want)
	}
}

func TestMapArrayMemoryLimit(t *testing.T) {
	// 8321 * 8065 = 2^26 + 1 bytes, one byte above the 64 MiB limit.
	_, err := New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 8061, MaxEntries: 8321})
	checkErr(t, "array of 64 MiB plus one byte", err, linuxerr.ENOMEM)
	// 2^20 * 64 = 2^26 bytes, exactly the limit.
	m, err := New(Spec{Type: TypeArray, KeySize: 4, ValueSize: 60, MaxEntries: 1 << 20})
	checkErr(t, "array of exactly 64 MiB", err, nil)
	if got := m.Bytes(); got != maxMemory {
		t.Fatalf("Bytes() = %d, want %d", got, maxMemory)
	}
}

func TestMapPerCPUArrayValueBytes(t *testing.T) {
	m := mustNew(t, Spec{Type: TypePerCPUArray, KeySize: 4, ValueSize: 5, MaxEntries: 2, NumCPU: 3})
	if got := m.ValueBytes(); got != 24 {
		t.Fatalf("ValueBytes() = %d, want 24", got)
	}
	value := make([]byte, 24)
	for i := range value {
		value[i] = byte(i + 1)
	}
	checkErr(t, "Update with one slot", m.Update(le32(1), value[:5], UpdateAny), linuxerr.EINVAL)
	checkErr(t, "Update with all slots", m.Update(le32(1), value, UpdateAny), nil)
	expectValue(t, m, le32(1), value)
	expectValue(t, m, le32(0), make([]byte, 24))
}
