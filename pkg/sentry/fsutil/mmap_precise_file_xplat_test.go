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

//go:build linux || darwin

package fsutil

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func TestMmapPreciseFilePageOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mapped []int
	}{
		{"empty", nil},
		{"right", []int{1, 2, 3, 4}},
		{"middle", []int{1, 2}},
		{"both", []int{0, 3, 4}},
		{"alternating", []int{3, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) { checkPrecisePages(t, 0, tc.mapped) })
		if runtime.GOOS == "linux" {
			// Equal file offsets and addresses force adjacent mappings to
			// merge. Only the five test pages of the sparse file use storage.
			t.Run("adjacent/"+tc.name, func(t *testing.T) { checkPrecisePages(t, 1<<35, tc.mapped) })
		}
	}
}

func checkPrecisePages(t *testing.T, base uint64, mapped []int) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "pages")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	page := os.Getpagesize()
	want := make([]byte, 5*page)
	for i := range want {
		want[i] = byte(i/page + 1)
	}
	if _, err := file.WriteAt(want, int64(base)); err != nil {
		t.Fatal(err)
	}
	var f MmapPreciseFile
	f.SetFD(int(file.Fd()))
	if base != 0 {
		f.RequireAddrEqualsFileOffset()
	}
	fr := memmap.FileRange{Start: base, End: base + uint64(len(want))}
	f.IncRef(fr, 0)
	defer f.DecRef(fr)
	mapRange := func(r memmap.FileRange, at hostarch.AccessType) safemem.BlockSeq {
		t.Helper()
		bs, err := f.MapInternal(r, at)
		if base != 0 && errors.Is(err, unix.EEXIST) {
			t.Skip("fixed range already occupied")
		}
		if err != nil || bs.NumBytes() != r.Length() {
			t.Fatalf("MapInternal(%v, %v): %d bytes, %v; want %d", r, at, bs.NumBytes(), err, r.Length())
		}
		return bs
	}
	for _, p := range mapped {
		start := base + uint64(p*page)
		mapRange(memmap.FileRange{Start: start, End: start + uint64(page)}, hostarch.Read)
	}
	got := make([]byte, len(want))
	read := func() {
		t.Helper()
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got)), mapRange(fr, hostarch.Read)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("mapped contents differ from the requested file offsets")
		}
	}
	read()
	middle := memmap.FileRange{Start: base + uint64(page), End: fr.End - uint64(page)}
	writable := mapRange(middle, hostarch.ReadWrite)
	want[page] = 99
	if _, err := safemem.CopySeq(writable, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(want[page:page+1]))); err != nil {
		t.Fatal(err)
	}
	read()
}
