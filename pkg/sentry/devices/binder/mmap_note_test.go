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

//go:build windows || linux

package binder

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// TestBufferMapNote checks the host write notes of WriteAt. ObserveHostWrites
// exists only on windows and linux.
func TestBufferMapNote(t *testing.T) {
	f := newBufferFixture(t)
	const size = 64 << 10
	f.mapBuffer(t, size)
	fr := f.b.fr

	// The observer must not call into the memory file. So map the buffer now,
	// before the observer runs. The mapping stays valid while the buffer holds
	// its reference.
	ims, err := f.mf.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	if ims.NumBlocks() != 1 {
		t.Fatalf("buffer maps to %d blocks, want 1", ims.NumBlocks())
	}
	view := ims.Head().ToSlice()

	type note struct {
		fr   memmap.FileRange
		data []byte // the bytes of the buffer at the time of the note
	}
	var notes []note
	stop := f.mf.ObserveHostWrites(func(r memmap.FileRange) {
		n := note{fr: r}
		if r.Start >= fr.Start && r.End <= fr.End {
			n.data = append([]byte(nil), view[r.Start-fr.Start:r.End-fr.Start]...)
		}
		notes = append(notes, n)
	})
	defer stop()

	const off = 100
	data := []byte("binder note")
	if err := f.b.WriteAt(off, data); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	want := memmap.FileRange{Start: fr.Start + off, End: fr.Start + off + uint64(len(data))}
	if len(notes) != 1 {
		t.Fatalf("WriteAt made %d notes, want 1", len(notes))
	}
	if notes[0].fr != want {
		t.Fatalf("note range = %v, want %v", notes[0].fr, want)
	}
	if !bytes.Equal(notes[0].data, data) {
		t.Fatalf("the bytes at the note were %q, want %q", notes[0].data, data)
	}

	// A refused write makes no note.
	if err := f.b.WriteAt(size, []byte{1}); err != linuxerr.EFAULT {
		t.Fatalf("refused WriteAt: got %v, want EFAULT", err)
	}
	if len(notes) != 1 {
		t.Fatalf("a refused WriteAt made a note: %d notes, want 1", len(notes))
	}

	// A read makes no note.
	got := make([]byte, len(data))
	if err := f.b.ReadAt(off, got); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if len(notes) != 1 {
		t.Fatalf("ReadAt made a note: %d notes, want 1", len(notes))
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("ReadAt = %q, want %q", got, data)
	}
	f.checkGuards(t)
}
