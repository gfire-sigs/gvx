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

package gvx

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
	"unsafe"
)

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestChunkFileHoldsWhatWasWritten writes files of the sizes around each chunk
// bound in pieces of several sizes. It overwrites each piece after the write,
// reads the file back, and compares the chunk layout with the capacity rule.
func TestChunkFileHoldsWhatWasWritten(t *testing.T) {
	sizes := []int{0, 1, chunkFileMinChunk - 1, chunkFileMinChunk, chunkFileMinChunk + 1, chunkFileMaxChunk - 1, chunkFileMaxChunk, chunkFileMaxChunk + 1, 3*chunkFileMaxChunk + 12345}
	pieces := []int{1, 4 << 10, 256 << 10, 5 << 20}
	for _, size := range sizes {
		want := randomBytes(t, size)
		for _, piece := range pieces {
			if piece == 1 && size > chunkFileMinChunk+1 {
				continue
			}
			t.Run(fmt.Sprintf("size=%d/piece=%d", size, piece), func(t *testing.T) {
				var f chunkFile
				for at := 0; at < len(want); {
					n := min(piece, len(want)-at)
					src := slices.Clone(want[at : at+n])
					if got, err := f.Write(src); got != n || err != nil {
						t.Fatalf("Write(%d bytes) = %d, %v", n, got, err)
					}
					// The guest memory that the real producer passes changes
					// after the write, so the file must hold a copy.
					clear(src)
					at += n
				}
				if f.size != int64(size) {
					t.Fatalf("size = %d, want %d", f.size, size)
				}
				var got bytes.Buffer
				if n, err := f.WriteTo(&got); n != int64(size) || err != nil {
					t.Fatalf("WriteTo = %d, %v, want %d, nil", n, err, size)
				}
				if !bytes.Equal(got.Bytes(), want) {
					t.Fatal("WriteTo wrote other bytes than Write took")
				}
				var held int
				for i, chunk := range f.chunks {
					if want := min(max(held, chunkFileMinChunk), chunkFileMaxChunk); cap(chunk) != want {
						t.Errorf("chunk %d has capacity %d after %d bytes, want %d", i, cap(chunk), held, want)
					}
					if i < len(f.chunks)-1 && len(chunk) != cap(chunk) {
						t.Errorf("chunk %d holds %d of %d bytes, but a later chunk exists", i, len(chunk), cap(chunk))
					}
					held += len(chunk)
				}
			})
		}
	}
}

// TestChunkFileEmptyWriteAddsNoChunk covers a Write of no bytes, which the
// io.Writer contract allows.
func TestChunkFileEmptyWriteAddsNoChunk(t *testing.T) {
	var f chunkFile
	for _, p := range [][]byte{nil, {}} {
		if n, err := f.Write(p); n != 0 || err != nil {
			t.Fatalf("Write(%v) = %d, %v, want 0, nil", p, n, err)
		}
	}
	if len(f.chunks) != 0 || f.size != 0 {
		t.Fatalf("an empty file holds %d chunks and %d bytes, want none", len(f.chunks), f.size)
	}
	f.Write([]byte("a"))
	f.Write(nil)
	if len(f.chunks) != 1 || f.size != 1 {
		t.Fatalf("after one byte the file holds %d chunks and %d bytes, want 1 and 1", len(f.chunks), f.size)
	}
}

// TestChunkFileNeverMovesWhatItHolds is the invariant that a bytes.Buffer
// breaks: a later Write leaves every byte where it was.
func TestChunkFileNeverMovesWhatItHolds(t *testing.T) {
	var f chunkFile
	first := randomBytes(t, chunkFileMinChunk/2)
	f.Write(first)
	at := unsafe.SliceData(f.chunks[0])
	for range 32 {
		f.Write(randomBytes(t, 1<<20))
	}
	if unsafe.SliceData(f.chunks[0]) != at {
		t.Error("the first chunk moved after later writes")
	}
	if !bytes.HasPrefix(f.chunks[0], first) {
		t.Error("the first chunk lost its bytes")
	}
}

type budgetWriter struct {
	budget int
	err    error
}

func (w *budgetWriter) Write(p []byte) (int, error) {
	n := min(w.budget, len(p))
	w.budget -= n
	if n < len(p) {
		return n, w.err
	}
	return n, nil
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestChunkFileWriteToReportsAFailedWriter(t *testing.T) {
	var f chunkFile
	f.Write(randomBytes(t, 3*chunkFileMinChunk))
	boom := errors.New("boom")
	n, err := f.WriteTo(&budgetWriter{budget: chunkFileMinChunk + 7, err: boom})
	if !errors.Is(err, boom) || n != chunkFileMinChunk+7 {
		t.Errorf("WriteTo = %d, %v, want %d, %v", n, err, chunkFileMinChunk+7, boom)
	}
	if _, err := f.WriteTo(shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("WriteTo with a short writer = %v, want %v", err, io.ErrShortWrite)
	}
}

// TestWriteCheckpointTarKeepsTheBundleFormat reads the tar back with the
// reader that a client uses. The four files must come in this order with
// these sizes and bytes.
func TestWriteCheckpointTarKeepsTheBundleFormat(t *testing.T) {
	manifest := randomBytes(t, 700)
	var state, pagesMeta, pages chunkFile
	files := []struct {
		name string
		data []byte
	}{
		{checkpointManifestFileName, manifest},
		{checkpointStateFileName, randomBytes(t, 3*chunkFileMinChunk+5)},
		{checkpointPagesMetaFileName, nil},
		{checkpointPagesFileName, randomBytes(t, 2*chunkFileMaxChunk+11)},
	}
	state.Write(files[1].data)
	pagesMeta.Write(files[2].data)
	pages.Write(files[3].data)

	var bundle bytes.Buffer
	if err := writeCheckpointTar(&bundle, nil, manifest, &state, &pagesMeta, &pages); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&bundle)
	for _, want := range files {
		hdr, err := tr.Next()
		if err != nil {
			t.Fatalf("Next before %s: %v", want.name, err)
		}
		if hdr.Name != want.name || hdr.Size != int64(len(want.data)) {
			t.Errorf("entry = %s, %d bytes, want %s, %d bytes", hdr.Name, hdr.Size, want.name, len(want.data))
		}
		got, err := io.ReadAll(tr)
		if err != nil || !bytes.Equal(got, want.data) {
			t.Errorf("%s: read %d bytes, %v; want the %d bytes written", want.name, len(got), err, len(want.data))
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("Next after the last file = %v, want %v", err, io.EOF)
	}
}
