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
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"sync/atomic"
	"testing"
	"unsafe"
)

func deterministicBytes(rng *rand.ChaCha8, n int) []byte {
	b := make([]byte, n)
	_, _ = rng.Read(b)
	return b
}

func mustWriteChunkFile(t *testing.T, f *chunkFile, p []byte) {
	t.Helper()
	got, err := f.Write(p)
	if got != len(p) || err != nil {
		t.Fatalf("Write(%d bytes) = %d, %v", len(p), got, err)
	}
}

func TestChunkFileHoldsWhatWasWritten(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{1, 2, 3, 4})
	sizes := []int{0, 1, chunkFileMinChunk - 1, chunkFileMinChunk, chunkFileMinChunk + 1, chunkFileMaxChunk - 1, chunkFileMaxChunk, chunkFileMaxChunk + 1, 3*chunkFileMaxChunk + 12345}
	pieces := []int{1, 4 << 10, 256 << 10, 5 << 20}
	for _, size := range sizes {
		want := deterministicBytes(rng, size)
		for _, piece := range pieces {
			if piece == 1 && size > chunkFileMinChunk+1 {
				continue
			}
			t.Run(fmt.Sprintf("size=%d/piece=%d", size, piece), func(t *testing.T) {
				var f chunkFile
				for at := 0; at < len(want); {
					n := min(piece, len(want)-at)
					src := slices.Clone(want[at : at+n])
					mustWriteChunkFile(t, &f, src)
					// The guest memory that the real producer passes changes
					// after the write, so the file must hold a copy.
					clear(src)
					at += n
				}
				if err := f.Close(); err != nil {
					t.Fatalf("Close() = %v, want nil", err)
				}
				if f.Len() != int64(size) {
					t.Fatalf("Len() = %d, want %d", f.Len(), size)
				}
				var got bytes.Buffer
				if n, err := f.WriteTo(&got); n != int64(size) || err != nil {
					t.Fatalf("WriteTo = %d, %v, want %d, nil", n, err, size)
				}
				if !bytes.Equal(got.Bytes(), want) {
					t.Fatal("WriteTo wrote other bytes than Write took")
				}
				for i, chunk := range f.chunks {
					if cap(chunk) < chunkFileMinChunk || cap(chunk) > chunkFileMaxChunk {
						t.Errorf("chunk %d capacity %d outside [%d, %d]", i, cap(chunk), chunkFileMinChunk, chunkFileMaxChunk)
					}
					if i < len(f.chunks)-1 && len(chunk) != cap(chunk) {
						t.Errorf("chunk %d holds %d of %d bytes, but a later chunk exists", i, len(chunk), cap(chunk))
					}
				}
			})
		}
	}
}

func TestChunkFileCapacitySequence(t *testing.T) {
	var f chunkFile
	// 12 MiB + 1 byte spans every doubling step from 64 KiB to 4 MiB plus two
	// full 4 MiB chunks and one trailing 4 MiB chunk.
	payload := make([]byte, 12<<20+1)
	mustWriteChunkFile(t, &f, payload)

	wantCaps := []int{
		64 << 10,
		64 << 10,
		128 << 10,
		256 << 10,
		512 << 10,
		1 << 20,
		2 << 20,
		4 << 20,
		4 << 20,
		4 << 20,
	}
	if len(f.chunks) != len(wantCaps) {
		t.Fatalf("len(chunks) = %d, want %d", len(f.chunks), len(wantCaps))
	}
	for i, wantCap := range wantCaps {
		if got := cap(f.chunks[i]); got != wantCap {
			t.Errorf("chunk %d cap = %d, want %d", i, got, wantCap)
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
	if len(f.chunks) != 0 || f.Len() != 0 {
		t.Fatalf("an empty file holds %d chunks and %d bytes, want none", len(f.chunks), f.Len())
	}
	mustWriteChunkFile(t, &f, []byte("a"))
	mustWriteChunkFile(t, &f, nil)
	if len(f.chunks) != 1 || f.Len() != 1 {
		t.Fatalf("after one byte the file holds %d chunks and %d bytes, want 1 and 1", len(f.chunks), f.Len())
	}
}

// TestChunkFileNeverMovesWhatItHolds verifies the invariant that a bytes.Buffer
// breaks: a later Write leaves every byte where it was.
func TestChunkFileNeverMovesWhatItHolds(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{5, 6, 7, 8})
	var f chunkFile
	first := deterministicBytes(rng, chunkFileMinChunk/2)
	mustWriteChunkFile(t, &f, first)
	at := unsafe.SliceData(f.chunks[0])
	block := deterministicBytes(rng, 1<<20)
	for range 32 {
		mustWriteChunkFile(t, &f, block)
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

type badCountWriter struct {
	n   int
	err error
}

func (w badCountWriter) Write([]byte) (int, error) { return w.n, w.err }

func TestChunkFileWriteToReportsAFailedWriter(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{9, 10, 11, 12})
	var f chunkFile
	mustWriteChunkFile(t, &f, deterministicBytes(rng, 3*chunkFileMinChunk))

	boom := errors.New("boom")
	n, err := f.WriteTo(&budgetWriter{budget: chunkFileMinChunk + 7, err: boom})
	if !errors.Is(err, boom) || n != chunkFileMinChunk+7 {
		t.Errorf("WriteTo = %d, %v, want %d, %v", n, err, chunkFileMinChunk+7, boom)
	}
	if _, err := f.WriteTo(badCountWriter{n: chunkFileMinChunk - 1}); !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("WriteTo with a short writer = %v, want %v", err, io.ErrShortWrite)
	}
	if got, err := f.WriteTo(badCountWriter{n: -1}); got != 0 || !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("WriteTo with negative count = %d, %v, want 0, %v", got, err, io.ErrShortWrite)
	}
	if got, err := f.WriteTo(badCountWriter{n: chunkFileMinChunk + 1}); got != 0 || !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("WriteTo with oversized count = %d, %v, want 0, %v", got, err, io.ErrShortWrite)
	}
	if got, err := f.WriteTo(badCountWriter{n: -1, err: boom}); got != 0 || !errors.Is(err, boom) {
		t.Errorf("WriteTo with negative count and error = %d, %v, want 0, %v", got, err, boom)
	}
}

func TestChunkFileNilReceiver(t *testing.T) {
	var f *chunkFile
	if f.Len() != 0 {
		t.Fatalf("nil Len() = %d, want 0", f.Len())
	}
	var dst bytes.Buffer
	if n, err := f.WriteTo(&dst); n != 0 || err != nil || dst.Len() != 0 {
		t.Fatalf("nil WriteTo = %d, %v (buf=%d), want 0, nil (buf=0)", n, err, dst.Len())
	}
}

// TestWriteCheckpointTarKeepsTheBundleFormat reads the tar back with the
// reader that a client uses. The four files must come in this order with
// these sizes and bytes.
func TestWriteCheckpointTarKeepsTheBundleFormat(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{13, 14, 15, 16})
	manifest := deterministicBytes(rng, 700)
	var state, pagesMeta, pages chunkFile
	files := []struct {
		name string
		data []byte
	}{
		{checkpointManifestFileName, manifest},
		{checkpointStateFileName, deterministicBytes(rng, 3*chunkFileMinChunk+5)},
		{checkpointPagesMetaFileName, nil},
		{checkpointPagesFileName, deterministicBytes(rng, 2*chunkFileMaxChunk+11)},
	}
	mustWriteChunkFile(t, &state, files[1].data)
	mustWriteChunkFile(t, &pagesMeta, files[2].data)
	mustWriteChunkFile(t, &pages, files[3].data)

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

type abortAfterWriter struct {
	limit int
	wrote int
	abort *atomic.Bool
}

func (w *abortAfterWriter) Write(p []byte) (int, error) {
	w.wrote += len(p)
	if w.wrote >= w.limit {
		w.abort.Store(true)
	}
	return len(p), nil
}

func TestWriteCheckpointTarAbortsMidChunk(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{17, 18, 19, 20})
	manifest := deterministicBytes(rng, 256)
	var pages chunkFile
	mustWriteChunkFile(t, &pages, deterministicBytes(rng, 2*chunkFileMaxChunk))

	var abort atomic.Bool
	dst := &abortAfterWriter{limit: 3 * checkpointTarChunkSize, abort: &abort}
	err := writeCheckpointTar(dst, &abort, manifest, nil, nil, &pages)
	if !errors.Is(err, ErrSandboxClosing) {
		t.Fatalf("writeCheckpointTar mid-chunk abort = %v, want %v", err, ErrSandboxClosing)
	}
	if dst.wrote >= int(pages.Len()) {
		t.Fatalf("writeCheckpointTar wrote %d bytes after abort, want early stop below %d", dst.wrote, pages.Len())
	}
}
