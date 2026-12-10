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

import "io"

// A chunkFile chunk is at least chunkFileMinChunk and at most
// chunkFileMaxChunk bytes long.
const (
	chunkFileMinChunk = 64 << 10
	chunkFileMaxChunk = 4 << 20
)

// chunkFile is a bundle file that a checkpoint stream keeps in memory until it
// sends the file. It grows by chunks and never copies a byte that it holds.
// A bytes.Buffer doubles its array, zeroes the new array, and copies the old
// one at each growth. The growth allocates about three times the final size.
//
// A chunkFile has one writer at a time. It needs no lock, because every writer
// ends before the stream reads the file.
type chunkFile struct {
	chunks [][]byte
	size   int64
}

// Write appends p and keeps no reference to it. A new chunk is as long as the
// file so far, within the chunk bounds. A small file stays small, and the slack
// of a large file is at most one chunk.
func (f *chunkFile) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		last := len(f.chunks) - 1
		if last < 0 || len(f.chunks[last]) == cap(f.chunks[last]) {
			f.chunks = append(f.chunks, make([]byte, 0, min(max(f.size, chunkFileMinChunk), chunkFileMaxChunk)))
			last++
		}
		chunk := f.chunks[last]
		k := min(int64(len(p)), int64(cap(chunk)-len(chunk)))
		f.chunks[last] = append(chunk, p[:k]...)
		f.size += k
		p = p[k:]
	}
	return n, nil
}

// Close implements io.Closer.
func (*chunkFile) Close() error { return nil }

// WriteTo writes the file to w, one chunk per Write call.
func (f *chunkFile) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for _, chunk := range f.chunks {
		n, err := w.Write(chunk)
		total += int64(n)
		if err == nil && n < len(chunk) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
