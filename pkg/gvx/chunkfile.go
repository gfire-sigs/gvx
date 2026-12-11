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

// chunkFileMinChunk and chunkFileMaxChunk bound each chunk's capacity in bytes.
const (
	chunkFileMinChunk = 64 << 10
	chunkFileMaxChunk = 4 << 20
)

// chunkFile holds an in-memory checkpoint bundle file until the stream sends
// it. It grows by appending chunks and never moves stored bytes. A
// bytes.Buffer doubles its backing array, zeroes the new array, and copies
// prior bytes at each growth, allocating 2x to 4x the final size.
//
// chunkFile is not safe for concurrent use; finish all Write calls before
// calling WriteTo.
type chunkFile struct {
	chunks [][]byte
	size   int64
}

// Len returns the number of stored bytes, or 0 for a nil receiver.
func (f *chunkFile) Len() int64 {
	if f == nil {
		return 0
	}
	return f.size
}

// Write appends a copy of p without retaining p. Each new chunk has capacity
// f.size clamped to [chunkFileMinChunk, chunkFileMaxChunk], keeping unused
// capacity below chunkFileMaxChunk.
func (f *chunkFile) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		last := len(f.chunks) - 1
		if last < 0 || len(f.chunks[last]) == cap(f.chunks[last]) {
			f.chunks = append(f.chunks, make([]byte, 0, min(max(f.size, chunkFileMinChunk), chunkFileMaxChunk)))
			last++
		}
		chunk := f.chunks[last]
		k := min(len(p), cap(chunk)-len(chunk))
		f.chunks[last] = append(chunk, p[:k]...)
		f.size += int64(k)
		p = p[k:]
	}
	return n, nil
}

// Close implements io.Closer.
func (*chunkFile) Close() error { return nil }

// WriteTo writes the file to w, one chunk per Write call.
func (f *chunkFile) WriteTo(w io.Writer) (int64, error) {
	if f == nil {
		return 0, nil
	}
	var total int64
	for _, chunk := range f.chunks {
		n, err := w.Write(chunk)
		if n < 0 || n > len(chunk) {
			if err != nil {
				return total, err
			}
			return total, io.ErrShortWrite
		}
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
