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

package ext4lite

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// Specification of inode.flushMapped(start, end), for a file of size s whose
// mapped chunks hold the bytes B and whose file holds the bytes F:
//
//	for every chunk k with k*chunkSize < end and (k+1)*chunkSize > start,
//	    F'[i] = B[i]  for every byte i of the chunk with i < s
//	for every other byte i < s,
//	    F'[i] = F[i]
//	size(F') = s
//	a flush that finds no differing page does not write, so mtime stays
//
// The proofs below check the specification by enumeration, not by symbolic
// argument. The bound is stated in each test. Nothing is claimed outside it.

// refFlushLocked is the page-at-a-time write-back that the driver used before
// the chunk-at-a-time read. It is the reference model of the differential
// check. It must keep the old code exactly.
func (c *fileData) refFlushLocked(start, end uint64) error {
	if len(c.Chunks) == 0 {
		return nil
	}
	n := c.ino.n
	for idx, ch := range c.Chunks {
		base := idx << chunkShift
		if !ch.Dirty || base >= end || base+chunkSize <= start {
			continue
		}
		var cur [blockSize]byte
		for off := uint64(0); off < chunkSize; off += blockSize {
			pos := base + off
			page := ch.Buf[off : off+blockSize]
			k, err := n.readAt(cur[:], int64(pos))
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if k == 0 || bytes.Equal(cur[:k], page[:k]) {
				continue
			}
			if _, err := n.writeBackAt(page[:k], int64(pos)); err != nil {
				return err
			}
		}
	}
	return nil
}

// flushCase is one state of the proof: a file size, the set of pages that a
// store changed, and a flush range.
type flushCase struct {
	size       int
	pages      []int
	start, end uint64
}

func (fc flushCase) String() string {
	return fmt.Sprintf("size=%d pages=%v range=[%d,%d)", fc.size, fc.pages, fc.start, fc.end)
}

// flushModel returns the file that the specification predicts.
func flushModel(orig []byte, fc flushCase) []byte {
	want := bytes.Clone(orig)
	for _, p := range fc.pages {
		base := uint64(p) * blockSize
		chunk := base >> chunkShift
		cb := chunk << chunkShift
		if !(cb < fc.end && cb+chunkSize > fc.start) {
			continue
		}
		for i := base; i < base+blockSize && i < uint64(fc.size); i++ {
			want[i] = ^orig[i]
		}
	}
	return want
}

// runFlushCase maps a file, changes the pages of fc through the mapping,
// flushes with flush, and returns the file as the engine holds it.
func runFlushCase(e *env, name string, fc flushCase, flush func(*inode) error) (orig, got []byte, mtimeMoved bool) {
	t := e.t
	t.Helper()
	orig = pattern(3, fc.size)
	e.writeFile(name, orig)
	fd := e.mustOpen(name, linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	length := uint64((fc.size + blockSize - 1) / blockSize * blockSize)
	mp := e.mapFile(fd, length, true)
	defer mp.remove()
	ino := fd.Impl().(*regularFD).dentry.inode
	if len(fc.pages) == 0 {
		// Mark the chunk dirty with the bytes that it already has.
		mp.store(0, orig[:1])
	}
	for _, p := range fc.pages {
		off := uint64(p) * blockSize
		page := mp.read(off, off+blockSize)[:blockSize]
		flip := make([]byte, blockSize)
		for i := range flip {
			flip[i] = ^page[i]
		}
		mp.store(off, flip)
	}
	before := e.mustStat(name).Mtime
	if err := flush(ino); err != nil {
		t.Fatalf("%v: flush: %v", fc, err)
	}
	after := e.mustStat(name).Mtime
	got = make([]byte, fc.size)
	if n, _ := ino.n.readAt(got, 0); n != fc.size {
		t.Fatalf("%v: engine holds %d bytes", fc, n)
	}
	return orig, got, before != after
}

// flushCases enumerates the states of the proof: every size in sizes, every
// set of at most two changed pages, and every range of ranges.
func flushCases() []flushCase {
	sizes := []int{1, blockSize - 1, blockSize, blockSize + 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 5}
	var out []flushCase
	for _, s := range sizes {
		np := (s + blockSize - 1) / blockSize
		ranges := [][2]uint64{
			{0, math.MaxUint64},
			{0, 1},
			{chunkSize - 1, chunkSize},
			{chunkSize, 2 * chunkSize},
			{chunkSize + 1, math.MaxUint64},
		}
		var sets [][]int
		sets = append(sets, nil)
		for a := range np {
			sets = append(sets, []int{a})
			for b := a + 1; b < np; b++ {
				sets = append(sets, []int{a, b})
			}
		}
		for _, set := range sets {
			for _, r := range ranges {
				out = append(out, flushCase{size: s, pages: set, start: r[0], end: r[1]})
			}
		}
	}
	return out
}

// TestFlushMappedMatchesSpecExhaustive proves, for the bounded state space of
// flushCases (8 file sizes up to 3 chunks and a few bytes, every set of at
// most 2 changed pages, 5 ranges), that flushMapped satisfies the
// specification and agrees with the reference write-back on the same state.
func TestFlushMappedMatchesSpecExhaustive(t *testing.T) {
	e := newEnv(t)
	cases := flushCases()
	if testing.Short() {
		cases = cases[:len(cases)/8]
	}
	for i, fc := range cases {
		orig, got, moved := runFlushCase(e, fmt.Sprintf("a%d", i), fc, func(ino *inode) error {
			return ino.flushMapped(fc.start, fc.end)
		})
		want := flushModel(orig, fc)
		if !bytes.Equal(got, want) {
			t.Fatalf("%v: file differs from the specification", fc)
		}
		wantMove := !bytes.Equal(want, orig)
		if moved != wantMove {
			t.Fatalf("%v: mtime moved = %v, want %v", fc, moved, wantMove)
		}
		_, ref, _ := runFlushCase(e, fmt.Sprintf("b%d", i), fc, func(ino *inode) error {
			ino.wmu.Lock()
			defer ino.wmu.Unlock()
			ino.data.DataMu.Lock()
			defer ino.data.DataMu.Unlock()
			return ino.data.refFlushLocked(fc.start, fc.end)
		})
		if !bytes.Equal(got, ref) {
			t.Fatalf("%v: file differs from the reference write-back", fc)
		}
	}
	t.Logf("checked %d states; the bound is the enumeration of flushCases", len(cases))
}

// FuzzFlushMappedMatchesSpec checks the same specification on arbitrary sets
// of changed pages and ranges. The seed corpus runs in every test run. A
// fuzz run adds states beyond the exhaustive bound but proves nothing about
// them.
func FuzzFlushMappedMatchesSpec(f *testing.F) {
	f.Add(uint32(3*chunkSize+5), uint64(0), uint64(math.MaxUint64), uint64(0b1011))
	f.Add(uint32(chunkSize+1), uint64(chunkSize), uint64(2*chunkSize), uint64(1<<16))
	f.Add(uint32(100), uint64(5), uint64(6), uint64(1))
	e := newEnv(f)
	var n int
	f.Fuzz(func(t *testing.T, size uint32, start, end, mask uint64) {
		s := int(size%(4*chunkSize)) + 1
		np := (s + blockSize - 1) / blockSize
		fc := flushCase{size: s, start: start, end: end}
		for p := range min(np, 64) {
			if mask>>p&1 == 1 {
				fc.pages = append(fc.pages, p)
			}
		}
		n++
		e.t = t
		orig, got, _ := runFlushCase(e, fmt.Sprintf("z%d", n), fc, func(ino *inode) error {
			return ino.flushMapped(fc.start, fc.end)
		})
		if want := flushModel(orig, fc); !bytes.Equal(got, want) {
			t.Fatalf("%v: file differs from the specification", fc)
		}
	})
}
