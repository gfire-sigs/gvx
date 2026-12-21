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

package bcore

import (
	"encoding/binary"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// scatter translates the PTR and FDA objects of one transaction.
type scatter struct {
	objs    []Object
	copies  [][]byte // index: object; the data of a PTR object, else nil
	places  []uint64 // index: object; offset of the copy in the process buffer
	next    uint64   // offset of the next free place in the process buffer
	end     uint64   // end of the scatter-gather area in the process buffer
	lastPTR int      // index of the last PTR object, or -1
	minOff  uint64   // lowest legal fixup offset for lastPTR
}

// newScatter starts the scatter-gather area of buffer b for the objects of in.
// The area follows the data and the offsets.
func newScatter(objs []Object, in *TxnInput, b *buffer) *scatter {
	next := b.off + align8(uint64(len(in.Data))) + 8*uint64(len(in.Offsets))
	return &scatter{
		objs:    objs,
		copies:  make([][]byte, len(objs)),
		places:  make([]uint64, len(objs)),
		next:    next,
		end:     next + in.Extra,
		lastPTR: -1,
	}
}

// fixupAllowed reports whether a fixup at off in the object parent is legal.
// Fixups go forward. They touch the last PTR object or one of its parents.
func (s *scatter) fixupAllowed(parent int, off uint64) bool {
	// Linux has no fixup into a PTR object at offset 0 of the data.
	if s.lastPTR < 0 || s.objs[s.lastPTR].Off == 0 {
		return false
	}
	last, min := s.lastPTR, s.minOff
	for last != parent {
		o := s.objs[last]
		if o.Flags&linux.BINDER_BUFFER_FLAG_HAS_PARENT == 0 {
			return false
		}
		min = o.ParentOffset + 8
		last = int(o.Parent)
	}
	return off >= min
}

// parent checks the parent index of object o. The parent index must come before
// o, and the parent must be a PTR object. It returns the index of the parent.
func (s *scatter) parent(o Object) (int, bool) {
	// o.Parent is a guest value, so compare it before it becomes an int.
	if o.Parent >= uint64(o.Index) {
		return 0, false
	}
	p := int(o.Parent)
	if s.objs[p].Type != linux.BINDER_TYPE_PTR {
		return 0, false
	}
	return p, true
}

// ptr translates the PTR object o. It copies the data of o to the next free place
// of the area, and it writes the user address of the copy into o. base is the
// user address of offset 0 of the target. With a parent, it also writes the
// address into the parent copy. It returns an errno, or 0.
func (s *scatter) ptr(in *TxnInput, o Object, base uint64) int32 {
	// A missing key gives nil, so a length of 0 needs no data.
	data := in.SG[o.Off]
	if uint64(len(data)) != o.Len {
		return errINVAL
	}
	// o.Len equals len(data), so align8 cannot overflow. next never passes end.
	if align8(o.Len) > s.end-s.next {
		return errINVAL
	}
	parent := -1
	if o.Flags&linux.BINDER_BUFFER_FLAG_HAS_PARENT != 0 {
		p, ok := s.parent(o)
		if !ok || !s.fixupAllowed(p, o.ParentOffset) {
			return errINVAL
		}
		// The parent copy must hold 8 bytes at the parent offset.
		if pl := s.objs[p].Len; pl < 8 || o.ParentOffset > pl-8 {
			return errINVAL
		}
		parent = p
	}

	place := s.next
	s.copies[o.Index] = slices.Clone(data)
	s.places[o.Index] = place
	s.next += align8(o.Len)

	addr := base + place
	binary.LittleEndian.PutUint64(in.Data[o.Off+8:], addr)
	if parent >= 0 {
		binary.LittleEndian.PutUint64(s.copies[parent][o.ParentOffset:], addr)
	}
	s.lastPTR = o.Index
	s.minOff = 0
	return 0
}

// fda translates the FDA object o. It takes each descriptor of o from in.Files
// and adds a fix for it to the parent copy. allowFDs is the permission of the
// target. It returns an errno, or 0.
func (s *scatter) fda(in *TxnInput, o Object, b *buffer, allowFDs bool, files *[]FileFix) int32 {
	parent, ok := s.parent(o)
	if !ok || !s.fixupAllowed(parent, o.ParentOffset) {
		return errINVAL
	}
	pl := s.objs[parent].Len
	// Check NumFDs first, so that 4*NumFDs cannot wrap.
	if o.NumFDs > pl/4 || o.ParentOffset > pl-4*o.NumFDs {
		return errINVAL
	}
	// Each descriptor number must be 4-byte aligned in the process buffer.
	if o.ParentOffset%4 != 0 || (s.objs[parent].Buf+o.ParentOffset)%4 != 0 {
		return errINVAL
	}
	// Only an array with descriptors needs the permission.
	if o.NumFDs > 0 && !allowFDs {
		return errPERM
	}

	fs := in.Files[o.Off]
	if uint64(len(fs)) != o.NumFDs {
		return errBADF
	}
	// Check every entry first, so that a failure takes no file.
	for _, f := range fs {
		if f == nil {
			return errBADF
		}
	}
	for i, f := range fs {
		fs[i] = nil
		off := s.places[parent] + o.ParentOffset + 4*uint64(i)
		*files = append(*files, FileFix{Off: off, File: f})
	}
	if o.NumFDs > 0 {
		// One entry holds the whole array of descriptor numbers.
		b.held = append(b.held, held{kind: heldFDArray, off: s.places[parent] + o.ParentOffset, num: o.NumFDs})
	}
	s.lastPTR = parent
	s.minOff = o.ParentOffset + 4*o.NumFDs
	return 0
}

// write copies the data of each PTR object to its place in the process buffer.
// It returns errFAULT when a write fails, or 0.
func (s *scatter) write(mem Memory) int32 {
	for i, c := range s.copies {
		if len(c) == 0 {
			continue
		}
		if err := mem.WriteAt(s.places[i], c); err != nil {
			return errFAULT
		}
	}
	return 0
}
