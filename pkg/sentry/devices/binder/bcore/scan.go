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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// Object is one binder object of a transaction buffer. A field that the
// object type does not have stays 0.
type Object struct {
	Index int    // index in Offsets
	Off   uint64 // offset in Data
	Type  uint32 // linux.BINDER_TYPE_*
	Flags uint32
	// flat object
	Binder uint64 // binder pointer, or the handle
	Cookie uint64
	// FD object
	FD uint32
	// PTR object
	Buf, Len             uint64
	Parent, ParentOffset uint64
	// FDA object: NumFDs, Parent, ParentOffset
	NumFDs uint64
}

// objectSize returns the size in bytes of an object of type typ. The second
// result is false when the type is unknown.
func objectSize(typ uint32) (uint64, bool) {
	switch typ {
	case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER,
		linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE,
		linux.BINDER_TYPE_FD:
		return 24, true
	case linux.BINDER_TYPE_PTR:
		return 40, true
	case linux.BINDER_TYPE_FDA:
		return 32, true
	}
	return 0, false
}

// ScanObjects checks each object at the offsets in offsets. It returns the
// objects in the order of offsets. It does not change data or offsets. An
// invalid object gives a nil result. The error is linuxerr.EFAULT for an offset
// past the data or below the end of the previous object, and linuxerr.EINVAL
// for the other errors.
func ScanObjects(data []byte, offsets []uint64) ([]Object, error) {
	// Each object takes at least 24 bytes, and objects do not overlap. So the loop
	// keeps at most len(data)/24 objects, and it refuses the next offset. It runs at
	// most len(data)/24 + 1 steps. The capacity bounds the allocation by the data size.
	objs := make([]Object, 0, min(len(offsets), len(data)/24+1))
	var prevEnd uint64 // end of the previous object; 0 before the first one
	for i, off := range offsets {
		// An offset past the data, or below the previous end, is a fault.
		if off < prevEnd || off > uint64(len(data)) {
			return nil, linuxerr.EFAULT
		}
		// An object starts at a multiple of 4.
		if off%4 != 0 {
			return nil, linuxerr.EINVAL
		}
		// The 4 type bytes must lie inside the data.
		if uint64(len(data))-off < 4 {
			return nil, linuxerr.EINVAL
		}
		typ := binary.LittleEndian.Uint32(data[off:])
		size, ok := objectSize(typ)
		if !ok {
			return nil, linuxerr.EINVAL
		}
		// The whole object must lie inside the data.
		if uint64(len(data))-off < size {
			return nil, linuxerr.EINVAL
		}
		start := int(off)
		end := start + int(size)
		objs = append(objs, decodeObject(data[start:end], i, off, typ))
		prevEnd = off + size
	}
	return objs, nil
}

// decodeObject reads the fields of one object. The caller passes the whole
// object, so every read stays inside raw.
func decodeObject(raw []byte, index int, off uint64, typ uint32) Object {
	le := binary.LittleEndian
	o := Object{Index: index, Off: off, Type: typ}
	switch typ {
	case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER,
		linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE:
		o.Flags = le.Uint32(raw[4:])
		o.Binder = le.Uint64(raw[8:])
		o.Cookie = le.Uint64(raw[16:])
	case linux.BINDER_TYPE_FD:
		// Bytes 4 to 8 are padding, so the flags stay 0.
		o.FD = le.Uint32(raw[8:])
		o.Cookie = le.Uint64(raw[16:])
	case linux.BINDER_TYPE_PTR:
		o.Flags = le.Uint32(raw[4:])
		o.Buf = le.Uint64(raw[8:])
		o.Len = le.Uint64(raw[16:])
		o.Parent = le.Uint64(raw[24:])
		o.ParentOffset = le.Uint64(raw[32:])
	case linux.BINDER_TYPE_FDA:
		// Bytes 4 to 8 are padding, so the flags stay 0.
		o.NumFDs = le.Uint64(raw[8:])
		o.Parent = le.Uint64(raw[16:])
		o.ParentOffset = le.Uint64(raw[24:])
	}
	return o
}
