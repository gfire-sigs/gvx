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

//go:build linux

package main

import (
	"encoding/binary"
	"slices"
	"strings"
)

// The property area is a file of 128 KiB. A 128-byte header comes first. All
// offsets of the data are relative to the end of the header.
const (
	propAreaSize    = 128 * 1024
	propHeaderSize  = 128
	propDataSize    = propAreaSize - propHeaderSize
	propMagic       = 0x504f5250
	propVersion     = 0xfc6ed0ab
	propDirtyBackup = 92 // unused bytes after the root node

	// A trie node is namelen, prop, left, right, children, then the name.
	propNodeHead = 20
	propChildren = 16
	propProp     = 4

	// A property is serial, then 92 value bytes, then the name.
	propInfoHead = 96
	propValueMax = 92
)

// align4 rounds n up to a multiple of 4.
func align4(n int) int {
	return (n + 3) &^ 3
}

// propertyArea returns the file of one property. The name has one or more
// dot-separated segments. Each segment is a trie node, and each node is the
// child of the node before it. It returns nil when the name or the value does
// not fit the format.
func propertyArea(name, value string) []byte {
	segs := strings.Split(name, ".")
	if len(value) >= propValueMax || slices.Contains(segs, "") {
		return nil
	}
	area := make([]byte, propAreaSize)
	data := area[propHeaderSize:]
	put := func(off int, v uint32) { binary.LittleEndian.PutUint32(data[off:], v) }

	// The root node is at data offset 0 and has no name. The first segment
	// starts after the root node and the dirty backup area.
	used := propNodeHead + propDirtyBackup
	parent := 0
	for _, seg := range segs {
		off := used
		used += align4(propNodeHead + len(seg) + 1)
		if used > propDataSize {
			return nil
		}
		put(off, uint32(len(seg)))
		copy(data[off+propNodeHead:], seg)
		put(parent+propChildren, uint32(off))
		parent = off
	}

	info := used
	used += align4(propInfoHead + len(name) + 1)
	if used > propDataSize {
		return nil
	}
	put(info, uint32(len(value))<<24)
	copy(data[info+4:], value)
	copy(data[info+propInfoHead:], name)
	put(parent+propProp, uint32(info))

	binary.LittleEndian.PutUint32(area[0:], uint32(used))
	binary.LittleEndian.PutUint32(area[8:], propMagic)
	binary.LittleEndian.PutUint32(area[12:], propVersion)
	return area
}
