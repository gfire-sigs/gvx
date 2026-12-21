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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// refPropsSHA256 is the SHA-256 of the 131072-byte file that the parent wrote
// with props.js for the property servicemanager.ready = true.
const refPropsSHA256 = "c40df0c5c6230e467ca230adf4ab2954974910b1bb17b6ae6ad5adcb390d09fd"

// fileU32 reads a little-endian u32 at the file offset off.
func fileU32(area []byte, off int) uint32 {
	return binary.LittleEndian.Uint32(area[off:])
}

// dataU32 reads a little-endian u32 at the data offset off. The data starts
// after the 128-byte header.
func dataU32(area []byte, off int) uint32 {
	return fileU32(area, 128+off)
}

// lookupProp walks the trie of area for name. It returns the value of the
// property, or false when the name has no property.
func lookupProp(area []byte, name string) (string, bool) {
	node := 0 // the root node
	for seg := range strings.SplitSeq(name, ".") {
		child := int(dataU32(area, node+16))
		if child == 0 {
			return "", false
		}
		n := int(dataU32(area, child))
		if n != len(seg) || string(area[128+child+20:128+child+20+n]) != seg {
			return "", false
		}
		node = child
	}
	info := int(dataU32(area, node+4))
	if info == 0 {
		return "", false
	}
	n := int(dataU32(area, info) >> 24)
	return string(area[128+info+4 : 128+info+4+n]), true
}

// TestPropertyAreaMatchesParentFile compares the whole file with the file of
// props.js. The hash pins every byte, including the padding.
func TestPropertyAreaMatchesParentFile(t *testing.T) {
	got := propertyArea("servicemanager.ready", "true")
	if len(got) != 128*1024 {
		t.Fatalf("propertyArea length = %d, want %d", len(got), 128*1024)
	}
	sum := sha256.Sum256(got)
	if hex.EncodeToString(sum[:]) != refPropsSHA256 {
		t.Fatalf("propertyArea SHA-256 = %x, want %s", sum, refPropsSHA256)
	}
}

// TestPropertyAreaFields verifies the header and the trie fields by offset.
// The offsets follow props.js: the root has the child at 112, the node
// servicemanager has the child at 148, and ready has the property at 176.
func TestPropertyAreaFields(t *testing.T) {
	area := propertyArea("servicemanager.ready", "true")
	checks := []struct {
		name string
		got  uint32
		want uint32
	}{
		{"bytes_used", fileU32(area, 0), 296},
		{"serial", fileU32(area, 4), 0},
		{"magic", fileU32(area, 8), 0x504f5250},
		{"version", fileU32(area, 12), 0xfc6ed0ab},
		{"root.children", dataU32(area, 16), 112},
		{"servicemanager.namelen", dataU32(area, 112), 14},
		{"servicemanager.children", dataU32(area, 112+16), 148},
		{"ready.namelen", dataU32(area, 148), 5},
		{"ready.prop", dataU32(area, 148+4), 176},
		{"info.serial", dataU32(area, 176), 4 << 24},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
	if got := string(area[128+176+4 : 128+176+8]); got != "true" {
		t.Errorf("value = %q, want %q", got, "true")
	}
	if got := string(area[128+176+96 : 128+176+96+20]); got != "servicemanager.ready" {
		t.Errorf("name = %q, want %q", got, "servicemanager.ready")
	}
}

// TestPropertyAreaChain verifies a property with three segments. The walk must
// find the value and must not find a name that is only a prefix.
func TestPropertyAreaChain(t *testing.T) {
	area := propertyArea("a.bb.ccc", "value")
	if area == nil {
		t.Fatal("propertyArea returned nil for a valid name")
	}
	if got, ok := lookupProp(area, "a.bb.ccc"); !ok || got != "value" {
		t.Errorf("lookupProp(a.bb.ccc) = %q, %v; want %q, true", got, ok, "value")
	}
	if got, ok := lookupProp(area, "a.bb"); ok {
		t.Errorf("lookupProp(a.bb) = %q, true; want no property", got)
	}
}

// TestPropertyAreaRejects verifies the inputs that do not fit the format. The
// function returns nil for each of them and does not panic.
func TestPropertyAreaRejects(t *testing.T) {
	cases := []struct {
		name, value string
	}{
		{"", "x"},
		{"a..b", "x"},
		{".a", "x"},
		{"a.", "x"},
		{"a", strings.Repeat("v", 92)},
		{strings.Repeat("a", 140000), "x"},
	}
	for _, c := range cases {
		if got := propertyArea(c.name, c.value); got != nil {
			t.Errorf("propertyArea(%.20q, len %d) returned %d bytes, want nil", c.name, len(c.value), len(got))
		}
	}
	if got := propertyArea("a", strings.Repeat("v", 91)); got == nil {
		t.Error("propertyArea rejects a 91-byte value, which fits")
	}
}
