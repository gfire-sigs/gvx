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

//go:build (darwin || windows) && amd64

package systrap

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestLoadXStateComponentsHandlesActiveInitialAndNilLocate(t *testing.T) {
	const (
		avxBit   = uint64(1) << 2
		kmaskBit = uint64(1) << 5
		zmmLoBit = uint64(1) << 6
		zmmHiBit = uint64(1) << 7
		allMask  = avxBit | kmaskBit | zmmLoBit | zmmHiBit
	)
	fp := make([]byte, winXsaveSize)
	for i := range fp {
		fp[i] = byte(i*17 + 3)
	}
	// Mark AVX and ZMM_Hi256 active; leave opmask and Hi16_ZMM initial.
	binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], winXsaveLegacy|avxBit|zmmLoBit)

	dsts := make(map[uint32][]byte)
	for _, comp := range xstateComponents {
		if comp.id == 7 {
			// Simulate LocateXStateFeature returning NULL for one component.
			continue
		}
		dsts[comp.id] = bytes.Repeat([]byte{0xCC}, comp.size)
	}
	loaded := loadXStateComponents(fp, allMask, func(comp xstateComponent) []byte {
		return dsts[comp.id]
	})
	if want := avxBit | zmmLoBit; loaded != want {
		t.Fatalf("loaded mask = %#x, want %#x", loaded, want)
	}
	for _, comp := range xstateComponents {
		dst := dsts[comp.id]
		if dst == nil {
			continue
		}
		bit := uint64(1) << comp.id
		if (avxBit|zmmLoBit)&bit != 0 {
			if want := fp[comp.offset : comp.offset+comp.size]; !bytes.Equal(dst, want) {
				t.Errorf("active component %d bytes differ from fp", comp.id)
			}
			continue
		}
		if !bytes.Equal(dst, make([]byte, comp.size)) {
			t.Errorf("initial component %d was not zeroed", comp.id)
		}
	}
}

func TestStoreXStateComponentsClearsInitialAndReportsMissing(t *testing.T) {
	const (
		avxBit   = uint64(1) << 2
		kmaskBit = uint64(1) << 5
		zmmLoBit = uint64(1) << 6
		allMask  = avxBit | kmaskBit | zmmLoBit
	)
	fp := bytes.Repeat([]byte{0xAA}, winXsaveSize)
	binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], winXsaveLegacy|allMask)

	avxSrc := bytes.Repeat([]byte{0x51}, 256)
	// Report AVX and opmask active, ZMM_Hi256 initial; fail locate on opmask.
	missing := storeXStateComponents(fp, allMask, avxBit|kmaskBit, func(comp xstateComponent) []byte {
		if comp.id == 2 {
			return avxSrc
		}
		return nil
	})
	if missing != kmaskBit {
		t.Fatalf("missing mask = %#x, want %#x", missing, kmaskBit)
	}
	if got := binary.LittleEndian.Uint64(fp[xsaveHeaderOffset:]); got != winXsaveLegacy|avxBit {
		t.Errorf("XSTATE_BV = %#x, want %#x", got, winXsaveLegacy|avxBit)
	}
	if !bytes.Equal(fp[576:576+256], avxSrc) {
		t.Error("AVX component was not copied from locate")
	}
	if !bytes.Equal(fp[1088:1088+64], make([]byte, 64)) {
		t.Error("missing active opmask component kept stale bytes")
	}
	if !bytes.Equal(fp[1152:1152+512], make([]byte, 512)) {
		t.Error("initial ZMM_Hi256 component kept stale bytes")
	}
}
