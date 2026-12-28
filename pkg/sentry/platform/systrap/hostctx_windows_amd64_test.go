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

//go:build windows && amd64

package systrap

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/sentry/arch"
)

func TestStoreFPMarksX87AndSSE(t *testing.T) {
	ac := arch.New(arch.Host)
	fp := *ac.FloatingPointData()
	if len(fp) < xsaveHeaderOffset+8 {
		t.Skip("the host has no XSAVE header")
	}
	binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], 0)
	if err := newHostContext().storeFP(ac); err != nil {
		t.Fatalf("storeFP: %v", err)
	}
	if got := binary.LittleEndian.Uint64(fp[xsaveHeaderOffset:]); got&winXsaveLegacy != winXsaveLegacy {
		t.Errorf("XSTATE_BV = %#x after storeFP, want the x87 and SSE bits %#x set", got, uint64(winXsaveLegacy))
	}
}

func fillArchVectorPattern(ac *arch.Context64, seed byte, mask uint64) []byte {
	fp := *ac.FloatingPointData()
	// Populate XMM0..XMM15 inside the legacy FXSAVE area (offset 160..415).
	for i := 160; i < 416; i++ {
		fp[i] = seed + byte(i*13)
	}
	var bv uint64 = winXsaveLegacy
	for _, comp := range xstateComponents {
		bit := uint64(1) << comp.id
		if mask&bit == 0 || len(fp) < comp.offset+comp.size {
			continue
		}
		for i := range comp.size {
			fp[comp.offset+i] = seed ^ byte(int(comp.id)*31+i*7+1)
		}
		bv |= bit
	}
	if len(fp) >= xsaveHeaderOffset+8 {
		binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], bv)
	}
	return fp
}

func queryXStateMask(t *testing.T, c *hostContext) uint64 {
	t.Helper()
	var have uint64
	r, _, e := procGetXStateFeaturesMask.Call(c.ptr(), uintptr(unsafe.Pointer(&have)))
	if r == 0 {
		t.Fatalf("GetXStateFeaturesMask failed: %v", e)
	}
	return have
}

func assertHostContextMatchesFP(t *testing.T, c *hostContext, want []byte, mask uint64) {
	t.Helper()
	if have := queryXStateMask(t, c); have&mask != mask {
		t.Fatalf("XState mask = %#x, want all bits of %#x set", have, mask)
	}
	for _, comp := range xstateComponents {
		bit := uint64(1) << comp.id
		if mask&bit == 0 || len(want) < comp.offset+comp.size {
			continue
		}
		got := c.locate(comp.id, comp.size)
		if got == nil {
			t.Fatalf("LocateXStateFeature(%d) returned nil", comp.id)
		}
		if !bytes.Equal(got, want[comp.offset:comp.offset+comp.size]) {
			t.Fatalf("CONTEXT component %d bytes differ from source fp", comp.id)
		}
	}
	dst := arch.New(arch.Host)
	dstFP := *dst.FloatingPointData()
	for i := range dstFP {
		dstFP[i] = 0xDD
	}
	// storeFP preserves unrelated feature bits, so poison only the payload.
	binary.LittleEndian.PutUint64(dstFP[xsaveHeaderOffset:], 0)
	if err := c.storeFP(dst); err != nil {
		t.Fatalf("storeFP: %v", err)
	}
	if !bytes.Equal(dstFP[160:416], want[160:416]) {
		t.Fatalf("stored XMM0..XMM15 bytes differ from source")
	}
	wantBV := binary.LittleEndian.Uint64(want[xsaveHeaderOffset:])
	if gotBV := binary.LittleEndian.Uint64(dstFP[xsaveHeaderOffset:]); gotBV != wantBV {
		t.Fatalf("stored XSTATE_BV = %#x, want %#x", gotBV, wantBV)
	}
	for _, comp := range xstateComponents {
		bit := uint64(1) << comp.id
		if mask&bit == 0 || len(want) < comp.offset+comp.size {
			continue
		}
		if !bytes.Equal(dstFP[comp.offset:comp.offset+comp.size], want[comp.offset:comp.offset+comp.size]) {
			t.Fatalf("stored component %d bytes differ from source", comp.id)
		}
	}
}

func TestHostContextXStateLoadAndStoreRoundTrip(t *testing.T) {
	mask := xstateMask()
	if mask == 0 {
		t.Skip("the host enables no extended XState components")
	}

	// Fresh context: InitializeContext leaves the XState feature mask at 0.
	c := newHostContext()
	if c.xs() == nil {
		t.Fatal("newHostContext returned a plain record despite non-zero xstateMask")
	}
	src1 := arch.New(arch.Host)
	src1FP := fillArchVectorPattern(src1, 0x37, mask)
	if err := c.loadFrom(src1, true); err != nil {
		t.Fatalf("loadFrom on fresh context: %v", err)
	}
	assertHostContextMatchesFP(t, c, src1FP, mask)

	// Simulate GetThreadContext returning an empty XState mask (all extended
	// components in initial state), then reload a distinct pattern.
	if r, _, e := procSetXStateFeaturesMask.Call(c.ptr(), 0); r == 0 {
		t.Fatalf("SetXStateFeaturesMask(0): %v", e)
	}
	src2 := arch.New(arch.Host)
	src2FP := fillArchVectorPattern(src2, 0x91, mask)
	if err := c.loadFrom(src2, true); err != nil {
		t.Fatalf("loadFrom after cleared mask: %v", err)
	}
	assertHostContextMatchesFP(t, c, src2FP, mask)

	// Transition from active extended state to initial extended state: loadFrom
	// must overwrite stale bytes in every enabled component with zeros while
	// keeping the mask active so SetThreadContext resets the hardware registers.
	initAC := arch.New(arch.Host)
	initFP := *initAC.FloatingPointData()
	for i := xsaveHeaderOffset + 8; i < len(initFP); i++ {
		initFP[i] = 0xEE
	}
	binary.LittleEndian.PutUint64(initFP[xsaveHeaderOffset:], winXsaveLegacy)
	if err := c.loadFrom(initAC, true); err != nil {
		t.Fatalf("loadFrom(initial): %v", err)
	}
	if have := queryXStateMask(t, c); have&mask != mask {
		t.Fatalf("XState mask after initial load = %#x, want %#x", have, mask)
	}
	for _, comp := range xstateComponents {
		bit := uint64(1) << comp.id
		if mask&bit == 0 {
			continue
		}
		got := c.locate(comp.id, comp.size)
		if got == nil {
			t.Fatalf("LocateXStateFeature(%d) returned nil after initial load", comp.id)
		}
		if !bytes.Equal(got, make([]byte, comp.size)) {
			t.Errorf("component %d still holds non-zero bytes after initial load", comp.id)
		}
	}
}

func TestHostContextPrepareGetHonorsXStateFlag(t *testing.T) {
	mask := xstateMask()
	if mask == 0 {
		t.Skip("the host enables no extended XState components")
	}
	c := newHostContext()
	if r, _, e := procSetXStateFeaturesMask.Call(c.ptr(), 0); r == 0 {
		t.Fatalf("SetXStateFeaturesMask(0): %v", e)
	}
	c.setFlags(ctxFlagControl)
	if err := c.prepareGet(ctxFlagControl); err != nil {
		t.Fatalf("prepareGet(ctxFlagControl): %v", err)
	}
	// Restore CONTEXT_XSTATE flag only to inspect the underlying mask.
	c.setFlags(c.fpFlags())
	if have := queryXStateMask(t, c); have&mask != 0 {
		t.Fatalf("prepareGet(ctxFlagControl) modified XState mask to %#x, want 0", have)
	}
	if err := c.prepareGet(c.fpFlags()); err != nil {
		t.Fatalf("prepareGet(fpFlags): %v", err)
	}
	if have := queryXStateMask(t, c); have&mask != mask {
		t.Fatalf("prepareGet(fpFlags) set XState mask %#x, want %#x", have, mask)
	}
}

func TestHostContextStoreXStateFailurePreservesFP(t *testing.T) {
	mask := xstateMask()
	if mask == 0 {
		t.Skip("the host enables no extended XState components")
	}
	c := newHostContext()
	// A control-only read does not refresh the extended state, even when
	// GetXStateFeaturesMask still succeeds on the reused record.
	c.setFlags(ctxFlagControl)
	ac := arch.New(arch.Host)
	fp := fillArchVectorPattern(ac, 0x5A, mask)
	before := bytes.Clone(fp)

	if err := c.storeXState(fp); err == nil {
		t.Fatal("storeXState succeeded without CONTEXT_XSTATE, want error")
	}
	if !bytes.Equal(fp, before) {
		t.Fatal("storeXState modified fp bytes from a control-only record")
	}
}
