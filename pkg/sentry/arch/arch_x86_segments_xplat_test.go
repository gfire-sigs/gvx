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

//go:build amd64

package arch

import (
	"bytes"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/cpuid"
)

// tracerWrite does what a tracer does with PTRACE_GETREGS and PTRACE_SETREGS.
// It reads the registers of ctx, applies edit when it is not nil, and writes
// the result back. It returns the error of PtraceSetRegs.
func tracerWrite(t *testing.T, ctx *Context64, edit func(*Registers)) error {
	t.Helper()
	var got bytes.Buffer
	if _, err := ctx.PtraceGetRegs(&got); err != nil {
		t.Fatalf("PtraceGetRegs: %v", err)
	}
	var regs Registers
	regs.UnmarshalBytes(got.Bytes())
	if edit != nil {
		edit(&regs)
	}
	buf := make([]byte, ptraceRegistersSize)
	regs.MarshalBytes(buf)
	_, err := ctx.PtraceSetRegs(bytes.NewReader(buf))
	return err
}

// TestPtraceSetRegsZeroBaseSelectors covers a task with fs_base and gs_base 0
// and real selectors 0. ptraceGetRegs reports the made-up selectors 0x63 and
// 0x6b for such a task. A tracer that writes the registers back must not
// give the task these selectors.
func TestPtraceSetRegsZeroBaseSelectors(t *testing.T) {
	for _, tc := range []struct {
		name           string
		edit           func(*Registers)
		wantFs, wantGs uint64
	}{
		{"round trip keeps zero selectors", nil, 0, 0},
		{"gs written as zero", func(r *Registers) { r.Gs = 0 }, 0, 0},
		{"gs written as user data selector", func(r *Registers) { r.Gs = userDS }, 0, userDS},
		{"fs written as user data selector", func(r *Registers) { r.Fs = userDS }, userDS, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := New(AMD64)
			if err := tracerWrite(t, ctx, tc.edit); err != nil {
				t.Fatalf("PtraceSetRegs: %v", err)
			}
			if ctx.Regs.Fs != tc.wantFs || ctx.Regs.Gs != tc.wantGs {
				t.Errorf("fs, gs = %#x, %#x, want %#x, %#x", ctx.Regs.Fs, ctx.Regs.Gs, tc.wantFs, tc.wantGs)
			}
		})
	}
}

// TestPtraceWritePathsKeepZeroSelectors covers the three requests that write the
// general registers: PTRACE_SETREGS, PTRACE_SETREGSET with NT_PRSTATUS, and
// PTRACE_POKEUSER. A task with real selectors 0 must not get a made-up selector
// from any of them, and each request must write the changed register.
func TestPtraceWritePathsKeepZeroSelectors(t *testing.T) {
	const wantRbx = 0x1234
	registers := func(ctx *Context64) []byte {
		regs := ctx.ptraceGetRegs()
		if regs.Fs != _FS_TLS_SEL || regs.Gs != _GS_TLS_SEL {
			t.Fatalf("the tracer view has fs, gs = %#x, %#x, want the made-up selectors", regs.Fs, regs.Gs)
		}
		regs.Rbx = wantRbx
		buf := make([]byte, ptraceRegistersSize)
		regs.MarshalBytes(buf)
		return buf
	}
	for _, tc := range []struct {
		name  string
		write func(*Context64) error
	}{
		{"PTRACE_SETREGS", func(ctx *Context64) error {
			_, err := ctx.PtraceSetRegs(bytes.NewReader(registers(ctx)))
			return err
		}},
		{"PTRACE_SETREGSET", func(ctx *Context64) error {
			_, err := ctx.PtraceSetRegSet(_NT_PRSTATUS, bytes.NewReader(registers(ctx)), ptraceRegistersSize, cpuid.FeatureSet{})
			return err
		}},
		{"PTRACE_POKEUSER", func(ctx *Context64) error {
			return ctx.PtracePokeUser(unsafe.Offsetof(ctx.Regs.Rbx), wantRbx)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := New(AMD64)
			if err := tc.write(ctx); err != nil {
				t.Fatalf("write the registers: %v", err)
			}
			if ctx.Regs.Fs != 0 || ctx.Regs.Gs != 0 {
				t.Errorf("fs, gs = %#x, %#x, want 0, 0", ctx.Regs.Fs, ctx.Regs.Gs)
			}
			if ctx.Regs.Rbx != wantRbx {
				t.Errorf("rbx = %#x, want %#x", ctx.Regs.Rbx, wantRbx)
			}
		})
	}
}

// TestPtraceSetRegsNonzeroBaseSelectors verifies that a round trip of a task
// with 32-bit segment bases keeps its selectors at 0. This behavior is older
// than the rule for zero bases. The test guards it and does not test that rule.
func TestPtraceSetRegsNonzeroBaseSelectors(t *testing.T) {
	ctx := New(AMD64)
	ctx.Regs.Fs_base = 0x1000
	ctx.Regs.Gs_base = 0x2000
	if err := tracerWrite(t, ctx, nil); err != nil {
		t.Fatalf("PtraceSetRegs: %v", err)
	}
	if ctx.Regs.Fs != 0 || ctx.Regs.Gs != 0 {
		t.Errorf("fs, gs = %#x, %#x, want 0, 0", ctx.Regs.Fs, ctx.Regs.Gs)
	}
	if ctx.Regs.Fs_base != 0x1000 || ctx.Regs.Gs_base != 0x2000 {
		t.Errorf("fs_base, gs_base = %#x, %#x, want 0x1000, 0x2000", ctx.Regs.Fs_base, ctx.Regs.Gs_base)
	}
}

// TestPtraceSetRegsRejectsSelectorWithoutUserPrivilege verifies that a gs
// selector with requested privilege level 0 fails the write, and that the write
// keeps the registers.
//
// Known limit: PtraceSetRegs verifies only the privilege level. A ds of 0x1b has
// level 3, so PtraceSetRegs accepts it. The whpx platform then loads only 0 and
// 0x2b into ds and es, as SignalSetup notes. This test does not cover that case.
func TestPtraceSetRegsRejectsSelectorWithoutUserPrivilege(t *testing.T) {
	ctx := New(AMD64)
	before := ctx.Regs
	if err := tracerWrite(t, ctx, func(r *Registers) { r.Gs = 0x10 }); err == nil {
		t.Errorf("PtraceSetRegs with gs = 0x10 succeeded, want an error")
	}
	if ctx.Regs != before {
		t.Errorf("registers changed after the rejected write: %+v, want %+v", ctx.Regs, before)
	}
}

// TestPtraceSetRegsSelectorOverRealSelector covers a task whose real fs or gs
// selector is userDS. ptraceGetRegs reports that selector as it is. A tracer
// that writes the made-up TLS selector is deliberate, so the write keeps it,
// unless the segment base is nonzero. Then the made-up selector is stale, and
// PtraceSetRegs drops it.
func TestPtraceSetRegsSelectorOverRealSelector(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fs    bool   // the segment under test is fs; otherwise it is gs
		base  uint64 // the base of the segment under test
		write uint64 // the selector that the tracer writes
		want  uint64 // the selector after the write
	}{
		{"fs stale selector on a nonzero base", true, 0x1000, _FS_TLS_SEL, 0},
		{"fs selector written on a zero base", true, 0, _FS_TLS_SEL, _FS_TLS_SEL},
		{"gs stale selector on a nonzero base", false, 0x2000, _GS_TLS_SEL, 0},
		{"gs selector written on a zero base", false, 0, _GS_TLS_SEL, _GS_TLS_SEL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := New(AMD64)
			if tc.fs {
				ctx.Regs.Fs, ctx.Regs.Fs_base = userDS, tc.base
			} else {
				ctx.Regs.Gs, ctx.Regs.Gs_base = userDS, tc.base
			}
			if err := tracerWrite(t, ctx, func(r *Registers) {
				if tc.fs {
					r.Fs = tc.write
				} else {
					r.Gs = tc.write
				}
			}); err != nil {
				t.Fatalf("PtraceSetRegs: %v", err)
			}
			got := ctx.Regs.Gs
			if tc.fs {
				got = ctx.Regs.Fs
			}
			if got != tc.want {
				t.Errorf("selector = %#x, want %#x", got, tc.want)
			}
		})
	}
}
