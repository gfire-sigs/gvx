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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { cpuid.Initialize() }

const busAdrerr = 2

func TestPageFaultErrorCode(t *testing.T) {
	read := hostarch.Read
	write := hostarch.Write
	exec := hostarch.Execute
	for _, tc := range []struct {
		name    string
		at      hostarch.AccessType
		present bool
		want    uint64
	}{
		{"read of a not-present page", read, false, 0x4},
		{"write to a not-present page", write, false, 0x6},
		{"fetch from a not-present page", exec, false, 0x14},
		{"write to a present read-only page", write, true, 0x7},
		{"fetch from a present non-exec page", exec, true, 0x15},
	} {
		if got := pageFaultErrorCode(tc.at, tc.present); got != tc.want {
			t.Errorf("%s: pageFaultErrorCode() = %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

// deliverSignal delivers sig with code and faultAddr on ctx and returns the
// signal context of the frame.
func deliverSignal(t *testing.T, ctx *Context64, sig linux.Signal, code int32, faultAddr uint64) SignalContext64 {
	t.Helper()
	buf := make([]byte, 1<<14)
	st := &Stack{Arch: ctx, IO: &usermem.BytesIO{Bytes: buf}, Bottom: hostarch.Addr(len(buf))}
	act := &linux.SigAction{Handler: 0x1000, Flags: linux.SA_RESTORER, Restorer: 0x2000}
	info := &linux.SignalInfo{Signo: int32(sig), Code: code}
	info.SetAddr(faultAddr)
	if err := ctx.SignalSetup(st, act, info, &linux.SignalStack{}, 0, cpuid.HostFeatureSet()); err != nil {
		t.Fatalf("SignalSetup: %v", err)
	}
	var uc UContext64
	uc.UnmarshalBytes(buf[ctx.Regs.Rdx:])
	return uc.MContext
}

func TestSignalFrameReportsTheFault(t *testing.T) {
	const faultAddr = 0x7fff00001234
	for _, tc := range []struct {
		name       string
		sig        linux.Signal
		at         hostarch.AccessType
		present    bool
		code       int32
		wantErr    uint64
		wantTrapno uint64
	}{
		{"SIGSEGV on read of unmapped page", linux.SIGSEGV, hostarch.Read, false, linux.SEGV_MAPERR, 0x4, 14},
		{"SIGSEGV on read of PROT_NONE page", linux.SIGSEGV, hostarch.Read, false, linux.SEGV_ACCERR, 0x4, 14},
		{"SIGSEGV on write to cold PROT_READ page", linux.SIGSEGV, hostarch.Write, false, linux.SEGV_ACCERR, 0x6, 14},
		{"SIGSEGV on write to prefaulted PROT_READ page", linux.SIGSEGV, hostarch.Write, true, linux.SEGV_ACCERR, 0x7, 14},
		{"SIGSEGV on fetch from unmapped page", linux.SIGSEGV, hostarch.Execute, false, linux.SEGV_MAPERR, 0x14, 14},
		{"SIGSEGV on fetch from PROT_NONE page", linux.SIGSEGV, hostarch.Execute, false, linux.SEGV_ACCERR, 0x14, 14},
		{"SIGSEGV on fetch from non-exec mapped page", linux.SIGSEGV, hostarch.Execute, true, linux.SEGV_ACCERR, 0x15, 14},
		{"SIGBUS on write past EOF (not present)", linux.SIGBUS, hostarch.Write, false, busAdrerr, 0x6, 14},
		{"SIGBUS on write to present page", linux.SIGBUS, hostarch.Write, true, busAdrerr, 0x7, 14},
		{"SIGSEGV without recorded access", linux.SIGSEGV, hostarch.AccessType{}, false, linux.SEGV_MAPERR, 0, 0},
		{"SIGSEGV with SI_KERNEL does not consume fault", linux.SIGSEGV, hostarch.Write, true, linux.SI_KERNEL, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := New(AMD64)
			ctx.SetFaultAccess(int32(tc.sig), faultAddr, tc.at, tc.present)
			sc := deliverSignal(t, ctx, tc.sig, tc.code, faultAddr)
			if sc.Trapno != tc.wantTrapno || sc.Err != tc.wantErr {
				t.Errorf("frame has trapno=%d err=%#x, want trapno=%d err=%#x", sc.Trapno, sc.Err, tc.wantTrapno, tc.wantErr)
			}
		})
	}
}

func TestSignalFrameForgetsTheFault(t *testing.T) {
	const faultAddr = 0x7fff00001234
	ctx := New(AMD64)
	ctx.SetFaultAccess(int32(linux.SIGSEGV), faultAddr, hostarch.Write, true)
	// An unrelated lower-numbered signal must neither report nor wipe the pending fault.
	if sc := deliverSignal(t, ctx, linux.SIGUSR1, linux.SI_USER, 0); sc.Trapno != 0 || sc.Err != 0 {
		t.Errorf("SIGUSR1 frame has trapno=%d err=%#x, want zero", sc.Trapno, sc.Err)
	}
	// A user-sent SIGSEGV must not consume the recorded fault.
	if sc := deliverSignal(t, ctx, linux.SIGSEGV, linux.SI_USER, faultAddr); sc.Trapno != 0 || sc.Err != 0 {
		t.Errorf("SI_USER SIGSEGV frame has trapno=%d err=%#x, want zero", sc.Trapno, sc.Err)
	}
	// A mismatched address must not consume the recorded fault.
	if sc := deliverSignal(t, ctx, linux.SIGSEGV, linux.SEGV_ACCERR, faultAddr+0x1000); sc.Trapno != 0 || sc.Err != 0 {
		t.Errorf("mismatched-addr SIGSEGV frame has trapno=%d err=%#x, want zero", sc.Trapno, sc.Err)
	}
	// The matching fault SIGSEGV consumes the recorded fault once.
	if sc := deliverSignal(t, ctx, linux.SIGSEGV, linux.SEGV_ACCERR, faultAddr); sc.Trapno != 14 || sc.Err != 0x7 {
		t.Errorf("matching SIGSEGV frame has trapno=%d err=%#x, want trapno=14 err=0x7", sc.Trapno, sc.Err)
	}
	// A subsequent SIGSEGV at the same address sees no stale fault.
	if sc := deliverSignal(t, ctx, linux.SIGSEGV, linux.SEGV_ACCERR, faultAddr); sc.Trapno != 0 || sc.Err != 0 {
		t.Errorf("later SIGSEGV frame has trapno=%d err=%#x, want zero", sc.Trapno, sc.Err)
	}
}
