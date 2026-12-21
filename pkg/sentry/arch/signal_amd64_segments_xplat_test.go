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

// TestSignalDeliveryDataSegments verifies the ds and es that a 64-bit handler
// starts with. The whpx platform loads only 0 and userDS into these selectors,
// so SignalSetup clears any other value. SignalRestore does not restore ds and
// es, so the task keeps the handler values after the return.
func TestSignalDeliveryDataSegments(t *testing.T) {
	for _, tc := range []struct {
		name           string
		ds, es         uint64 // before the signal
		wantDS, wantES uint64 // in the handler and after the return
	}{
		{"new task", 0, 0, 0, 0},
		{"task with the user data selector", userDS, userDS, userDS, userDS},
		{"other selector is cleared", 0x1b, 0x1b, 0, 0},
		{"user data selector and other selector", userDS, 0x1b, userDS, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := New(AMD64)
			ctx.Regs.Ds = tc.ds
			ctx.Regs.Es = tc.es
			buf := make([]byte, 1<<14)
			st := &Stack{Arch: ctx, IO: &usermem.BytesIO{Bytes: buf}, Bottom: hostarch.Addr(len(buf))}
			act := &linux.SigAction{Handler: 0x1000, Flags: linux.SA_RESTORER, Restorer: 0x2000}
			info := &linux.SignalInfo{Signo: int32(linux.SIGUSR1), Code: linux.SI_USER}
			if err := ctx.SignalSetup(st, act, info, &linux.SignalStack{}, 0, cpuid.HostFeatureSet()); err != nil {
				t.Fatalf("SignalSetup: %v", err)
			}
			if ctx.Regs.Ds != tc.wantDS || ctx.Regs.Es != tc.wantES {
				t.Errorf("handler ds, es = %#x, %#x, want %#x, %#x", ctx.Regs.Ds, ctx.Regs.Es, tc.wantDS, tc.wantES)
			}

			// The restorer returns to the ucontext, which the handler received in rdx.
			st.Bottom = hostarch.Addr(ctx.Regs.Rdx)
			if _, _, err := ctx.SignalRestore(st, true, cpuid.HostFeatureSet()); err != nil {
				t.Fatalf("SignalRestore: %v", err)
			}
			if ctx.Regs.Ds != tc.wantDS || ctx.Regs.Es != tc.wantES {
				t.Errorf("ds, es after SignalRestore = %#x, %#x, want %#x, %#x", ctx.Regs.Ds, ctx.Regs.Es, tc.wantDS, tc.wantES)
			}
		})
	}
}
