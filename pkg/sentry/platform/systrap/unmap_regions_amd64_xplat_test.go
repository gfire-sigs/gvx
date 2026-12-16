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

//go:build linux && amd64

package systrap

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/usertrap"
)

func TestNestedUsertrapDisablePreservesVsyscallEmulation(t *testing.T) {
	saveAndResetSealedHoles(t)
	t.Setenv(disableSyscallPatchingEnv, "")
	nestedUsertrapPolicyMu.Lock()
	hostKernelRelease = "4.19.0-gvisor"
	hostKernelVersion = gvisorKernelVersion
	nestedUsertrapPolicyMu.Unlock()

	sp := &subprocess{usertrap: usertrap.New(false)}
	if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), &emptyUsertrapMM{}); err != nil {
		t.Fatalf("ensureNestedUsertrapDisabled: %v", err)
	}
	if !sp.nestedUsertrapHandled.Load() || !sp.usertrap.Disabled() {
		t.Fatalf("handled=%v disabled=%v, want both true", sp.nestedUsertrapHandled.Load(), sp.usertrap.Disabled())
	}
	if disableSyscallPatching {
		t.Fatal("global disableSyscallPatching = true, want false so vsyscall emulation stays active")
	}

	regs := &arch.Registers{}
	regs.Rsp = 0x7000
	sigInfo := &linux.SignalInfo{Signo: int32(linux.SIGSYS)}
	sigInfo.SetAddr(linux.VSyscallStartAddr)
	if !maybePatchSignalInfo(regs, sigInfo) {
		t.Fatal("maybePatchSignalInfo returned false; vsyscall emulation was disabled")
	}
	if linux.Signal(sigInfo.Signo) != linux.SIGSEGV || regs.Rip != linux.VSyscallStartAddr || regs.Rsp != 0x7000-8 {
		t.Fatalf("patched signal = (signo=%d rip=%#x rsp=%#x), want (SIGSEGV, %#x, %#x)",
			sigInfo.Signo, regs.Rip, regs.Rsp, linux.VSyscallStartAddr, uint64(0x7000-8))
	}
}
