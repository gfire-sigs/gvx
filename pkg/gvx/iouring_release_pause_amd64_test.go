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

package gvx

import "z.gfire.dev/gvx/pkg/sentry/arch"

const (
	ckptSysClose           = 3
	ckptSysExecve          = 59
	ckptSysIOUringRegister = 427
	ckptSysGetpid          = 39
	ckptSysFutex           = 202
	ckptSysUnshare         = 272
)

// ckptLoadSyscall loads sysno and args into ac as the amd64 syscall ABI does.
func ckptLoadSyscall(ac *arch.Context64, sysno uintptr, args ...uintptr) {
	ac.Regs.Orig_rax = uint64(sysno)
	ac.Regs.Rax = uint64(sysno)
	regs := []*uint64{&ac.Regs.Rdi, &ac.Regs.Rsi, &ac.Regs.Rdx, &ac.Regs.R10, &ac.Regs.R8, &ac.Regs.R9}
	for i, a := range args {
		*regs[i] = uint64(a)
	}
}
