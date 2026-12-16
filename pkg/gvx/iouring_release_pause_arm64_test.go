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

//go:build arm64

package gvx

import "z.gfire.dev/gvx/pkg/sentry/arch"

const (
	ckptSysClose           = 57
	ckptSysExecve          = 221
	ckptSysIOUringRegister = 427
	ckptSysGetpid          = 172
	ckptSysFutex           = 98
	ckptSysUnshare         = 97
)

// ckptLoadSyscall loads sysno and args into ac as the arm64 svc #0 ABI does.
func ckptLoadSyscall(ac *arch.Context64, sysno uintptr, args ...uintptr) {
	ac.Regs.Regs[8] = uint64(sysno)
	for i, a := range args {
		ac.Regs.Regs[i] = uint64(a)
	}
}
