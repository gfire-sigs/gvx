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

//go:build arm64 && (linux || windows || darwin)

package linux

import "z.gfire.dev/gvx/pkg/sentry/arch"

func setTestExitSyscall(ac *arch.Context64) {
	ac.Regs.Regs[8] = 93 // SYS_exit on arm64
	ac.Regs.Regs[0] = 0
}
