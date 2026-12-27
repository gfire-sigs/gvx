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

package linux

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// The lock bits of PR_SET_SECUREBITS are not enforced in an Android guest. An
// Android guest clears them from the argument, so an init process can set the
// flags with the lock bits set. The Sentry does not store the lock bits, so a
// later call can change the flags again. Every other call goes to the upstream
// Prctl without a change, and so does every call of another guest.

// androidSecurebitLocks is the set of lock bits that an Android guest clears.
const androidSecurebitLocks = linux.SECBIT_NO_SETUID_FIXUP_LOCKED | linux.SECBIT_KEEP_CAPS_LOCKED

// prctlXplat implements prctl(2). For PR_SET_SECUREBITS in an Android guest, it
// clears the lock bits of the argument and calls the upstream Prctl with the
// result. It calls the upstream Prctl with the arguments in all other cases.
func prctlXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if args[0].Int() != linux.PR_SET_SECUREBITS || !t.Kernel().AndroidGuest() {
		return Prctl(t, sysno, args)
	}
	masked := args
	masked[1] = arch.SyscallArgument{Value: args[1].Value &^ androidSecurebitLocks}
	return Prctl(t, sysno, masked)
}
