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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// prctlCall runs the prctl option with the argument arg on the task of w. It
// returns the result and the error of prctlXplat.
func prctlCall(w *sxWorker, option, arg uintptr) (uintptr, error) {
	var args arch.SyscallArguments
	args[0] = arch.SyscallArgument{Value: option}
	args[1] = arch.SyscallArgument{Value: arg}
	var res uintptr
	var err error
	w.run(func(task *kernel.Task) {
		res, _, err = prctlXplat(task, amd64Prctl, args)
	})
	return res, err
}

// checkPrctlResult fails the test when a prctl call differs from the wanted
// result or the wanted error.
func checkPrctlResult(t *testing.T, what string, res uintptr, err error, wantRes uintptr, wantErr error) {
	t.Helper()
	if err != wantErr {
		t.Errorf("%s: err = %v, want %v", what, err, wantErr)
	}
	if res != wantRes {
		t.Errorf("%s: result = %d, want %d", what, res, wantRes)
	}
}

// TestPrctlSecurebitsAndroidLocks checks that an Android guest clears the lock
// bits of PR_SET_SECUREBITS. The flags are set, and PR_GET_SECUREBITS does not
// report the lock bits.
func TestPrctlSecurebitsAndroidLocks(t *testing.T) {
	cases := []struct {
		name    string
		set     uintptr
		wantGet uintptr
	}{
		{"keep caps with its lock", linux.SECBIT_KEEP_CAPS | linux.SECBIT_KEEP_CAPS_LOCKED, linux.SECBIT_KEEP_CAPS},
		{"both locks only", linux.SECBIT_NO_SETUID_FIXUP_LOCKED | linux.SECBIT_KEEP_CAPS_LOCKED, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSxFixture(t, true)
			res, err := prctlCall(f.a, linux.PR_SET_SECUREBITS, tc.set)
			checkPrctlResult(t, "PR_SET_SECUREBITS", res, err, 0, nil)
			got, err := prctlCall(f.a, linux.PR_GET_SECUREBITS, 0)
			checkPrctlResult(t, "PR_GET_SECUREBITS", got, err, tc.wantGet, nil)
		})
	}
}

// TestPrctlSecurebitsAndroidNoRoot checks that an Android guest still refuses
// a securebit that the Sentry does not support.
func TestPrctlSecurebitsAndroidNoRoot(t *testing.T) {
	f := newSxFixture(t, true)
	// Bit 0 is SECBIT_NOROOT. The Sentry does not support it.
	res, err := prctlCall(f.a, linux.PR_SET_SECUREBITS, 0x1)
	checkPrctlResult(t, "PR_SET_SECUREBITS(0x1)", res, err, 0, linuxerr.EPERM)
}

// TestPrctlSecurebitsOtherGuest checks that another guest refuses the lock
// bits as unsupported flags.
func TestPrctlSecurebitsOtherGuest(t *testing.T) {
	f := newSxFixture(t, false)
	res, err := prctlCall(f.a, linux.PR_SET_SECUREBITS, linux.SECBIT_KEEP_CAPS|linux.SECBIT_KEEP_CAPS_LOCKED)
	checkPrctlResult(t, "PR_SET_SECUREBITS(0x30)", res, err, 0, linuxerr.EPERM)
}

// TestPrctlSecurebitsUnprivilegedAndroid checks that a caller without
// CAP_SETPCAP gets EPERM for a keep-caps change in an Android guest.
func TestPrctlSecurebitsUnprivilegedAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	u := f.newUserWorker(t, 1000)
	res, err := prctlCall(u, linux.PR_SET_SECUREBITS, linux.SECBIT_KEEP_CAPS|linux.SECBIT_KEEP_CAPS_LOCKED)
	checkPrctlResult(t, "PR_SET_SECUREBITS(0x30) unprivileged", res, err, 0, linuxerr.EPERM)
}
