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

//go:build linux

package systrap

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

const msealTrapChildEnv = "GVX_SYSTRAP_MSEAL_TRAP_CHILD"

// TestProbeMsealTrap checks probeMsealTrap without a filter, when the test
// process has none, and in a child process under a filter that traps mseal.
func TestProbeMsealTrap(t *testing.T) {
	if os.Getenv(msealTrapChildEnv) != "" {
		t.Skip("running inside an mseal trap child")
	}
	// A filter that the test process inherited, such as the app filter of
	// Android 15 before QPR1, may already trap mseal. EINVAL means the kernel
	// has no seccomp. Any other error leaves the filter unknown.
	if mode, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0); errors.Is(err, unix.EINVAL) || err == nil && mode == 0 {
		if trapped, err := probeMsealTrap(); trapped || err != nil {
			t.Fatalf("probeMsealTrap() = %v, %v without a filter; want false, nil", trapped, err)
		}
	}
	runMsealTrapChild(t, "TestProbeMsealTrapChild")
}

func TestProbeMsealTrapChild(t *testing.T) {
	if os.Getenv(msealTrapChildEnv) == "" {
		t.Skip("runs only as a child of TestProbeMsealTrap")
	}
	runtime.LockOSThread()
	trapMseal(t)
	if trapped, err := probeMsealTrap(); !trapped || err != nil {
		t.Fatalf("probeMsealTrap() = %v, %v under a filter that traps mseal; want true, nil", trapped, err)
	}
}

// TestNewSurvivesMsealTrap runs New in a child process under a filter that
// traps mseal, as the app filter of Android 15 before QPR1 does. The Go
// runtime crashes the child if stubInit calls mseal there.
func TestNewSurvivesMsealTrap(t *testing.T) {
	if os.Getenv(msealTrapChildEnv) != "" {
		t.Skip("running inside an mseal trap child")
	}
	if runtime.GOOS != "android" {
		t.Skip("stubInit probes for an mseal trap only on Android")
	}
	runMsealTrapChild(t, "TestNewSurvivesMsealTrapChild")
}

func TestNewSurvivesMsealTrapChild(t *testing.T) {
	if os.Getenv(msealTrapChildEnv) == "" {
		t.Skip("runs only as a child of TestNewSurvivesMsealTrap")
	}
	// New runs stubInit, and thus mseal, on the calling thread.
	runtime.LockOSThread()
	trapMseal(t)
	cpuid.Initialize()
	if _, err := New(platform.Options{}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// runMsealTrapChild runs the test name in a child process.
func runMsealTrapChild(t *testing.T, name string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+name+"$", "-test.v")
	cmd.Env = append(os.Environ(), msealTrapChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte("--- SKIP: "+name)) {
		t.Skipf("child skipped:\n%s", out)
	}
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", name, err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: "+name)) {
		t.Fatalf("%s did not complete:\n%s", name, out)
	}
}

// trapMseal makes the seccomp filter of every thread answer mseal with SIGSYS.
// SECCOMP_FILTER_FLAG_TSYNC applies the filter and PR_SET_NO_NEW_PRIVS to all
// threads, so the test does not depend on which thread runs mseal. The caller
// holds runtime.LockOSThread, because PR_SET_NO_NEW_PRIVS must be set on the
// thread that installs the filter. trapMseal skips the test if the host
// refuses the filter.
func trapMseal(t *testing.T) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Skipf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
	}
	insns := [...]unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: unix.SYS_MSEAL},
		{Code: unix.BPF_RET | unix.BPF_K, K: uint32(linux.SECCOMP_RET_TRAP)},
		{Code: unix.BPF_RET | unix.BPF_K, K: uint32(linux.SECCOMP_RET_ALLOW)},
	}
	prog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	tid, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, uintptr(linux.SECCOMP_SET_MODE_FILTER), unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(&insns)
	if errno != 0 {
		t.Skipf("seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC): %v", errno)
	}
	// TSYNC returns the ID of a thread it could not synchronize.
	if tid != 0 {
		t.Fatalf("seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC): thread %d has a diverging filter", tid)
	}
}
