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

const seccompNotifyBusyChildEnv = "GVX_SYSTRAP_SECCOMP_NOTIFY_BUSY_CHILD"

func TestCanCreateSysmsgThreadBudget(t *testing.T) {
	tests := []struct {
		name      string
		active    int
		outOfUse  int
		nrThreads int
		limit     int
		want      bool
	}{
		{name: "below_limit_and_needed", active: 0, outOfUse: 0, nrThreads: 1, limit: 4, want: true},
		{name: "active_at_nrThreads", active: 2, outOfUse: 0, nrThreads: 2, limit: 4, want: false},
		{name: "active_at_limit", active: 4, outOfUse: 0, nrThreads: 8, limit: 4, want: false},
		{name: "out_of_use_consumes_slot", active: 2, outOfUse: 1, nrThreads: 4, limit: 4, want: true},
		{name: "out_of_use_exhausts_limit", active: 2, outOfUse: 2, nrThreads: 4, limit: 4, want: false},
		{name: "android_cap_with_one_out_of_use", active: 1, outOfUse: 1, nrThreads: 4, limit: 2, want: false},
		{name: "android_cap_with_slot_free", active: 0, outOfUse: 1, nrThreads: 2, limit: 2, want: true},
		{name: "zero_limit", active: 0, outOfUse: 0, nrThreads: 1, limit: 0, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := canCreateSysmsgThread(tc.active, tc.outOfUse, tc.nrThreads, tc.limit); got != tc.want {
				t.Fatalf("canCreateSysmsgThread(active=%d, outOfUse=%d, nrThreads=%d, limit=%d) = %v, want %v",
					tc.active, tc.outOfUse, tc.nrThreads, tc.limit, got, tc.want)
			}
		})
	}
}

// TestSeccompNotifyEBUSYFallsBackToFutexLoop verifies in a dedicated child
// process that when the host filter chain already owns a seccomp-unotify
// listener (causing EBUSY), systrap stubs fall back cleanly to the futex loop,
// keep seccompNotify at -1, and execute real guest syscalls without leaking
// entries in seccompNotifyFDs.
func TestSeccompNotifyEBUSYFallsBackToFutexLoop(t *testing.T) {
	if os.Getenv(seccompNotifyBusyChildEnv) != "" {
		t.Skip("running inside seccomp-notify EBUSY child subprocess")
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSeccompNotifyEBUSYChild$", "-test.v")
	cmd.Env = append(os.Environ(), seccompNotifyBusyChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte("--- SKIP: TestSeccompNotifyEBUSYChild")) {
		t.Skipf("child skipped:\n%s", out)
	}
	if err != nil {
		t.Fatalf("seccomp-notify EBUSY child failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestSeccompNotifyEBUSYChild")) {
		t.Fatalf("seccomp-notify EBUSY child did not complete:\n%s", out)
	}
}

func TestSeccompNotifyEBUSYChild(t *testing.T) {
	if os.Getenv(seccompNotifyBusyChildEnv) == "" {
		t.Skip("runs only as a child of TestSeccompNotifyEBUSYFallsBackToFutexLoop")
	}
	if runtime.GOOS == "android" {
		t.Skip("Android Zygote seccomp restricts installing a new seccomp listener")
	}

	// Install a real allow-all seccomp listener across all threads in this
	// child process before systrap.New forks globalPool.source so every stub
	// inherits the listener in its filter chain and receives EBUSY.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatalf("prctl(PR_SET_NO_NEW_PRIVS): %v", err)
	}
	insns := [1]unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: uint32(linux.SECCOMP_RET_ALLOW)}}
	prog := unix.SockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	flags := uintptr(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER | linux.SECCOMP_FILTER_FLAG_TSYNC | unix.SECCOMP_FILTER_FLAG_TSYNC_ESRCH)
	fd, _, errno := unix.Syscall(
		unix.SYS_SECCOMP,
		uintptr(linux.SECCOMP_SET_MODE_FILTER),
		flags,
		uintptr(unsafe.Pointer(&prog)),
	)
	runtime.KeepAlive(&insns)
	runtime.KeepAlive(&prog)
	if errno != 0 {
		switch errno {
		case unix.EINVAL, unix.ENOSYS, unix.EPERM, unix.EACCES, unix.EBUSY:
			t.Skipf("host cannot install test seccomp-unotify listener: %v", errno)
		default:
			t.Fatalf("seccomp(NEW_LISTENER|TSYNC) unexpected error: %v", errno)
		}
	}
	listenerFD := int(fd)
	// Keep listenerFD open for the entire test so Linux does not clear
	// filter->notif before child stubs attempt SECCOMP_FILTER_FLAG_NEW_LISTENER.
	defer unix.Close(listenerFD)

	// Confirm the host kernel rejects a second listener with EBUSY.
	_, _, secondErrno := unix.Syscall(
		unix.SYS_SECCOMP,
		uintptr(linux.SECCOMP_SET_MODE_FILTER),
		uintptr(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER),
		uintptr(unsafe.Pointer(&prog)),
	)
	runtime.KeepAlive(&insns)
	runtime.KeepAlive(&prog)
	if secondErrno != unix.EBUSY {
		t.Fatalf("second seccomp(NEW_LISTENER) = %v, want EBUSY", secondErrno)
	}

	// New calls initSeccompNotify(), which still observes EFAULT on a NULL
	// prog because Linux validates copy_from_user before checking for an
	// existing listener, leaving seccompNotifyIsSupported true.
	cpuid.Initialize()
	p, err := New(platform.Options{})
	if err != nil {
		t.Skipf("systrap engine unavailable: %v", err)
	}
	if !seccompNotifyIsSupported {
		t.Skip("host kernel does not advertise seccomp-unotify support")
	}

	// Disable idle stub pooling so round 0 destroys its stub through
	// destroyIdle, freeSyscallThread, and closeSeccompNotifyFD, and round 1
	// spawns a distinct stub through the latched seccompNotifyBusy fast path.
	useIdleLimit(t, 0)

	var prevTGID int32
	for i := range 2 {
		asIface, err := p.NewAddressSpace(platform.AddressSpaceOptions{DisableSyscallPatching: true})
		if err != nil {
			t.Fatalf("round %d NewAddressSpace: %v", i, err)
		}
		sp := asIface.(*subprocess)
		tgid := sp.syscallThread.thread.tgid
		if i > 0 && tgid == prevTGID {
			sp.Release()
			t.Fatalf("round %d reused stub TGID %d; expected a fresh stub to exercise latched seccompNotifyBusy", i, tgid)
		}
		prevTGID = tgid
		if !seccompNotifyBusy.Load() {
			sp.Release()
			t.Fatalf("round %d seccompNotifyBusy = false, want true after EBUSY", i)
		}
		if got := sp.syscallThread.seccompNotify.Load(); got != -1 {
			sp.Release()
			t.Fatalf("round %d syscallThread.seccompNotify = %d, want -1 under EBUSY fallback", i, got)
		}
		if err := mapAndUnmapPage(p, sp); err != nil {
			sp.Release()
			t.Fatalf("round %d mapAndUnmapPage: %v", i, err)
		}
		if err := runGuestSyscallOnce(p, sp); err != nil {
			sp.Release()
			t.Fatalf("round %d runGuestSyscallOnce: %v", i, err)
		}
		sp.Release()
	}

	if got := ownedSeccompNotifyFDs(); got != 0 {
		t.Fatalf("ownedSeccompNotifyFDs() = %d, want 0 under EBUSY fallback", got)
	}
}
