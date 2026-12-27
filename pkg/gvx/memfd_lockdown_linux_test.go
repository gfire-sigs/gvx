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

package gvx

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
)

const memfdLockdownChildEnv = "GVX_TEST_MEMFD_LOCKDOWN_CHILD"

type memfdSeccompPlatform struct{ platform.Platform }

func (memfdSeccompPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "memfd-lockdown-test", Filters: seccomp.NewSyscallRules()}
}

// TestSentryMemFDRuleAllowsCreateMemFDFlags pins the Sentry memfd_create rule
// to the exact MFD_CLOEXEC value that memutil.CreateMemFD requests after
// lockdown. The old zero-flags rule and MFD_ALLOW_SEALING, which only the
// pre-lockdown usage.Init call requests, must stay disallowed.
func TestSentryMemFDRuleAllowsCreateMemFDFlags(t *testing.T) {
	compiled := compileIsolatedSentryFilter(t)
	for _, tc := range []struct {
		name  string
		flags uint64
		want  bool
	}{
		{name: "create_memfd_cloexec", flags: unix.MFD_CLOEXEC, want: true},
		{name: "zero_flags", flags: 0, want: false},
		{name: "allow_sealing", flags: unix.MFD_ALLOW_SEALING, want: false},
		{name: "cloexec_allow_sealing", flags: unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const namePtr = 0x1000
			got := execSyscall(t, compiled, unix.SYS_MEMFD_CREATE, [6]uint64{namePtr, tc.flags})
			if got != tc.want {
				t.Fatalf("memfd_create flags %#x allow = %v, want %v", tc.flags, got, tc.want)
			}
		})
	}
}

// TestMemFDAndSharedDataMappingUnderLinuxSeccomp verifies memfd allocation
// and nonexecutable shared mappings under the production Sentry filter.
// Host lockdown is irreversible, so run the test in a child process.
func TestMemFDAndSharedDataMappingUnderLinuxSeccomp(t *testing.T) {
	if os.Getenv(memfdLockdownChildEnv) == "1" {
		runMemoryFileLockdownChild(t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMemFDAndSharedDataMappingUnderLinuxSeccomp$", "-test.v")
	cmd.Env = append(os.Environ(), memfdLockdownChildEnv+"=1", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confined memory-file child failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestMemFDAndSharedDataMappingUnderLinuxSeccomp")) {
		t.Fatalf("confined memory-file child did not report PASS:\n%s", out)
	}
}

func runMemoryFileLockdownChild(t *testing.T) {
	t.Helper()
	sb := Sandbox{cfg: Config{NetworkMode: NetModeNone}, plat: memfdSeccompPlatform{}}
	if _, err := sb.applyHostLockdown(); err != nil {
		t.Fatalf("applyHostLockdown: %v", err)
	}
	fd, mapping, err := stateio.CreateMappedMemoryFD("gvx-confined-stateio-test", unix.Getpagesize())
	if err != nil {
		t.Fatalf("stateio.CreateMappedMemoryFD under Linux seccomp: %v", err)
	}
	defer func() {
		if err := unix.Munmap(mapping); err != nil {
			t.Errorf("Munmap stateio mapping: %v", err)
		}
		if err := unix.Close(int(fd)); err != nil {
			t.Errorf("Close(%d): %v", fd, err)
		}
	}()

	fdFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatalf("F_GETFD(%d): %v", fd, err)
	}
	if fdFlags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("F_GETFD(%d) = %#x, want FD_CLOEXEC", fd, fdFlags)
	}
	mapping[0] = 0x5a
	if mapping[0] != 0x5a {
		t.Fatalf("stateio mapping write/read = %#x, want 0x5a", mapping[0])
	}
}
