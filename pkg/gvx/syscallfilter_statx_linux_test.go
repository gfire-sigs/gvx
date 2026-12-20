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
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

// reprOf and containsRepr are shared with syscallfilter_hostfs_linux_test.go.
func reprOf(vm seccomp.ValueMatcher) string {
	var sb strings.Builder
	vm.Repr(&sb)
	return sb.String()
}

func containsRepr(reprs []string, vm seccomp.ValueMatcher) bool {
	want := reprOf(vm)
	for _, r := range reprs {
		if r == want {
			return true
		}
	}
	return false
}

func testAuditArch(t *testing.T) uint32 {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64":
		return linux.AUDIT_ARCH_X86_64
	case "arm64":
		return linux.AUDIT_ARCH_AARCH64
	}
	t.Skipf("unsupported GOARCH %s", runtime.GOARCH)
	return 0
}

func compileStatxFilter(t *testing.T, hostDirs bool) bpf.Program {
	t.Helper()
	plat := platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()}
	opt := config.Options{Platform: plat}
	if hostDirs {
		opt.HostFS = config.HostFSReadWrite
	}
	merged, deny := config.Rules(opt)
	merged.Merge(embedderRules(Config{}, hostDirs, false))
	prog := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{Rules: deny},
			{Rules: merged, Action: seccomp.Allow},
			{Rules: rejectedRules(), Action: seccomp.ReturnError.Code(uint16(unix.EPERM))},
		},
		Options: config.SeccompOptions(opt),
	}
	insns, _, err := prog.Build()
	if err != nil {
		t.Fatalf("seccomp Program.Build(hostDirs=%v): %v", hostDirs, err)
	}
	compiled, err := bpf.Compile(insns, true)
	if err != nil {
		t.Fatalf("bpf.Compile(hostDirs=%v): %v", hostDirs, err)
	}
	return compiled
}

func execStatx(t *testing.T, compiled bpf.Program, dirfd, flags, mask uint64) linux.BPFAction {
	t.Helper()
	return execSyscallAction(t, compiled, unix.SYS_STATX, [6]uint64{dirfd, 0x1000, flags, mask, 0x2000, 0})
}

// TestHostFilesystemRulesAllowTheStatxCalls compiles and executes the real
// seccomp BPF filter to verify all three statx forms that hostfs issues after
// lockdown: pinned path lookup (AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT), pinned
// cached path lookup (+AT_STATX_DONT_SYNC with pinned mask), and descriptor
// stat (AT_EMPTY_PATH and AT_EMPTY_PATH|AT_STATX_DONT_SYNC). The two path
// forms require mounted host directories; negative descriptors and raw flags
// are always rejected.
func TestHostFilesystemRulesAllowTheStatxCalls(t *testing.T) {
	const (
		pathFlags       = uint64(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT)
		cachedPathFlags = uint64(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT | unix.AT_STATX_DONT_SYNC)
		emptyPathFlags  = uint64(unix.AT_EMPTY_PATH)
		createdFDFlags  = uint64(unix.AT_EMPTY_PATH | unix.AT_STATX_DONT_SYNC)
		hostfsMask      = uint64(unix.STATX_BASIC_STATS | unix.STATX_BTIME)
		atFDCWD         = ^uint64(0) - 99 // uint64(int64(AT_FDCWD)) == -100
	)

	with := compileStatxFilter(t, true)
	without := compileStatxFilter(t, false)

	cases := []struct {
		name        string
		dirfd       uint64
		flags       uint64
		mask        uint64
		wantWith    bool
		wantWithout bool
	}{
		{name: "pinned_path_synced", dirfd: 3, flags: pathFlags, mask: hostfsMask, wantWith: true, wantWithout: false},
		{name: "pinned_path_cached", dirfd: 3, flags: cachedPathFlags, mask: hostfsMask, wantWith: true, wantWithout: false},
		{name: "pinned_path_cached_narrow_mask", dirfd: 3, flags: cachedPathFlags, mask: unix.STATX_BASIC_STATS, wantWith: false, wantWithout: false},
		{name: "pinned_path_cached_extra_mask", dirfd: 3, flags: cachedPathFlags, mask: hostfsMask | unix.STATX_MNT_ID, wantWith: false, wantWithout: false},
		{name: "descriptor_empty_path", dirfd: 3, flags: emptyPathFlags, mask: hostfsMask, wantWith: true, wantWithout: true},
		{name: "descriptor_created_dont_sync", dirfd: 3, flags: createdFDFlags, mask: hostfsMask, wantWith: true, wantWithout: true},
		{name: "reject_at_fdcwd_path", dirfd: atFDCWD, flags: pathFlags, mask: hostfsMask, wantWith: false, wantWithout: false},
		{name: "reject_at_fdcwd_cached", dirfd: atFDCWD, flags: cachedPathFlags, mask: hostfsMask, wantWith: false, wantWithout: false},
		{name: "reject_zero_flags", dirfd: 3, flags: 0, mask: hostfsMask, wantWith: false, wantWithout: false},
		{name: "reject_force_sync", dirfd: 3, flags: pathFlags | unix.AT_STATX_FORCE_SYNC, mask: hostfsMask, wantWith: false, wantWithout: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotWith := execStatx(t, with, tc.dirfd, tc.flags, tc.mask) == linux.SECCOMP_RET_ALLOW
			if gotWith != tc.wantWith {
				t.Errorf("hostDirs=true allow=%v, want %v", gotWith, tc.wantWith)
			}
			gotWithout := execStatx(t, without, tc.dirfd, tc.flags, tc.mask) == linux.SECCOMP_RET_ALLOW
			if gotWithout != tc.wantWithout {
				t.Errorf("hostDirs=false allow=%v, want %v", gotWithout, tc.wantWithout)
			}
		})
	}
}

func execSyscallAction(t *testing.T, compiled bpf.Program, nr int32, args [6]uint64) linux.BPFAction {
	t.Helper()
	data := linux.SeccompData{Nr: nr, Arch: testAuditArch(t), Args: args}
	buf := make([]byte, data.SizeBytes())
	data.MarshalUnsafe(buf)
	ret, err := bpf.Exec[bpf.NativeEndian](compiled, buf)
	if err != nil {
		t.Fatalf("bpf.Exec: %v", err)
	}
	return linux.BPFAction(ret)
}

func execSyscall(t *testing.T, compiled bpf.Program, nr int32, args [6]uint64) bool {
	t.Helper()
	return execSyscallAction(t, compiled, nr, args) == linux.SECCOMP_RET_ALLOW
}

// TestHostFilesystemRulesAllowTheFstatatFallback verifies the pre-4.11 fallback
// seccomp rules. fstatat with AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT is allowed
// only with host directories and no statx. The AT_SYMLINK_NOFOLLOW rule stays
// active in both modes, and base rules always allow fstat.
// Not parallel because it swaps statxSupported.
func TestHostFilesystemRulesAllowTheFstatatFallback(t *testing.T) {
	const (
		pathFlags = uint64(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT)
		atFDCWD   = ^uint64(0) - 99 // uint64(int64(AT_FDCWD)) == -100
	)
	saved := statxSupported
	t.Cleanup(func() { statxSupported = saved })

	for _, haveStatx := range []bool{false, true} {
		statxSupported = func() bool { return haveStatx }
		with := compileStatxFilter(t, true)
		without := compileStatxFilter(t, false)
		fstatat := func(prog bpf.Program, dirfd, flags uint64) bool {
			return execSyscall(t, prog, unix.SYS_NEWFSTATAT, [6]uint64{dirfd, 0x1000, 0x2000, flags})
		}

		if got := fstatat(with, 3, pathFlags); got != !haveStatx {
			t.Errorf("statx=%v hostDirs=true: fstatat(%#x) allow=%v, want %v", haveStatx, pathFlags, got, !haveStatx)
		}
		if !fstatat(with, 3, unix.AT_SYMLINK_NOFOLLOW) {
			t.Errorf("statx=%v hostDirs=true: fstatat(AT_SYMLINK_NOFOLLOW) rejected", haveStatx)
		}
		if fstatat(without, 3, pathFlags) {
			t.Errorf("statx=%v hostDirs=false: fstatat(%#x) allowed", haveStatx, pathFlags)
		}
		for _, c := range []struct{ dirfd, flags uint64 }{
			{atFDCWD, pathFlags},
			{3, 0},
			{3, pathFlags | unix.AT_STATX_DONT_SYNC},
			{3, pathFlags | unix.AT_STATX_FORCE_SYNC},
			{3, unix.AT_EMPTY_PATH},
		} {
			if fstatat(with, c.dirfd, c.flags) {
				t.Errorf("statx=%v hostDirs=true: fstatat(dirfd %#x, flags %#x) allowed", haveStatx, c.dirfd, c.flags)
			}
		}
		for _, prog := range []bpf.Program{with, without} {
			if !execSyscall(t, prog, unix.SYS_FSTAT, [6]uint64{3, 0x2000}) {
				t.Errorf("statx=%v: fstat rejected", haveStatx)
			}
		}
	}
}
