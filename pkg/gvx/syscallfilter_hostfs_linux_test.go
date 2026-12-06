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
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

// TestHostFilesystemRulesAllowTheXattrCalls pins the calls that the native
// extended attribute store of hostfs makes after the lockdown. A host
// directory adds the rules of the host filesystem, and those rules carry the
// four descriptor forms of the xattr calls.
func TestHostFilesystemRulesAllowTheXattrCalls(t *testing.T) {
	plat := platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()}
	rules, _ := config.Rules(config.Options{Platform: plat, HostFS: config.HostFSReadWrite})
	for name, sysno := range map[string]uintptr{
		"fgetxattr":    unix.SYS_FGETXATTR,
		"fsetxattr":    unix.SYS_FSETXATTR,
		"flistxattr":   unix.SYS_FLISTXATTR,
		"fremovexattr": unix.SYS_FREMOVEXATTR,
	} {
		if !rules.Has(sysno) {
			t.Errorf("the host filesystem rules lack %s, so hostfs xattr calls kill the process after the lockdown", name)
		}
	}
	without, _ := config.Rules(config.Options{Platform: plat})
	if without.Has(unix.SYS_FSETXATTR) {
		t.Errorf("the base rules allow fsetxattr without a host directory")
	}
}

func TestEmbedderRulesAllowOpenat2ForHostDirsOnly(t *testing.T) {
	withDirs := embedderRules(Config{}, true, false)
	if !withDirs.Has(unix.SYS_OPENAT2) {
		t.Error("embedderRules with hostDirs=true lacks openat2")
	}
	withoutDirs := embedderRules(Config{}, false, false)
	if withoutDirs.Has(unix.SYS_OPENAT2) {
		t.Error("embedderRules with hostDirs=false allows openat2")
	}
}

// TestEmbedderRulesAllowFlockOperationsForHostDirs verifies that hostDirs=true
// allows flock(LOCK_SH, LOCK_EX, LOCK_SH|LOCK_NB, LOCK_EX|LOCK_NB, LOCK_UN) on
// non-negative descriptors only, volumes-only allows LOCK_UN only, and neither
// allows flock at all when both hostDirs and volumes are false.
func TestEmbedderRulesAllowFlockOperationsForHostDirs(t *testing.T) {
	none := embedderRules(Config{}, false, false)
	if none.Has(unix.SYS_FLOCK) {
		t.Fatal("embedderRules(hostDirs=false, volumes=false) must not allow flock")
	}

	volOnly := embedderRules(Config{}, false, true)
	if !volOnly.Has(unix.SYS_FLOCK) {
		t.Fatal("embedderRules(hostDirs=false, volumes=true) lacks flock(LOCK_UN)")
	}
	volOps := flockArgReprs(t, volOnly, 1)
	if len(volOps) != 1 || !containsRepr(volOps, seccomp.EqualTo(unix.LOCK_UN)) {
		t.Fatalf("volumes-only flock op matchers = %v, want only LOCK_UN", volOps)
	}

	for _, both := range []bool{false, true} {
		rules := embedderRules(Config{}, true, both)
		if !rules.Has(unix.SYS_FLOCK) {
			t.Fatalf("embedderRules(hostDirs=true, volumes=%v) lacks flock", both)
		}
		for _, r := range flockArgReprs(t, rules, 0) {
			if r != reprOf(seccomp.NonNegativeFD{}) {
				t.Fatalf("flock fd matcher = %q, want NonNegativeFD", r)
			}
		}
		gotOps := flockArgReprs(t, rules, 1)
		for _, wantOp := range []uintptr{
			unix.LOCK_SH,
			unix.LOCK_EX,
			unix.LOCK_SH | unix.LOCK_NB,
			unix.LOCK_EX | unix.LOCK_NB,
			unix.LOCK_UN,
		} {
			if !containsRepr(gotOps, seccomp.EqualTo(wantOp)) {
				t.Errorf("embedderRules(hostDirs=true, volumes=%v) lacks flock op %#x; got %v", both, wantOp, gotOps)
			}
		}
	}
}

func flockArgReprs(t *testing.T, rules seccomp.SyscallRules, arg int) []string {
	t.Helper()
	var out []string
	if err := rules.ForSingleArgument(unix.SYS_FLOCK, arg, func(vm seccomp.ValueMatcher) error {
		out = append(out, reprOf(vm))
		return nil
	}); err != nil {
		t.Fatalf("ForSingleArgument(SYS_FLOCK, %d): %v", arg, err)
	}
	return out
}

func fallocateArgReprs(t *testing.T, rules seccomp.SyscallRules, arg int) []string {
	t.Helper()
	var out []string
	if err := rules.ForSingleArgument(unix.SYS_FALLOCATE, arg, func(vm seccomp.ValueMatcher) error {
		out = append(out, reprOf(vm))
		return nil
	}); err != nil {
		t.Fatalf("ForSingleArgument(SYS_FALLOCATE, %d): %v", arg, err)
	}
	return out
}

// TestEmbedderRulesAllowFallocateKeepSizeForHostDirsOnly verifies that
// embedderRules permits fallocate(FALLOC_FL_KEEP_SIZE) on non-negative
// descriptors only when hostDirs is true, and that merged with config.Rules it
// covers all three hostfs fallocate modes.
func TestEmbedderRulesAllowFallocateKeepSizeForHostDirsOnly(t *testing.T) {
	if embedderRules(Config{}, false, false).Has(unix.SYS_FALLOCATE) {
		t.Fatal("embedderRules(hostDirs=false, volumes=false) must not allow fallocate")
	}
	if embedderRules(Config{}, false, true).Has(unix.SYS_FALLOCATE) {
		t.Fatal("embedderRules(hostDirs=false, volumes=true) must not allow fallocate")
	}

	rules := embedderRules(Config{}, true, false)
	if !rules.Has(unix.SYS_FALLOCATE) {
		t.Fatal("embedderRules(hostDirs=true, volumes=false) lacks fallocate")
	}
	for _, r := range fallocateArgReprs(t, rules, 0) {
		if r != reprOf(seccomp.NonNegativeFD{}) {
			t.Fatalf("fallocate fd matcher = %q, want NonNegativeFD", r)
		}
	}
	modes := fallocateArgReprs(t, rules, 1)
	if len(modes) != 1 || !containsRepr(modes, seccomp.EqualTo(unix.FALLOC_FL_KEEP_SIZE)) {
		t.Fatalf("embedderRules fallocate mode matchers = %v, want only FALLOC_FL_KEEP_SIZE", modes)
	}

	plat := platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()}
	merged, _ := config.Rules(config.Options{Platform: plat, HostFS: config.HostFSReadWrite})
	merged.Merge(rules)
	mergedModes := fallocateArgReprs(t, merged, 1)
	for _, wantMode := range []uintptr{
		0,
		unix.FALLOC_FL_KEEP_SIZE,
		unix.FALLOC_FL_PUNCH_HOLE | unix.FALLOC_FL_KEEP_SIZE,
	} {
		if !containsRepr(mergedModes, seccomp.EqualTo(wantMode)) {
			t.Errorf("merged hostfs rules lack fallocate mode %#x; got %v", wantMode, mergedModes)
		}
	}
}

func TestEmbedderRulesAllowsAcceptForNonNATGuestUnixForwards(t *testing.T) {
	plain := embedderRules(Config{NetworkMode: NetModeNone}, false, false)
	if plain.Has(unix.SYS_ACCEPT4) {
		t.Fatal("embedderRules(NetModeNone, no forwards) must not allow accept4")
	}

	withGuestUnix := embedderRules(Config{
		NetworkMode: NetModeNone,
		PortForwards: []PortForward{{
			HostSocket:  "/tmp/docker.sock",
			GuestSocket: "/var/run/docker.sock",
		}},
	}, false, false)
	for _, sysno := range []uintptr{
		unix.SYS_ACCEPT4,
		unix.SYS_GETSOCKNAME,
		unix.SYS_GETPEERNAME,
		unix.SYS_SETSOCKOPT,
	} {
		if !withGuestUnix.Has(sysno) {
			t.Errorf("embedderRules(NetModeNone, guest unix forward) lacks syscall %d", sysno)
		}
	}
	if withGuestUnix.Has(unix.SYS_GETSOCKOPT) {
		t.Error("embedderRules(NetModeNone, guest unix forward without control listener) must not allow SO_PEERCRED getsockopt")
	}
}

func utimensatArgReprs(t *testing.T, rules seccomp.SyscallRules, arg int) []string {
	t.Helper()
	var out []string
	if err := rules.ForSingleArgument(unix.SYS_UTIMENSAT, arg, func(vm seccomp.ValueMatcher) error {
		out = append(out, reprOf(vm))
		return nil
	}); err != nil {
		t.Fatalf("ForSingleArgument(SYS_UTIMENSAT, %d): %v", arg, err)
	}
	return out
}

// TestEmbedderRulesAllowUtimensatForHostDirsOnly verifies that embedderRules
// permits named utimensat(AT_SYMLINK_NOFOLLOW) on non-negative descriptors only
// when hostDirs is true.
func TestEmbedderRulesAllowUtimensatForHostDirsOnly(t *testing.T) {
	if embedderRules(Config{}, false, false).Has(unix.SYS_UTIMENSAT) {
		t.Fatal("embedderRules(hostDirs=false, volumes=false) must not allow utimensat")
	}
	if embedderRules(Config{}, false, true).Has(unix.SYS_UTIMENSAT) {
		t.Fatal("embedderRules(hostDirs=false, volumes=true) must not allow utimensat")
	}

	rules := embedderRules(Config{}, true, false)
	if !rules.Has(unix.SYS_UTIMENSAT) {
		t.Fatal("embedderRules(hostDirs=true, volumes=false) lacks utimensat")
	}
	for _, r := range utimensatArgReprs(t, rules, 0) {
		if r != reprOf(seccomp.NonNegativeFD{}) {
			t.Fatalf("utimensat dirfd matcher = %q, want NonNegativeFD", r)
		}
	}
	flags := utimensatArgReprs(t, rules, 3)
	if len(flags) != 1 || !containsRepr(flags, seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW)) {
		t.Fatalf("utimensat flags matchers = %v, want only AT_SYMLINK_NOFOLLOW", flags)
	}
}

func fchmodat2ArgReprs(t *testing.T, rules seccomp.SyscallRules, arg int) []string {
	t.Helper()
	var out []string
	if err := rules.ForSingleArgument(unix.SYS_FCHMODAT2, arg, func(vm seccomp.ValueMatcher) error {
		out = append(out, reprOf(vm))
		return nil
	}); err != nil {
		t.Fatalf("ForSingleArgument(SYS_FCHMODAT2, %d): %v", arg, err)
	}
	return out
}

// TestEmbedderRulesAllowFchmodat2ForHostDirsOnly verifies that embedderRules
// permits fchmodat2(AT_SYMLINK_NOFOLLOW) on non-negative descriptors only when
// hostDirs is true.
func TestEmbedderRulesAllowFchmodat2ForHostDirsOnly(t *testing.T) {
	if embedderRules(Config{}, false, false).Has(unix.SYS_FCHMODAT2) {
		t.Fatal("embedderRules(hostDirs=false, volumes=false) must not allow fchmodat2")
	}
	if embedderRules(Config{}, false, true).Has(unix.SYS_FCHMODAT2) {
		t.Fatal("embedderRules(hostDirs=false, volumes=true) must not allow fchmodat2")
	}

	rules := embedderRules(Config{}, true, false)
	if !rules.Has(unix.SYS_FCHMODAT2) {
		t.Fatal("embedderRules(hostDirs=true, volumes=false) lacks fchmodat2")
	}
	for _, r := range fchmodat2ArgReprs(t, rules, 0) {
		if r != reprOf(seccomp.NonNegativeFD{}) {
			t.Fatalf("fchmodat2 dirfd matcher = %q, want NonNegativeFD", r)
		}
	}
	modes := fchmodat2ArgReprs(t, rules, 2)
	if len(modes) != 1 || !containsRepr(modes, seccomp.MaskedEqual(unix.S_ISUID, 0)) {
		t.Fatalf("fchmodat2 mode matchers = %v, want MaskedEqual(S_ISUID, 0)", modes)
	}
	flags := fchmodat2ArgReprs(t, rules, 3)
	if len(flags) != 1 || !containsRepr(flags, seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW)) {
		t.Fatalf("fchmodat2 flags matchers = %v, want only AT_SYMLINK_NOFOLLOW", flags)
	}
}

// TestEmbedderRulesAllowHelperChildReapAndKillForUnixForwardsOnly verifies that
// pre-lockdown helper reaping and forced-kill syscalls are added only when
// UnixForwards or extension helpers are configured, never open new pidfds, and
// compile cleanly when merged with systrap's waitid and wait4 rules.
func TestEmbedderRulesAllowHelperChildReapAndKillForUnixForwardsOnly(t *testing.T) {
	plain := embedderRules(Config{NetworkMode: NetModeNone}, false, false)
	for name, sysno := range map[string]uintptr{
		"waitid":            unix.SYS_WAITID,
		"wait4":             unix.SYS_WAIT4,
		"pidfd_send_signal": unix.SYS_PIDFD_SEND_SIGNAL,
		"kill":              unix.SYS_KILL,
		"pidfd_open":        unix.SYS_PIDFD_OPEN,
	} {
		if plain.Has(sysno) {
			t.Errorf("embedderRules without UnixForwards must not allow %s", name)
		}
	}

	withUF := embedderRules(Config{
		NetworkMode: NetModeNone,
		UnixForwards: []UnixForward{{
			GuestPath:  "/x.sock",
			HostSocket: "/tmp/nope.sock",
		}},
	}, false, false)
	for name, sysno := range map[string]uintptr{
		"waitid":            unix.SYS_WAITID,
		"wait4":             unix.SYS_WAIT4,
		"pidfd_send_signal": unix.SYS_PIDFD_SEND_SIGNAL,
	} {
		if !withUF.Has(sysno) {
			t.Errorf("embedderRules with UnixForwards lacks %s", name)
		}
	}
	for name, sysno := range map[string]uintptr{
		"kill":       unix.SYS_KILL,
		"pidfd_open": unix.SYS_PIDFD_OPEN,
	} {
		if withUF.Has(sysno) {
			t.Errorf("embedderRules with UnixForwards must not allow %s", name)
		}
	}

	wantWaitID := seccomp.Or{
		seccomp.PerArg{
			seccomp.EqualTo(unix.P_PIDFD),
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.WEXITED),
		},
		seccomp.And{
			seccomp.PerArg{
				seccomp.EqualTo(unix.P_PID),
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.WEXITED | unix.WNOWAIT),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.GreaterThan(0),
			},
		},
	}
	if got := withUF.Get(unix.SYS_WAITID); got.String() != wantWaitID.String() {
		t.Fatalf("SYS_WAITID rule = %s, want %s", got, wantWaitID)
	}
	wantWait4 := seccomp.And{
		seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.GreaterThan(0),
		},
	}
	if got := withUF.Get(unix.SYS_WAIT4); got.String() != wantWait4.String() {
		t.Fatalf("SYS_WAIT4 rule = %s, want %s", got, wantWait4)
	}
	wantPidfdSig := seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.EqualTo(unix.SIGKILL),
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
	}
	if got := withUF.Get(unix.SYS_PIDFD_SEND_SIGNAL); got.String() != wantPidfdSig.String() {
		t.Fatalf("SYS_PIDFD_SEND_SIGNAL rule = %s, want %s", got, wantPidfdSig)
	}

	extRules := helperChildSeccompRules([]int{12345})
	if !extRules.Has(unix.SYS_KILL) {
		t.Fatal("helperChildSeccompRules with helper PID lacks pinned SYS_KILL")
	}
	if extRules.Has(unix.SYS_PIDFD_OPEN) {
		t.Fatal("helperChildSeccompRules must never allow SYS_PIDFD_OPEN")
	}
	wantKill := seccomp.PerArg{
		seccomp.EqualTo(uintptr(12345)),
		seccomp.EqualTo(unix.SIGKILL),
	}
	if got := extRules.Get(unix.SYS_KILL); got.String() != wantKill.String() {
		t.Fatalf("SYS_KILL rule = %s, want %s", got, wantKill)
	}

	// Merging with systrap's existing SYS_WAITID and SYS_WAIT4 rules must build
	// a valid BPF program without optimizer conflicts.
	systrapLike := platform.StaticSeccompInfo{
		PlatformName: "systrap-like",
		Filters: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_WAIT4: seccomp.MatchAll{},
			unix.SYS_WAITID: seccomp.PerArg{
				seccomp.EqualTo(unix.P_PID),
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.WEXITED | unix.WNOHANG | unix.WNOWAIT),
			},
		}),
	}
	opt := config.Options{Platform: systrapLike}
	merged, deny := config.Rules(opt)
	merged.Merge(withUF)
	merged.Merge(extRules)
	program := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{Rules: deny},
			{Rules: merged, Action: seccomp.Allow},
			{Rules: rejectedRules(), Action: seccomp.ReturnError.Code(uint16(unix.EPERM))},
		},
		Options: config.SeccompOptions(opt),
	}
	if _, _, err := program.Build(); err != nil {
		t.Fatalf("seccomp Program.Build with helper child rules: %v", err)
	}
}
