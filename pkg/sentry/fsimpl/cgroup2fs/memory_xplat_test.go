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

package cgroup2fs

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"weak"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func parseMemoryStat(t *testing.T, text string) map[string]uint64 {
	t.Helper()
	fields := make(map[string]uint64)
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		key, value, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("memory.stat line %q has no value", line)
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			t.Fatalf("memory.stat line %q: %v", line, err)
		}
		if _, dup := fields[key]; dup {
			t.Fatalf("memory.stat lists %s twice", key)
		}
		fields[key] = n
	}
	return fields
}

func TestMemoryStatSumsToMemoryCurrent(t *testing.T) {
	// Each kind has its own power of two, so a kind that the stat omits or
	// counts twice changes the sum.
	s := usage.MemoryStats{System: 1, Anonymous: 2, PageCache: 4, Tmpfs: 8, Mapped: 16, Ramdiskfs: 32}
	const current = 1 + 2 + 4 + 8 + 16 + 32

	var buf bytes.Buffer
	memoryStatFor(s).writeTo(&buf)
	got := parseMemoryStat(t, buf.String())

	if sum := got["anon"] + got["file"] + got["kernel"]; sum != current {
		t.Errorf("anon + file + kernel = %d, want memory.current %d", sum, current)
	}
	if got["shmem"] != s.Tmpfs {
		t.Errorf("shmem = %d, want the tmpfs usage %d", got["shmem"], s.Tmpfs)
	}
	if got["file_mapped"] != s.Mapped {
		t.Errorf("file_mapped = %d, want the mapped usage %d", got["file_mapped"], s.Mapped)
	}
	if want := s.Anonymous + s.Tmpfs; got["inactive_anon"]+got["active_anon"] != want {
		t.Errorf("inactive_anon + active_anon = %d, want anon + shmem %d", got["inactive_anon"]+got["active_anon"], want)
	}
}

func TestMemoryStatListsTheFieldsThatContainerRuntimesRead(t *testing.T) {
	var buf bytes.Buffer
	memoryStatFor(usage.MemoryStats{}).writeTo(&buf)
	got := parseMemoryStat(t, buf.String())

	// containerd and runc read these keys from memory.stat. docker stats
	// subtracts inactive_file from memory.current.
	for _, key := range []string{
		"anon", "file", "kernel", "kernel_stack", "sock", "shmem", "file_mapped", "file_dirty",
		"file_writeback", "inactive_anon", "active_anon", "inactive_file", "active_file", "unevictable",
	} {
		if _, ok := got[key]; !ok {
			t.Errorf("memory.stat lacks %s", key)
		}
	}
}

func TestOOMVictims(t *testing.T) {
	groups := []*kernel.ThreadGroup{new(kernel.ThreadGroup), new(kernel.ThreadGroup), new(kernel.ThreadGroup)}
	const limit = 1000
	byID := func(cs ...oomCandidate) []oomCandidate { return cs }

	tests := []struct {
		name       string
		candidates []oomCandidate
		group      bool
		want       []int
	}{
		{name: "largest process only", candidates: byID(
			oomCandidate{group: groups[0], id: 1, rss: 10},
			oomCandidate{group: groups[1], id: 2, rss: 90},
			oomCandidate{group: groups[2], id: 3, rss: 50}), want: []int{1}},
		{name: "equal scores go to the lower ID whatever the input order", candidates: byID(
			oomCandidate{group: groups[2], id: 7, rss: 90},
			oomCandidate{group: groups[1], id: 4, rss: 90},
			oomCandidate{group: groups[0], id: 9, rss: 10}), want: []int{1}},
		{name: "a negative oom_score_adj protects the largest process", candidates: byID(
			oomCandidate{group: groups[0], id: 1, rss: 500, adj: -900},
			oomCandidate{group: groups[1], id: 2, rss: 200}), want: []int{1}},
		{name: "a positive oom_score_adj attracts the kill", candidates: byID(
			oomCandidate{group: groups[0], id: 1, rss: 500},
			oomCandidate{group: groups[1], id: 2, rss: 200, adj: 500}), want: []int{1}},
		{name: "every process with oom.group in ID order", candidates: byID(
			oomCandidate{group: groups[1], id: 2, rss: 5},
			oomCandidate{group: groups[0], id: 1, rss: 90}), group: true, want: []int{0, 1}},
		{name: "single process", candidates: byID(oomCandidate{group: groups[0], id: 1}), want: []int{0}},
		{name: "no process", want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []*kernel.ThreadGroup
			for _, v := range oomVictims(tc.candidates, tc.group, limit) {
				got = append(got, v.group)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("oomVictims = %d processes, want %d", len(got), len(tc.want))
			}
			for i := range got {
				if got[i] != groups[tc.want[i]] {
					t.Errorf("victim %d is group %d, want group %d", i, indexOf(groups, got[i]), tc.want[i])
				}
			}
		})
	}
}

func indexOf(groups []*kernel.ThreadGroup, g *kernel.ThreadGroup) int {
	for i := range groups {
		if groups[i] == g {
			return i
		}
	}
	return -1
}

func TestOOMGateKillsOnceUntilTheUsageDrops(t *testing.T) {
	var g oomGate
	steps := []struct {
		name    string
		over    bool
		pending int
		want    bool
	}{
		{"first overrun kills", true, 0, true},
		{"the victim still runs", true, 1, false},
		{"the victim left and the pages are not free yet", true, 0, false},
		{"usage drops under the limit", false, 0, false},
		{"a new overrun kills again", true, 0, true},
		{"tmpfs data keeps the usage over the limit, first check", true, 0, false},
		{"tmpfs data keeps the usage over the limit, second check", true, 0, true},
	}
	for _, st := range steps {
		if got := g.shouldKill(st.over, st.pending); got != st.want {
			t.Errorf("%s: shouldKill(over=%t, pending=%d) = %t, want %t", st.name, st.over, st.pending, got, st.want)
		}
	}
}

func TestUnreclaimableUsageIgnoresReclaimableAndFreedMemory(t *testing.T) {
	s := usage.MemoryStats{System: 1 << 20, Anonymous: 2, PageCache: 4 << 20, Tmpfs: 8, Mapped: 16 << 20, Ramdiskfs: 32}
	if got, want := unreclaimableUsage(s), uint64(2+8+32); got != want {
		t.Errorf("unreclaimableUsage = %d, want anonymous plus tmpfs plus ramdisk %d", got, want)
	}
}

type countingPlatform bool

func (c countingPlatform) CountsCgroupMemory() bool { return bool(c) }

func TestEnforcerSupported(t *testing.T) {
	tests := []struct {
		name     string
		platform any
		want     bool
	}{
		{"a platform without the method counts memory", struct{}{}, true},
		{"a platform that counts memory", countingPlatform(true), true},
		{"a platform that cannot count memory", countingPlatform(false), false},
	}
	for _, tc := range tests {
		if got := enforcerSupported(tc.platform); got != tc.want {
			t.Errorf("%s: enforcerSupported = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestOOMKillCountsInTheCgroupOfTheVictim(t *testing.T) {
	root := &memory{}
	pod := &memory{parent: root}
	victim := &memory{parent: pod}
	sibling := &memory{parent: pod}
	ctx := context.Background()

	// The pod passed its limit, and the kill ended a process of one child.
	pod.countOOMEvent(ctx)
	victim.countOOMKill(ctx)
	pod.countOOMGroupKill(ctx)

	for _, tc := range []struct {
		name                string
		m                   *memory
		oom, kill, groupOOM uint64
	}{
		{"root", root, 1, 1, 1},
		{"pod", pod, 1, 1, 1},
		{"victim", victim, 0, 1, 0},
		{"sibling", sibling, 0, 0, 0},
	} {
		if got := tc.m.oom.oom.Load(); got != tc.oom {
			t.Errorf("%s oom = %d, want %d", tc.name, got, tc.oom)
		}
		if got := tc.m.oom.oomKill.Load(); got != tc.kill {
			t.Errorf("%s oom_kill = %d, want %d", tc.name, got, tc.kill)
		}
		if got := tc.m.oom.oomGroupKill.Load(); got != tc.groupOOM {
			t.Errorf("%s oom_group_kill = %d, want %d", tc.name, got, tc.groupOOM)
		}
	}
}

func TestOOMGroupIsTheHighestGroupBelowTheLimitedCgroup(t *testing.T) {
	root := &memory{}
	pod := &memory{parent: root}
	ctrA := &memory{parent: pod}
	ctrB := &memory{parent: pod}
	nested := &memory{parent: ctrA}
	ctrA.oomGroup.Store(true)
	nested.oomGroup.Store(true)
	root.oomGroup.Store(true)

	if got := oomGroupOf(nested, pod); got != ctrA {
		t.Errorf("oomGroupOf(nested, pod) = %p, want the container %p", got, ctrA)
	}
	if got := oomGroupOf(ctrB, pod); got != nil {
		t.Errorf("oomGroupOf(ctrB, pod) = %p, want nil: a group above the limited cgroup does not count", got)
	}
	candidates := []oomCandidate{{id: 1, mem: nested}, {id: 2, mem: ctrA}, {id: 3, mem: ctrB}}
	var ids []kernel.ThreadID
	for _, c := range oomGroupMembers(candidates, ctrA) {
		ids = append(ids, c.id)
	}
	if !slices.Equal(ids, []kernel.ThreadID{1, 2}) {
		t.Errorf("members of the container group = %v, want [1 2]", ids)
	}
}

func TestMemoryEnforcerOptionsKeepSetFieldsAndFillTheRest(t *testing.T) {
	def := DefaultMemoryEnforcerOptions()
	if def.PollInterval != oomPollInterval || def.IdlePollInterval != oomIdlePollInterval || def.ScanRatio != oomScanRatio {
		t.Errorf("defaults = %+v, want the built-in constants", def)
	}
	got := MemoryEnforcerOptions{PollInterval: 50 * time.Millisecond, ScanRatio: 9}.withDefaults()
	if got.PollInterval != 50*time.Millisecond || got.ScanRatio != 9 || got.IdlePollInterval != oomIdlePollInterval {
		t.Errorf("options = %+v, want the set fields and the default idle interval", got)
	}
}

type fixedClock struct{}

func (fixedClock) Now() ktime.Time                     { return ktime.FromNanoseconds(1_700_000_000_000_000_000) }
func (fixedClock) NewTimer(ktime.Listener) ktime.Timer { panic("fixedClock has no timers") }

func newTestFilesystem(t *testing.T, opts MemoryEnforcerOptions) *filesystem {
	t.Helper()
	ctx := context.WithValues(context.Background(), map[any]any{ktime.CtxRealtimeClock: fixedClock{}})
	k := &kernel.Kernel{}
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	vfsfs, err := NewFilesystemWithMemoryOptions(opts)(ctx, k, vfsObj)
	if err != nil {
		t.Fatalf("NewFilesystemWithMemoryOptions: %v", err)
	}
	return vfsfs.Impl().(*filesystem)
}

func TestNewFilesystemKeepsTheOptionsOnTheFilesystem(t *testing.T) {
	want := MemoryEnforcerOptions{PollInterval: 3 * time.Millisecond, IdlePollInterval: 7 * time.Millisecond, ScanRatio: 2}
	if got := newTestFilesystem(t, want).memEnforcer.opts; got != want {
		t.Errorf("enforcer options = %+v, want %+v", got, want)
	}
	if got := newTestFilesystem(t, MemoryEnforcerOptions{}).memEnforcer.opts.withDefaults(); got != DefaultMemoryEnforcerOptions() {
		t.Errorf("enforcer options of a zero value = %+v, want the defaults", got)
	}
}

// TestFilesystemsAreFreeAfterTheLastReference creates many filesystems, as
// many sandboxes do, and drops them. No package-level value may keep one, or a
// host that creates sandboxes in a loop would hold the memory of every kernel.
func TestFilesystemsAreFreeAfterTheLastReference(t *testing.T) {
	const count = 64
	var refs []weak.Pointer[filesystem]
	for range count {
		refs = append(refs, weak.Make(newTestFilesystem(t, MemoryEnforcerOptions{PollInterval: time.Millisecond})))
	}
	for range 5 {
		runtime.GC()
	}
	leaked := 0
	for _, r := range refs {
		if r.Value() != nil {
			leaked++
		}
	}
	if leaked != 0 {
		t.Errorf("%d of %d filesystems stay reachable after the last reference is gone", leaked, count)
	}
}

// Property: parseMemoryLimit matches Linux page_counter_memparse across zero,
// page rounding, unit suffixes, signs, malformed strings, and int64/uint64
// overflow clamping to math.MaxInt64.
// Distinct fault: accepting "+4096"/"-0", failing instead of clamping on
// uint64/shift overflow ("8E", "16E", MaxUint64+1), or MaxInt64-1 vs MaxInt64
// rounding discontinuity.
func TestParseMemoryLimitBoundaryMatrix(t *testing.T) {
	page := int64(hostarch.PageSize)
	tests := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{in: "0", want: 0},
		{in: "1", want: 0},
		{in: strconv.FormatInt(page-1, 10), want: 0},
		{in: strconv.FormatInt(page, 10), want: page},
		{in: strconv.FormatInt(page+1, 10), want: page},
		{in: "4K", want: 4096},
		{in: "4KiB", want: 4096},
		{in: "64M", want: 64 << 20},
		{in: "1GiB", want: 1 << 30},
		{in: "max", want: math.MaxInt64},
		{in: "8E", want: math.MaxInt64},
		{in: "16E", want: math.MaxInt64},
		{in: strconv.FormatInt(math.MaxInt64-1, 10), want: math.MaxInt64},
		{in: strconv.FormatInt(math.MaxInt64, 10), want: math.MaxInt64},
		{in: strconv.FormatUint(math.MaxUint64, 10), want: math.MaxInt64},
		{in: "18446744073709551616", want: math.MaxInt64},
		{in: "999999999999999999999999999999", want: math.MaxInt64},
		{in: "+4096", wantErr: true},
		{in: "-1", wantErr: true},
		{in: "-0", wantErr: true},
		{in: "", wantErr: true},
		{in: "K", wantErr: true},
		{in: "10X", wantErr: true},
		{in: "18446744073709551616X", wantErr: true},
		{in: "1 0", wantErr: true},
	}
	for _, tc := range tests {
		got, err := parseMemoryLimit(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseMemoryLimit(%q) = (%d, nil), want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseMemoryLimit(%q) error = %v, want %d", tc.in, err, tc.want)
			continue
		}
		if got != tc.want {
			t.Errorf("parseMemoryLimit(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func readCgroupFile(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path string) string {
	t.Helper()
	fd := openCgroupRead(t, ctx, vfsObj, creds, root, path)
	defer fd.DecRef(ctx)
	return readAllFD(t, ctx, fd)
}

func writeCgroupCtxErr(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path, data string) error {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		return err
	}
	defer fd.DecRef(ctx)
	_, err = fd.Write(ctx, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
	return err
}

func statCgroupMode(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path string) linux.FileMode {
	t.Helper()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	st, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("StatAt(%s): %v", path, err)
	}
	return linux.FileMode(st.Mode) & 0777
}

func assertCgroupENOENT(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path string) {
	t.Helper()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	if _, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{}); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("StatAt(%s) = %v, want ENOENT", path, err)
	}
}

// Property: Non-root memory cgroups expose memory.min, memory.low,
// memory.swap.{max,high,current,peak,events}, and non-hierarchical
// memory.events.local with exact Linux permissions, root absence, page-aligned
// writes, no memEnforcer arming on passive limits, nsdelegate enforcement, and
// clean removal/reset on -memory/+memory.
// Distinct fault: ENOENT on kubelet memory.min/low/swap writes, hierarchical
// bleed into parent memory.events.local, or leaking inodes on controller disable.
func TestMemoryMinLowSwapAndLocalEventsLifecycle(t *testing.T) {
	k, task, root := bootTestKernelWithInitTask(t, MemoryEnforcerOptions{PollInterval: 50 * time.Millisecond})
	sctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(sctx)
	vfsObj := k.VFS()
	fs := k.Cgroup2FS().(*filesystem)
	t.Cleanup(fs.releaseXplat)

	// Root cgroup must NOT expose non-root memory files.
	for _, name := range []string{
		"memory.min", "memory.low",
		"memory.swap.max", "memory.swap.high", "memory.swap.current", "memory.swap.peak", "memory.swap.events",
		"memory.events.local",
	} {
		assertCgroupENOENT(t, sctx, vfsObj, creds, root, "/cgroup/"+name)
	}

	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/cgroup.subtree_control", "+memory +cpu +cpuset\n")
	for _, dir := range []string{"/cgroup/pod", "/cgroup/pod/child"} {
		if err := vfsObj.MkdirAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(dir)}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("MkdirAt(%s): %v", dir, err)
		}
		if dir == "/cgroup/pod" {
			writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/cgroup.subtree_control", "+memory\n")
		}
	}

	// Verify defaults and permissions on /cgroup/pod.
	for _, tc := range []struct {
		name string
		want string
		perm linux.FileMode
	}{
		{"memory.min", "0\n", 0644},
		{"memory.low", "0\n", 0644},
		{"memory.swap.max", "max\n", 0644},
		{"memory.swap.high", "max\n", 0644},
		{"memory.swap.current", "0\n", 0444},
		{"memory.swap.peak", "0\n", 0444},
		{"memory.swap.events", "high 0\nmax 0\nfail 0\n", 0444},
		{"memory.events.local", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\nsock_throttled 0\n", 0444},
	} {
		p := "/cgroup/pod/" + tc.name
		if got := statCgroupMode(t, sctx, vfsObj, creds, root, p); got != tc.perm {
			t.Errorf("%s perm = %#o, want %#o", p, got, tc.perm)
		}
		if got := readCgroupFile(t, sctx, vfsObj, creds, root, p); got != tc.want {
			t.Errorf("%s default = %q, want %q", p, got, tc.want)
		}
	}

	// Page-aligned writes, suffix writes, max, reset to 0, and non-inheritance.
	for _, file := range []string{"memory.min", "memory.low"} {
		p := "/cgroup/pod/" + file
		for _, tc := range []struct{ in, want string }{
			{"1\n", "0\n"},
			{"4096\n", "4096\n"},
			{"4097\n", "4096\n"},
			{"64M\n", strconv.FormatInt(64<<20, 10) + "\n"},
			{"max\n", "max\n"},
			{"0\n", "0\n"},
			{"8192\n", "8192\n"},
		} {
			writeCgroupFile(t, sctx, vfsObj, creds, root, p, tc.in)
			if got := readCgroupFile(t, sctx, vfsObj, creds, root, p); got != tc.want {
				t.Errorf("%s after write %q = %q, want %q", p, tc.in, got, tc.want)
			}
		}
		for _, bad := range []string{"-1\n", "+4096\n", "abc\n", "", strings.Repeat("1", 1025)} {
			if err := writeCgroupCtxErr(sctx, vfsObj, creds, root, p, bad); !errors.Is(err, linuxerr.EINVAL) {
				t.Errorf("%s write %q err = %v, want EINVAL", p, bad, err)
			}
		}
		if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/"+file); got != "0\n" {
			t.Errorf("child %s inherited parent value %q, want \"0\\n\"", file, got)
		}
	}

	// Swap limits accept writes and round-trip.
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/memory.swap.max", "0\n")
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/memory.swap.high", "16M\n")
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/memory.swap.max"); got != "0\n" {
		t.Errorf("memory.swap.max = %q, want \"0\\n\"", got)
	}
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/memory.swap.high"); got != strconv.FormatInt(16<<20, 10)+"\n" {
		t.Errorf("memory.swap.high = %q", got)
	}

	// Passive limits MUST NOT arm the memory enforcer goroutine.
	if fs.memEnforcer.running.Load() {
		t.Fatal("passive memory.min/low/swap writes erroneously armed memEnforcer")
	}

	// memory.events.local counts ONLY local events, while memory.events counts hierarchically.
	rawPod, _ := fs.FindCgroup(sctx, "/pod")
	rawChild, _ := fs.FindCgroup(sctx, "/pod/child")
	_, childMem := podControllers(rawChild.(*cgroup))
	childMem.countOOMEvent(sctx)
	childMem.countOOMKill(sctx)
	childMem.countOOMGroupKill(sctx)

	wantEvent := "low 0\nhigh 0\nmax 1\noom 1\noom_kill 1\noom_group_kill 1\nsock_throttled 0\n"
	wantZero := "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\nsock_throttled 0\n"
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/memory.events"); got != wantEvent {
		t.Errorf("child memory.events =\n%s\nwant:\n%s", got, wantEvent)
	}
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/memory.events.local"); got != wantEvent {
		t.Errorf("child memory.events.local =\n%s\nwant:\n%s", got, wantEvent)
	}
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/memory.events"); got != wantEvent {
		t.Errorf("parent memory.events =\n%s\nwant:\n%s", got, wantEvent)
	}
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/memory.events.local"); got != wantZero {
		t.Errorf("parent memory.events.local leaked child OOM events:\n%s", got)
	}

	// Hold an open FD to /cgroup/pod/child/memory.min, disable -memory, verify
	// ENODEV on stale FD read, ENOENT on lookup, and reset to 0 on re-enable.
	staleFD := openCgroupRead(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/memory.min")
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/memory.min", "4096\n")
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/cgroup.subtree_control", "-memory\n")
	var scratch [64]byte
	if _, err := staleFD.PRead(sctx, usermem.BytesIOSequence(scratch[:]), 0, vfs.ReadOptions{}); !errors.Is(err, linuxerr.ENODEV) {
		t.Errorf("stale FD PRead after -memory = %v, want ENODEV", err)
	}
	staleFD.DecRef(sctx)
	for _, name := range []string{
		"memory.min", "memory.low",
		"memory.swap.max", "memory.swap.high", "memory.swap.current", "memory.swap.peak", "memory.swap.events",
		"memory.events.local",
	} {
		assertCgroupENOENT(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/"+name)
	}
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/cgroup.subtree_control", "+memory\n")
	if got := readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/pod/child/memory.min"); got != "0\n" {
		t.Errorf("memory.min after -memory/+memory = %q, want \"0\\n\"", got)
	}

	// nsdelegate enforcement: a process inside a non-init cgroup namespace
	// rooted at /pod cannot write non-delegatable files on /pod itself.
	fs.nsDelegate.Store(true)
	podNS := k.NewCgroupNamespace(sctx, rawPod, k.RootUserNamespace())
	defer podNS.DecRef(sctx)
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	fdTable := k.NewFDTable()
	mntns := task.MountNamespace()
	mntns.IncRef()
	podTG, _, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		PIDNamespace:         k.RootPIDNamespace(),
		CgroupNamespace:      podNS,
		Origin:               kernel.OriginExec,
	})
	fdTable.DecRef(sctx)
	if err != nil {
		t.Fatalf("CreateProcess(podNS): %v", err)
	}
	nsCtx := podTG.Leader().AsyncContext()
	for _, name := range []string{"memory.min", "memory.low", "memory.swap.max", "memory.swap.high", "cpu.max.burst", "cpu.idle"} {
		if err := writeCgroupCtxErr(nsCtx, vfsObj, creds, root, "/cgroup/pod/"+name, "0\n"); !errors.Is(err, linuxerr.EPERM) {
			t.Errorf("nsdelegate write to /cgroup/pod/%s = %v, want EPERM", name, err)
		}
	}
	fs.nsDelegate.Store(false)
}

// Property: For every supported controller (cpu, memory, pids, cpuset, io),
// every interface file created by populateInterfaceFiles is removed by
// removeInterfaceFiles, leaving zero leaked inodes.
// Distinct fault: adding a file to xplatInterfaceFiles without matching removal.
func TestAllControllersPopulateRemoveParity(t *testing.T) {
	k, _, root := bootTestKernelWithInitTask(t, MemoryEnforcerOptions{})
	sctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(sctx)
	vfsObj := k.VFS()
	fs := k.Cgroup2FS().(*filesystem)
	t.Cleanup(fs.releaseXplat)

	if err := vfsObj.MkdirAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/cgroup/parity")}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt: %v", err)
	}
	listDir := func(path string) []string {
		t.Helper()
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
		fd, err := vfsObj.OpenAt(sctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", path, err)
		}
		defer fd.DecRef(sctx)
		var names []string
		if err := fd.IterDirents(sctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			if d.Name != "." && d.Name != ".." {
				names = append(names, d.Name)
			}
			return nil
		})); err != nil {
			t.Fatalf("IterDirents(%s): %v", path, err)
		}
		slices.Sort(names)
		return names
	}

	baseline := listDir("/cgroup/parity")
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/cgroup.subtree_control", "+cpu +memory +pids +cpuset +io\n")
	withAll := listDir("/cgroup/parity")
	if len(withAll) <= len(baseline) {
		t.Fatalf("enabling all controllers did not add interface files: baseline=%v withAll=%v", baseline, withAll)
	}
	writeCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/cgroup.subtree_control", "-cpu -memory -pids -cpuset -io\n")
	afterDisable := listDir("/cgroup/parity")
	if !slices.Equal(afterDisable, baseline) {
		t.Fatalf("controller disable leaked or lost files:\n got:  %v\n want: %v", afterDisable, baseline)
	}
}

func TestRootMemoryStatUsesThrottledScan(t *testing.T) {
	k, _, root := bootTestKernelWithInitTask(t, MemoryEnforcerOptions{})
	sctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(sctx)
	vfsObj := k.VFS()
	fs := k.Cgroup2FS().(*filesystem)
	t.Cleanup(fs.releaseXplat)

	// Allocate and touch one page so even Linux (whose backing file tracks
	// committed blocks) must run a residency scan on the next UpdateUsage(nil).
	mf := k.MemoryFile()
	fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("MemoryFile.Allocate: %v", err)
	}
	defer mf.DecRef(fr)
	bs, err := mf.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MemoryFile.MapInternal: %v", err)
	}
	bs.Head().ToSlice()[0] = 0x5a

	if delay := mf.CommitScanDelay(); delay != 0 {
		t.Fatalf("initial CommitScanDelay = %v, want 0", delay)
	}
	var (
		raw   string
		delay time.Duration
	)
	for attempt := range 3 {
		start := time.Now()
		raw = readCgroupFile(t, sctx, vfsObj, creds, root, "/cgroup/memory.stat")
		delay = mf.CommitScanDelay()
		elapsed := time.Since(start)
		if delay > 0 || elapsed < linux.ClockTick || attempt == 2 {
			break
		}
		// Retry with a fresh touched page if the runner stalled past the
		// 10 ms linux.ClockTick window between UpdateUsage and CommitScanDelay.
		extraFR, aerr := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
		if aerr != nil {
			t.Fatalf("retry MemoryFile.Allocate: %v", aerr)
		}
		defer mf.DecRef(extraFR)
		ebs, merr := mf.MapInternal(extraFR, hostarch.ReadWrite)
		if merr != nil {
			t.Fatalf("retry MemoryFile.MapInternal: %v", merr)
		}
		ebs.Head().ToSlice()[0] = 0x5b
	}
	got := parseMemoryStat(t, raw)
	if got["anon"] < uint64(hostarch.PageSize) {
		t.Fatalf("root memory.stat anon = %d, want at least %d", got["anon"], hostarch.PageSize)
	}
	if delay <= 0 {
		t.Fatalf("CommitScanDelay after reading root memory.stat = %v, want > 0 (throttled UpdateUsage(nil))", delay)
	}
}
