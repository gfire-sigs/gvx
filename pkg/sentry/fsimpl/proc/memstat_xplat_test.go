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

package proc

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	memStatMiB = 1 << 20
	memStatGiB = 1 << 30
)

// memStatVMStatNames lists the counters of /proc/vmstat in their order.
var memStatVMStatNames = []string{
	"nr_free_pages",
	"nr_zone_inactive_anon",
	"nr_zone_active_anon",
	"nr_zone_inactive_file",
	"nr_zone_active_file",
	"nr_zone_unevictable",
	"nr_zone_write_pending",
	"nr_mlock",
	"nr_inactive_anon",
	"nr_active_anon",
	"nr_inactive_file",
	"nr_active_file",
	"nr_unevictable",
	"nr_anon_pages",
	"nr_mapped",
	"nr_file_pages",
	"nr_dirty",
	"nr_writeback",
	"nr_shmem",
	"workingset_refault_anon",
	"workingset_refault_file",
	"workingset_activate_anon",
	"workingset_activate_file",
	"pgpgin",
	"pgpgout",
	"pswpin",
	"pswpout",
	"pgfault",
	"pgmajfault",
	"pgrefill",
	"pgsteal_kswapd",
	"pgsteal_direct",
	"pgscan_kswapd",
	"pgscan_direct",
	"pgscan_direct_throttle",
	"oom_kill",
}

// memStatZeroNames lists the counters of /proc/vmstat that gvx reads as zero.
// They are the event counters and the lists of memory that gvx does not model.
var memStatZeroNames = []string{
	"nr_zone_inactive_anon",
	"nr_zone_unevictable",
	"nr_mlock",
	"nr_inactive_anon",
	"nr_unevictable",
	"workingset_refault_anon",
	"workingset_refault_file",
	"workingset_activate_anon",
	"workingset_activate_file",
	"pgpgin",
	"pgpgout",
	"pswpin",
	"pswpout",
	"pgfault",
	"pgmajfault",
	"pgrefill",
	"pgsteal_kswapd",
	"pgsteal_direct",
	"pgscan_kswapd",
	"pgscan_direct",
	"pgscan_direct_throttle",
	"oom_kill",
}

// memStatPage is the host page size as a uint64. The page size is a variable on
// arm64, so the tests cannot take it as a constant.
var memStatPage = uint64(hostarch.PageSize)

// memStatChargeGrowth lists the counters of /proc/vmstat that the charge of
// TestMemStatVMStatValues raises, in pages. The charge is 8 MiB of anonymous
// memory, 4 MiB of tmpfs, and 2 MiB of page cache. The counters that are not
// listed here, and not in memStatZeroNames, do not change, except for
// nr_free_pages, which falls by the whole charge.
var memStatChargeGrowth = map[string]uint64{
	"nr_anon_pages":         12 * memStatMiB / memStatPage,
	"nr_active_anon":        12 * memStatMiB / memStatPage,
	"nr_zone_active_anon":   12 * memStatMiB / memStatPage,
	"nr_mapped":             2 * memStatMiB / memStatPage,
	"nr_file_pages":         6 * memStatMiB / memStatPage,
	"nr_active_file":        1 * memStatMiB / memStatPage,
	"nr_zone_active_file":   1 * memStatMiB / memStatPage,
	"nr_inactive_file":      1 * memStatMiB / memStatPage,
	"nr_zone_inactive_file": 1 * memStatMiB / memStatPage,
	"nr_shmem":              4 * memStatMiB / memStatPage,
}

// memStatAndroid starts an Android guest whose reported memory is total. It
// mounts procfs on the guest.
func memStatAndroid(t *testing.T, total uint64) (*pxFixture, context.Context, vfs.VirtualDentry) {
	t.Helper()
	f, ctx, root := pressureAndroid(t)
	f.k.SetReportedMemory(total)
	return f, ctx, root
}

// memStatCharge adds size bytes of kind to the accounting of f. The host decides
// which pages are committed, so a test sets the accounting directly. The values
// then do not depend on the host.
func memStatCharge(f *pxFixture, kind usage.MemoryKind, size uint64) {
	f.k.MemoryFile().Accounting().Inc(size, kind, 0)
}

// memStatLines splits the text of a procfs file into lines. The final newline
// does not start an extra line.
func memStatLines(text string) []string {
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// memStatVMStat parses the text of /proc/vmstat. Each line holds one name, one
// space, and one decimal value. A name appears only once.
func memStatVMStat(t *testing.T, text string) map[string]uint64 {
	t.Helper()
	got := make(map[string]uint64)
	for _, line := range memStatLines(text) {
		name, value, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("/proc/vmstat line %q, want a name and a value", line)
		}
		v, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			t.Fatalf("/proc/vmstat line %q: value is not decimal: %v", line, err)
		}
		if _, dup := got[name]; dup {
			t.Fatalf("/proc/vmstat name %q appears twice", name)
		}
		got[name] = v
	}
	return got
}

// TestMemStatAndroidOnly verifies that /proc/vmstat and /proc/zoneinfo exist only
// in an Android guest. The flag is set after the first mount, so one kernel
// shows both cases.
func TestMemStatAndroidOnly(t *testing.T) {
	f := newPxFixture(t)
	ctx, root := pressureMount(t, f)
	for _, path := range []string{"/vmstat", "/zoneinfo"} {
		if err := pressureOpenErr(ctx, f, root, path); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("guest without Android: OpenAt(%s) err = %v, want ENOENT", path, err)
		}
	}

	f.k.SetAndroidGuest()
	ctx, root = pressureMount(t, f)
	for _, path := range []string{"/vmstat", "/zoneinfo"} {
		if err := pressureOpenErr(ctx, f, root, path); err != nil {
			t.Errorf("Android guest: OpenAt(%s) err = %v, want nil", path, err)
		}
	}
}

// TestMemStatVMStatFields verifies that /proc/vmstat has each counter once, in
// order, on one line each.
func TestMemStatVMStatFields(t *testing.T) {
	f, ctx, root := memStatAndroid(t, memStatGiB)
	text := readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/vmstat")
	lines := memStatLines(text)
	if len(lines) != len(memStatVMStatNames) {
		t.Fatalf("/proc/vmstat has %d lines, want %d", len(lines), len(memStatVMStatNames))
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, memStatVMStatNames[i]+" ") {
			t.Errorf("/proc/vmstat line %d = %q, want counter %q", i+1, line, memStatVMStatNames[i])
		}
	}
	if got := memStatVMStat(t, text); len(got) != len(memStatVMStatNames) {
		t.Errorf("/proc/vmstat has %d distinct counters, want %d", len(got), len(memStatVMStatNames))
	}
}

// TestMemStatVMStatValues verifies that a charge moves the counters of /proc/vmstat
// by the pages of the charge. The charge is 8 MiB of anonymous memory, 4 MiB of
// tmpfs, and 2 MiB of page cache, in a sandbox of 1 GiB. The counters that the
// charge does not move keep their values, and the zero counters stay zero.
func TestMemStatVMStatValues(t *testing.T) {
	f, ctx, root := memStatAndroid(t, memStatGiB)
	base := memStatVMStat(t, readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/vmstat"))
	memStatCharge(f, usage.Anonymous, 8*memStatMiB)
	memStatCharge(f, usage.Tmpfs, 4*memStatMiB)
	memStatCharge(f, usage.PageCache, 2*memStatMiB)
	got := memStatVMStat(t, readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/vmstat"))
	dirty, writeback := usage.DirtyMemoryAccounting.Copy()
	page := memStatPage
	for _, name := range memStatVMStatNames {
		var want uint64
		switch {
		case name == "nr_dirty":
			want = dirty / page
		case name == "nr_writeback":
			want = writeback / page
		case name == "nr_zone_write_pending":
			want = (dirty + writeback) / page
		case slices.Contains(memStatZeroNames, name):
			want = 0
		case name == "nr_free_pages":
			want = base[name] - 14*memStatMiB/page
		default:
			want = base[name] + memStatChargeGrowth[name]
		}
		if got[name] != want {
			t.Errorf("/proc/vmstat %s = %d, want %d", name, got[name], want)
		}
	}
}

// TestMemStatZoneInfoLayout verifies the layout of /proc/zoneinfo in a sandbox of
// 1 GiB. The sandbox has 262144 pages. The watermarks are 13107 pages (5%),
// 19660 pages (7.5%), and 26214 pages (10%).
func TestMemStatZoneInfoLayout(t *testing.T) {
	f, ctx, root := memStatAndroid(t, memStatGiB)
	free := memStatVMStat(t, readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/vmstat"))["nr_free_pages"]
	text := readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/zoneinfo")
	want := []string{
		"Node 0, zone   Normal",
		fmt.Sprintf("  pages free     %d", free),
		"        boost    0",
		"        min      13107",
		"        low      19660",
		"        high     26214",
		"        spanned  262144",
		"        present  262144",
		"        managed  262144",
		"        cma      0",
		"        protection: (0, 0, 0, 0, 0)",
		fmt.Sprintf("      nr_free_pages %d", free),
	}
	if got := memStatLines(text); !slices.Equal(got, want) {
		t.Errorf("/proc/zoneinfo lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestMemStatTwoSandboxes verifies that two sandboxes in one test binary keep their own
// memory. The first sandbox has 1 GiB. The second has 2 GiB and gets a charge of
// 8 MiB of anonymous memory. The charge moves only the second sandbox.
func TestMemStatTwoSandboxes(t *testing.T) {
	f1, ctx1, root1 := memStatAndroid(t, memStatGiB)
	f2, ctx2, root2 := memStatAndroid(t, 2*memStatGiB)
	anon := func(f *pxFixture, ctx context.Context, root vfs.VirtualDentry) uint64 {
		t.Helper()
		return memStatVMStat(t, readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/vmstat"))["nr_anon_pages"]
	}
	base1 := anon(f1, ctx1, root1)
	base2 := anon(f2, ctx2, root2)
	memStatCharge(f2, usage.Anonymous, 8*memStatMiB)
	if got := anon(f1, ctx1, root1); got != base1 {
		t.Errorf("first sandbox: nr_anon_pages = %d, want %d (unchanged)", got, base1)
	}
	if got, want := anon(f2, ctx2, root2), base2+8*memStatMiB/memStatPage; got != want {
		t.Errorf("second sandbox: nr_anon_pages = %d, want %d", got, want)
	}
	zone1 := memStatLines(readProcPath(t, ctx1, f1.k.VFS(), f1.creds, root1, "/zoneinfo"))
	if !slices.Contains(zone1, "        spanned  262144") {
		t.Errorf("first sandbox: /proc/zoneinfo has no spanned line for 262144 pages")
	}
	zone2 := memStatLines(readProcPath(t, ctx2, f2.k.VFS(), f2.creds, root2, "/zoneinfo"))
	if !slices.Contains(zone2, "        spanned  524288") {
		t.Errorf("second sandbox: /proc/zoneinfo has no spanned line for 524288 pages")
	}
}

// TestMemStatDirtyIsNotProcessWide verifies that /proc/vmstat reports no dirty or
// writeback memory, although the process-wide accounting holds some. The
// accounting spans every sandbox of the process, so a sandbox reports zero
// (AGENTS.md section 6). /proc/meminfo keeps the process-wide totals.
func TestMemStatDirtyIsNotProcessWide(t *testing.T) {
	f, ctx, root := memStatAndroid(t, memStatGiB)
	usage.DirtyMemoryAccounting.IncDirty(8 * memStatMiB)
	usage.DirtyMemoryAccounting.IncWriteback(4 * memStatMiB)
	t.Cleanup(func() {
		usage.DirtyMemoryAccounting.DecDirty(8 * memStatMiB)
		usage.DirtyMemoryAccounting.DecWriteback(4 * memStatMiB)
	})
	vm := memStatVMStat(t, readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/vmstat"))
	for _, name := range []string{"nr_dirty", "nr_writeback", "nr_zone_write_pending"} {
		if got := vm[name]; got != 0 {
			t.Errorf("/proc/vmstat %s = %d, want 0", name, got)
		}
	}
	found := false
	for _, line := range memStatLines(readProcPath(t, ctx, f.k.VFS(), f.creds, root, "/meminfo")) {
		if strings.HasPrefix(line, "Dirty:") {
			found = true
			if fields := strings.Fields(line); len(fields) != 3 || fields[1] != "8192" {
				t.Errorf("/proc/meminfo line %q, want Dirty of 8192 kB", line)
			}
		}
	}
	if !found {
		t.Errorf("/proc/meminfo has no Dirty line")
	}
}
