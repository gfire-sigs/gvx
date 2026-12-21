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
	"bytes"
	"fmt"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// memStat holds the memory of one sandbox, in bytes. Each value comes from the
// same source as the matching line of /proc/meminfo.
type memStat struct {
	// total is MemTotal.
	total uint64
	// free is MemFree.
	free uint64
	// anon is AnonPages. It counts anonymous memory and tmpfs.
	anon uint64
	// file is Mapped. It counts the page cache and the mapped files.
	file uint64
	// tmpfs is Shmem.
	tmpfs uint64
	// dirty is Dirty.
	dirty uint64
	// writeback is Writeback.
	writeback uint64
}

// readMemStat returns the memory of k. A nil kernel, or a kernel without a
// memory file, returns zero values.
func readMemStat(k *kernel.Kernel) memStat {
	if k == nil {
		return memStat{}
	}
	mf := k.MemoryFile()
	if mf == nil {
		return memStat{}
	}
	_ = mf.UpdateUsage(nil) // Best effort, as /proc/meminfo does.
	snapshot, used := mf.Accounting().Copy()
	total := usage.TotalMemory(mf.TotalSize(), used)
	if reported, ok := k.ReportedMemory(); ok {
		total = reported
	}
	var free uint64
	if used < total {
		free = total - used
	}
	dirty, writeback := usage.DirtyMemoryAccounting.Copy()
	return memStat{
		total:     total,
		free:      free,
		anon:      snapshot.Anonymous + snapshot.Tmpfs,
		file:      snapshot.PageCache + snapshot.Mapped,
		tmpfs:     snapshot.Tmpfs,
		dirty:     dirty,
		writeback: writeback,
	}
}

// memStatPages returns the number of whole pages in n bytes.
func memStatPages(n uint64) uint64 {
	return n / uint64(hostarch.PageSize)
}

// memCounter is one named value of a procfs file.
type memCounter struct {
	name  string
	value uint64
}

// vmstatCounters returns the counters of /proc/vmstat for the memory m, in the
// order of the file. The event counters are zero, because gvx records no
// reclaim, swap, or fault events.
func vmstatCounters(m memStat) []memCounter {
	// The file memory splits in half between the active and the inactive list,
	// as /proc/meminfo does. gvx has no real list.
	activeFile := hostarch.PageRoundDown(m.file / 2)
	inactiveFile := m.file - activeFile
	free := memStatPages(m.free)
	anon := memStatPages(m.anon)
	active := memStatPages(activeFile)
	inactive := memStatPages(inactiveFile)
	return []memCounter{
		{"nr_free_pages", free},
		{"nr_zone_inactive_anon", 0},
		{"nr_zone_active_anon", anon},
		{"nr_zone_inactive_file", inactive},
		{"nr_zone_active_file", active},
		{"nr_zone_unevictable", 0},
		{"nr_zone_write_pending", memStatPages(m.dirty + m.writeback)},
		{"nr_mlock", 0},
		{"nr_inactive_anon", 0},
		{"nr_active_anon", anon},
		{"nr_inactive_file", inactive},
		{"nr_active_file", active},
		{"nr_unevictable", 0},
		{"nr_anon_pages", anon},
		{"nr_mapped", memStatPages(m.file)},
		{"nr_file_pages", memStatPages(m.file + m.tmpfs)},
		{"nr_dirty", memStatPages(m.dirty)},
		{"nr_writeback", memStatPages(m.writeback)},
		{"nr_shmem", memStatPages(m.tmpfs)},
		{"workingset_refault_anon", 0},
		{"workingset_refault_file", 0},
		{"workingset_activate_anon", 0},
		{"workingset_activate_file", 0},
		{"pgpgin", 0},
		{"pgpgout", 0},
		{"pswpin", 0},
		{"pswpout", 0},
		{"pgfault", 0},
		{"pgmajfault", 0},
		{"pgrefill", 0},
		{"pgsteal_kswapd", 0},
		{"pgsteal_direct", 0},
		{"pgscan_kswapd", 0},
		{"pgscan_direct", 0},
		{"pgscan_direct_throttle", 0},
		{"oom_kill", 0},
	}
}

// writeVMStat writes /proc/vmstat for the memory m. Each line holds one name and
// one value, separated by one space.
func writeVMStat(buf *bytes.Buffer, m memStat) {
	for _, c := range vmstatCounters(m) {
		fmt.Fprintf(buf, "%s %d\n", c.name, c.value)
	}
}

// writeZoneInfo writes /proc/zoneinfo for the memory m. The sandbox has one
// zone, Normal, which holds all of its memory. The watermarks are 5%, 7.5%, and
// 10% of the pages of MemTotal. lmkd then sees a breach before the sandbox runs
// out of memory.
func writeZoneInfo(buf *bytes.Buffer, m memStat) {
	pages := memStatPages(m.total)
	free := memStatPages(m.free)
	zone := []memCounter{
		{"boost", 0},
		{"min", pages * 5 / 100},
		{"low", pages * 15 / 200},
		{"high", pages * 10 / 100},
		{"spanned", pages},
		{"present", pages},
		{"managed", pages},
		{"cma", 0},
	}
	fmt.Fprintf(buf, "Node 0, zone   Normal\n")
	fmt.Fprintf(buf, "  pages free     %d\n", free)
	for _, z := range zone {
		fmt.Fprintf(buf, "        %-9s%d\n", z.name, z.value)
	}
	fmt.Fprintf(buf, "        protection: (0, 0, 0, 0, 0)\n")
	fmt.Fprintf(buf, "      nr_free_pages %d\n", free)
}

// vmstatData implements vfs.DynamicBytesSource for /proc/vmstat. The file exists
// only in an Android guest.
type vmstatData struct {
	dynamicBytesFileSetAttr
}

var _ dynamicInode = (*vmstatData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (*vmstatData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	writeVMStat(buf, readMemStat(kernel.KernelFromContext(ctx)))
	return nil
}

// zoneinfoData implements vfs.DynamicBytesSource for /proc/zoneinfo. The file
// exists only in an Android guest.
type zoneinfoData struct {
	dynamicBytesFileSetAttr
}

var _ dynamicInode = (*zoneinfoData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (*zoneinfoData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	writeZoneInfo(buf, readMemStat(kernel.KernelFromContext(ctx)))
	return nil
}
