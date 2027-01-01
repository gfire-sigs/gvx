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

//go:build linux && amd64 && !cgo

package kvm

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/selfmaps"
)

const deferredMmapChildEnv = "GVX_TEST_KVM_DEFERRED_MMAP_CHILD"

func TestPhysicalIntersectionsHandlesMergedHolesAndMMIO(t *testing.T) {
	regions := []physicalRegion{
		{
			region:   region{virtual: 0x1000, length: 0x3000}, // [0x1000, 0x4000)
			physical: 0x100001000,
		},
		// Hole at [0x4000, 0x8000) simulating an excluded fillAddressSpace PROT_NONE block.
		{
			region:   region{virtual: 0x8000, length: 0x4000}, // [0x8000, 0xc000)
			physical: 0x100008000,
		},
		{
			region:   region{virtual: 0xc000, length: 0x2000}, // MMIO [0xc000, 0xe000)
			physical: 0x10000c000,
			mmio:     true,
		},
	}

	tests := []struct {
		name string
		vr   region
		want []physicalSpan
	}{
		{
			name: "VMA starting in excluded hole keeps valid tail",
			vr:   region{virtual: 0x5000, length: 0x5000}, // [0x5000, 0xa000)
			want: []physicalSpan{
				{virtual: 0x8000, physical: 0x100008000, length: 0x2000},
			},
		},
		{
			name: "VMA spanning two valid regions across hole and MMIO",
			vr:   region{virtual: 0x2000, length: 0xc000}, // [0x2000, 0xe000)
			want: []physicalSpan{
				{virtual: 0x2000, physical: 0x100002000, length: 0x2000},
				{virtual: 0x8000, physical: 0x100008000, length: 0x4000},
			},
		},
		{
			name: "VMA wholly inside MMIO returns nothing",
			vr:   region{virtual: 0xc000, length: 0x1000},
			want: nil,
		},
		{
			name: "empty VMA returns nothing",
			vr:   region{virtual: 0x1000, length: 0},
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := physicalIntersections(tc.vr, regions)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("physicalIntersections(%+v) = %+v, want %+v", tc.vr, got, tc.want)
			}
		})
	}
}

func TestParseVirtualRegions(t *testing.T) {
	// Include Linux show_map_vma's exact anonymous format (no space after inode
	// "0"), filenames with spaces and "(deleted)", [vdso], and [vsyscall].
	sample := []byte(
		"00400000-00405000 r-xp 00001000 fd:01 1234 /tmp/my app (deleted)\n" +
			"7f0000000000-7f0000004000 ---p 00000000 00:00 0\n" +
			"7ffc12340000-7ffc12361000 rw-p 00000000 00:00 0 [stack]\n" +
			"7ffc123fe000-7ffc12400000 r-xp 00000000 00:00 0 [vdso]\n" +
			"ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n",
	)
	mappings, err := selfmaps.ParseSnapshot(sample)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]virtualRegion, len(mappings))
	for i, m := range mappings {
		got[i] = deferredRegion(m)
	}
	want := []virtualRegion{
		{
			region:     region{virtual: 0x00400000, length: 0x5000},
			accessType: hostarch.AccessType{Read: true, Execute: true},
			offset:     0x1000,
			filename:   "/tmp/my app (deleted)",
		},
		{
			region:   region{virtual: 0x7f0000000000, length: 0x4000},
			filename: "",
		},
		{
			region:     region{virtual: 0x7ffc12340000, length: 0x21000},
			accessType: hostarch.AccessType{Read: true, Write: true},
			filename:   "[stack]",
		},
		{
			region:     region{virtual: 0x7ffc123fe000, length: 0x2000},
			accessType: hostarch.AccessType{Read: true, Execute: true},
			filename:   "[vdso]",
		},
		{
			region:     region{virtual: 0xffffffffff600000, length: 0x1000},
			accessType: hostarch.AccessType{Execute: true},
			filename:   "[vsyscall]",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deferred regions = %+v, want %+v", got, want)
	}

	for _, bad := range [][]byte{
		nil,
		[]byte("00400000-00400000 r-xp 00000000 00:00 0 empty\n"),
		[]byte("00400000-00405000 r-xu 00000000 00:00 0 invalid\n"),
		[]byte("not-a-maps-line\n"),
		[]byte("00405000-00400000 r-xp 00000000 00:00 0 inverted\n"),
	} {
		if _, err := selfmaps.ParseSnapshot(bad); err == nil {
			t.Errorf("ParseSnapshot(%q) = nil, want error", bad)
		}
	}
}

func TestDeferredMapsRejectEmptyReread(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "maps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("00400000-00405000 r-xp 00001000 fd:01 1234 /app\n"); err != nil {
		t.Fatal(err)
	}
	m := &machine{}
	if _, err := m.readAndValidateMappedRegions(int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := m.syncMappedRegionsFromFD(int(f.Fd())); err == nil {
		t.Fatal("accepted an empty second snapshot")
	}
}

func TestReadAllFromProcMapsFDObservesLiveMappingAfterSeek(t *testing.T) {
	mapsFD, err := unix.Open("/proc/self/maps", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /proc/self/maps: %v", err)
	}
	defer unix.Close(mapsFD)

	firstRaw, err := readAllFromProcMapsFD(mapsFD)
	if err != nil {
		t.Fatalf("first readAllFromProcMapsFD: %v", err)
	}
	firstRegions, err := selfmaps.ParseSnapshot(firstRaw)
	if err != nil || len(firstRegions) == 0 {
		t.Fatalf("first ParseSnapshot = (%d regions, %v), want non-empty", len(firstRegions), err)
	}

	mapping, err := unix.Mmap(-1, 0, 64<<10, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("unix.Mmap: %v", err)
	}
	defer func() { _ = unix.Munmap(mapping) }()
	addr := uintptr(unsafe.Pointer(&mapping[0]))

	secondRaw, err := readAllFromProcMapsFD(mapsFD)
	if err != nil {
		t.Fatalf("second readAllFromProcMapsFD: %v", err)
	}
	secondRegions, err := selfmaps.ParseSnapshot(secondRaw)
	if err != nil {
		t.Fatalf("second ParseSnapshot: %v", err)
	}
	found := false
	for _, vr := range secondRegions {
		if vr.Start <= addr && addr < vr.End {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("pre-opened /proc/self/maps FD did not observe new mapping at %#x after rewind", addr)
	}
}

func TestDeferredMmapAllowsChildExecAndUpgrades(t *testing.T) {
	if os.Getenv(deferredMmapChildEnv) == "1" {
		dev, err := fd.Open("/dev/kvm", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open /dev/kvm: %v", err)
		}
		defer func() { _ = dev.Close() }()

		k, err := NewDeferredMmap(dev, Config{ApplicationCores: max(runtime.NumCPU(), 1)})
		if err != nil {
			t.Fatalf("NewDeferredMmap: %v", err)
		}
		if !k.NeedsDeferredMmapTrap() {
			t.Fatal("NeedsDeferredMmapTrap() = false after NewDeferredMmap, want true")
		}
		if faultBlockSize != deferredFaultBlockSize {
			t.Fatalf("faultBlockSize = %#x, want %#x", faultBlockSize, deferredFaultBlockSize)
		}
		hint, ok := k.UnmappedVirtualHint(0)
		if !ok {
			t.Fatal("UnmappedVirtualHint(0) = false after NewDeferredMmap, want unmapped 8 GiB slot")
		}
		if k.HasMappedVirtualAddr(hint) {
			t.Fatalf("HasMappedVirtualAddr(%#x) = true before upgrade, want false", hint)
		}

		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if out, err := exec.CommandContext(ctx, exe, "-test.run=^$").CombinedOutput(); err != nil {
			t.Fatalf("child exec after NewDeferredMmap failed (possible SIGSYS): %v (%s)", err, out)
		}

		if err := k.EnsureFullAddressSpaceMapped(); err != nil {
			t.Fatalf("EnsureFullAddressSpaceMapped: %v", err)
		}
		if k.NeedsDeferredMmapTrap() {
			t.Fatal("NeedsDeferredMmapTrap() = true after EnsureFullAddressSpaceMapped, want false")
		}
		if faultBlockSize != deferredFaultBlockSize {
			t.Fatalf("faultBlockSize mutated during upgrade: got %#x, want %#x", faultBlockSize, deferredFaultBlockSize)
		}
		if !k.HasMappedVirtualAddr(hint) {
			t.Fatalf("HasMappedVirtualAddr(%#x) = false after EnsureFullAddressSpaceMapped, want true", hint)
		}
		if rem, ok := k.UnmappedVirtualHint(0); ok {
			t.Fatalf("UnmappedVirtualHint(0) = (%#x, true) after EnsureFullAddressSpaceMapped, want false", rem)
		}
		if out, err := exec.CommandContext(ctx, exe, "-test.run=^$").CombinedOutput(); err != nil {
			t.Fatalf("child exec after EnsureFullAddressSpaceMapped failed: %v (%s)", err, out)
		}
		return
	}

	dev, err := fd.Open("/dev/kvm", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		if os.Getenv("GVX_E2E_REQUIRE_KVM") == "1" {
			t.Fatalf("/dev/kvm unavailable although GVX_E2E_REQUIRE_KVM=1: %v", err)
		}
		t.Skipf("/dev/kvm unavailable: %v", err)
	}
	_ = dev.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestDeferredMmapAllowsChildExecAndUpgrades$")
	cmd.Env = append(os.Environ(), deferredMmapChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("deferred mmap child failed: %v\n%s", err, out)
	}
}
