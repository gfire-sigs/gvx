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

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func isExecPolicyDenied(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}

func makeProbeFile(t *testing.T, numChunks int) (*os.File, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cowprobe.dat")
	content := make([]byte, (numChunks+1)*chunkSize)
	for i := range content {
		content[i] = byte(i/pageSize*7 + i/251)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write probe file: %v", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open probe file: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, content
}

func TestProbeFileInRegionBoundsAndReservation(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skipf("host page size %d differs from probe page size %d", os.Getpagesize(), pageSize)
	}

	f, content := makeProbeFile(t, 2)

	// Reserve 8*hugeSize to test aligned and near-boundary sub-regions with
	// live RW sentinels below each start.
	arena, err := syscall.Mmap(-1, 0, 8*hugeSize, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		t.Fatalf("reserve arena: %v", err)
	}
	defer syscall.Munmap(arena)

	arenaPtr := unsafe.Pointer(&arena[0])
	arenaStart := uintptr(arenaPtr)
	alignedAddr, err := interiorHugeBoundary(arenaStart, uintptr(len(arena)), hugeSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary: %v", err)
	}
	alignedOff := alignedAddr - arenaStart

	cases := []struct {
		name   string
		subOff uintptr
	}{
		{name: "2MiB-aligned start", subOff: alignedOff},
		{name: "one page below 2MiB boundary", subOff: alignedOff - pageSize},
	}

	const sentinelLen = 2 * pageSize
	sentinelPattern := make([]byte, sentinelLen)
	for i := range sentinelPattern {
		sentinelPattern[i] = byte(0x5A ^ (i * 17))
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subRegion := arena[tc.subOff : tc.subOff+4*hugeSize]
			subStart := uintptr(unsafe.Pointer(&subRegion[0]))
			subEnd := subStart + uintptr(len(subRegion))

			sentinelPtr := unsafe.Add(arenaPtr, tc.subOff-sentinelLen)
			sentinelStart := uintptr(sentinelPtr)
			sentinelEnd := sentinelStart + sentinelLen
			if _, _, errno := syscall.Syscall6(
				syscall.SYS_MMAP,
				sentinelStart,
				sentinelLen,
				syscall.PROT_READ|syscall.PROT_WRITE,
				syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_FIXED,
				^uintptr(0),
				0,
			); errno != 0 {
				t.Fatalf("map sentinel pages: %v", errno)
			}
			defer func() {
				if errno := restoreProtNone(sentinelPtr, sentinelLen); errno != 0 {
					t.Errorf("restore sentinel pages: %v", errno)
				}
			}()
			sentinel := unsafe.Slice((*byte)(sentinelPtr), sentinelLen)
			copy(sentinel, sentinelPattern)

			if err := probeFileInRegion(f, content, subRegion, []int{syscall.PROT_READ | syscall.PROT_WRITE}, 2); err != nil {
				t.Fatalf("probeFileInRegion RW failed: %v", err)
			}
			assertRangeMappedAnon(t, sentinelStart, sentinelEnd, "rw-p")
			if !bytes.Equal(sentinel, sentinelPattern) {
				t.Fatalf("probeFileInRegion RW clobbered sentinel pages below region start %#x", subStart)
			}
			assertRangeMappedAnon(t, subStart, subEnd, "---p")

			if err := probeFileInRegion(f, content, subRegion, []int{syscall.PROT_READ | syscall.PROT_WRITE | syscall.PROT_EXEC}, 2); err != nil {
				if !isExecPolicyDenied(err) {
					t.Fatalf("probeFileInRegion RWX failed: %v", err)
				}
				t.Logf("skipping RWX probe under host exec policy: %v", err)
			}
			assertRangeMappedAnon(t, sentinelStart, sentinelEnd, "rw-p")
			if !bytes.Equal(sentinel, sentinelPattern) {
				t.Fatalf("probeFileInRegion RWX clobbered sentinel pages below region start %#x", subStart)
			}
			assertRangeMappedAnon(t, subStart, subEnd, "---p")
		})
	}
}

func TestProbeBoundaryMismatchDiagnosticAndRestore(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skipf("host page size %d differs from probe page size %d", os.Getpagesize(), pageSize)
	}

	f, content := makeProbeFile(t, 1)
	region, err := syscall.Mmap(-1, 0, 4*hugeSize, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		t.Fatalf("reserve region: %v", err)
	}
	defer syscall.Munmap(region)

	regionStart := unsafe.Pointer(&region[0])
	start := uintptr(regionStart)
	end := start + uintptr(len(region))
	boundaryAddr, err := interiorHugeBoundary(start, uintptr(len(region)), hugeSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary: %v", err)
	}
	boundary := unsafe.Add(regionStart, boundaryAddr-start)

	const diffOff = 0x123
	fileOff := chunkSize - 2*pageSize
	expected := bytes.Clone(content)
	gotByte := content[fileOff+diffOff]
	wantByte := gotByte ^ 0xFF
	expected[fileOff+diffOff] = wantByte

	err = probeBoundary(f, expected, boundary, syscall.PROT_READ|syscall.PROT_WRITE, 1)
	if err == nil {
		t.Fatal("probeBoundary succeeded on mismatched expected content, want error")
	}
	wantSub := fmt.Sprintf("at offset %#x (got %#02x, want %#02x, mappedAt=%#x)",
		diffOff, gotByte, wantByte, boundaryAddr-2*pageSize)
	if !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("mismatch error = %q, want substring %q", err.Error(), wantSub)
	}
	assertRangeMappedAnon(t, start, end, "---p")
}

func TestRunRelrSplitFixedRestoresReservation(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skipf("host page size %d differs from probe page size %d", os.Getpagesize(), pageSize)
	}

	path := filepath.Join(t.TempDir(), "relrsplit.so")
	if err := writeRelrSplitFile(path); err != nil {
		t.Fatalf("writeRelrSplitFile: %v", err)
	}
	reserve, err := syscall.Mmap(-1, 0, 8*hugeSize, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		t.Fatalf("reserve arena: %v", err)
	}
	defer syscall.Munmap(reserve)

	arenaPtr := unsafe.Pointer(&reserve[0])
	arenaStart := uintptr(arenaPtr)
	arenaEnd := arenaStart + uintptr(len(reserve))
	alignedAddr, err := interiorHugeBoundary(arenaStart, uintptr(len(reserve)), hugeSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary: %v", err)
	}
	fixed := unsafe.Add(arenaPtr, alignedAddr-arenaStart)

	if err := runRelrSplitOne(path, "fixed-test", fixed, true); err != nil {
		if isExecPolicyDenied(err) {
			t.Skipf("skipping RELR split probe under host exec policy: %v", err)
		}
		t.Fatalf("runRelrSplitOne failed: %v", err)
	}
	assertRangeMappedAnon(t, arenaStart, arenaEnd, "---p")
}

func TestProbeDir(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skipf("host page size %d differs from probe page size %d", os.Getpagesize(), pageSize)
	}
	if err := probeDir(t.TempDir()); err != nil {
		if strings.Contains(err.Error(), "prot 0x7") && isExecPolicyDenied(err) {
			t.Skipf("skipping RWX probe in probeDir under host exec policy: %v", err)
		}
		t.Fatalf("probeDir failed: %v", err)
	}
}

func assertRangeMappedAnon(t *testing.T, start, end uintptr, wantPerms string) {
	t.Helper()
	data, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatalf("read /proc/self/maps: %v", err)
	}
	covered := start
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		loStr, hiStr, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		lo, err1 := strconv.ParseUint(loStr, 16, 64)
		hi, err2 := strconv.ParseUint(hiStr, 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if uintptr(hi) <= covered || uintptr(lo) >= end {
			continue
		}
		if uintptr(lo) > covered {
			t.Fatalf("unmapped hole [%#x, %#x) inside range [%#x, %#x)", covered, uintptr(lo), start, end)
		}
		if fields[1] != wantPerms {
			t.Fatalf("range [%#x, %#x) has perms %q, want %q (%s)", uintptr(lo), uintptr(hi), fields[1], wantPerms, line)
		}
		if fields[3] != "00:00" || fields[4] != "0" || (len(fields) > 5 && !strings.HasPrefix(fields[5], "[anon:")) {
			t.Fatalf("range [%#x, %#x) is not anonymous (%s)", uintptr(lo), uintptr(hi), line)
		}
		covered = min(uintptr(hi), end)
		if covered >= end {
			return
		}
	}
	t.Fatalf("unmapped tail [%#x, %#x) inside range [%#x, %#x)", covered, end, start, end)
}
