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

//go:build windows

package pgalloc

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// hostCommittedAt calls HostCommittedBytes and logs the time of the call.
func hostCommittedAt(t *testing.T, mf *MemoryFile, step string) uint64 {
	t.Helper()
	start := time.Now()
	committed, err := mf.HostCommittedBytes()
	took := time.Since(start)
	if err != nil {
		t.Fatalf("%s: HostCommittedBytes: %v", step, err)
	}
	t.Logf("%s: HostCommittedBytes = %d bytes (%d MiB), call took %v", step, committed, committed>>20, took)
	return committed
}

func TestHostCommittedBytesCountsResetPages(t *testing.T) {
	const (
		size    = uint64(64 << 20)
		minDrop = uint64(32 << 20)
		slack   = uint64(1 << 20)
	)
	// Accounting is private to this file. The global usage.MemoryAccounting is
	// nil in a test binary, as in save_restore_xplat_test.go.
	mf, err := NewDefaultMemoryFile(MemoryFileOpts{Accounting: &usage.MemoryLocked{}})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	defer mf.Destroy()

	fr, err := mf.Allocate(size, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate(%d): %v", size, err)
	}
	bs, err := mf.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	slice := bs.Head().ToSlice()
	if uint64(len(slice)) != size {
		t.Fatalf("MapInternal head has %d bytes, want %d", len(slice), size)
	}
	for i := 0; i < len(slice); i += int(hostarch.PageSize) {
		slice[i] = 0x5A
	}
	if err := mf.UpdateUsage(nil); err != nil {
		t.Fatalf("UpdateUsage: %v", err)
	}

	// Step 1: every page is touched, so both values cover the whole range.
	total1, err := mf.TotalUsage()
	if err != nil {
		t.Fatalf("TotalUsage: %v", err)
	}
	host1 := hostCommittedAt(t, mf, "step 1")
	t.Logf("step 1: TotalUsage = %d bytes (%d MiB)", total1, total1>>20)
	if total1 < size {
		t.Fatalf("step 1: TotalUsage = %d bytes, want at least %d", total1, size)
	}
	if host1 < size {
		t.Fatalf("step 1: HostCommittedBytes = %d bytes, want at least %d", host1, size)
	}

	// Step 2: Decommit resets the pages. Windows keeps their commit charge.
	mf.Decommit(fr)
	total2, err := mf.TotalUsage()
	if err != nil {
		t.Fatalf("step 2: TotalUsage: %v", err)
	}
	host2 := hostCommittedAt(t, mf, "step 2")
	t.Logf("step 2: TotalUsage = %d bytes (%d MiB)", total2, total2>>20)
	if total2+minDrop > total1 {
		t.Fatalf("step 2: TotalUsage went from %d to %d bytes, want a drop of at least %d", total1, total2, minDrop)
	}
	if host2 > host1+slack || host1 > host2+slack {
		t.Fatalf("step 2: HostCommittedBytes went from %d to %d bytes, want a change within %d", host1, host2, slack)
	}

	// Step 3: DecRef frees the reset pages, and the releaser returns their commit charge.
	mf.DecRef(fr)
	waitReleaserIdle(t, mf)
	host3 := hostCommittedAt(t, mf, "step 3")
	if host3+minDrop > host2 {
		t.Fatalf("step 3: HostCommittedBytes went from %d to %d bytes, want a drop of at least %d", host2, host3, minDrop)
	}
}

func TestHostCommittedBytesAfterDestroy(t *testing.T) {
	mf, err := NewDefaultMemoryFile(MemoryFileOpts{DisableMemoryAccounting: true})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	fr, err := mf.Allocate(16<<20, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	mf.DecRef(fr)
	waitReleaserIdle(t, mf)
	mf.Destroy()

	got, err := mf.HostCommittedBytes()
	if err == nil {
		t.Fatalf("HostCommittedBytes after Destroy = %d with nil error, want an error", got)
	}
	if got != 0 {
		t.Fatalf("HostCommittedBytes after Destroy = %d, want 0", got)
	}
	if !errors.Is(err, ErrMemoryFileDestroyed) {
		t.Fatalf("HostCommittedBytes after Destroy error = %v, want an error that wraps %v", err, ErrMemoryFileDestroyed)
	}
	if !strings.Contains(err.Error(), "HostCommittedBytes") || !strings.Contains(err.Error(), "destroyed") {
		t.Fatalf("HostCommittedBytes after Destroy error = %q, want text that names HostCommittedBytes and says destroyed", err)
	}
}

func TestCommittedBytesInCountsEachRegion(t *testing.T) {
	// hostarch.PageSize is a variable on arm64, so pageSize is not a constant.
	const pages = 16
	pageSize := uintptr(hostarch.PageSize)
	base, err := windows.VirtualAlloc(0, pages*pageSize, windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatalf("VirtualAlloc(MEM_RESERVE): %v", err)
	}
	defer func() {
		if err := windows.VirtualFree(base, 0, windows.MEM_RELEASE); err != nil {
			t.Errorf("VirtualFree(MEM_RELEASE): %v", err)
		}
	}()
	// Commit the even pages only, so each committed page is its own region.
	for i := uintptr(0); i < pages; i += 2 {
		if _, err := windows.VirtualAlloc(base+i*pageSize, pageSize, windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
			t.Fatalf("VirtualAlloc(MEM_COMMIT) of page %d: %v", i, err)
		}
	}

	// Pages 0, 2, ..., 14 are committed, which is 8 pages.
	if got, err := committedBytesIn(base, pages*pageSize); err != nil || got != 8*uint64(pageSize) {
		t.Fatalf("committedBytesIn(16 pages) = %d, %v; want %d", got, err, 8*uint64(pageSize))
	}
	// Only page 2 is committed in pages 1 to 3.
	if got, err := committedBytesIn(base+pageSize, 3*pageSize); err != nil || got != uint64(pageSize) {
		t.Fatalf("committedBytesIn(pages 1 to 3) = %d, %v; want %d", got, err, uint64(pageSize))
	}
	// Page 2 alone is committed.
	if got, err := committedBytesIn(base+2*pageSize, pageSize); err != nil || got != uint64(pageSize) {
		t.Fatalf("committedBytesIn(page 2) = %d, %v; want %d", got, err, uint64(pageSize))
	}
}
