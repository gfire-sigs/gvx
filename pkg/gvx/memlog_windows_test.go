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

package gvx

import (
	"testing"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func TestMemoryLogReadsHostValuesOnWindows(t *testing.T) {
	const size = 16 << 20
	mf, err := pgalloc.NewDefaultMemoryFile(pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	defer mf.Destroy()

	fr, err := mf.Allocate(size, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate(%d): %v", size, err)
	}
	defer mf.DecRef(fr)
	bs, err := mf.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	slice := bs.Head().ToSlice()
	for i := 0; i < len(slice); i += int(hostarch.PageSize) {
		slice[i] = 0x5A
	}

	committed, private, workingSet, ok := readHostMemory(mf)
	if !ok {
		t.Fatal("readHostMemory ok = false, want true")
	}
	if committed < size {
		t.Errorf("committed = %d bytes, want at least %d", committed, size)
	}
	if private < size {
		t.Errorf("private = %d bytes, want at least %d", private, size)
	}
	if workingSet < size {
		t.Errorf("workingSet = %d bytes, want at least %d", workingSet, size)
	}
}

func TestMemoryLogHostValuesSeparatePrivateFromWorkingSet(t *testing.T) {
	const (
		size      = 64 << 20
		halfSize  = size / 2
		minRelief = 48 << 20
		// slack allows for heap that the Go runtime returns between two reads.
		slack = 8 << 20
	)
	mf, err := pgalloc.NewDefaultMemoryFile(pgalloc.MemoryFileOpts{DisableMemoryAccounting: true})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	defer mf.Destroy()

	_, private1, working1, ok := readHostMemory(mf)
	if !ok {
		t.Fatal("first readHostMemory ok = false, want true")
	}
	addr, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatalf("VirtualAlloc(%d): %v", size, err)
	}
	freed := false
	defer func() {
		if !freed {
			_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
		}
	}()
	// The pages are committed but never touched, so they add commit charge only.
	_, private2, working2, ok := readHostMemory(mf)
	if !ok {
		t.Fatal("second readHostMemory ok = false, want true")
	}
	if err := windows.VirtualFree(addr, 0, windows.MEM_RELEASE); err != nil {
		t.Fatalf("VirtualFree(MEM_RELEASE): %v", err)
	}
	freed = true
	_, private3, _, ok := readHostMemory(mf)
	if !ok {
		t.Fatal("third readHostMemory ok = false, want true")
	}

	t.Logf("private %d, %d, %d bytes; working set %d, %d bytes", private1, private2, private3, working1, working2)
	if private2+slack < private1+size {
		t.Errorf("private grew from %d to %d bytes, want growth of at least %d", private1, private2, size-slack)
	}
	if working2 >= working1+halfSize {
		t.Errorf("working set grew from %d to %d bytes, want growth of less than %d", working1, working2, halfSize)
	}
	if private3+minRelief > private2 {
		t.Errorf("private fell from %d to %d bytes, want a drop of at least %d", private2, private3, minRelief)
	}
}

func TestMemoryLogSamplerSetsHostFields(t *testing.T) {
	const (
		size  = 16 << 20
		extra = 64 << 20
		slack = 8 << 20
	)
	mf, err := pgalloc.NewDefaultMemoryFile(pgalloc.MemoryFileOpts{Accounting: &usage.MemoryLocked{}})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	defer mf.Destroy()

	fr, err := mf.Allocate(size, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate(%d): %v", size, err)
	}
	defer mf.DecRef(fr)
	bs, err := mf.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	slice := bs.Head().ToSlice()
	for i := 0; i < len(slice); i += int(hostarch.PageSize) {
		slice[i] = 0x5A
	}

	sample := memoryLogSampler(mf)
	s := sample()
	if !s.HostKnown {
		t.Fatal("HostKnown = false, want true")
	}
	if s.HostCommitted < size {
		t.Errorf("HostCommitted = %d bytes, want at least %d", s.HostCommitted, size)
	}
	if s.HostCommitted >= s.ProcessPrivate {
		t.Errorf("HostCommitted = %d bytes, want less than ProcessPrivate = %d bytes", s.HostCommitted, s.ProcessPrivate)
	}
	if s.ProcessWorkingSet == 0 {
		t.Error("ProcessWorkingSet = 0 bytes, want more than 0")
	}

	// A committed and untouched region adds commit charge and no working set,
	// so a sampler that crosses the two process fields fails here.
	addr, err := windows.VirtualAlloc(0, extra, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatalf("VirtualAlloc(%d): %v", extra, err)
	}
	defer func() { _ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE) }()
	s2 := sample()
	t.Logf("ProcessPrivate %d to %d bytes; ProcessWorkingSet %d to %d bytes", s.ProcessPrivate, s2.ProcessPrivate, s.ProcessWorkingSet, s2.ProcessWorkingSet)
	if s2.ProcessPrivate+slack < s.ProcessPrivate+extra {
		t.Errorf("ProcessPrivate grew from %d to %d bytes, want growth of at least %d", s.ProcessPrivate, s2.ProcessPrivate, extra-slack)
	}
	if s2.ProcessWorkingSet >= s.ProcessWorkingSet+extra/2 {
		t.Errorf("ProcessWorkingSet grew from %d to %d bytes, want growth of less than %d", s.ProcessWorkingSet, s2.ProcessWorkingSet, extra/2)
	}
}
