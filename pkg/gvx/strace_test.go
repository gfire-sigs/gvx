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

package gvx

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/strace"
)

// traceCallNumbers holds the system call numbers that the trace tests use,
// for each host architecture.
var traceCallNumbers = map[arch.Arch]struct{ openat, read uintptr }{
	arch.AMD64: {openat: 257, read: 0},
	arch.ARM64: {openat: 56, read: 63},
}

// hostSyscallTables returns the syscall tables of the host architecture.
func hostSyscallTables(t *testing.T) []*kernel.SyscallTable {
	t.Helper()
	var tables []*kernel.SyscallTable
	for _, table := range kernel.SyscallTables() {
		if table.Arch == arch.Host {
			tables = append(tables, table)
		}
	}
	if len(tables) == 0 {
		t.Fatalf("no syscall table for architecture %v", arch.Host)
	}
	return tables
}

func TestTraceEnable(t *testing.T) {
	defer strace.Disable(strace.SinkTypeLog)
	enableTrace("1")
	for _, table := range hostSyscallTables(t) {
		if table.Stracer == nil {
			t.Errorf("%v table: Stracer is nil", table.Arch)
		}
		if got := table.FeatureEnable.Word(0) & kernel.StraceEnableBits; got == 0 {
			t.Errorf("%v table: Word(0) has no strace bit after enableTrace(\"1\")", table.Arch)
		}
	}
}

func TestTraceList(t *testing.T) {
	defer strace.Disable(strace.SinkTypeLog)
	enableTrace("openat")
	nums, ok := traceCallNumbers[arch.Host]
	if !ok {
		t.Fatalf("no call numbers for architecture %v", arch.Host)
	}
	openatPresent := false
	for _, table := range hostSyscallTables(t) {
		if table.Stracer == nil {
			t.Errorf("%v table: Stracer is nil", table.Arch)
		}
		// A call that the table lacks keeps the bit, so the test verifies
		// only the calls that the table has.
		if _, ok := table.Table[nums.openat]; ok {
			openatPresent = true
			if got := table.FeatureEnable.Word(nums.openat) & kernel.StraceEnableBits; got == 0 {
				t.Errorf("%v table: openat has no strace bit after enableTrace(\"openat\")", table.Arch)
			}
		}
		if _, ok := table.Table[nums.read]; ok {
			if got := table.FeatureEnable.Word(nums.read) & kernel.StraceEnableBits; got != 0 {
				t.Errorf("%v table: read has a strace bit after enableTrace(\"openat\")", table.Arch)
			}
		}
	}
	if !openatPresent {
		t.Errorf("no %v table has openat, so the test proves nothing", arch.Host)
	}
}

// TestTraceNotAList verifies that a value that is not a list of known call
// names enables every call, as the process did before GVX_STRACE took lists.
// The value must not fail the sandbox, so enableTrace returns no error.
func TestTraceNotAList(t *testing.T) {
	nums, ok := traceCallNumbers[arch.Host]
	if !ok {
		t.Fatalf("no call numbers for architecture %v", arch.Host)
	}
	for _, spec := range []string{"true", "yes", "0", "openat,nosuchcall"} {
		t.Run(spec, func(t *testing.T) {
			defer strace.Disable(strace.SinkTypeLog)
			enableTrace(spec)
			openatPresent := false
			for _, table := range hostSyscallTables(t) {
				if table.Stracer == nil {
					t.Errorf("%v table: Stracer is nil", table.Arch)
				}
				if _, ok := table.Table[nums.openat]; ok {
					openatPresent = true
					if got := table.FeatureEnable.Word(nums.openat) & kernel.StraceEnableBits; got == 0 {
						t.Errorf("%v table: openat has no strace bit after enableTrace(%q)", table.Arch, spec)
					}
				}
				if _, ok := table.Table[nums.read]; ok {
					if got := table.FeatureEnable.Word(nums.read) & kernel.StraceEnableBits; got == 0 {
						t.Errorf("%v table: read has no strace bit after enableTrace(%q)", table.Arch, spec)
					}
				}
			}
			if !openatPresent {
				t.Errorf("no %v table has openat, so the test proves nothing", arch.Host)
			}
		})
	}
}
