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
	"unsafe"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// processMemoryCountersEx is the layout of PROCESS_MEMORY_COUNTERS_EX.
type processMemoryCountersEx struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

var procGetProcessMemoryInfo = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

// readHostMemory returns the committed memory of mf, the private commit charge
// of the host process, and its working set. ok is false when a query fails.
func readHostMemory(mf *pgalloc.MemoryFile) (committed, private, workingSet uint64, ok bool) {
	committed, err := mf.HostCommittedBytes()
	if err != nil {
		log.Debugf("gvx memory: host values unknown: %v", err)
		return 0, 0, 0, false
	}
	// Find returns an error when the export is missing, so Call cannot panic.
	if err := procGetProcessMemoryInfo.Find(); err != nil {
		log.Debugf("gvx memory: host values unknown: K32GetProcessMemoryInfo: %v", err)
		return 0, 0, 0, false
	}
	var pmc processMemoryCountersEx
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	r1, _, err := procGetProcessMemoryInfo.Call(
		uintptr(windows.CurrentProcess()),
		uintptr(unsafe.Pointer(&pmc)),
		uintptr(pmc.CB),
	)
	if r1 == 0 {
		log.Debugf("gvx memory: host values unknown: K32GetProcessMemoryInfo: %v", err)
		return 0, 0, 0, false
	}
	return committed, uint64(pmc.PrivateUsage), uint64(pmc.WorkingSetSize), true
}
