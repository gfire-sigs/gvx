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

//go:build darwin && arm64

package time

func machAbsoluteTimeTrampoline()
func addrOfMachAbsoluteTime() uintptr

// libSystem exports uint64_t mach_absolute_time(void).
//
//go:cgo_import_dynamic libc_mach_absolute_time mach_absolute_time "/usr/lib/libSystem.B.dylib"

var machAbsoluteTimeAddr = addrOfMachAbsoluteTime()

// ReadCounterTicks returns mach_absolute_time ticks. It advances at
// CounterFrequencyHz (CNTFRQ_EL0) and pauses while the host sleeps, matching
// MonotonicNanoseconds (CLOCK_UPTIME_RAW). Host EL0 MRS CNTVCT_EL0 reads the
// raw un-offset counter that keeps advancing across host sleep.
func ReadCounterTicks() uint64 {
	ticks, _, _ := darwinRawSyscall6(machAbsoluteTimeAddr, 0, 0, 0, 0, 0, 0)
	return uint64(ticks)
}

// CounterFrequencyHz returns the CNTFRQ_EL0 frequency of ReadCounterTicks.
func CounterFrequencyHz() uint64 {
	return uint64(getCNTFRQ())
}
