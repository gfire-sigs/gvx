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

package time

import "z.gfire.dev/gvx/internal/xsys/unix"

// defaultHostSuspendBounds returns bracketed lower and upper bounds on Linux
// cumulative host suspend time (CLOCK_BOOTTIME - CLOCK_MONOTONIC).
var defaultHostSuspendBounds = linuxHostSuspendBounds

// linuxHostSuspendBounds brackets CLOCK_BOOTTIME with two CLOCK_MONOTONIC
// reads so goroutine preemption cannot inflate the lower bound.
func linuxHostSuspendBounds() (lower, upper int64, ok bool) {
	var mono0, boot, mono1 unix.Timespec
	if vdsoClockGettime(Monotonic, &mono0) != 0 ||
		vdsoClockGettime(Boottime, &boot) != 0 ||
		vdsoClockGettime(Monotonic, &mono1) != 0 {
		return 0, 0, false
	}
	m0 := mono0.Nano()
	b := boot.Nano()
	m1 := mono1.Nano()
	if m1 < m0 {
		return 0, 0, false
	}
	return b - m1, b - m0, true
}
