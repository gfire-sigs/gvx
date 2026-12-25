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

package linux

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// The sandbox never sleeps, so an alarm clock equals its base clock. A
// timer on CLOCK_REALTIME_ALARM runs on CLOCK_REALTIME, and a timer on
// CLOCK_BOOTTIME_ALARM runs on CLOCK_BOOTTIME. An alarm clock needs
// CAP_WAKE_ALARM. Every other clock goes to the upstream TimerfdCreate.

// timerfdCreateXplat implements timerfd_create(2) for all guests. It checks
// the flags, then the capability, then it creates the timer on the base clock.
func timerfdCreateXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	var base int32
	switch args[0].Int() {
	case linux.CLOCK_REALTIME_ALARM:
		base = linux.CLOCK_REALTIME
	case linux.CLOCK_BOOTTIME_ALARM:
		base = linux.CLOCK_BOOTTIME
	default:
		return TimerfdCreate(t, sysno, args)
	}
	if args[1].Int()&^(linux.TFD_CLOEXEC|linux.TFD_NONBLOCK) != 0 {
		return 0, nil, linuxerr.EINVAL
	}
	if !t.HasRootCapability(linux.CAP_WAKE_ALARM) {
		return 0, nil, linuxerr.EPERM
	}
	masked := args
	masked[0] = arch.SyscallArgument{Value: uintptr(base)}
	return TimerfdCreate(t, sysno, masked)
}
