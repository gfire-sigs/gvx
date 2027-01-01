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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/syscalls"
)

const (
	amd64RecvMsg         = 47
	amd64Uname           = 63
	amd64Sysinfo         = 99
	amd64Bpf             = 321
	amd64TimerfdCreate   = 283
	amd64Syslog          = 103
	amd64Futex           = 202
	amd64InotifyAddWatch = 254
	amd64Fallocate       = 285
	amd64Madvise         = 28
	amd64Prctl           = 157
	amd64RecvMMsg        = 299

	amd64SchedSetparam       = 142
	amd64SchedGetparam       = 143
	amd64SchedSetscheduler   = 144
	amd64SchedGetscheduler   = 145
	amd64SchedGetPriorityMax = 146
	amd64SchedGetPriorityMin = 147

	arm64InotifyAddWatch = 27
	arm64Fallocate       = 47
	arm64Madvise         = 233
	arm64Futex           = 98
	arm64Syslog          = 116
	arm64Uname           = 160
	arm64Sysinfo         = 179
	arm64Bpf             = 280
	arm64TimerfdCreate   = 85
	arm64Prctl           = 167
	arm64RecvMsg         = 212
	arm64RecvMMsg        = 243

	ioUringSetupNo    = 425
	ioUringEnterNo    = 426
	ioUringRegisterNo = 427

	arm64SchedSetparam       = 118
	arm64SchedSetscheduler   = 119
	arm64SchedGetscheduler   = 120
	arm64SchedGetparam       = 121
	arm64SchedGetPriorityMax = 125
	arm64SchedGetPriorityMin = 126
)

func replaceSyscallFn(amd64No, arm64No uintptr, fn kernel.SyscallFn) {
	entry := AMD64.Table[amd64No]
	entry.Fn = fn
	AMD64.Table[amd64No] = entry

	entry = ARM64.Table[arm64No]
	entry.Fn = fn
	ARM64.Table[arm64No] = entry
}

// init binds the gvx syscall entry points into AMD64 and ARM64 after linux64.go
// registers the upstream tables, keeping the upstream syscall files pristine.
func init() {
	AMD64.Table[amd64Syslog] = syscalls.Supported("syslog", syslogXplat)
	ARM64.Table[arm64Syslog] = syscalls.Supported("syslog", syslogXplat)
	replaceSyscallFn(amd64Uname, arm64Uname, unameXplat)
	replaceSyscallFn(amd64Sysinfo, arm64Sysinfo, sysinfoXplat)
	replaceSyscallFn(amd64InotifyAddWatch, arm64InotifyAddWatch, inotifyAddWatchXplat)
	replaceSyscallFn(amd64Fallocate, arm64Fallocate, fallocateXplat)
	AMD64.Table[amd64Madvise] = syscalls.PartiallySupported("madvise", Madvise, "MADV_REMOVE requires a shared, write-capable file mapping with hole punching support.", nil)
	ARM64.Table[arm64Madvise] = AMD64.Table[amd64Madvise]
	replaceSyscallFn(amd64Futex, arm64Futex, futexXplat)
	replaceSyscallFn(amd64RecvMsg, arm64RecvMsg, recvMsgXplat)
	replaceSyscallFn(amd64RecvMMsg, arm64RecvMMsg, recvMMsgXplat)
	AMD64.Table[ioUringSetupNo] = syscalls.PartiallySupported("io_uring_setup", ioUringSetupXplat, "See docs/components/io-uring.md.", nil)
	ARM64.Table[ioUringSetupNo] = AMD64.Table[ioUringSetupNo]
	AMD64.Table[ioUringEnterNo] = syscalls.PartiallySupported("io_uring_enter", ioUringEnterXplat, "See docs/components/io-uring.md.", nil)
	ARM64.Table[ioUringEnterNo] = AMD64.Table[ioUringEnterNo]
	AMD64.Table[ioUringRegisterNo] = syscalls.PartiallySupported("io_uring_register", ioUringRegisterXplat, "See docs/components/io-uring.md.", nil)
	ARM64.Table[ioUringRegisterNo] = AMD64.Table[ioUringRegisterNo]
	replaceSyscallFn(amd64SchedSetparam, arm64SchedSetparam, schedSetparamXplat)
	replaceSyscallFn(amd64SchedGetparam, arm64SchedGetparam, schedGetparamXplat)
	replaceSyscallFn(amd64SchedSetscheduler, arm64SchedSetscheduler, schedSetschedulerXplat)
	replaceSyscallFn(amd64SchedGetscheduler, arm64SchedGetscheduler, schedGetschedulerXplat)
	replaceSyscallFn(amd64SchedGetPriorityMax, arm64SchedGetPriorityMax, schedGetPriorityMaxXplat)
	replaceSyscallFn(amd64SchedGetPriorityMin, arm64SchedGetPriorityMin, schedGetPriorityMinXplat)
	replaceSyscallFn(amd64Prctl, arm64Prctl, prctlXplat)
	replaceSyscallFn(amd64TimerfdCreate, arm64TimerfdCreate, timerfdCreateXplat)
	replaceSyscallFn(amd64Bpf, arm64Bpf, bpfXplat)
	AMD64.Init()
	ARM64.Init()
}
