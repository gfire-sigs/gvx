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
	"reflect"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func TestXplatSyscallTableBindings(t *testing.T) {
	cases := []struct {
		name          string
		table         *kernel.SyscallTable
		sysno         uintptr
		wantName      string
		wantFn        kernel.SyscallFn
		wantSupport   kernel.SyscallSupportLevel
		wantPointNon0 bool
	}{
		{"amd64 uname", AMD64, amd64Uname, "uname", unameXplat, kernel.SupportFull, false},
		{"arm64 uname", ARM64, arm64Uname, "uname", unameXplat, kernel.SupportFull, false},
		{"amd64 sysinfo", AMD64, amd64Sysinfo, "sysinfo", sysinfoXplat, kernel.SupportPartial, false},
		{"arm64 sysinfo", ARM64, arm64Sysinfo, "sysinfo", sysinfoXplat, kernel.SupportPartial, false},
		{"amd64 syslog", AMD64, amd64Syslog, "syslog", syslogXplat, kernel.SupportFull, false},
		{"arm64 syslog", ARM64, arm64Syslog, "syslog", syslogXplat, kernel.SupportFull, false},
		{"amd64 inotify_add_watch", AMD64, amd64InotifyAddWatch, "inotify_add_watch", inotifyAddWatchXplat, kernel.SupportPartial, true},
		{"arm64 inotify_add_watch", ARM64, arm64InotifyAddWatch, "inotify_add_watch", inotifyAddWatchXplat, kernel.SupportPartial, true},
		{"amd64 fallocate", AMD64, amd64Fallocate, "fallocate", fallocateXplat, kernel.SupportPartial, false},
		{"arm64 fallocate", ARM64, arm64Fallocate, "fallocate", fallocateXplat, kernel.SupportPartial, false},
		{"amd64 futex", AMD64, amd64Futex, "futex", futexXplat, kernel.SupportPartial, false},
		{"arm64 futex", ARM64, arm64Futex, "futex", futexXplat, kernel.SupportPartial, false},
		{"amd64 recvmsg", AMD64, amd64RecvMsg, "recvmsg", recvMsgXplat, kernel.SupportFull, false},
		{"arm64 recvmsg", ARM64, arm64RecvMsg, "recvmsg", recvMsgXplat, kernel.SupportFull, false},
		{"amd64 recvmmsg", AMD64, amd64RecvMMsg, "recvmmsg", recvMMsgXplat, kernel.SupportFull, false},
		{"arm64 recvmmsg", ARM64, arm64RecvMMsg, "recvmmsg", recvMMsgXplat, kernel.SupportFull, false},
		{"amd64 io_uring_setup", AMD64, ioUringSetupNo, "io_uring_setup", ioUringSetupXplat, kernel.SupportPartial, false},
		{"arm64 io_uring_setup", ARM64, ioUringSetupNo, "io_uring_setup", ioUringSetupXplat, kernel.SupportPartial, false},
		{"amd64 io_uring_enter", AMD64, ioUringEnterNo, "io_uring_enter", ioUringEnterXplat, kernel.SupportPartial, false},
		{"arm64 io_uring_enter", ARM64, ioUringEnterNo, "io_uring_enter", ioUringEnterXplat, kernel.SupportPartial, false},
		{"amd64 io_uring_register", AMD64, ioUringRegisterNo, "io_uring_register", ioUringRegisterXplat, kernel.SupportPartial, false},
		{"arm64 io_uring_register", ARM64, ioUringRegisterNo, "io_uring_register", ioUringRegisterXplat, kernel.SupportPartial, false},
		{"amd64 sendmsg", AMD64, 46, "sendmsg", SendMsg, kernel.SupportFull, false},
		{"arm64 sendmsg", ARM64, 211, "sendmsg", SendMsg, kernel.SupportFull, false},
		{"amd64 sendmmsg", AMD64, 307, "sendmmsg", SendMMsg, kernel.SupportFull, false},
		{"arm64 sendmmsg", ARM64, 269, "sendmmsg", SendMMsg, kernel.SupportFull, false},
		{"amd64 sched_setparam", AMD64, amd64SchedSetparam, "sched_setparam", schedSetparamXplat, kernel.SupportUnimplemented, false},
		{"arm64 sched_setparam", ARM64, arm64SchedSetparam, "sched_setparam", schedSetparamXplat, kernel.SupportUnimplemented, false},
		{"amd64 sched_getparam", AMD64, amd64SchedGetparam, "sched_getparam", schedGetparamXplat, kernel.SupportPartial, false},
		{"arm64 sched_getparam", ARM64, arm64SchedGetparam, "sched_getparam", schedGetparamXplat, kernel.SupportPartial, false},
		{"amd64 sched_setscheduler", AMD64, amd64SchedSetscheduler, "sched_setscheduler", schedSetschedulerXplat, kernel.SupportPartial, false},
		{"arm64 sched_setscheduler", ARM64, arm64SchedSetscheduler, "sched_setscheduler", schedSetschedulerXplat, kernel.SupportPartial, false},
		{"amd64 sched_getscheduler", AMD64, amd64SchedGetscheduler, "sched_getscheduler", schedGetschedulerXplat, kernel.SupportPartial, false},
		{"arm64 sched_getscheduler", ARM64, arm64SchedGetscheduler, "sched_getscheduler", schedGetschedulerXplat, kernel.SupportPartial, false},
		{"amd64 sched_get_priority_max", AMD64, amd64SchedGetPriorityMax, "sched_get_priority_max", schedGetPriorityMaxXplat, kernel.SupportPartial, false},
		{"arm64 sched_get_priority_max", ARM64, arm64SchedGetPriorityMax, "sched_get_priority_max", schedGetPriorityMaxXplat, kernel.SupportPartial, false},
		{"amd64 sched_get_priority_min", AMD64, amd64SchedGetPriorityMin, "sched_get_priority_min", schedGetPriorityMinXplat, kernel.SupportPartial, false},
		{"arm64 sched_get_priority_min", ARM64, arm64SchedGetPriorityMin, "sched_get_priority_min", schedGetPriorityMinXplat, kernel.SupportPartial, false},
		{"amd64 prctl", AMD64, amd64Prctl, "prctl", prctlXplat, kernel.SupportPartial, false},
		{"arm64 prctl", ARM64, arm64Prctl, "prctl", prctlXplat, kernel.SupportPartial, false},
		{"amd64 timerfd_create", AMD64, amd64TimerfdCreate, "timerfd_create", timerfdCreateXplat, kernel.SupportFull, true},
		{"arm64 timerfd_create", ARM64, arm64TimerfdCreate, "timerfd_create", timerfdCreateXplat, kernel.SupportFull, true},
		{"amd64 bpf", AMD64, amd64Bpf, "bpf", bpfXplat, kernel.SupportPartial, false},
		{"arm64 bpf", ARM64, arm64Bpf, "bpf", bpfXplat, kernel.SupportPartial, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry, ok := tc.table.Table[tc.sysno]
			if !ok {
				t.Fatalf("missing syscall %d in table %v", tc.sysno, tc.table.Arch)
			}
			if entry.Name != tc.wantName {
				t.Errorf("Name = %q, want %q", entry.Name, tc.wantName)
			}
			if entry.SupportLevel != tc.wantSupport {
				t.Errorf("SupportLevel = %v, want %v", entry.SupportLevel, tc.wantSupport)
			}
			if (entry.PointCallback != nil) != tc.wantPointNon0 {
				t.Errorf("PointCallback != nil is %v, want %v", entry.PointCallback != nil, tc.wantPointNon0)
			}
			wantPtr := reflect.ValueOf(tc.wantFn).Pointer()
			if gotPtr := reflect.ValueOf(entry.Fn).Pointer(); gotPtr != wantPtr {
				t.Errorf("Table[%d].Fn = %#x, want %#x", tc.sysno, gotPtr, wantPtr)
			}
			if gotLookup := reflect.ValueOf(tc.table.Lookup(tc.sysno)).Pointer(); gotLookup != wantPtr {
				t.Errorf("Lookup(%d) = %#x, want %#x", tc.sysno, gotLookup, wantPtr)
			}
			if gotCallback := tc.table.LookupSyscallToProto(tc.sysno); (gotCallback != nil) != tc.wantPointNon0 {
				t.Errorf("LookupSyscallToProto(%d) != nil is %v, want %v", tc.sysno, gotCallback != nil, tc.wantPointNon0)
			}
		})
	}
}
