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

package systrap

import (
	"runtime"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostsyscall"
	"z.gfire.dev/gvx/pkg/log"
)

// msealTrapped reports whether the seccomp filter of the process answers
// mseal(2) with SIGSYS, which crashes the Go runtime. stubInit skips mseal
// when it does.
//
// Only Android needs the check. Zygote gives every app a seccomp filter that
// bionic generates from its SYSCALLS.TXT, and the filter returns
// SECCOMP_RET_TRAP for any system call outside that list. mseal joined the
// list in Android 15 QPR1 (build AP4A.241205.013), so Android 15 before QPR1
// and every earlier release trap it. The filter is linked into
// libandroid_runtime on the system partition, so only a system update
// changes it.
//
// Neither the kernel version nor the API level tells these releases apart.
// The android15-6.6 kernel branch backports mseal, a device can run a kernel
// newer than the one its release shipped with, and Android 15 QPR1 kept API
// level 35. An app cannot read its own filter, so msealTrapped forks a child
// that calls mseal and checks whether the child survives.
//
// If the probe fails, msealTrapped reports a trap: skipping mseal loses only
// hardening, and calling it under a trap crashes the process.
func msealTrapped() bool {
	if runtime.GOOS != "android" {
		return false
	}
	trapped, err := probeMsealTrap()
	if err != nil {
		log.Warningf("systrap: skip mseal of the stub, because the mseal probe failed: %v", err)
		return true
	}
	return trapped
}

// probeMsealTrap forks a child that calls mseal and exits. It reports a trap
// unless the child exits with status 0, so that a child killed for any reason
// also leaves mseal out.
//
// beforeFork blocks every signal, and the child leaves them blocked. A
// seccomp trap forces SIGSYS, and the kernel answers a forced signal that the
// thread blocks by restoring the default action, which kills the child. The
// child therefore never runs the handler of the Go runtime.
//
// As in forkStub, the child must not take locks, allocate, or grow its stack,
// and it makes system calls through hostsyscall.
//
//go:norace
func probeMsealTrap() (bool, error) {
	var (
		pid   uintptr
		errno unix.Errno
	)

	beforeFork()
	pid, errno = hostsyscall.RawSyscall(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0)
	if errno != 0 {
		afterFork()
		return false, errno
	}
	if pid == 0 {
		// A trapped child must not write a core dump.
		hostsyscall.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_DUMPABLE, 0, 0)
		// The filter matches only the system call number. A zero length
		// seals nothing.
		hostsyscall.RawSyscall(unix.SYS_MSEAL, 0, 0, 0)
		// The child must never return into the copy of the parent. If a
		// filter answers exit_group with an error, try exit.
		for {
			hostsyscall.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
			hostsyscall.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
		}
	}
	afterFork()

	var status unix.WaitStatus
	for {
		_, err := unix.Wait4(int(pid), &status, unix.WALL, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		return !status.Exited() || status.ExitStatus() != 0, nil
	}
}
