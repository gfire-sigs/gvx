// Copyright 2018 The gVisor Authors.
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

//go:build linux && (amd64 || linux)

package systrap

import (
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostsyscall"
)

// unmaskAllSignals unmasks all signals on the current thread.
//
// It is called in a child process after fork(), so the race instrumentation
// has to be disabled.
//
//go:nosplit
//go:norace
func unmaskAllSignals() unix.Errno {
	var set linux.SignalSet
	errno := hostsyscall.RawSyscallErrno6(unix.SYS_RT_SIGPROCMASK, linux.SIG_SETMASK, uintptr(unsafe.Pointer(&set)), 0, linux.SignalSetSize, 0, 0)
	return errno
}

// dropAllCapsInChild clears the permitted, effective, inheritable and ambient
// capability sets of the current thread. The bounding set does not change.
// Safe to call in a child process after fork().
//
//go:nosplit
//go:norace
func dropAllCapsInChild() unix.Errno {
	header := linux.CapUserHeader{Version: linux.LINUX_CAPABILITY_VERSION_3}
	var data [2]linux.CapUserData
	return hostsyscall.RawSyscallErrno(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0)
}

// hasCapSysPtrace reports whether the current thread has `CAP_SYS_PTRACE`
// in its effective capset.
func hasCapSysPtrace() bool {
	header := linux.CapUserHeader{Version: linux.LINUX_CAPABILITY_VERSION_3}
	var data [2]linux.CapUserData
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return false
	}
	return data[0].Effective&(uint32(1)<<uint(linux.CAP_SYS_PTRACE)) != 0
}

// disableDumpableInChild marks the current process non-dumpable.
// Safe to call in a child process after fork().
//
//go:nosplit
//go:norace
func disableDumpableInChild() unix.Errno {
	return hostsyscall.RawSyscallErrno(unix.SYS_PRCTL, linux.PR_SET_DUMPABLE, linux.SUID_DUMP_DISABLE, 0)
}
