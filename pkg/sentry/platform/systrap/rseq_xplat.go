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
	"fmt"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostsyscall"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/rseqarea"
)

// rseqFlagUnregister is RSEQ_FLAG_UNREGISTER of linux/rseq.h.
const rseqFlagUnregister = 1

// createStubWithoutRseq is createStub for a thread without an rseq area.
//
// A forked stub inherits the rseq area of the forking thread. The stub unmaps
// the memory of the Sentry, which holds the area. The kernel then kills the
// stub with SIGSEGV the next time it updates the area, for example when the
// stub returns to user mode on another CPU. This function unregisters the area
// of the calling thread for the fork and registers it again after the fork.
// The stubs that the first stub clones inherit no area.
//
// In a cgo build, the C library registers an area for each thread and exports
// its place. A program without cgo can also have an area: when glibc's dynamic
// loader loads the program, which it does for a position independent
// executable, it registers an area for the main thread. Nothing exports the
// place of that area to the program, so this function asks the kernel for it
// with probeThreadRseq.
//
// Precondition: the runtime OS thread must be locked.
func createStubWithoutRseq() (*thread, error) {
	if area, size := rseqarea.Thread(); size != 0 {
		n, errno := unregisterRseq(area, size)
		if errno != 0 {
			return nil, fmt.Errorf("unregister the rseq area of the thread: %w", errno)
		}
		return createStubThenRegisterRseq(area, n, rseqSig)
	}
	cfg, err := probeThreadRseq()
	if err != nil {
		// Linux before 5.13 can't report the area (EIO), so a stub keeps
		// any area that it inherits there.
		if err != unix.EIO {
			log.Warningf("systrap: cannot read the rseq area of the thread: %v", err)
		}
		return createStub()
	}
	if cfg.rseqABIPointer == 0 {
		return createStub()
	}
	area, n, sig := uintptr(cfg.rseqABIPointer), uintptr(cfg.rseqABISize), uintptr(cfg.signature)
	if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, area, n, rseqFlagUnregister, sig, 0, 0); errno != 0 {
		return nil, fmt.Errorf("unregister the rseq area %#x of the thread: %w", area, errno)
	}
	return createStubThenRegisterRseq(area, n, sig)
}

// createStubThenRegisterRseq creates a stub while the calling thread has no
// rseq area, and then registers the area of the thread again.
func createStubThenRegisterRseq(area, n, sig uintptr) (*thread, error) {
	t, err := createStub()
	if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, area, n, 0, sig, 0, 0); errno != 0 {
		// The C library reads a CPU number of -1 from an unregistered area,
		// and it then asks the kernel for the number.
		log.Warningf("systrap: register the rseq area of the thread again: %v", errno)
	}
	return t, err
}

// ptraceRseqConfiguration is struct ptrace_rseq_configuration of
// linux/ptrace.h.
type ptraceRseqConfiguration struct {
	rseqABIPointer uint64
	rseqABISize    uint32
	signature      uint32
	flags          uint32
	_              uint32
}

// probeThreadRseq returns the rseq registration of the calling thread. A
// thread cannot read its own registration, but a forked child inherits it. So
// the function forks a child that stops at once, reads the registration of the
// child with PTRACE_GET_RSEQ_CONFIGURATION, and kills the child. The kernel
// answers EIO before Linux 5.13.
//
// As in forkStub, the child must not take locks, allocate, or grow its stack,
// and it makes system calls through hostsyscall.
//
// Precondition: the runtime OS thread must be locked.
//
//go:norace
func probeThreadRseq() (ptraceRseqConfiguration, error) {
	var (
		cfg   ptraceRseqConfiguration
		pid   uintptr
		ppid  uintptr
		errno unix.Errno
	)

	// Remember the pid, so that the child can tell whether this process died
	// before PR_SET_PDEATHSIG took effect.
	ppid, _ = hostsyscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)

	beforeFork()
	pid, errno = hostsyscall.RawSyscall(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0)
	if errno != 0 {
		afterFork()
		return cfg, errno
	}
	if pid == 0 {
		hostsyscall.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0)
		if parent, _ := hostsyscall.RawSyscall(unix.SYS_GETPPID, 0, 0, 0); parent == ppid {
			self, _ := hostsyscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)
			hostsyscall.RawSyscall(unix.SYS_KILL, self, uintptr(unix.SIGSTOP), 0)
		}
		// The child must never return into the copy of the parent.
		for {
			hostsyscall.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
			hostsyscall.RawSyscall(unix.SYS_EXIT, 0, 0, 0)
		}
	}
	afterFork()

	// The error paths kill and reap the child with kill and wait, which work
	// whether or not this thread traces it.
	child := &thread{tgid: int32(pid), tid: int32(pid)}
	if sig, err := child.wait(stopped); err != nil {
		return cfg, fmt.Errorf("wait for the rseq probe: %w", err)
	} else if sig != unix.SIGSTOP {
		child.kill()
		child.wait(killed)
		return cfg, fmt.Errorf("wait for the rseq probe: expected SIGSTOP, got %v", sig)
	}
	if err := child.attach(); err != nil {
		child.kill()
		child.wait(killed)
		return cfg, err
	}
	_, _, errno = unix.RawSyscall6(unix.SYS_PTRACE, unix.PTRACE_GET_RSEQ_CONFIGURATION, pid, unsafe.Sizeof(cfg), uintptr(unsafe.Pointer(&cfg)), 0, 0)
	child.destroy()
	if errno != 0 {
		return cfg, errno
	}
	return cfg, nil
}

// unregisterRseq unregisters the rseq area of the calling thread and returns
// the length of its registration. size is the feature size that the C library
// exports (__rseq_size). The kernel unregisters an area only with the length
// of its registration, which can be larger: glibc 2.40 exports 20 and
// registers 32. So the call tries the feature size and then each multiple of
// 32 up to 256. The kernel answers a wrong length with EINVAL.
func unregisterRseq(area uintptr, size uint32) (uintptr, unix.Errno) {
	n := uintptr(size)
	for {
		_, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, area, n, rseqFlagUnregister, rseqSig, 0, 0)
		if errno != unix.EINVAL {
			return n, errno
		}
		if n = (n/32 + 1) * 32; n > 256 {
			return 0, errno
		}
	}
}
