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

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
)

// The child modes run one host facility in a separate process, so a fatal
// result, such as a kill by SIGSYS, ends only that process.
const (
	childPtrace          = "child-ptrace"
	childSeccompTrap     = "child-seccomp-trap"
	childSeccompListener = "child-seccomp-listener"
)

// item is one line of the report: a facility, its result, and a detail.
// Optional items report "skip" instead of "FAIL" when an older host kernel
// lacks an optional feature that gvx does not require.
type item struct {
	name     string
	ok       bool
	optional bool
	detail   string
}

// report writes one line for each facility and returns 0 when every required
// facility works.
func report(w io.Writer) int {
	items := []item{
		probeMMapMinAddr(),
		{name: "page_size", ok: true, detail: fmt.Sprint(os.Getpagesize())},
		{name: "task_size", ok: true, detail: fmt.Sprintf("%#x", linux.TaskSize)},
		probeMemfdExec(),
		probeMemfdExecFlag(),
		probeAnonExec(),
		probeChild("ptrace_singlestep", childPtrace, func(st syscall.WaitStatus) bool {
			return st.Exited() && st.ExitStatus() == 0
		}),
		probeChild("seccomp_trap", childSeccompTrap, func(st syscall.WaitStatus) bool {
			// SECCOMP_RET_TRAP without a handler kills the process by SIGSYS.
			return st.Signaled() && st.Signal() == syscall.SIGSYS
		}),
		probeSeccompListener(),
	}
	code := 0
	for _, it := range items {
		state := "ok"
		if !it.ok {
			if it.optional {
				state = "skip"
			} else {
				state = "FAIL"
				code = 1
			}
		}
		fmt.Fprintf(w, "%-18s %-4s %s\n", it.name, state, it.detail)
	}
	return code
}

// probeMMapMinAddr reads the lowest address that the host lets a process map.
// On Android, SELinux denies the read of /proc/sys/vm/mmap_min_addr, so the
// probe measures the lowest mappable page up to 0x10000 with
// MAP_FIXED_NOREPLACE and checks that the page below it fails with EPERM or
// EACCES.
func probeMMapMinAddr() item {
	const (
		name  = "mmap_min_addr"
		limit = 0x10000
	)
	b, err := os.ReadFile("/proc/sys/vm/mmap_min_addr")
	if err == nil {
		return item{name: name, ok: true, detail: strings.TrimSpace(string(b))}
	}
	if runtime.GOOS != "android" {
		return item{name: name, detail: err.Error()}
	}
	page := uintptr(os.Getpagesize())
	var prevErrno syscall.Errno
	for addr := page; addr <= limit; addr += page {
		got, _, errno := unix.RawSyscall6(unix.SYS_MMAP, addr, page,
			unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED_NOREPLACE, ^uintptr(0), 0)
		switch {
		case errno == 0:
			unix.RawSyscall(unix.SYS_MUNMAP, got, page, 0)
			if got != addr {
				return item{name: name, detail: fmt.Sprintf("mmap %#x landed at %#x (%v)", addr, got, err)}
			}
		case errno == unix.EEXIST:
		default:
			prevErrno = errno
			continue
		}
		if addr > page && prevErrno != unix.EPERM && prevErrno != unix.EACCES {
			return item{name: name, detail: fmt.Sprintf("page below %#x failed with %v, want EPERM or EACCES (%v)", addr, prevErrno, err)}
		}
		return item{name: name, ok: true, detail: fmt.Sprintf("measured %#x (%v)", addr, err)}
	}
	return item{name: name, detail: fmt.Sprintf("no mappable page up to %#x (%v; %v)", limit, prevErrno, err)}
}

// probeMemfdExec maps a memfd with PROT_EXEC, as the systrap engine maps guest
// code from its memory file.
func probeMemfdExec() item {
	const name = "memfd_exec"
	fd, err := unix.MemfdCreate("androidprobe", unix.MFD_CLOEXEC)
	if err != nil {
		return item{name: name, detail: "memfd_create: " + err.Error()}
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, int64(os.Getpagesize())); err != nil {
		return item{name: name, detail: "ftruncate: " + err.Error()}
	}
	b, err := unix.Mmap(fd, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_EXEC, unix.MAP_SHARED)
	if err != nil {
		return item{name: name, detail: "mmap PROT_EXEC: " + err.Error()}
	}
	_ = unix.Munmap(b)
	return item{name: name, ok: true, detail: "mapped"}
}

// describeStatus names how a child ended.
func describeStatus(st syscall.WaitStatus) string {
	switch {
	case st.Exited():
		return fmt.Sprintf("exit %d", st.ExitStatus())
	case st.Signaled():
		return "signal " + st.Signal().String()
	default:
		return fmt.Sprintf("status %#x", uint32(st))
	}
}

// probeMemfdExecFlag reports whether the kernel accepts MFD_EXEC (Linux 6.3+).
// Production gvx creates memfds with flags 0 and verifies PROT_EXEC mappings
// directly, so EINVAL on older kernels such as Android 11 (4.14 to 5.4) is
// reported as an optional skip rather than a failure.
func probeMemfdExecFlag() item {
	const name = "memfd_mfd_exec"
	fd, err := unix.MemfdCreate("androidprobe", unix.MFD_CLOEXEC|unix.MFD_EXEC)
	if err != nil {
		return item{
			name:     name,
			optional: errors.Is(err, unix.EINVAL),
			detail:   "memfd_create(MFD_EXEC): " + err.Error(),
		}
	}
	unix.Close(fd)
	return item{name: name, ok: true, detail: "accepted"}
}

// childExitUnsupported is returned by a child probe when the host kernel lacks
// an optional syscall flag (EINVAL or ENOSYS).
const childExitUnsupported = 2

// probeSeccompListener probes SECCOMP_FILTER_FLAG_NEW_LISTENER (Linux 5.0+).
// systrap falls back when older kernels (such as Android 11 on 4.14 or 4.19)
// reject the flag with EINVAL or ENOSYS, so that outcome is an optional skip.
func probeSeccompListener() item {
	var unsupported bool
	it := probeChild("seccomp_listener", childSeccompListener, func(st syscall.WaitStatus) bool {
		if st.Exited() && st.ExitStatus() == childExitUnsupported {
			unsupported = true
			return false
		}
		return st.Exited() && st.ExitStatus() == 0
	})
	it.optional = unsupported
	return it
}

// probeAnonExec maps an anonymous page writable, then makes it read and
// execute only, as the copy mode of GVXIP-006 section 2.5 needs.
func probeAnonExec() item {
	const name = "anon_exec"
	b, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return item{name: name, detail: "mmap: " + err.Error()}
	}
	defer unix.Munmap(b)
	if err := unix.Mprotect(b, unix.PROT_READ|unix.PROT_EXEC); err != nil {
		return item{name: name, detail: "mprotect PROT_EXEC: " + err.Error()}
	}
	return item{name: name, ok: true, detail: "read and execute"}
}

// probeChild runs this program in a child mode and judges its wait status.
func probeChild(name, mode string, judge func(syscall.WaitStatus) bool) item {
	exe, err := os.Executable()
	if err != nil {
		return item{name: name, detail: err.Error()}
	}
	out, err := exec.Command(exe, mode).CombinedOutput()
	var exitErr *exec.ExitError
	var st syscall.WaitStatus
	switch {
	case err == nil:
		st = 0
	case errors.As(err, &exitErr):
		st = exitErr.Sys().(syscall.WaitStatus)
	default:
		return item{name: name, detail: err.Error()}
	}
	ok, detail := judge(st), describeStatus(st)
	if msg := strings.TrimSpace(string(out)); msg != "" {
		detail += ": " + msg
	}
	return item{name: name, ok: ok, detail: detail}
}

// runChild runs one child mode and returns its exit code.
func runChild(mode string) int {
	var err error
	switch mode {
	case childPtrace:
		err = traceChild()
	case childSeccompTrap:
		err = installTrapFilter()
	case childSeccompListener:
		err = installListener()
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
			fmt.Fprintln(os.Stderr, err)
			return childExitUnsupported
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// traceChild starts /system/bin/sh, /bin/sh, or this executable under ptrace
// and single-steps it, as the systrap engine single-steps a stub thread.
func traceChild() error {
	var cmd *exec.Cmd
	switch {
	case fileExists("/system/bin/sh"):
		cmd = exec.Command("/system/bin/sh", "-c", "exit 0")
	case fileExists("/bin/sh"):
		cmd = exec.Command("/bin/sh", "-c", "exit 0")
	default:
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate traced child: %w", err)
		}
		cmd = exec.Command(exe)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start traced child: %w", err)
	}
	pid := cmd.Process.Pid
	defer cmd.Process.Kill()
	var st syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &st, 0, nil); err != nil {
		return fmt.Errorf("wait for the exec stop: %w", err)
	}
	if !st.Stopped() {
		return fmt.Errorf("traced child did not stop: %v", st)
	}
	for i := range 16 {
		if err := syscall.PtraceSingleStep(pid); err != nil {
			return fmt.Errorf("PTRACE_SINGLESTEP %d: %w", i, err)
		}
		if _, err := syscall.Wait4(pid, &st, 0, nil); err != nil {
			return fmt.Errorf("wait for step %d: %w", i, err)
		}
		if !st.Stopped() || st.StopSignal() != syscall.SIGTRAP {
			return fmt.Errorf("step %d ended with %v", i, st)
		}
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// installFilter installs a filter that returns action for getppid and allows
// every other system call. It sets no_new_privs first, as an unprivileged
// process must.
func installFilter(flags uintptr, action uint32) (uintptr, error) {
	const nrOffset = 0 // offsetof(struct seccomp_data, nr)
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: nrOffset},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: uint32(unix.SYS_GETPPID)},
		{Code: unix.BPF_RET | unix.BPF_K, K: action},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 0, fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	r, _, errno := syscall.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if errno != 0 {
		return 0, fmt.Errorf("seccomp(SET_MODE_FILTER, %#x): %w", flags, errno)
	}
	return r, nil
}

// installTrapFilter installs SECCOMP_RET_TRAP for getppid and calls getppid.
// The Go runtime handles SIGSYS, so the child restores the default action
// first. The kernel then kills this process by SIGSYS, which the parent
// observes.
func installTrapFilter() error {
	runtime.LockOSThread()
	// struct kernel_sigaction of arm64 and amd64: handler, flags, restorer,
	// and mask. A zero handler is SIG_DFL.
	var dfl [4]uint64
	if _, _, errno := syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(syscall.SIGSYS), uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0); errno != 0 {
		return fmt.Errorf("rt_sigaction(SIGSYS, SIG_DFL): %w", errno)
	}
	if _, err := installFilter(unix.SECCOMP_FILTER_FLAG_TSYNC, unix.SECCOMP_RET_TRAP); err != nil {
		return err
	}
	syscall.RawSyscall(unix.SYS_GETPPID, 0, 0, 0)
	return errors.New("getppid returned under SECCOMP_RET_TRAP")
}

// installListener installs a filter with a user notification listener, as the
// systrap engine does for each stub thread.
func installListener() error {
	fd, err := installFilter(unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, unix.SECCOMP_RET_USER_NOTIF)
	if err != nil {
		return err
	}
	return unix.Close(int(fd))
}
