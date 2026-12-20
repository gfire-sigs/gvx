//go:build linux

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

package config

import (
	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/tcpip/link/fdbased"
)

// allowedSyscalls is the set of syscalls executed by the Sentry to the host OS.
var allowedSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_CLOCK_GETTIME: seccomp.MatchAll{},
	unix.SYS_CLOSE:         seccomp.MatchAll{},
	unix.SYS_DUP:           seccomp.MatchAll{},
	unix.SYS_DUP3: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.O_CLOEXEC),
	},
	unix.SYS_EPOLL_CREATE1: seccomp.MatchAll{},
	unix.SYS_EPOLL_CTL:     seccomp.MatchAll{},
	unix.SYS_EPOLL_PWAIT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	// eventfd2(2) must create an empty counter, with one of these flag values:
	// 0 or EFD_NONBLOCK from gVisor code, or EFD_CLOEXEC|EFD_NONBLOCK from the
	// Go runtime network poller.
	unix.SYS_EVENTFD2: seccomp.Or{
		seccomp.PerArg{
			seccomp.EqualTo(0), /* initval */
			seccomp.EqualTo(0), /* flags */
		},
		seccomp.PerArg{
			seccomp.EqualTo(0),                 /* initval */
			seccomp.EqualTo(unix.EFD_NONBLOCK), /* flags */
		},
		seccomp.PerArg{
			seccomp.EqualTo(0), /* initval */
			seccomp.EqualTo(unix.EFD_CLOEXEC | unix.EFD_NONBLOCK), /* flags */
		},
	},
	unix.SYS_EXIT:       seccomp.MatchAll{},
	unix.SYS_EXIT_GROUP: seccomp.MatchAll{},
	unix.SYS_FALLOCATE: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{}, /* fd */
			seccomp.EqualTo(0), /* mode */
		},
		seccomp.PerArg{
			seccomp.AnyValue{}, /* fd */
			seccomp.EqualTo(unix.FALLOC_FL_PUNCH_HOLE | unix.FALLOC_FL_KEEP_SIZE), /* mode */
		},
	},
	unix.SYS_FCNTL: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_GETFL),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_GETFD),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_SETFL),
			seccomp.BitsAllowlist(linux.O_ACCMODE | linux.O_APPEND | linux.O_NONBLOCK | linux.O_DSYNC | linux.O_LARGEFILE | linux.O_NOFOLLOW | linux.O_NOATIME | linux.O_SYNC),
		},
	},
	unix.SYS_FSTAT: seccomp.MatchAll{},
	unix.SYS_FSTATFS: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
	},
	unix.SYS_FSYNC:     seccomp.MatchAll{},
	unix.SYS_FDATASYNC: seccomp.MatchAll{},
	unix.SYS_FTRUNCATE: seccomp.MatchAll{},
	unix.SYS_FUTEX: seccomp.PerArg{
		seccomp.AnyValue{},
		// Allow any combination of FUTEX_{WAIT,WAKE,PRIVATE_FLAG}, but no other.
		// Non-private variants are included for flipcall support. They are
		// otherwise unnecessary, as the sentry will use only private futexes
		// internally.
		seccomp.BitsAllowlist(
			linux.FUTEX_WAIT | linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG,
		),
	},
	// getcpu is used by some versions of the Go runtime and by the hostcpu
	// package on arm64.
	unix.SYS_GETCPU: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
	},
	unix.SYS_GETPID:    seccomp.MatchAll{},
	unix.SYS_GETRANDOM: seccomp.MatchAll{},
	unix.SYS_GETSOCKOPT: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_DOMAIN),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_TYPE),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_SNDBUF),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_PASSCRED),
		},
	},
	unix.SYS_GETTID: seccomp.MatchAll{},
	unix.SYS_IOCTL: seccomp.Or{
		// These commands are needed for host FD.
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.FIONREAD),
			seccomp.AnyValue{}, /* int* */
		},
		// These commands are needed for terminal support, but we only allow
		// setting/getting termios and winsize.
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCGETS),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETS),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSF),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSW),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCGETS2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETS2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSF2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSW2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TIOCSWINSZ),
			seccomp.AnyValue{}, /* winsize struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TIOCGWINSZ),
			seccomp.AnyValue{}, /* winsize struct */
		},
	},
	unix.SYS_LSEEK: seccomp.MatchAll{},
	unix.SYS_MADVISE: seccomp.Or{
		// `MADV_POPULATE_WRITE` is the most frequent.
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_POPULATE_WRITE)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_FREE)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_HUGEPAGE)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_NOHUGEPAGE)},
	},
	unix.SYS_MEMBARRIER: seccomp.PerArg{
		seccomp.EqualTo(linux.MEMBARRIER_CMD_GLOBAL),
		seccomp.EqualTo(0),
	},
	unix.SYS_MEMFD_CREATE: seccomp.PerArg{
		seccomp.AnyValue{}, /* name */
		seccomp.EqualTo(0), /* flags */
	},
	unix.SYS_MINCORE: seccomp.MatchAll{},
	unix.SYS_MLOCK:   seccomp.MatchAll{},
	unix.SYS_MMAP: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MAP_SHARED),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MAP_SHARED | unix.MAP_FIXED),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_WRITE | unix.PROT_READ),
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED),
		},
		seccomp.PerArg{ // Used by vdso getrandom().
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_WRITE | unix.PROT_READ),
			seccomp.EqualTo(linux.MAP_DROPPABLE | unix.MAP_ANONYMOUS),
		},
	},
	unix.SYS_MPROTECT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE),
	},
	unix.SYS_MUNLOCK:   seccomp.MatchAll{},
	unix.SYS_MUNMAP:    seccomp.MatchAll{},
	unix.SYS_NANOSLEEP: seccomp.MatchAll{},
	unix.SYS_PPOLL:     seccomp.MatchAll{},
	unix.SYS_PRCTL: seccomp.PerArg{
		seccomp.EqualTo(unix.PR_SET_VMA),
		seccomp.EqualTo(unix.PR_SET_VMA_ANON_NAME),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
	},
	unix.SYS_PREAD64:  seccomp.MatchAll{},
	unix.SYS_PREADV2:  seccomp.MatchAll{},
	unix.SYS_PWRITE64: seccomp.MatchAll{},
	unix.SYS_PWRITEV2: seccomp.MatchAll{},
	unix.SYS_READ:     seccomp.MatchAll{},
	unix.SYS_READV:    seccomp.MatchAll{}, // Used by TAP/TUN fdbased links.
	unix.SYS_RECVMSG: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MSG_DONTWAIT | unix.MSG_TRUNC),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MSG_DONTWAIT | unix.MSG_TRUNC | unix.MSG_PEEK),
		},
	},
	unix.SYS_RESTART_SYSCALL: seccomp.MatchAll{},
	unix.SYS_RT_SIGACTION:    seccomp.MatchAll{},
	unix.SYS_RT_SIGPROCMASK:  seccomp.MatchAll{},
	unix.SYS_RT_SIGRETURN:    seccomp.MatchAll{},
	unix.SYS_SCHED_YIELD:     seccomp.MatchAll{},
	unix.SYS_SENDMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.MSG_DONTWAIT | unix.MSG_NOSIGNAL),
	},
	unix.SYS_SHUTDOWN: seccomp.Or{
		// Used by fs/host to shutdown host sockets.
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(unix.SHUT_RD)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(unix.SHUT_WR)},
		// Used by unet to shutdown connections.
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(unix.SHUT_RDWR)},
	},
	unix.SYS_SIGALTSTACK: seccomp.MatchAll{},
	unix.SYS_STATX: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.MaskedEqual(^uintptr(linux.AT_STATX_SYNC_TYPE), unix.AT_EMPTY_PATH),
	},
	unix.SYS_UTIMENSAT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(0), /* null pathname */
		seccomp.AnyValue{},
		seccomp.EqualTo(0), /* flags */
	},
	unix.SYS_WRITE: seccomp.MatchAll{},
	// For rawfile.NonBlockingWriteIovec.
	unix.SYS_WRITEV: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.GreaterThan(0),
	},
})

// madvDontNeedFilters returns a seccomp rule allowing madvise(MADV_DONTNEED),
// which needs to be dynamically allowed on systems that do not support MADV_FREE
// (which is used by the go runtime in lieu of MADV_DONTNEED).
func madvDontNeedFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_MADVISE: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MADV_DONTNEED),
		},
	})
}

func controlServerFilters(fd uint32) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_ACCEPT4: seccomp.PerArg{
			seccomp.EqualTo(fd),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0), /* flags */
		},
	})
}

// selfPIDFilters contains syscall filters that depend on the process's PID.
func selfPIDFilters(pid uint64) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_TGKILL: seccomp.PerArg{
			seccomp.EqualTo(pid),
		},
	})
}

// cpuProfilerFilters contains the timer syscalls that the Go runtime makes
// while it collects a CPU profile.
func cpuProfilerFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_SETITIMER: seccomp.MatchAll{},
		unix.SYS_TIMER_CREATE: seccomp.PerArg{
			seccomp.EqualTo(unix.CLOCK_THREAD_CPUTIME_ID), /* which */
			seccomp.AnyValue{}, /* sevp */
			seccomp.AnyValue{}, /* timerid */
		},
		unix.SYS_TIMER_DELETE: seccomp.MatchAll{},
		unix.SYS_TIMER_SETTIME: seccomp.PerArg{
			seccomp.AnyValue{}, /* timerid */
			seccomp.EqualTo(0), /* flags */
			seccomp.AnyValue{}, /* new_value */
			seccomp.EqualTo(0), /* old_value */
		},
	})
}

// directfsOpenFlags are the flags that directfs sets on each host open.
const directfsOpenFlags = unix.O_CLOEXEC | unix.O_NOCTTY

// hostFilesystemFilters returns the syscalls that directfs needs for the given
// access to the host filesystem.
func hostFilesystemFilters(access HostFSAccess, vars precompiledseccomp.Values) seccomp.SyscallRules {
	// procSelfFD is the directory FD through which directfs reopens host FDs
	// by following their magic links (see gofer.SetProcSelfFD).
	procSelfFD := vars[procSelfFDVarName]
	// Directfs allows FD-based filesystem syscalls. We deny these syscalls with
	// negative FD values (like AT_FDCWD or invalid FD numbers). We try to be as
	// restrictive as possible because any restriction here improves security. We
	// don't know what set of arguments will trigger a future vulnerability.
	rules := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_GETDENTS64: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		unix.SYS_OPENAT: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.MaskedEqual(^uintptr(unix.O_NONBLOCK|unix.O_PATH|unix.O_DIRECTORY), unix.O_NOFOLLOW|directfsOpenFlags),
				seccomp.AnyValue{},
			},
			// Magic links must be followed to reopen host FDs; nothing is
			// created through them. The access mode is not restricted: the
			// Sentry reopens a file for writing before it checks that the
			// mount is writable, and it can write to a special file on a
			// read-only mount.
			seccomp.PerArg{
				seccomp.EqualTo(procSelfFD),
				seccomp.AnyValue{},
				seccomp.MaskedEqual(^uintptr(unix.O_ACCMODE|unix.O_TRUNC|unix.O_NONBLOCK), directfsOpenFlags),
				seccomp.AnyValue{},
			},
		},
		unix.SYS_READLINKAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		unix.SYS_STATX: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT),
		},
		unix.SYS_FGETXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		unix.SYS_FLISTXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	})
	if access < HostFSReadWriteExistingFiles {
		return rules
	}
	rules.Merge(seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_FCHOWNAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW),
		},
		unix.SYS_FCHMOD: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		unix.SYS_FCHMODAT: seccomp.PerArg{
			seccomp.EqualTo(procSelfFD),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		unix.SYS_FREMOVEXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		unix.SYS_FSETXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.LessThanOrEqual(linux.XATTR_SIZE_MAX),
			seccomp.BitsAllowlist(unix.XATTR_CREATE | unix.XATTR_REPLACE),
		},
	}))
	if access < HostFSReadWrite {
		return rules
	}
	return rules.Merge(seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_OPENAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.MaskedEqual(^uintptr(unix.O_ACCMODE), unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|directfsOpenFlags),
			seccomp.AnyValue{},
		},
		// Directfs gives a path to utimensat(2) only for a symlink.
		unix.SYS_UTIMENSAT: seccomp.PerArg{
			seccomp.EqualTo(procSelfFD),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0), /* flags */
		},
		unix.SYS_UNLINKAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.BitsAllowlist(unix.AT_REMOVEDIR),
		},
		unix.SYS_LINKAT: seccomp.PerArg{
			seccomp.EqualTo(procSelfFD),
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_SYMLINK_FOLLOW),
		},
		unix.SYS_MKDIRAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		// Allow creating only regular files and (0, 0) character device
		// whiteouts.
		unix.SYS_MKNODAT: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.MaskedEqual(unix.S_IFMT, unix.S_IFREG),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.MaskedEqual(unix.S_IFMT, unix.S_IFCHR),
				seccomp.EqualTo(0),
			},
		},
		unix.SYS_SYMLINKAT: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		unix.SYS_RENAMEAT2: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.BitsAllowlist(unix.RENAME_NOREPLACE | unix.RENAME_EXCHANGE),
		},
	}))
}

// devGoferFilters contains the syscalls that device proxies need with
// directfs, which is always `HostFSReadWrite` with a device proxy.
func devGoferFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_OPENAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.MaskedEqual(^uintptr(unix.O_ACCMODE), unix.O_NOFOLLOW|directfsOpenFlags),
			seccomp.AnyValue{},
		},
	})
}

// netstackLinkFilters contains the syscalls that fdbased links use to read
// and write packets in batches.
func netstackLinkFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_RECVMMSG: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(fdbased.MaxMsgsPerRecv),
			seccomp.EqualTo(unix.MSG_DONTWAIT),
			seccomp.EqualTo(0),
		},
		unix.SYS_SENDMMSG: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MSG_DONTWAIT),
		},
	})
}
