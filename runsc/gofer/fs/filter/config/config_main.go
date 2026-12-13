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
)

// allowedSyscalls is the set of syscalls executed by the gofer.
var allowedSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_CLOCK_GETTIME: seccomp.MatchAll{},
	unix.SYS_CLOSE:         seccomp.MatchAll{},
	unix.SYS_DUP:           seccomp.MatchAll{},
	unix.SYS_EPOLL_CTL:     seccomp.MatchAll{},
	unix.SYS_EPOLL_PWAIT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	unix.SYS_EVENTFD2: seccomp.PerArg{
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
	},
	unix.SYS_EXIT:       seccomp.MatchAll{},
	unix.SYS_EXIT_GROUP: seccomp.MatchAll{},
	unix.SYS_FCNTL: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_GETFL),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_GETFD),
		},
		// Used by flipcall.PacketWindowAllocator.Init().
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_ADD_SEALS),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.F_SETFL),
			seccomp.BitsAllowlist(linux.O_ACCMODE | linux.O_NONBLOCK | linux.O_LARGEFILE | linux.O_NOFOLLOW | linux.O_PATH),
		},
	},
	unix.SYS_STATX: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.AT_EMPTY_PATH),
	},
	unix.SYS_FUTEX: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
	},
	// getcpu is used by some versions of the Go runtime and by the hostcpu
	// package on arm64.
	unix.SYS_GETCPU: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
	},
	unix.SYS_GETPID:       seccomp.MatchAll{},
	unix.SYS_GETRANDOM:    seccomp.MatchAll{},
	unix.SYS_GETTID:       seccomp.MatchAll{},
	unix.SYS_LGETXATTR:    seccomp.MatchAll{},
	unix.SYS_LLISTXATTR:   seccomp.MatchAll{},
	unix.SYS_LREMOVEXATTR: seccomp.MatchAll{},
	unix.SYS_LSETXATTR:    seccomp.MatchAll{},
	unix.SYS_MADVISE: seccomp.Or{
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_DONTNEED)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_FREE)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_HUGEPAGE)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(unix.MADV_NOHUGEPAGE)},
	},
	// Used by flipcall.PacketWindowAllocator.Init().
	unix.SYS_MEMFD_CREATE: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(linux.MFD_CLOEXEC | linux.MFD_ALLOW_SEALING),
	},
	unix.SYS_MMAP: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED),
		},
		seccomp.PerArg{ // Used by vdso getrandom().
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.PROT_WRITE | unix.PROT_READ),
			seccomp.EqualTo(linux.MAP_DROPPABLE | unix.MAP_ANONYMOUS),
		},
	},
	unix.SYS_MUNMAP:    seccomp.MatchAll{},
	unix.SYS_NANOSLEEP: seccomp.MatchAll{},
	unix.SYS_OPENAT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.MaskedEqual(^uintptr(unix.O_NONBLOCK|unix.O_PATH|unix.O_DIRECTORY), unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NOCTTY),
		seccomp.AnyValue{},
	},
	unix.SYS_PPOLL: seccomp.MatchAll{},
	unix.SYS_PRCTL: seccomp.PerArg{
		seccomp.EqualTo(unix.PR_SET_VMA),
		seccomp.EqualTo(unix.PR_SET_VMA_ANON_NAME),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
	},
	unix.SYS_PREAD64: seccomp.MatchAll{},
	unix.SYS_READ:    seccomp.MatchAll{},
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
	// May be used by the runtime during panic().
	unix.SYS_RT_SIGACTION:   seccomp.MatchAll{},
	unix.SYS_RT_SIGPROCMASK: seccomp.MatchAll{},
	unix.SYS_RT_SIGRETURN:   seccomp.MatchAll{},
	// Used by Go's automatic GOMAXPROCS updater.
	unix.SYS_SCHED_GETAFFINITY: seccomp.PerArg{
		seccomp.EqualTo(0),
	},
	unix.SYS_SCHED_YIELD: seccomp.MatchAll{},
	// Used by unet.SocketWriter.WriteVec().
	unix.SYS_SENDMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.MSG_DONTWAIT | unix.MSG_NOSIGNAL),
	},
	unix.SYS_SHUTDOWN: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.SHUT_RDWR),
	},
	unix.SYS_SIGALTSTACK: seccomp.MatchAll{},
	unix.SYS_WRITE:       seccomp.MatchAll{},
})

var udsCommonSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_SOCKET: seccomp.Or{
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_UNIX),
			seccomp.EqualTo(unix.SOCK_STREAM),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_UNIX),
			seccomp.EqualTo(unix.SOCK_DGRAM),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(unix.AF_UNIX),
			seccomp.EqualTo(unix.SOCK_SEQPACKET),
			seccomp.EqualTo(0),
		},
	},
})

var udsOpenSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_CONNECT:   seccomp.MatchAll{},
	unix.SYS_SETREUID:  seccomp.MatchAll{},
	unix.SYS_SETREGID:  seccomp.MatchAll{},
	unix.SYS_SETGROUPS: seccomp.MatchAll{},
})

var udsCreateSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_ACCEPT4: seccomp.MatchAll{},
	unix.SYS_BIND:    seccomp.MatchAll{},
	// The gofer sets the mode and the owner of a socket that it binds, and
	// removes the socket if a later step fails.
	unix.SYS_FCHMOD: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
	},
	unix.SYS_FCHOWNAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW),
	},
	unix.SYS_LISTEN: seccomp.MatchAll{},
	unix.SYS_UNLINKAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
})

// hostFSReadSyscalls are the syscalls with which the gofer serves lisafs file
// RPCs: the channels of a connection, and reads of host files, directories,
// symlinks and metadata.
// The gofer also opens and creates host files in any way, syncs them and sets
// the size of a file.
var hostFSReadSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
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
	unix.SYS_FSTATFS: seccomp.MatchAll{},
	unix.SYS_FSYNC:   seccomp.MatchAll{},
	// Used by flipcall.PacketWindowAllocator.Allocate() for the channels of
	// a lisafs connection, and to change the size of a host file.
	unix.SYS_FTRUNCATE: seccomp.MatchAll{},
	// Non-private futex used for flipcall.
	unix.SYS_FUTEX: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAIT),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAKE),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	},
	unix.SYS_GETDENTS64: seccomp.MatchAll{},
	unix.SYS_LSEEK:      seccomp.MatchAll{},
	// Used by flipcall.Endpoint.Init().
	unix.SYS_MMAP: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.MAP_SHARED),
	},
	unix.SYS_OPENAT:     seccomp.MatchAll{},
	unix.SYS_READLINKAT: seccomp.MatchAll{},
	// Used by fdchannel.Endpoint.SendFD().
	unix.SYS_SENDMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	// Used by fdchannel.NewConnectedSockets().
	unix.SYS_SOCKETPAIR: seccomp.PerArg{
		seccomp.EqualTo(unix.AF_UNIX),
		seccomp.EqualTo(unix.SOCK_SEQPACKET | unix.SOCK_CLOEXEC),
		seccomp.EqualTo(0),
	},
	unix.SYS_STATX: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT),
	},
})

// hostFSReadWriteExistingFilesSyscalls are the syscalls with which the gofer
// writes to host files at an offset, changes their metadata and allocates
// space for them.
func hostFSReadWriteExistingFilesSyscalls(procSelfFD uint32) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_FALLOCATE: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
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
		unix.SYS_FCHOWNAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW),
		},
		unix.SYS_FREMOVEXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		unix.SYS_FSETXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		unix.SYS_PWRITE64: seccomp.MatchAll{},
		unix.SYS_UTIMENSAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(0),
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
	})
}

var atFDCWD = unix.AT_FDCWD

// hostFSReadWriteSyscalls are the syscalls with which the gofer makes
// directories, symlinks, hard links and whiteouts, and renames and removes
// host files. The gofer makes them only for a writable connection whose root
// is a directory or a symlink.
var hostFSReadWriteSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	unix.SYS_LINKAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	unix.SYS_MKDIRAT: seccomp.MatchAll{},
	// Allow creating only regular files and (0, 0) character device whiteouts.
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
	// The gofer opens the parent directory of a symlink or of the target of
	// a hard link.
	unix.SYS_OPENAT2: seccomp.PerArg{
		seccomp.EqualTo(uintptr(atFDCWD)),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.SizeofOpenHow),
	},
	unix.SYS_RENAMEAT2: seccomp.MatchAll{},
	unix.SYS_SYMLINKAT: seccomp.MatchAll{},
	unix.SYS_UNLINKAT:  seccomp.MatchAll{},
	unix.SYS_UTIMENSAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW),
	},
})
