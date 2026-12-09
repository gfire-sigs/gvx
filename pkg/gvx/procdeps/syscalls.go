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

package procdeps

// class says how a system call moves information between the calling
// process and the rest of the guest.
type class uint8

const (
	// pin is a call that the tracker cannot follow at all: a call that is
	// not in the table, or a call whose effect continues after it returned,
	// as io_submit does. The first such call ends the process scope for the
	// sandbox: every output depends on every promise from there. It is the
	// zero value, so a rule that forgets its class is safe.
	pin class = iota
	// unknown is a call without a rule whose effect is complete when it
	// returns. While it runs, each output of the sandbox depends on every
	// promise. When it ends, the caller and every other part of the guest
	// depend on every promise that waits then.
	unknown
	// self is a call that reads and changes only the state of the caller,
	// the clock, or state that only a call of class unknown changes.
	self
	// absorb is a call that reads state of other processes and changes
	// none. The caller takes every promise that waits.
	absorb
	// lookup is a call that reads the file systems of its paths and changes
	// nothing. The path observer names the file systems.
	lookup
	// modify is a call that changes a name or an attribute by path.
	modify
	// fdRead is a call on a descriptor that changes no data and no attribute
	// of the object. It can still move a shared file position.
	fdRead
	// fdWrite is a call on a descriptor that can change the object.
	fdWrite
	// special is a call with its own rule. See op.
	special
)

// op selects the rule of a call of class special, or an extra rule of a
// call of another class.
type op uint8

const (
	opNone op = iota
	// opFork creates a process with a copy of the memory, or a child of
	// vfork.
	opFork
	// opClone is clone. Its first argument holds the flags.
	opClone
	// opClone3 is clone3. Its first argument points to the flags.
	opClone3
	// opExec replaces the memory of the caller.
	opExec
	// opMmap can map a file or shared memory.
	opMmap
	// opShmat maps a System V segment.
	opShmat
	// opEpollCtl changes what an epoll instance watches.
	opEpollCtl
	// opEpollWait reads the events of an epoll instance.
	opEpollWait
	// opPoll reads the events of the descriptors of a pollfd array.
	opPoll
	// opSelect reads the events of the descriptors below its first
	// argument.
	opSelect
	// opKill sends a signal to the process or thread of its first
	// descriptor argument.
	opKill
	// opPidfdOpen is pidfd_open.
	opPidfdOpen
	// opPidfdKill is pidfd_send_signal.
	opPidfdKill
	// opPrctl is prctl.
	opPrctl
	// opFcntl is fcntl.
	opFcntl
	// opIoctl is ioctl.
	opIoctl
	// opLock takes or releases a lock on a file.
	opLock
	// opMeta reads attributes of the object of fd. It takes no data away
	// from another reader, and it moves no file position.
	opMeta
	// opData writes data from the memory of the caller to the object of fd.
	// The kernel can copy the data a long time after the call began, and the
	// call can end with a sync of the file.
	opData
	// opOpen opens a path.
	opOpen
	// opTransfer moves data from the object of fd to the object of fd2.
	opTransfer
	// opDup2 closes the descriptor of fd2.
	opDup2
	// opClose closes the descriptor of fd.
	opClose
	// opCloseRange closes the descriptors from its first argument to its
	// second.
	opCloseRange
	// opSyncAll is a sync call without a descriptor.
	opSyncAll
	// opBind gives a name to a socket.
	opBind
	// opOwn has no effect outside the caller when its first argument is 0.
	opOwn
	// opSetpgid is setpgid. Only the call that makes a new group for the
	// caller reads nothing of another process.
	opSetpgid
	// opFutex is futex. A call with FUTEX_PRIVATE_FLAG stays in the memory
	// of the caller.
	opFutex
	// opTimer is timer_create, which can make the kernel send a stop signal.
	opTimer
	// opRecv takes data from a socket. With MSG_WAITALL the kernel can copy
	// a part of the data and then wait for more. fd2 is the argument with
	// the flags.
	opRecv
	// opAttr changes attributes of the object of fd.
	opAttr
)

// pathArg names one path of a call: the argument with the directory
// descriptor (-1 for the working directory) and the argument with the path.
type pathArg struct {
	dir  int8
	path int8
}

// spec is the rule of one system call.
type spec struct {
	class class
	op    op
	// fd and fd2 are the arguments with descriptors, or -1.
	fd  int8
	fd2 int8
	// paths names the paths of a call of class lookup or modify, and of an
	// open or execve call.
	paths []pathArg
	// always is true for a call that the tracker also sees while no promise
	// waits, because the call changes what the tracker knows about the
	// processes, or because it can make a promise.
	always bool
	// sync is true for a call that ends with the result of a sync of a
	// volume.
	sync bool
	// rwf is true for a call whose sixth argument holds RWF flags.
	rwf bool
	// msgs says where a call names the message headers that can carry
	// descriptors: 1 for one msghdr in the second argument, 2 for an array
	// of mmsghdr there with its length in the third argument.
	msgs uint8
}

// specs maps the name of a system call to its rule. The names are those of
// the system call tables of the guest kernel. A name that is not here has
// the class pin, unless the guest kernel does not implement the call. A
// name that one architecture lacks is not an error.
var specs = map[string]spec{}

func set(s spec, names ...string) {
	for _, n := range names {
		if _, dup := specs[n]; dup {
			panic("procdeps: two rules for " + n)
		}
		specs[n] = s
	}
}

func at(dir, path int8) []pathArg { return []pathArg{{dir, path}} }

func init() {
	none := spec{fd: -1, fd2: -1}
	with := func(c class) spec { s := none; s.class = c; return s }
	onFD := func(c class, fd int8) spec { s := with(c); s.fd = fd; return s }
	does := func(c class, o op, fd, fd2 int8, always bool) spec {
		s := onFD(c, fd)
		s.op, s.fd2, s.always = o, fd2, always
		return s
	}
	reads := func(paths ...pathArg) spec { s := with(lookup); s.paths = paths; return s }
	changes := func(paths ...pathArg) spec { s := with(modify); s.paths = paths; return s }

	// The memory of the caller. munmap and mprotect change no file.
	set(with(self), "brk", "munmap", "mprotect", "mremap", "madvise", "mlock", "mlock2",
		"munlock", "mlockall", "munlockall", "membarrier", "rseq", "shmdt", "mbind",
		"get_mempolicy", "set_mempolicy")

	// The identity and the limits of the caller.
	set(with(self), "getpid", "gettid", "getuid", "geteuid", "getgid", "getegid", "getresuid",
		"getresgid", "getgroups", "setuid", "setgid", "setreuid", "setregid", "setresuid",
		"setresgid", "setfsuid", "setfsgid", "setgroups", "capset", "getpgrp", "setsid", "umask",
		"getrlimit", "setrlimit", "getrusage", "personality", "seccomp", "set_tid_address",
		"set_robust_list", "arch_prctl", "uname", "getcpu", "sched_get_priority_max",
		"sched_get_priority_min")

	// The state of a child reaches its creator when it changes, so the
	// calls that wait for a child read nothing new.
	set(with(self), "wait4", "waitid", "exit", "exit_group")

	// Time, sleep, and the signals of the caller.
	set(with(self), "clock_gettime", "clock_getres", "clock_nanosleep", "nanosleep", "gettimeofday",
		"time", "times", "getitimer", "setitimer", "alarm", "timer_settime",
		"timer_gettime", "timer_getoverrun", "timer_delete", "sched_yield", "getrandom",
		"rt_sigaction", "rt_sigprocmask", "rt_sigpending", "rt_sigsuspend", "rt_sigtimedwait",
		"sigaltstack", "rt_sigreturn", "pause")

	set(does(special, opTimer, -1, -1, true), "timer_create")

	// A futex word is memory. Two processes share it only through memory
	// that they share. A call with FUTEX_PRIVATE_FLAG never leaves the
	// memory of the caller. Every other call uses the label of shared
	// memory: the word can be in a mapping that the caller cannot write,
	// and such a mapping gives the file nothing.
	set(does(special, opFutex, -1, -1, true), "futex")

	// A new object depends on nothing until a process writes to it.
	set(with(self), "dup", "pipe", "pipe2", "eventfd", "eventfd2", "epoll_create", "epoll_create1",
		"timerfd_create", "socket", "socketpair", "memfd_create", "inotify_init", "inotify_init1")
	// A signalfd call can change the mask of an open file that exists.
	set(does(fdWrite, opNone, 0, -1, true), "signalfd", "signalfd4")

	// State of other processes, or of the kernel as a whole.
	set(with(absorb), "getppid", "getpgid", "getsid", "sched_getaffinity", "capget", "getcwd",
		"sysinfo", "mincore", "restart_syscall")

	// Calls without a rule whose effect is complete at their return: the
	// priorities and the scheduling of any process, the System V queues and
	// semaphores, the names of the host, and the memory of another process.
	set(with(unknown), "getpriority", "setpriority", "ioprio_get", "ioprio_set",
		"sched_setaffinity", "sched_setattr", "sched_getattr", "sched_setscheduler",
		"sched_getscheduler", "sched_setparam", "sched_getparam", "get_robust_list",
		"msgget", "msgsnd", "msgrcv", "msgctl", "semget", "semop", "semtimedop", "semctl",
		"shmget", "shmctl", "sethostname", "setdomainname", "clock_settime", "syslog",
		"keyctl", "process_vm_readv", "process_vm_writev", "inotify_add_watch",
		"inotify_rm_watch")

	// Paths that the caller only reads.
	set(reads(), "stat", "lstat", "access", "readlink", "getxattr", "lgetxattr", "listxattr",
		"llistxattr", "chdir", "statfs")
	set(reads(pathArg{0, 1}), "newfstatat", "statx", "faccessat", "faccessat2", "readlinkat")

	// Changes of a name or an attribute by path.
	set(changes(pathArg{-1, 0}), "mkdir", "rmdir", "unlink", "mknod", "chmod", "chown", "lchown",
		"truncate", "utime", "utimes", "setxattr", "lsetxattr", "removexattr", "lremovexattr")
	set(changes(pathArg{0, 1}), "mkdirat", "unlinkat", "mknodat", "fchmodat", "fchownat",
		"utimensat", "futimesat")
	set(changes(pathArg{-1, 0}, pathArg{-1, 1}), "rename", "link")
	set(changes(pathArg{0, 1}, pathArg{2, 3}), "renameat", "renameat2", "linkat")
	set(changes(pathArg{-1, 1}), "symlink")
	set(changes(pathArg{1, 2}), "symlinkat")

	open := func(dir, path, flags int8) spec {
		s := does(special, opOpen, -1, flags, false)
		s.paths = at(dir, path)
		return s
	}
	set(open(-1, 0, 1), "open")
	set(open(0, 1, 2), "openat")
	set(open(0, 1, -1), "openat2")
	set(open(-1, 0, -1), "creat")

	// Calls on a descriptor that take data, or that move a file position
	// that two processes can share.
	// getsockopt is here because SO_ERROR takes the error away.
	set(onFD(fdRead, 0), "read", "readv", "preadv2", "lseek", "getdents", "getdents64",
		"getsockopt")
	set(does(fdRead, opRecv, 0, 3, true), "recvfrom")
	set(does(fdRead, opRecv, 0, 2, true), "recvmsg")
	// recvmmsg waits between two messages.
	set(does(fdRead, opNone, 0, -1, true), "recvmmsg")
	// Calls on a descriptor that only read the object.
	set(does(fdRead, opMeta, 0, -1, false), "pread64", "preadv", "fstat", "fadvise64",
		"readahead", "fgetxattr", "flistxattr", "fstatfs", "getsockname", "getpeername",
		"timerfd_gettime", "fchdir")

	// Calls on a descriptor that can change the object.
	set(onFD(fdWrite, 0), "ftruncate", "fallocate", "shutdown", "listen", "accept", "accept4")
	// These calls take a part of their arguments from memory after they
	// began, so the tracker sees them also while no promise waits.
	set(does(fdWrite, opNone, 0, -1, true), "connect", "setsockopt", "timerfd_settime")
	set(does(fdWrite, opAttr, 0, -1, false), "fchmod", "fchown")
	set(does(fdWrite, opAttr, 0, -1, true), "fsetxattr", "fremovexattr")
	// The writes of data. The tracker sees them also while no promise
	// waits: a promise can reach the memory of the caller before the kernel
	// copies the data.
	data := does(fdWrite, opData, 0, -1, true)
	set(data, "write", "pwrite64", "writev", "pwritev", "sendto")
	data.rwf = true
	set(data, "pwritev2")
	data.rwf, data.msgs = false, 1
	set(data, "sendmsg")
	data.msgs = 2
	set(data, "sendmmsg")
	set(does(fdWrite, opBind, 0, -1, false), "bind")
	set(does(fdWrite, opLock, 0, -1, true), "flock")
	set(does(fdWrite, opFcntl, 0, -1, true), "fcntl")
	set(does(fdWrite, opIoctl, 0, -1, true), "ioctl")
	set(does(special, opClose, 0, -1, false), "close")
	set(does(special, opCloseRange, -1, -1, false), "close_range")
	set(does(special, opDup2, -1, 1, false), "dup2", "dup3")

	// The sync calls. A sync call can make the first promise, so the tracker
	// sees it also while no promise waits.
	syncs := does(fdWrite, opNone, 0, -1, true)
	syncs.sync = true
	set(syncs, "fsync", "fdatasync", "sync_file_range", "syncfs")
	all := does(special, opSyncAll, -1, -1, true)
	all.sync = true
	set(all, "sync", "msync")

	set(does(special, opTransfer, 1, 0, true), "sendfile")
	set(does(special, opTransfer, 0, 2, true), "splice", "copy_file_range")
	set(does(special, opTransfer, 0, 1, true), "tee")

	set(does(special, opEpollCtl, 0, 2, true), "epoll_ctl")
	set(does(special, opEpollWait, 0, -1, false), "epoll_wait", "epoll_pwait", "epoll_pwait2")
	set(does(special, opPoll, -1, -1, false), "poll", "ppoll")
	set(does(special, opSelect, -1, -1, false), "select", "pselect6")

	set(does(special, opMmap, 4, 3, true), "mmap")
	set(does(special, opShmat, 0, -1, true), "shmat")

	set(does(special, opFork, -1, -1, true), "fork", "vfork")
	set(does(special, opClone, -1, -1, true), "clone")
	set(does(special, opClone3, -1, -1, true), "clone3")
	exec := does(special, opExec, -1, -1, true)
	set(exec, "execve")
	exec.paths = at(0, 1)
	set(exec, "execveat")
	set(does(special, opKill, 0, 1, true), "kill", "tkill", "rt_sigqueueinfo")
	set(does(special, opKill, 1, 2, true), "tgkill", "rt_tgsigqueueinfo")
	set(does(special, opPidfdOpen, -1, -1, false), "pidfd_open")
	set(does(special, opPidfdKill, 0, 1, true), "pidfd_send_signal")
	set(does(special, opPrctl, -1, -1, true), "prctl")
	set(does(special, opOwn, 0, -1, false), "prlimit64")
	set(does(special, opSetpgid, -1, -1, false), "setpgid")
}
