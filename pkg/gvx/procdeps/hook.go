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

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// maxPollFDs bounds the descriptors that the rule of poll and select reads
// one by one. A call with more takes every promise.
const maxPollFDs = 4096

// tmpfileFlag is the bit of O_TMPFILE that no other open flag has. It has
// the same value on each architecture of the guest.
const tmpfileFlag = 0o20000000

// maxControl bounds the control data of a message that the rule of a send
// call reads. A call with more has no rule.
const maxControl = 64 << 10

// cloneFlags holds the clone flags that the rule of a new process covers.
// A call with another flag has no rule: a new namespace, a child for the
// parent of the caller, a tracer.
const cloneFlags = linux.CSIGNAL | linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES |
	linux.CLONE_SIGHAND | linux.CLONE_PIDFD | linux.CLONE_VFORK | linux.CLONE_THREAD |
	linux.CLONE_SYSVSEM | linux.CLONE_SETTLS | linux.CLONE_PARENT_SETTID |
	linux.CLONE_CHILD_CLEARTID | linux.CLONE_DETACHED | linux.CLONE_CHILD_SETTID

// harmlessPrctl holds the prctl options that read and change only the
// caller.
var harmlessPrctl = map[int32]bool{
	linux.PR_GET_PDEATHSIG:       true,
	linux.PR_GET_DUMPABLE:        true,
	linux.PR_SET_DUMPABLE:        true,
	linux.PR_GET_KEEPCAPS:        true,
	linux.PR_SET_KEEPCAPS:        true,
	linux.PR_SET_NAME:            true,
	linux.PR_GET_NAME:            true,
	linux.PR_GET_SECCOMP:         true,
	linux.PR_SET_SECCOMP:         true,
	linux.PR_CAPBSET_READ:        true,
	linux.PR_CAPBSET_DROP:        true,
	linux.PR_SET_NO_NEW_PRIVS:    true,
	linux.PR_GET_NO_NEW_PRIVS:    true,
	linux.PR_SET_CHILD_SUBREAPER: true,
	linux.PR_GET_CHILD_SUBREAPER: true,
}

// fcntlRule says what one fcntl command does.
type fcntlRule uint8

const (
	// fcntlWrite changes the open file. It is the rule of a command that is
	// not in the table.
	fcntlWrite fcntlRule = iota
	// fcntlSelf reads or changes only the descriptor table of the caller.
	fcntlSelf
	// fcntlRead reads the open file.
	fcntlRead
	// fcntlLock takes, releases, or reads a lock of the process.
	fcntlLock
	// fcntlFileLock takes, releases, or reads a lock of the open file.
	fcntlFileLock
	// fcntlSignal makes the kernel send a signal for an event of the file.
	// The signal reaches a process without a call, which has no rule.
	fcntlSignal
)

var fcntlRules = map[int32]fcntlRule{
	linux.F_DUPFD:         fcntlSelf,
	linux.F_DUPFD_CLOEXEC: fcntlSelf,
	linux.F_GETFD:         fcntlSelf,
	linux.F_SETFD:         fcntlSelf,
	linux.F_GETFL:         fcntlRead,
	linux.F_GETOWN:        fcntlRead,
	linux.F_GETOWN_EX:     fcntlRead,
	linux.F_GETSIG:        fcntlRead,
	linux.F_GETPIPE_SZ:    fcntlRead,
	linux.F_GET_SEALS:     fcntlRead,
	linux.F_GETLK:         fcntlLock,
	linux.F_SETLK:         fcntlLock,
	linux.F_SETLKW:        fcntlLock,
	linux.F_OFD_GETLK:     fcntlFileLock,
	linux.F_OFD_SETLK:     fcntlFileLock,
	linux.F_OFD_SETLKW:    fcntlFileLock,
	linux.F_SETOWN:        fcntlSignal,
	linux.F_SETOWN_EX:     fcntlSignal,
	linux.F_SETSIG:        fcntlSignal,
}

func fcntlRuleOf(args arch.SyscallArguments) fcntlRule {
	cmd := args[1].Int()
	if cmd == linux.F_SETFL && args[2].Uint()&linux.O_ASYNC != 0 {
		return fcntlSignal
	}
	return fcntlRules[cmd]
}

// asyncIoctl reports whether an ioctl call makes the kernel send a signal
// for an event of the file.
func asyncIoctl(args arch.SyscallArguments) bool {
	switch args[1].Uint() {
	case linux.FIOASYNC, linux.FIOSETOWN, linux.SIOCSPGRP:
		return true
	}
	return false
}

func stopSignal(sig int32) bool {
	switch linux.Signal(sig) {
	case linux.SIGSTOP, linux.SIGTSTP, linux.SIGTTIN, linux.SIGTTOU:
		return true
	}
	return false
}

// needsCell reports whether the tracker must see a call of s while no
// promise waits.
func needsCell(s *spec, args arch.SyscallArguments) bool {
	if !s.always {
		return s.class == unknown || s.class == pin
	}
	switch s.op {
	case opFcntl:
		r := fcntlRuleOf(args)
		return r == fcntlSignal || r == fcntlLock || r == fcntlFileLock
	case opKill, opPidfdKill:
		return stopSignal(args[s.fd2].Int())
	case opMmap:
		flags := args[s.fd2].Uint()
		return flags&linux.MAP_ANONYMOUS == 0 || flags&linux.MAP_SHARED != 0
	case opFutex:
		return !privateFutex(args)
	case opTimer:
		return args[1].Pointer() != 0
	case opRecv:
		return args[s.fd2].Uint()&linux.MSG_WAITALL != 0
	}
	return true
}

// cloneHasRule reports whether the rule of a new process covers a clone
// call with flags. The threads of a process share its descriptors and its
// working directory, and no other process does. The rules of close, of the
// end of a process, and of a path need that.
func cloneHasRule(flags uint64) bool {
	const both = linux.CLONE_FS | linux.CLONE_FILES
	if flags&linux.CLONE_THREAD != 0 {
		return flags&^cloneFlags == 0 && flags&both == both
	}
	// The end of a process sends its exit signal to the parent. Only
	// SIGCHLD, or no signal, is an event that the parent reads with wait4.
	if sig := linux.Signal(flags & linux.CSIGNAL); sig != 0 && sig != linux.SIGCHLD {
		return false
	}
	return flags&^cloneFlags == 0 && flags&both == 0
}

// privateFutex reports whether a futex call stays in the memory of the
// caller.
func privateFutex(args arch.SyscallArguments) bool {
	return args[1].Int()&linux.FUTEX_PRIVATE_FLAG != 0
}

// run executes the system call of s for t under the rules of the tracker.
func (tr *Tracker) run(s *spec, fn kernel.SyscallFn, t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if tr.pinned.Load() {
		return fn(t, sysno, args)
	}
	if tr.execs.Load() != 0 {
		// The kernel is done with an execve call of the task before the task
		// makes its next call.
		if sl := tr.slotOf(t); sl.exec != nil {
			tr.endExec(sl, t)
		}
	}
	if s.class == self || s.op == opFutex && privateFutex(args) {
		return fn(t, sysno, args)
	}
	if tr.gate.Idle() && !needsCell(s, args) {
		rval, ctrl, err := fn(t, sysno, args)
		// A promise can arrive while the call runs. The caller had none when
		// the call began, and the call took its arguments then, so it gave
		// none away. It can still read one.
		if !tr.gate.Idle() && !tr.pinned.Load() {
			sl := tr.slotOf(t)
			cl := tr.begin(sl)
			tr.after(s, cl, t, args, rval, err, false)
			tr.finish(sl, cl)
		}
		return rval, ctrl, err
	}

	sl := tr.slotOf(t)
	cl := tr.begin(sl)
	tr.before(s, cl, t, args)
	rval, ctrl, err := fn(t, sysno, args)
	tr.after(s, cl, t, args, rval, err, true)
	if s.op == opExec && err == nil {
		// The kernel does the work of the call after this return. The call
		// stays open until the next call of the task, or until its end.
		sl.exec = cl
		tr.execs.Add(1)
		return rval, ctrl, err
	}
	tr.finish(sl, cl)
	return rval, ctrl, err
}

// before applies the part of the rule of s that runs before the call.
func (tr *Tracker) before(s *spec, cl *call, t *kernel.Task, args arch.SyscallArguments) {
	c := cl.c
	class, o := s.class, s.op

	switch o {
	case opOwn:
		if args[s.fd].Int() != 0 {
			class = unknown
		}
	case opSetpgid:
		tr.setpgid(cl, t, args[0].Int(), args[1].Int())
	case opPrctl:
		option := args[0].Int()
		switch {
		case option == linux.PR_SET_PDEATHSIG:
			// The end of the parent then sends a signal to this process,
			// without a call.
			if args[1].Int() != 0 {
				tr.pin()
			}
		case !harmlessPrctl[option]:
			class = unknown
		}
	case opFcntl:
		switch fcntlRuleOf(args) {
		case fcntlSelf:
			return
		case fcntlRead:
			class, o = fdRead, opMeta
		case fcntlLock:
			o, cl.posix = opLock, true
		case fcntlFileLock:
			o = opLock
		case fcntlSignal:
			tr.pin()
		}
	case opIoctl:
		if asyncIoctl(args) {
			tr.pin()
		}
	case opClone, opClone3:
		flags := args[0].Uint64()
		if o == opClone3 {
			var ca linux.CloneArgs
			b := make([]byte, ca.SizeBytes())
			if _, err := t.CopyInBytes(args[0].Pointer(), b[:min(args[1].SizeT(), uint(len(b)))]); err != nil {
				// The call fails in the same way.
				break
			}
			ca.UnmarshalUnsafe(b)
			// clone3 has the exit signal in its own field.
			flags = ca.Flags&^linux.CSIGNAL | ca.ExitSignal&linux.CSIGNAL
			if ca.Flags&linux.CSIGNAL != 0 || ca.ExitSignal&^linux.CSIGNAL != 0 {
				// Linux refuses these arguments. A kernel that takes them has
				// no rule here.
				tr.pin()
			}
		}
		if !cloneHasRule(flags) {
			tr.pin()
		}
	case opExec:
		tr.paths(t, cl, s.paths, args, false)
		cl.mm = any(t.MemoryManager())
		// A successful call closes the descriptors with the close-on-exec
		// flag. The descriptors are gone after the call, so the rule starts
		// here: each object has the cell as a feed until the call ends, and
		// a reader that sees the close takes what the call read. The guest
		// kernel also gives the process a new descriptor table, which
		// releases each lock of the process.
		locks := c.locks.Load()
		cloexec := func(_ int32, flags kernel.FDFlags) bool { return locks || flags.CloseOnExec }
		if tr.closes(t, cl, c, c.ticket(tr.all), cloexec) {
			// The close of an object without a label has no rule.
			tr.enterUnknown(cl)
		}
		if c.sharing.Load() {
			// The call ends the old memory, with the same walk over the
			// robust list as the end of a thread.
			tr.give(cl, tr.shm)
		}
	case opFutex:
		// A word in memory that no other process maps stays in the cell.
		if c.sharing.Load() {
			tr.touch(cl, tr.shm)
		}
	case opTimer:
		// A timer with a stop signal stops the process without a call.
		var ev linux.Sigevent
		if _, err := ev.CopyIn(t, args[1].Pointer()); err == nil && stopSignal(ev.Signo) {
			tr.pin()
		}
	case opKill:
		sig := args[s.fd2].Int()
		if stopSignal(sig) {
			tr.stops.Store(true)
		}
		var target *kernel.Task
		if id := args[s.fd].Int(); id > 0 {
			target = t.PIDNamespace().TaskWithID(kernel.ThreadID(id))
		}
		if target == nil {
			// A signal to a group, to every process, or to a process that
			// the caller cannot name.
			class = unknown
			break
		}
		tr.tell(target, sig, c.ticket(tr.all))
	case opPidfdKill:
		if stopSignal(args[s.fd2].Int()) {
			tr.stops.Store(true)
		}
		var target *kernel.Task
		if file := t.GetFile(args[s.fd].Int()); file != nil {
			target, _ = kernel.PIDFDTarget(file)
			file.DecRef(t)
		}
		// Without a target the call fails, and the rule of after applies.
		if target != nil {
			tr.tell(target, args[s.fd2].Int(), c.ticket(tr.all))
		}
	case opMmap:
		tr.mmap(cl, t, args[s.fd].Int(), args[s.fd2].Uint())
	case opShmat:
		c.sharing.Store(true)
		c.mapShared(tr.shm)
	case opEpollCtl:
		ep := t.GetFile(args[s.fd].Int())
		target := t.GetFile(args[s.fd2].Int())
		if ep != nil && target != nil {
			if eo := tr.object(t, ep); eo.kind == kindEpoll {
				eo.watchObject(tr.object(t, target))
			}
		}
		if ep != nil {
			tr.onFile(opNone, fdWrite, cl, t, ep)
			ep.DecRef(t)
		}
		if target != nil {
			target.DecRef(t)
		}
	case opEpollWait:
		tr.onFD(opNone, fdRead, cl, t, args[s.fd].Int())
	case opClose:
		tr.onFD(opClose, fdWrite, cl, t, args[s.fd].Int())
	case opDup2:
		tr.onFD(opClose, fdWrite, cl, t, args[s.fd2].Int())
	case opCloseRange:
		if args[2].Uint()&linux.CLOSE_RANGE_UNSHARE != 0 {
			// The thread then has its own descriptor table.
			tr.pin()
		}
		if args[2].Uint()&linux.CLOSE_RANGE_CLOEXEC != 0 {
			break
		}
		first, last := args[0].Uint(), args[1].Uint()
		inRange := func(fd int32, _ kernel.FDFlags) bool { return uint32(fd) >= first && uint32(fd) <= last }
		if tr.closes(t, nil, c, c.ticket(tr.all), inRange) {
			tr.enterUnknown(cl)
		}
	case opOpen:
		tr.paths(t, cl, s.paths, args, s.fd2 < 0 || args[s.fd2].Uint()&(linux.O_CREAT|linux.O_TRUNC|tmpfileFlag) != 0)
	case opBind:
		// A bind call of a unix socket creates a file. The path is in the
		// socket address, so the tracker takes both places where it can
		// start.
		cl.writes = true
		root := t.FSContext().RootDirectory()
		tr.feedFS(cl, root.Mount().Filesystem())
		root.DecRef(t)
		wd := t.FSContext().WorkingDirectory()
		tr.feedFS(cl, wd.Mount().Filesystem())
		wd.DecRef(t)
	case opTransfer:
		src := t.GetFile(args[s.fd].Int())
		dst := t.GetFile(args[s.fd2].Int())
		if src != nil && dst != nil {
			tr.transfer(cl, t, src, dst)
		}
		if src != nil {
			src.DecRef(t)
		}
		if dst != nil {
			dst.DecRef(t)
		}
	}

	switch class {
	case pin, unknown:
		tr.enterUnknown(cl)
	case lookup:
		tr.paths(t, cl, s.paths, args, false)
	case modify:
		tr.paths(t, cl, s.paths, args, true)
	case fdRead, fdWrite:
		file := t.GetFile(args[s.fd].Int())
		if file == nil {
			break
		}
		if o == opData && (file.StatusFlags()&linux.O_DSYNC != 0 || s.rwf && args[5].Uint()&(linux.RWF_SYNC|linux.RWF_DSYNC) != 0) {
			// The write ends with a sync of the file.
			cl.synced = true
		}
		tr.onFile(o, class, cl, t, file)
		file.DecRef(t)
		if s.msgs != 0 {
			tr.passes(cl, t, s, args)
		}
	}
}

// passes is the rule of the descriptors that a send call puts into its
// messages. The socket holds a reference to each open file until a process
// receives the message, or until the socket goes away.
func (tr *Tracker) passes(cl *call, t *kernel.Task, s *spec, args arch.SyscallArguments) {
	var h slinux.MessageHeader64
	// An mmsghdr is a msghdr and the length of the message, with padding.
	step := hostarch.Addr(h.SizeBytes() + 8)
	n := uint32(1)
	if s.msgs == 2 {
		n = min(args[2].Uint(), linux.UIO_MAXIOV)
	}
	for i := uint32(0); i < n; i++ {
		if _, err := h.CopyIn(t, args[1].Pointer()+step*hostarch.Addr(i)); err != nil {
			// The call fails in the same way.
			return
		}
		if h.ControlLen == 0 {
			continue
		}
		if h.ControlLen > maxControl {
			tr.pin()
			return
		}
		buf := make([]byte, h.ControlLen)
		if _, err := t.CopyInBytes(hostarch.Addr(h.Control), buf); err != nil {
			return
		}
		for _, fd := range rightsIn(buf) {
			if file := t.GetFile(fd); file != nil {
				o := tr.object(t, file)
				tr.hold(o, &o.passed)
				file.DecRef(t)
			}
		}
	}
}

// rightsIn returns the descriptors of the SCM_RIGHTS messages in the
// control data of a message. The header of the next message starts at a
// multiple of 8.
func rightsIn(control []byte) (fds []int32) {
	size := linux.SizeOfControlMessageHeader
	for len(control) >= size {
		var h linux.ControlMessageHeader
		h.UnmarshalUnsafe(control)
		l := h.Length
		if l < uint64(size) || l > uint64(len(control)) {
			break
		}
		if h.Level == linux.SOL_SOCKET && h.Type == linux.SCM_RIGHTS {
			for d := control[size:l]; len(d) >= 4; d = d[4:] {
				fds = append(fds, int32(hostarch.ByteOrder.Uint32(d)))
			}
		}
		next := (l + 7) &^ 7
		if next >= uint64(len(control)) {
			break
		}
		control = control[next:]
	}
	return fds
}

// setpgid is the rule of setpgid. The target reads its new group without a
// rule, so it takes the promises of the caller. The result tells the caller
// what the target did, and whether another group exists.
func (tr *Tracker) setpgid(cl *call, t *kernel.Task, pid, pgid int32) {
	ns := t.PIDNamespace()
	own := int32(ns.IDOfThreadGroup(t.ThreadGroup()))
	if pid == 0 {
		pid = own
	}
	if pgid == 0 {
		pgid = pid
	}
	if pgid != pid {
		// The call joins a group that another process made.
		cl.all = true
	}
	if pid == own {
		return
	}
	target := ns.TaskWithID(kernel.ThreadID(pid))
	if target == nil {
		cl.all = true
		return
	}
	p := tr.procOf(target)
	p.add(cl.c.ticket(tr.all))
	tr.see(cl, &p.cell().mem)
}

// mmap is the rule of an mmap call with flags on the descriptor fd.
func (tr *Tracker) mmap(cl *call, t *kernel.Task, fd int32, flags uint32) {
	c := cl.c
	shared := flags&linux.MAP_SHARED != 0
	if shared {
		c.sharing.Store(true)
	}
	share := func() {
		c.mu.Lock()
		c.shared = true
		c.mu.Unlock()
	}
	if flags&linux.MAP_ANONYMOUS != 0 {
		if shared {
			share()
		}
		return
	}
	file := t.GetFile(fd)
	if file == nil {
		return
	}
	o := tr.object(t, file)
	tr.hold(o, &o.mapped)
	// The process can only store to a shared mapping of a file that it
	// opened for writing: Linux refuses PROT_WRITE for another one, at the
	// mmap call and at each later mprotect call. A mapping also holds the
	// open file. If the open file has a lock, the end of the mapping can
	// release it without a call, so the file takes what the memory holds
	// for as long as the memory lives.
	writes := shared && file.IsWritable() || o.locked.Load()
	file.DecRef(t)
	switch o.kind {
	case kindNone:
		if shared {
			share()
		}
	case kindLabel:
		for _, l := range tr.labelsOf(o) {
			if writes {
				c.mapShared(l)
			} else {
				c.mapPrivate(l)
			}
		}
	case kindWorld, kindState:
		// The memory of a device has no rule.
		tr.pin()
	}
}

// onFD applies the rule of a call of class on the descriptor fd.
func (tr *Tracker) onFD(o op, class class, cl *call, t *kernel.Task, fd int32) {
	file := t.GetFile(fd)
	if file == nil {
		return
	}
	tr.onFile(o, class, cl, t, file)
	file.DecRef(t)
}

// onSink applies the rule of a call on a stream of the sandbox. A write
// leaves nothing in the stream that a process can read back, so it only
// takes the modes that an earlier call set: the output of the write depends
// on them. A read of data takes input from the host, and it also takes
// input away from every other reader, so it changes the stream. An ioctl
// call can do what a terminal can do, which has no rule.
func (tr *Tracker) onSink(o op, class class, cl *call, sink *object) {
	switch {
	case o == opIoctl, o == opLock, class == fdWrite && o != opData && o != opClose && o != opFcntl:
		tr.enterUnknown(cl)
	case o == opFcntl, class == fdRead && o != opMeta:
		for _, l := range sink.labels {
			tr.touch(cl, l)
		}
	default:
		for _, l := range sink.labels {
			tr.see(cl, l)
		}
	}
}

// onFile applies the rule of a call of class on file. o is the extra rule
// of the call.
func (tr *Tracker) onFile(o op, class class, cl *call, t *kernel.Task, file *vfs.FileDescription) {
	ob := tr.object(t, file)
	if o == opLock {
		cl.c.locks.Store(true)
		if ob.kind != kindLabel && ob.kind != kindEpoll {
			cl.c.bareLocks.Store(true)
		}
		if !cl.posix {
			tr.hold(ob, &ob.locked)
		}
	}
	// A process releases its own locks with any close of the file. A lock
	// of the open file ends with the last close, in any process.
	locks := cl.c.locks.Load() || ob.locked.Load()
	bare := cl.c.bareLocks.Load() || ob.locked.Load()
	if (o == opMeta || o == opAttr) && (ob.kind == kindNone || ob.fifo) {
		// The attributes of a device and of a pipe with a name are in a file
		// system, where a call with a path reads and changes them.
		if l, _ := tr.fsLabel(file.Mount().Filesystem()); l != nil {
			if o == opMeta {
				tr.see(cl, l)
			} else {
				tr.touch(cl, l)
			}
		}
	}
	switch ob.kind {
	case kindLabel, kindEpoll:
		if o == opClose && ob.fs != nil && !locks {
			// The close of a file without a lock changes nothing.
			return
		}
		for _, l := range tr.labelsOf(ob) {
			if o == opMeta {
				tr.see(cl, l)
			} else {
				tr.touch(cl, l)
			}
		}
	case kindSink:
		if o == opClose && bare {
			tr.enterUnknown(cl)
		}
		tr.onSink(o, class, cl, ob)
	case kindPid:
		switch {
		case o == opLock:
			tr.enterUnknown(cl)
		case o == opClose && bare:
			tr.enterUnknown(cl)
		case class == fdRead || o == opIoctl:
			// Only a call that reads tells the caller something: the state
			// of the process.
			if tk, ok := tr.pidTicket(ob); ok {
				cl.c.add(tk)
			} else {
				cl.all = true
			}
		}
	case kindNone:
		// Two processes can still talk through a lock on the file.
		if o == opLock || o == opClose && bare {
			tr.enterUnknown(cl)
		}
	case kindState:
		switch {
		case o == opClose:
		case class == fdRead:
			cl.all = true
		default:
			tr.enterUnknown(cl)
		}
	case kindWorld:
		switch {
		case ob.dev:
			// A device can stop the caller, as a terminal stops a process
			// in the background that reads it.
			tr.stops.Store(true)
			tr.enterUnknown(cl)
		case class == fdRead:
			cl.all = true
		default:
			tr.enterUnknown(cl)
		}
	}
}

// transfer is the rule of a call that moves data from src to dst.
func (tr *Tracker) transfer(cl *call, t *kernel.Task, src, dst *vfs.FileDescription) {
	so, do := tr.object(t, src), tr.object(t, dst)
	// A copy to a descriptor with O_SYNC can make a promise and then write
	// more. A copy to a stream of the sandbox is an output with the data of
	// the source. Neither has a rule.
	syncs := dst.StatusFlags()&linux.O_DSYNC != 0
	if syncs || do.kind == kindSink || do.kind == kindWorld || do.kind == kindState {
		cl.synced = cl.synced || syncs
		tr.enterUnknown(cl)
		return
	}
	tr.onFile(opNone, fdRead, cl, t, src)
	tr.onFile(opData, fdWrite, cl, t, dst)
	if so.kind != kindLabel || do.kind != kindLabel {
		if (so.kind == kindWorld || so.kind == kindState) && do.kind == kindLabel {
			// The data of an object without a label can depend on every
			// promise.
			tr.enterUnknown(cl)
		}
		return
	}
	for _, sl := range tr.labelsOf(so) {
		st := sl.ticket(tr.all)
		for _, dl := range tr.labelsOf(do) {
			if sl == dl {
				continue
			}
			dl.add(st)
			dl.feed(sl)
			cl.links = append(cl.links, link{dl, sl})
			cl.copies = append(cl.copies, link{dl, sl})
		}
	}
}

// after applies the part of the rule of s that runs after the call. began
// is false for a call that started while no promise waited: it gave nothing
// away, and it can still have read a promise.
func (tr *Tracker) after(s *spec, cl *call, t *kernel.Task, args arch.SyscallArguments, rval uintptr, err error, began bool) {
	if !began {
		switch s.class {
		case fdRead, fdWrite:
			tr.readFD(cl, t, args[s.fd].Int())
		case lookup, modify:
			// The path observer had no call to record the file systems in.
			cl.all = true
		}
		switch s.op {
		case opEpollWait:
			tr.readFD(cl, t, args[s.fd].Int())
		case opOpen, opPidfdOpen:
			cl.all = true
		}
	}

	switch s.class {
	case pin:
		// A call that the guest kernel does not implement did nothing.
		if !linuxerr.Equals(linuxerr.ENOSYS, err) {
			tr.pin()
		}
	case absorb:
		cl.all = true
	}
	if s.sync {
		cl.synced = true
	}

	switch s.op {
	case opFork, opClone, opClone3:
		if err == nil && rval > 0 {
			if child := t.PIDNamespace().TaskWithID(kernel.ThreadID(rval)); child != nil {
				tr.created(t, child)
			}
		}
	case opKill, opPidfdKill, opPidfdOpen:
		// An error says that the target is gone, which is an action of the
		// target or of the process that ended it.
		if err != nil {
			cl.all = true
		}
	case opOpen:
		if err == nil {
			tr.opened(cl, t, int32(rval))
		}
	case opEpollWait:
		if err == nil && rval > 0 {
			tr.readEvents(cl, t, args[s.fd].Int())
		}
	case opPoll:
		if err == nil && rval > 0 {
			tr.polled(cl, t, args[0].Pointer(), args[1].Uint())
		}
	case opSelect:
		if err == nil && rval > 0 {
			nfds := args[0].Int()
			if nfds > maxPollFDs {
				cl.all = true
				break
			}
			for fd := int32(0); fd < nfds; fd++ {
				tr.readEvents(cl, t, fd)
			}
		}
	}
}

// readFD records that cl read the object of fd.
func (tr *Tracker) readFD(cl *call, t *kernel.Task, fd int32) {
	file := t.GetFile(fd)
	if file == nil {
		// Another thread closed the descriptor, so the object is unknown.
		cl.all = true
		return
	}
	defer file.DecRef(t)
	o := tr.object(t, file)
	switch o.kind {
	case kindWorld, kindState:
		cl.all = true
		if o.dev {
			tr.stops.Store(true)
			tr.enterUnknown(cl)
		}
	case kindLabel, kindEpoll, kindSink:
		for _, l := range tr.labelsOf(o) {
			tr.see(cl, l)
		}
	case kindPid:
		if tk, ok := tr.pidTicket(o); ok {
			cl.c.add(tk)
		} else {
			cl.all = true
		}
	}
}

// readEvents records that cl read an event of the object of fd.
func (tr *Tracker) readEvents(cl *call, t *kernel.Task, fd int32) {
	file := t.GetFile(fd)
	if file == nil {
		return
	}
	defer file.DecRef(t)
	tk, ok := tr.ready(tr.object(t, file), 0)
	if !ok {
		cl.all = true
		return
	}
	cl.c.add(tk)
}

// polled records that cl read the events that a poll call returned.
func (tr *Tracker) polled(cl *call, t *kernel.Task, addr hostarch.Addr, nfds uint32) {
	if nfds > maxPollFDs {
		cl.all = true
		return
	}
	// A pollfd has a 4 byte descriptor, 2 bytes of events, and 2 bytes of
	// returned events.
	buf := make([]byte, 8*int(nfds))
	if _, err := t.CopyInBytes(addr, buf); err != nil {
		cl.all = true
		return
	}
	for i := 0; i < len(buf); i += 8 {
		if buf[i+6]|buf[i+7] == 0 {
			continue
		}
		fd := int32(uint32(buf[i]) | uint32(buf[i+1])<<8 | uint32(buf[i+2])<<16 | uint32(buf[i+3])<<24)
		tr.readEvents(cl, t, fd)
	}
}

// opened is the rule for the new descriptor fd of an open call.
func (tr *Tracker) opened(cl *call, t *kernel.Task, fd int32) {
	file := t.GetFile(fd)
	if file == nil {
		return
	}
	defer file.DecRef(t)
	o := tr.object(t, file)
	switch {
	case o.kind == kindWorld || o.kind == kindState || o.fifo:
		// The open call of a device can change the device, and the open call
		// of a pipe with a name returns when a peer opens the other end. Both
		// tell the caller what another process did.
		cl.all = true
	}
	if o.fifo {
		// The peer of a pipe with a name sees the open call.
		for _, l := range tr.labelsOf(o) {
			l.add(cl.c.ticket(tr.all))
			cl.changed = append(cl.changed, l)
		}
	}
}
