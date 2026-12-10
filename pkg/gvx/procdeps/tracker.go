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

// Package procdeps finds, for each process of a guest, the promises of
// external synchrony that the process depends on.
//
// A volume with external synchrony makes a promise when a sync call returns
// before the host flush of its changes. An output of the sandbox must wait
// for each promise that it depends on. Without this package the sandbox is
// one unit: every output waits for every promise. With it, an output of a
// process waits only for the promises that reached that process.
//
// A promise reaches a process when one of its sync calls returns. From
// there it moves with every action that the process takes afterwards: a
// write puts the promises of the process on the file, the pipe, or the
// socket, and a later reader takes them. Only an action counts. A process
// that waits for a peer and gets nothing learns nothing that a slow sync
// call does not also explain, so it depends on no promise.
//
// The rules are safe by default. Every system call has a class. A call that
// the tracker cannot follow ends the process scope for the sandbox: from
// there every output waits for every promise, as it does without this
// package. A call without a rule whose effect is complete at its return
// makes the caller, and every other part of the guest, depend on every
// promise that waits. The same holds for an object without a rule. A
// missing rule therefore costs speed and never a guarantee.
// docs/moonshot-external-synchrony.md lists the rules and their limits.
//
// Independent review: a reviewer agent, not the author, read the rules, the
// lock order, and the queue of pkg/outputgate three times. The first review
// found calls whose effect the first version lost, and one order fault in
// the queue. The second one found that the rule of execve ran before the
// kernel did the work of the call, and locks and open files that ended
// without a rule. The third one read the fixes. It found no data race and
// no fault in the lock order: the lock of a label is a leaf. This version
// holds the fixes, and the tests name the rules that they cover. One finding
// stays open as a limit: the tracker reads a descriptor and the arguments
// in memory apart from the handler, so a process whose threads change them
// during a call of another thread is outside the rules.
package procdeps

import (
	"sync/atomic"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/outputgate"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// initTID is the thread ID of the first process of a PID namespace.
const initTID kernel.ThreadID = 1

// Tracker holds the promises of each process and each object of one
// sandbox.
type Tracker struct {
	gate *outputgate.Gate

	// floor holds the promises that every part of the guest depends on. A
	// call without a rule raises it.
	floor *label
	// files is the label of every file system that shares one. See
	// fsKinds.
	files *label
	// socks is the label that every socket shares.
	socks *label
	// shm is the label that every System V segment shares, and every futex
	// that two processes can share.
	shm *label

	// pinned is true after a call that the tracker cannot follow. Every
	// output then depends on every promise, and the tracker does no more
	// work.
	pinned atomic.Bool
	// unknown is the number of calls without a rule that run now. While it
	// is above zero, such a call can move a promise to any part of the
	// guest, so every output depends on every promise.
	unknown atomic.Int32
	// stops is true after a process sent a stop signal. Linux then sends
	// SIGHUP to a stopped process group when the exit of another process
	// orphans it, so each exit reaches every process.
	stops atomic.Bool
	// execs is the number of execve calls that the kernel did not finish
	// when their handler returned.
	execs atomic.Int32

	procs    weakmap.Map[kernel.ThreadGroup, *proc]
	slots    weakmap.Map[kernel.Task, *slot]
	objects  weakmap.Map[vfs.FileDescription, *object]
	fsLabels weakmap.Map[vfs.Filesystem, *label]
	pipes    weakmap.Map[pipe.Pipe, *label]
}

// New returns a tracker for the promises of g. Call Attach to connect it to
// the kernel of the sandbox.
func New(g *outputgate.Gate) *Tracker {
	return &Tracker{
		gate:  g,
		floor: newLabel(g),
		files: newLabel(g),
		socks: newLabel(g),
		shm:   newLabel(g),
	}
}

// all returns every promise that waits.
func (tr *Tracker) all() outputgate.Ticket {
	return tr.gate.Ticket()
}

// pin ends the process scope: every output of the sandbox depends on every
// promise from here.
func (tr *Tracker) pin() {
	tr.pinned.Store(true)
}

// Pinned reports whether the tracker gave up the process scope.
func (tr *Tracker) Pinned() bool {
	return tr.pinned.Load()
}

// link is a feed that lasts until the end of a call.
type link struct {
	dst, src *label
}

// call is the state of one system call that runs.
type call struct {
	tr *Tracker
	// c is the cell of the caller. An execve call replaces it.
	c *cell
	// from is the memory that the call takes its arguments from: the cell
	// of the caller when the call began.
	from *label
	// writes is true for a call that can change the file systems that its
	// paths reach.
	writes bool
	// counted is true while the call is in Tracker.unknown.
	counted bool
	// links holds the feeds that end with the call.
	links []link
	// copies holds the pairs of a transfer: at the end of the call the
	// first label takes what the second one holds.
	copies []link
	// seen holds the labels that the call read.
	seen []*label
	// changed holds the labels that the call changed.
	changed []*label
	// all is true when the call read an object without a label.
	all bool
	// synced is true for a call that ends with the result of a sync.
	synced bool
	// posix is true for a lock call that takes a lock of the process, and
	// not of the open file.
	posix bool
	// mm is the memory of the task before an execve call.
	mm any
}

// slot is the state that the tracker keeps for one task.
type slot struct {
	// p is the process of the task. Only the task reads and sets it.
	p *proc
	// call is the storage of the call that the task runs.
	call call
	// cur is the call that the task runs, for the path observer.
	cur atomic.Pointer[call]
	// exec is the execve call that the kernel works on after the return of
	// its handler. Only the task reads and sets it.
	exec *call
	// exiting is true after the task began to end.
	exiting atomic.Bool
}

// slotOf returns the state of t. Only the goroutine of t calls it.
func (tr *Tracker) slotOf(t *kernel.Task) *slot {
	s, _ := tr.slots.LoadOrStore(t, func() *slot { return &slot{} })
	if s.p == nil {
		s.p = tr.procOf(t)
	}
	return s
}

// begin starts a call of the task of s and makes the path observer see it.
func (tr *Tracker) begin(s *slot) *call {
	cl := &s.call
	c := s.p.cell()
	*cl = call{
		tr: tr, c: c, from: &c.mem,
		links: cl.links[:0], copies: cl.copies[:0], seen: cl.seen[:0], changed: cl.changed[:0],
	}
	s.cur.Store(cl)
	return cl
}

// TicketFor returns the promises that an output of the task of ctx depends
// on. An output without a task, or of a process that the tracker cannot
// follow, depends on every promise.
func (tr *Tracker) TicketFor(ctx context.Context) outputgate.Ticket {
	if tr.gate.Idle() {
		return outputgate.Ticket{}
	}
	t := kernel.TaskFromContext(ctx)
	if t == nil || tr.pinned.Load() || tr.unknown.Load() > 0 {
		return tr.gate.Ticket()
	}
	return tr.ticketOf(tr.procOf(t))
}

// ticketOf returns the promises that an output of p depends on.
func (tr *Tracker) ticketOf(p *proc) outputgate.Ticket {
	tk := p.cell().ticket(tr.all).Join(tr.floor.deps.Ticket())
	// A feed can end, and the walk over the feeds can give up and return
	// every promise. The process keeps what its output waits for, so its
	// next output waits for no less, and the two keep their order.
	p.add(tk)
	return tk
}

// procOf returns the record of the process of t. It creates the record of a
// process that the tracker sees for the first time.
func (tr *Tracker) procOf(t *kernel.Task) *proc {
	tg := t.ThreadGroup()
	if p, ok := tr.procs.Load(tg); ok {
		return p
	}
	// A process with a parent began as a copy of the parent, or it shares
	// the memory of the parent. A process without a parent is the first one
	// of the guest, or the host started it: it begins with every promise.
	var from *cell
	shares := false
	if parent := t.Parent(); parent != nil && parent.ThreadGroup() != tg {
		from = tr.procOf(parent).cell()
		shares = sharesWith(parent, t).memory || from.sharesMemory()
	}
	p, _ := tr.procs.LoadOrStore(tg, func() *proc {
		switch {
		case from == nil:
			c := newCell(tr.gate)
			c.add(tr.gate.Ticket())
			return newProc(c, tr.all)
		case shares:
			return newProc(from, tr.all)
		}
		return newProc(from.fork(tr.gate, tr.all), tr.all)
	})
	return p
}

// created is the rule of a new task that a clone call of t returned.
func (tr *Tracker) created(t, child *kernel.Task) {
	if child.ThreadGroup() == t.ThreadGroup() {
		return
	}
	// A child that another process waits for, or that shares the
	// descriptors or the working directory of t, has no rule.
	if parent := child.Parent(); parent == nil || parent.ThreadGroup() != t.ThreadGroup() {
		tr.pin()
		return
	}
	if sh := sharesWith(t, child); sh.files || sh.dirs {
		tr.pin()
		return
	}
	tr.procOf(child)
}

// shared says what two tasks share.
type shared struct {
	memory, files, dirs bool
}

// sharesWith returns what the tasks a and b share. A task that ended has no
// memory and no descriptors, and it shares nothing.
func sharesWith(a, b *kernel.Task) shared {
	type state struct {
		mm  any
		fdt *kernel.FDTable
		fs  *kernel.FSContext
	}
	read := func(t *kernel.Task) (st state) {
		// The goroutine of the task changes these fields with the lock of the
		// task.
		t.WithMuLocked(func(t *kernel.Task) {
			if mm := t.MemoryManager(); mm != nil {
				st.mm = mm
			}
			st.fdt, st.fs = t.FDTable(), t.FSContext()
		})
		return st
	}
	sa, sb := read(a), read(b)
	return shared{
		memory: sa.mm != nil && sa.mm == sb.mm,
		files:  sa.fdt != nil && sa.fdt == sb.fdt,
		dirs:   sa.fs != nil && sa.fs == sb.fs,
	}
}

// enterUnknown starts the part of cl that has no rule.
func (tr *Tracker) enterUnknown(cl *call) {
	if !cl.counted {
		cl.counted = true
		tr.unknown.Add(1)
	}
}

// see is the rule of a call that reads the object of l: the memory of the
// caller can hold what the object holds from now, and the cell takes it for
// good when the call ends.
func (tr *Tracker) see(cl *call, l *label) {
	for _, s := range cl.seen {
		if s == l {
			return
		}
	}
	cl.from.feed(l)
	cl.links = append(cl.links, link{cl.from, l})
	cl.seen = append(cl.seen, l)
}

// give is the rule of a call that changes the object of l and reads
// nothing from it: the object takes the promises of the cell now and until
// the call ends.
func (tr *Tracker) give(cl *call, l *label) {
	l.add(cl.c.ticket(tr.all))
	l.feed(cl.from)
	cl.links = append(cl.links, link{l, cl.from})
	cl.changed = append(cl.changed, l)
}

// touch is the rule of a call that reads and can change the object of l:
// the object takes the promises of the cell, and the cell takes those of
// the object.
func (tr *Tracker) touch(cl *call, l *label) {
	tr.give(cl, l)
	tr.see(cl, l)
}

// finish ends cl: the cell takes what the call read, and the objects that
// the call changed take what the cell got during the call. The feeds of the
// call end last, so a reader finds each promise in a feed or in a label.
func (tr *Tracker) finish(s *slot, cl *call) {
	s.cur.Store(nil)
	c := cl.c
	if cl.counted {
		// The call had no rule. What it changed is unknown, so every part of
		// the guest depends on every promise from here.
		all := tr.gate.Ticket()
		tr.floor.add(all)
		c.add(all)
		tr.unknown.Add(-1)
	} else if cl.all {
		c.add(tr.gate.Ticket())
	}
	for _, l := range cl.seen {
		c.add(l.ticket(tr.all))
	}
	for _, cp := range cl.copies {
		// The target keeps what the source had until the end of the copy.
		cp.dst.add(cp.src.ticket(tr.all))
	}
	if len(cl.changed) > 0 {
		t := c.ticket(tr.all)
		for _, l := range cl.changed {
			l.add(t)
		}
	}
	for _, ln := range cl.links {
		ln.dst.unfeed(ln.src)
	}
	if cl.synced {
		// The call returned success because of each promise that waits now,
		// so the caller depends on them from here. The objects of the call
		// do not: the call changed them before its sync, and a process that
		// reads them learns nothing about the result of the sync.
		c.add(tr.gate.Ticket())
	}
}

// startFS returns the file system where the resolution of the path at addr
// starts: the root for an absolute path, and else the directory of dirfd or
// the working directory. second is the root when the tracker cannot read
// the path.
func (tr *Tracker) startFS(t *kernel.Task, dirfd int32, addr hostarch.Addr) (first, second *vfs.Filesystem) {
	root := t.FSContext().RootDirectory()
	rootFS := root.Mount().Filesystem()
	root.DecRef(t)

	var b [1]byte
	if _, err := t.CopyInBytes(addr, b[:]); err == nil && b[0] == '/' {
		return rootFS, nil
	} else if err != nil {
		second = rootFS
	}
	if dirfd >= 0 {
		if file := t.GetFile(dirfd); file != nil {
			first = file.Mount().Filesystem()
			file.DecRef(t)
			return first, second
		}
	}
	wd := t.FSContext().WorkingDirectory()
	first = wd.Mount().Filesystem()
	wd.DecRef(t)
	return first, second
}

// paths is the rule of the paths of a call before it runs. A path can be
// empty, and the call then works on the object of the directory descriptor
// itself, without a path resolution: the call reads that object, and a call
// that changes its paths can change it. For such a call the cell also feeds
// the file system where each path starts. The path observer adds the file
// systems that the paths cross into.
func (tr *Tracker) paths(t *kernel.Task, cl *call, paths []pathArg, args arch.SyscallArguments, writes bool) {
	cl.writes = cl.writes || writes
	for _, pa := range paths {
		dirfd := int32(-1)
		if pa.dir >= 0 {
			dirfd = args[pa.dir].Int()
		}
		if dirfd >= 0 {
			if writes {
				tr.onFD(opAttr, fdWrite, cl, t, dirfd)
			} else {
				tr.onFD(opMeta, fdRead, cl, t, dirfd)
			}
		}
		if !writes {
			continue
		}
		first, second := tr.startFS(t, dirfd, args[pa.path].Pointer())
		for _, fs := range []*vfs.Filesystem{first, second} {
			if fs != nil {
				tr.feedFS(cl, fs)
			}
		}
	}
}

// feedFS makes the cell of cl a feed of fs until the call ends.
func (tr *Tracker) feedFS(cl *call, fs *vfs.Filesystem) {
	l, k := tr.fsLabel(fs)
	switch {
	case l != nil:
		l.feed(cl.from)
		cl.links = append(cl.links, link{l, cl.from})
	case k != fsAnon:
		// A change of a file system without a label has no rule.
		tr.enterUnknown(cl)
	}
}

// pathSwitched is a change of the file system of a path of cl. The call
// changed nothing in from, so one feed of from ends here: a reader of from
// takes the promises of the caller only for the time that the path spent
// there.
func (tr *Tracker) pathSwitched(cl *call, from, to *vfs.Filesystem) {
	tr.readFS(cl, from)
	if !cl.writes {
		return
	}
	tr.feedFS(cl, to)
	l, _ := tr.fsLabel(from)
	if l == nil {
		return
	}
	for i, ln := range cl.links {
		if ln.dst == l && ln.src == cl.from {
			l.unfeed(cl.from)
			cl.links[i] = cl.links[len(cl.links)-1]
			cl.links = cl.links[:len(cl.links)-1]
			return
		}
	}
}

// pathResolved is the end of a path resolution of cl in fs.
func (tr *Tracker) pathResolved(cl *call, fs *vfs.Filesystem) {
	tr.readFS(cl, fs)
	if cl.writes {
		if l, _ := tr.fsLabel(fs); l != nil {
			l.add(cl.c.ticket(tr.all))
			cl.changed = append(cl.changed, l)
		}
	}
}

// readFS records that a path of cl read fs.
func (tr *Tracker) readFS(cl *call, fs *vfs.Filesystem) {
	l, k := tr.fsLabel(fs)
	switch {
	case l != nil:
		tr.see(cl, l)
	case k != fsAnon:
		cl.all = true
	}
}

// tell is the rule of a signal with the number sig to the process of t,
// from a sender that depends on tk. The target takes the promises. A stop
// or a continue is an event that the parent of the target reads with wait4,
// so the parents take them too.
func (tr *Tracker) tell(t *kernel.Task, sig int32, tk outputgate.Ticket) {
	if tk.Empty() {
		return
	}
	tr.procOf(t).add(tk)
	if stopSignal(sig) || linux.Signal(sig) == linux.SIGCONT {
		tr.tellParents(t, tk)
	}
}

// tellParents gives tk to each process that can be the parent of the
// process of t when the event arrives. Linux gives an orphan to an ancestor
// or to the first process of its PID namespace, and that can happen at the
// same time as the event.
func (tr *Tracker) tellParents(t *kernel.Task, tk outputgate.Ticket) {
	tg := t.ThreadGroup()
	for up := t.Parent(); up != nil; up = up.Parent() {
		if up.ThreadGroup() != tg {
			tr.procOf(up).add(tk)
		}
	}
	if first := tg.PIDNamespace().TaskWithID(initTID); first != nil && first.ThreadGroup() != tg {
		tr.procOf(first).add(tk)
	}
}

// closes is the rule of the close of the descriptors of t that pick names,
// or of all of them: a reader of a pipe sees the end of the data, and a lock
// on a file goes away. The objects take tk. With a call they also take what
// the cell gets until the call ends. raise is true when a closed object has
// no label.
func (tr *Tracker) closes(t *kernel.Task, cl *call, c *cell, tk outputgate.Ticket, pick func(fd int32, flags kernel.FDFlags) bool) (raise bool) {
	// Only the goroutine of t calls closes, so it reads the table without
	// the lock of the task.
	fdt := t.FDTable()
	if fdt == nil {
		return false
	}
	// The table holds its lock during ForEach. The rule of a file can read
	// the file and take other locks, so it runs after.
	var files []*vfs.FileDescription
	fdt.ForEach(t, func(fd int32, file *vfs.FileDescription, flags kernel.FDFlags) bool {
		if pick == nil || pick(fd, flags) {
			file.IncRef()
			files = append(files, file)
		}
		return true
	})
	for _, file := range files {
		o := tr.object(t, file)
		locks := c.locks.Load() || o.locked.Load()
		switch o.kind {
		case kindWorld:
			raise = true
		case kindNone, kindSink, kindPid:
			raise = raise || c.bareLocks.Load() || o.locked.Load()
		case kindLabel, kindEpoll:
			if o.fs != nil && !locks {
				// The close of a file without a lock changes nothing.
				break
			}
			for _, l := range tr.labelsOf(o) {
				if cl != nil {
					tr.give(cl, l)
				} else {
					l.add(tk)
				}
			}
		}
		file.DecRef(t)
	}
	return raise
}

// endExec ends the execve call of s when the kernel is done with it. The
// handler of execve only starts the work: the kernel then reads the program,
// ends the other threads, closes descriptors, and replaces the memory. The
// call stays open during that time, so the path observer sees the files of
// the program, and each closed object has the cell as a feed. A new memory
// says that the call worked. The process then gets a new cell that maps
// the files that the call read.
func (tr *Tracker) endExec(s *slot, t *kernel.Task) {
	tr.endExecAs(s, any(t.MemoryManager()) != s.exec.mm)
}

// endExecAs is endExec for a call that worked or failed.
func (tr *Tracker) endExecAs(s *slot, worked bool) {
	cl := s.exec
	s.exec = nil
	tr.execs.Add(-1)
	old := cl.c
	var c *cell
	if worked {
		c = newCell(tr.gate)
		c.locks.Store(old.locks.Load())
		c.bareLocks.Store(old.bareLocks.Load())
		for _, l := range cl.seen {
			c.mapPrivate(l)
		}
	}
	// The old cell takes what the call read: a parent of vfork still uses
	// it, and the parent reads that the call worked.
	tr.finish(s, cl)
	if worked {
		// The new cell takes what the old one holds now, which is each
		// result of the call.
		s.p.swap(c, tr.all)
	}
}

// exited is the rule of the end of the task t. The end of the last task of
// a process changes what other processes see, and that takes the promises
// of the process.
func (tr *Tracker) exited(t *kernel.Task) {
	if tr.pinned.Load() {
		return
	}
	// Two tasks of a process can end at the same time. Each one sets its
	// mark first, so the last one of them finds every other mark.
	s, _ := tr.slots.LoadOrStore(t, func() *slot { return &slot{} })
	if s.exec != nil {
		tr.endExec(s, t)
	}
	s.exiting.Store(true)
	if tr.gate.Idle() {
		return
	}
	if c := tr.procOf(t).cell(); c.sharing.Load() {
		// The kernel walks the robust list of each thread that ends, and it
		// wakes a waiter of a lock that the thread held.
		tr.shm.add(c.ticket(tr.all))
	}
	tg := t.ThreadGroup()
	last := true
	tg.ForEachTask(func(o *kernel.Task) bool {
		if o == t || o.ExitState() != kernel.TaskExitNone {
			return true
		}
		if os, ok := tr.slots.Load(o); ok && os.exiting.Load() {
			return true
		}
		last = false
		return false
	})
	if !last {
		return
	}

	c := tr.procOf(t).cell()
	tk := c.ticket(tr.all)
	if tk.Empty() {
		return
	}
	raise := tr.closes(t, nil, c, tk, nil)
	// The parent reads the end with wait4.
	tr.tellParents(t, tk)

	// The end of a session leader sends SIGHUP to the foreground group of
	// its terminal. The end of the first process of a PID namespace kills
	// every process there. After a stop signal, the end of any process can
	// send SIGHUP to a stopped group.
	ns := tg.PIDNamespace()
	if raise || tr.stops.Load() || tg.IsInitIn(ns) || ns.IDOfSession(tg.Session()) == kernel.SessionID(ns.IDOfThreadGroup(tg)) {
		tr.floor.add(tk)
	}
}
