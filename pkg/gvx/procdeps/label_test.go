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
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/outputgate"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	_ "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
)

// promise makes one promise of a new volume of g and returns the function
// that makes it durable.
func promise(g *outputgate.Gate, name string) (durable func()) {
	src := g.NewSource(name)
	src.Promised(1)
	return func() { src.Durable(1) }
}

// waits reports whether an output with the promises of l must wait.
func waits(g *outputgate.Gate, l *label) bool {
	return !g.Ready(l.ticket(g.Ticket))
}

// aCall returns a call of a task with the memory c, as Tracker.begin makes
// it.
func aCall(tr *Tracker, c *cell) (*slot, *call) {
	s := &slot{p: newProc(c, tr.all)}
	return s, tr.begin(s)
}

func TestAReaderTakesThePromisesOfAWriterThatStillRuns(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	pipe, writer := newLabel(&g), newCell(&g)
	// The write call begins before the writer depends on a promise.
	s, cl := aCall(tr, writer)
	tr.touch(cl, pipe)
	durable := promise(&g, "data")
	defer durable()
	if waits(&g, pipe) {
		t.Fatalf("the pipe waits for a promise that its writer did not take")
	}
	// Another thread of the writer returns from fsync while the write call
	// still runs. The kernel can copy the data of the call after that.
	writer.add(g.Ticket())
	if !waits(&g, pipe) {
		t.Fatalf("a reader of the pipe misses the promise of a writer whose call still runs")
	}
	tr.finish(s, cl)
	if !waits(&g, pipe) {
		t.Fatalf("the pipe lost the promise at the end of the write call")
	}
	if pipe.nfeeds.Load() != 0 || writer.mem.nfeeds.Load() != 0 {
		t.Fatalf("a feed of the call stays after its end")
	}
}

func TestAThreadTakesThePromisesOfACallOfAnotherThreadThatStillRuns(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	pipe, reader := newLabel(&g), newCell(&g)
	s, cl := aCall(tr, reader)
	tr.touch(cl, pipe)
	durable := promise(&g, "data")
	defer durable()
	// A writer with the promise puts data into the pipe, and the read call
	// copies it to the memory. A second thread can send it on before the
	// read call ends.
	pipe.add(g.Ticket())
	if !waits(&g, &reader.mem) {
		t.Fatalf("the memory misses the promise of data that a call of another thread copied")
	}
	tr.finish(s, cl)
	if !waits(&g, &reader.mem) {
		t.Fatalf("the memory lost the promise at the end of the read call")
	}
}

func TestACallThatOnlyReadsGivesNothingToTheObject(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	file, c := newLabel(&g), newCell(&g)
	durable := promise(&g, "data")
	defer durable()
	c.add(g.Ticket())
	s, cl := aCall(tr, c)
	tr.see(cl, file)
	tr.finish(s, cl)
	if waits(&g, file) {
		t.Fatalf("a file took the promises of a process that only read its attributes")
	}
}

func TestTheObjectsOfASyncCallDoNotTakeItsPromise(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	file, c := newLabel(&g), newCell(&g)
	s, cl := aCall(tr, c)
	tr.touch(cl, file)
	cl.synced = true
	durable := promise(&g, "data")
	defer durable()
	tr.finish(s, cl)
	if !waits(&g, &c.mem) {
		t.Fatalf("the caller of a sync call misses the promise of the call")
	}
	if waits(&g, file) {
		t.Fatalf("the file of a sync call took the promise of the call")
	}
}

func TestACallWithoutARuleRaisesTheFloor(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	c := newCell(&g)
	s, cl := aCall(tr, c)
	tr.enterUnknown(cl)
	durable := promise(&g, "data")
	defer durable()
	if tr.unknown.Load() != 1 {
		t.Fatalf("a call without a rule that runs is not in the count")
	}
	tr.finish(s, cl)
	if tr.unknown.Load() != 0 {
		t.Fatalf("the count keeps a call without a rule after its end")
	}
	if !waits(&g, tr.floor) || !waits(&g, &c.mem) {
		t.Fatalf("the end of a call without a rule left a part of the guest without the promise")
	}
}

func TestALargeGraphOfFeedsTakesEveryPromise(t *testing.T) {
	var g outputgate.Gate
	labels := make([]*label, maxFeedWalk+2)
	for i := range labels {
		labels[i] = newLabel(&g)
		if i > 0 {
			labels[i-1].feed(labels[i])
		}
	}
	durable := promise(&g, "data")
	defer durable()
	// No label of the chain holds the promise. The walk ends at the limit,
	// and it cannot know what the rest of the chain holds.
	if !waits(&g, labels[0]) {
		t.Fatalf("a chain of %d feeds gave a ticket without every promise", len(labels)-1)
	}
	if waits(&g, labels[2]) {
		t.Fatalf("a chain below the limit took every promise")
	}
	// The last label of the short chain gets the promise, and the first one
	// finds it.
	labels[len(labels)-1].add(g.Ticket())
	if !waits(&g, labels[2]) {
		t.Fatalf("a walk of %d labels misses the promise of the last one", maxFeedWalk)
	}
}

func TestACycleOfFeedsEndsWithTheUnionOfItsLabels(t *testing.T) {
	var g outputgate.Gate
	a, b, c := newLabel(&g), newLabel(&g), newLabel(&g)
	// A writable shared mapping makes a cycle: the memory feeds the file,
	// and the file feeds the memory.
	a.feed(b)
	b.feed(a)
	b.feed(c)
	durable := promise(&g, "data")
	defer durable()
	if waits(&g, a) {
		t.Fatalf("a cycle of feeds without a promise took every promise")
	}
	c.add(g.Ticket())
	if !waits(&g, a) {
		t.Fatalf("a label of a cycle misses the promise of a feed of the cycle")
	}
}

func TestAMappedFileReachesTheMemoryWithoutACall(t *testing.T) {
	var g outputgate.Gate
	file := newLabel(&g)
	c := newCell(&g)
	c.mapPrivate(file)
	c.mapPrivate(file)
	durable := promise(&g, "data")
	defer durable()
	if waits(&g, &c.mem) {
		t.Fatalf("the memory took a promise that the mapped file does not have")
	}
	file.add(g.Ticket())
	if !waits(&g, &c.mem) {
		t.Fatalf("the memory misses the promise of a file that it maps")
	}
}

func TestASharedMappingTakesThePromisesOfTheMemory(t *testing.T) {
	var g outputgate.Gate
	file := newLabel(&g)
	writer, reader := newCell(&g), newCell(&g)
	writer.mapShared(file)
	reader.mapPrivate(file)
	durable := promise(&g, "data")
	defer durable()
	// The writer stores to the mapping without a call after this point.
	writer.add(g.Ticket())
	if !waits(&g, file) {
		t.Fatalf("the file of a shared mapping misses the promise of the memory")
	}
	if !waits(&g, &reader.mem) {
		t.Fatalf("a second process with the mapping misses the promise")
	}
}

func TestASharedMappingKeepsThePromisesOfAProcessThatEnded(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	file := newLabel(&g)
	c := newCell(&g)
	first, second := newProc(c, tr.all), newProc(c, tr.all)
	c.mapShared(file)
	durable := promise(&g, "data")
	defer durable()
	c.add(g.Ticket())
	first.cell().leave(tr.all)
	if file.nfeeds.Load() != 1 {
		t.Fatalf("the memory stopped to feed the mapping while a process still uses it")
	}
	second.cell().leave(tr.all)
	if file.nfeeds.Load() != 0 {
		t.Fatalf("the memory of an ended process still feeds the mapping")
	}
	if !waits(&g, file) {
		t.Fatalf("the mapping lost the promises of the process that stored to it")
	}
}

func TestAChildOfForkKeepsTheMappingsOfItsParent(t *testing.T) {
	var g outputgate.Gate
	file, seg := newLabel(&g), newLabel(&g)
	parent := newCell(&g)
	parent.mapPrivate(file)
	parent.mapShared(seg)
	child := parent.fork(&g, g.Ticket)
	durable := promise(&g, "data")
	defer durable()
	file.add(g.Ticket())
	if !waits(&g, &child.mem) {
		t.Fatalf("the child misses the promise of a file that it maps since the fork")
	}
	// Parent and child can store to the segment without a call, so the
	// segment holds what the memory of each one holds.
	if !waits(&g, seg) {
		t.Fatalf("the shared segment misses the promise of the processes that map it")
	}
}

func TestAChildOfForkTakesWhatACallOfItsParentStillReads(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	pipe, parent := newLabel(&g), newCell(&g)
	s, cl := aCall(tr, parent)
	tr.touch(cl, pipe)
	durable := promise(&g, "data")
	defer durable()
	pipe.add(g.Ticket())
	// A second thread of the parent calls fork while the read call runs.
	// The copy of the memory can hold the data of the read call.
	child := parent.fork(&g, g.Ticket)
	tr.finish(s, cl)
	if !waits(&g, &child.mem) {
		t.Fatalf("the child misses the promise of data that its memory holds since the fork")
	}
}

// TestAPromiseForAProcessSurvivesItsExecveCall adds promises to a process
// while the process replaces its cell, as kill does for a target that calls
// execve. The cell that the process uses in the end must hold each promise.
func TestAPromiseForAProcessSurvivesItsExecveCall(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	durable := promise(&g, "data")
	defer durable()
	for round := 0; round < 2000; round++ {
		p := newProc(newCell(&g), tr.all)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			p.add(g.Ticket())
		}()
		go func() {
			defer wg.Done()
			runtime.Gosched()
			p.swap(newCell(&g), tr.all)
		}()
		wg.Wait()
		if !waits(&g, &p.cell().mem) {
			t.Fatalf("round %d: the new cell of the process misses a promise that arrived during the execve call", round)
		}
	}
}

// TestAnExecveCallGivesItsFilesToTheNewMemory keeps an execve call open
// after the return of its handler, as the tracker does while the kernel
// reads the program. A file that the kernel reads then reaches the old cell
// at once, which a parent of vfork still uses. At the end the new cell maps
// the file, and the old cell keeps what the call read.
func TestAnExecveCallGivesItsFilesToTheNewMemory(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	old := newCell(&g)
	s := &slot{p: newProc(old, tr.all)}
	parent := newProc(old, tr.all)
	closed, program := newLabel(&g), newLabel(&g)

	cl := tr.begin(s)
	tr.give(cl, closed)
	s.exec = cl
	tr.execs.Add(1)

	// The kernel reads the program after the return of the handler.
	durable := promise(&g, "program")
	defer durable()
	program.add(g.Ticket())
	if cur := s.cur.Load(); cur != cl {
		t.Fatalf("the path observer finds no call while the kernel reads the program")
	}
	tr.see(cl, program)
	if !waits(&g, &old.mem) {
		t.Fatalf("the memory misses the promise of the program while the call runs")
	}
	if !waits(&g, closed) {
		t.Fatalf("an object that the call closes misses the promise of the program while the call runs")
	}

	tr.endExecAs(s, true)
	c := s.p.cell()
	if c == old {
		t.Fatalf("the process has its old cell after an execve call that worked")
	}
	for name, l := range map[string]*label{"the new memory": &c.mem, "the old memory": &parent.cell().mem, "the closed object": closed} {
		if !waits(&g, l) {
			t.Errorf("%s misses the promise of the program after the call", name)
		}
	}
	durable()
	later := promise(&g, "later")
	defer later()
	program.add(g.Ticket())
	if !waits(&g, &c.mem) {
		t.Errorf("the new memory does not map the program")
	}
	if waits(&g, &parent.cell().mem) {
		t.Errorf("the old memory still reads the program after the call")
	}
}

// TestAnExecveCallGivesTheNewMemoryWhatItReadWithoutALabel ends an execve
// call that read an object without a label, as a program with a name in
// /proc is. The new cell must hold every promise that waits then.
func TestAnExecveCallGivesTheNewMemoryWhatItReadWithoutALabel(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	s := &slot{p: newProc(newCell(&g), tr.all)}
	cl := tr.begin(s)
	s.exec = cl
	tr.execs.Add(1)
	durable := promise(&g, "data")
	defer durable()
	cl.all = true
	tr.endExecAs(s, true)
	if !waits(&g, &s.p.cell().mem) {
		t.Fatalf("the new memory misses the promises of an object without a label")
	}
}

// TestAnExecveCallThatFailsKeepsTheCell ends an open execve call whose
// program the kernel did not load. The process keeps its cell and its
// mappings.
func TestAnExecveCallThatFailsKeepsTheCell(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	old := newCell(&g)
	mapped := newLabel(&g)
	old.mapShared(mapped)
	s := &slot{p: newProc(old, tr.all)}
	cl := tr.begin(s)
	s.exec = cl
	tr.execs.Add(1)
	tr.endExecAs(s, false)
	if s.p.cell() != old {
		t.Fatalf("the process has a new cell after an execve call that failed")
	}
	if tr.execs.Load() != 0 || s.cur.Load() != nil {
		t.Fatalf("the call is still open")
	}
	durable := promise(&g, "data")
	defer durable()
	old.add(g.Ticket())
	if !waits(&g, mapped) {
		t.Fatalf("the shared mapping of the process is gone after an execve call that failed")
	}
}

// TestAnOutputWaitsForNoLessThanTheOneBefore takes the ticket of an output
// while a feed gives the process a promise, and again after the feed ended.
// The queue keeps the order of two outputs only when the second one waits
// for each promise of the first one.
func TestAnOutputWaitsForNoLessThanTheOneBefore(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	c := newCell(&g)
	p := newProc(c, tr.all)
	file := newLabel(&g)
	durable := promise(&g, "data")
	defer durable()
	file.add(g.Ticket())

	c.mem.feed(file)
	if first := tr.ticketOf(p); g.Ready(first) {
		t.Fatalf("the first output does not wait for the promise of the feed")
	}
	c.mem.unfeed(file)
	if second := tr.ticketOf(p); g.Ready(second) {
		t.Fatalf("the second output can leave before the first one")
	}
}

// TestALockOfAnOpenFileWithAnotherReferenceHasNoRule sets the marks of an
// open file. A lock of the open file ends with its last reference. A
// mapping and a message of a socket each hold a reference that ends without
// a call on the file. Only a mapping after the lock has a rule: the mmap
// call makes the memory a source of the file.
func TestALockOfAnOpenFileWithAnotherReferenceHasNoRule(t *testing.T) {
	mapped := func(o *object) *atomic.Bool { return &o.mapped }
	passed := func(o *object) *atomic.Bool { return &o.passed }
	locked := func(o *object) *atomic.Bool { return &o.locked }
	for _, c := range []struct {
		name          string
		kind          kind
		first, second func(o *object) *atomic.Bool
		pins          bool
	}{
		{"a lock, then a mapping of a file", kindLabel, locked, mapped, false},
		{"a lock, then a mapping of a device", kindNone, locked, mapped, true},
		{"a mapping, then a lock", kindLabel, mapped, locked, true},
		{"a lock, then a message", kindLabel, locked, passed, true},
		{"a message, then a lock", kindLabel, passed, locked, true},
		{"a message, then a mapping", kindLabel, passed, mapped, false},
	} {
		var g outputgate.Gate
		tr := New(&g)
		o := &object{kind: c.kind}
		tr.hold(o, c.first(o))
		if tr.Pinned() {
			t.Fatalf("%s: one mark ends the process scope", c.name)
		}
		tr.hold(o, c.second(o))
		if tr.Pinned() != c.pins {
			t.Errorf("%s: Pinned = %v, want %v", c.name, tr.Pinned(), c.pins)
		}
	}
	var g outputgate.Gate
	tr := New(&g)
	device := &object{kind: kindWorld, dev: true}
	tr.hold(device, &device.passed)
	if !tr.Pinned() {
		t.Errorf("a device in a message: the tracker still follows the guest")
	}
}

// TestAnOpenFileInAMessageTakesThePromisesOfTheSockets puts a pipe into a
// message of a socket. The pipe closes when the socket goes away, and the
// process that closes the socket gives its promises to the label of the
// sockets. A reader of the pipe must take them.
func TestAnOpenFileInAMessageTakesThePromisesOfTheSockets(t *testing.T) {
	var g outputgate.Gate
	tr := New(&g)
	pipe := &object{kind: kindLabel, labels: []*label{newLabel(&g)}}
	tr.hold(pipe, &pipe.passed)
	tr.hold(pipe, &pipe.passed)
	durable := promise(&g, "data")
	defer durable()
	tr.socks.add(g.Ticket())
	if !waits(&g, pipe.labels[0]) {
		t.Fatalf("the pipe misses the promise of the process that closed the socket")
	}
	if tr.Pinned() {
		t.Fatalf("a pipe in a message ends the process scope")
	}
}

// TestAnEpollInstanceCountsAnObjectOnce adds one object two times. The
// instance has no removal: an entry stays until the file of its object is
// gone, which TestAnEpollInstanceDropsTheObjectsOfClosedFiles covers.
func TestAnEpollInstanceCountsAnObjectOnce(t *testing.T) {
	ep := &object{kind: kindEpoll}
	a, b := &object{kind: kindLabel}, &object{kind: kindLabel}
	ep.watchObject(a)
	ep.watchObject(b)
	ep.watchObject(a)
	if len(ep.watch) != 2 {
		t.Fatalf("the instance watches %d objects after two additions, want 2", len(ep.watch))
	}
	runtime.KeepAlive(a)
	runtime.KeepAlive(b)
}

func TestAnEpollInstanceDropsTheObjectsOfClosedFiles(t *testing.T) {
	ep := &object{kind: kindEpoll}
	keep := &object{kind: kindLabel}
	ep.watchObject(keep)
	for i := 0; i < 4096; i++ {
		ep.watchObject(&object{kind: kindLabel})
		if i%512 == 0 {
			runtime.GC()
		}
	}
	if n := len(ep.watch); n > 2048 {
		t.Fatalf("the instance holds %d entries after 4096 files that are gone", n)
	}
	runtime.KeepAlive(keep)
}

func TestEverySystemCallWithARuleNamesItsArguments(t *testing.T) {
	for name, s := range specs {
		if (s.class == fdRead || s.class == fdWrite) && s.fd < 0 {
			t.Errorf("%s has a descriptor class and no descriptor argument", name)
		}
		if s.class == modify && len(s.paths) == 0 {
			t.Errorf("%s changes a path and names none", name)
		}
		if s.class == pin {
			t.Errorf("%s has a rule without a class", name)
		}
		if s.sync && !s.always {
			t.Errorf("%s can make the first promise, so the tracker must see it while no promise waits", name)
		}
		switch s.op {
		case opFork, opClone, opClone3, opExec, opMmap, opShmat, opEpollCtl, opPrctl, opFcntl, opIoctl, opLock, opData, opTransfer:
			if !s.always {
				t.Errorf("%s changes what the tracker knows, so the tracker must see it while no promise waits", name)
			}
		}
	}
}

// withoutRule holds the system calls that the guest kernel implements and
// that have no rule. The first one that a guest makes ends the process
// scope. A call that a later version of the guest kernel adds fails this
// test until it gets a rule or a place in this list.
var withoutRule = []string{
	"afs_syscall", "bpf", "chroot", "fsconfig", "fsmount", "fsopen", "io_cancel", "io_destroy",
	"io_getevents", "io_setup", "io_submit", "io_uring_enter", "io_uring_setup",
	"landlock_add_rule", "landlock_create_ruleset", "landlock_restrict_self", "mount",
	"move_mount", "mq_open", "mq_unlink", "open_tree", "pidfd_getfd", "pivot_root", "ptrace",
	"setns", "umount2", "unshare",
}

func TestEverySystemCallWithoutARuleIsInTheList(t *testing.T) {
	seen := map[string]bool{}
	var got []string
	for _, table := range kernel.SyscallTables() {
		for _, sc := range table.Table {
			if sc.Fn == nil || seen[sc.Name] {
				continue
			}
			seen[sc.Name] = true
			if _, ok := specs[sc.Name]; !ok && sc.SupportLevel != kernel.SupportUnimplemented {
				got = append(got, sc.Name)
			}
		}
	}
	sort.Strings(got)
	want := slices.Clone(withoutRule)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("system calls without a rule:\n got %q\nwant %q", got, want)
	}
	for name := range specs {
		if !seen[name] {
			t.Errorf("the rule of %s names no system call of the guest kernel", name)
		}
	}
}

// BenchmarkCallOnAnObject measures the work of the tracker for one call
// that reads and changes an object, without the lookup of the task and of
// the open file. The memory maps one file, as a dynamic program does.
func BenchmarkCallOnAnObject(b *testing.B) {
	for _, waits := range []bool{false, true} {
		name := "no promise waits"
		if waits {
			name = "a promise waits"
		}
		b.Run(name, func(b *testing.B) {
			var g outputgate.Gate
			tr := New(&g)
			c := newCell(&g)
			c.mapPrivate(tr.files)
			s := &slot{p: newProc(c, tr.all)}
			pipe := newLabel(&g)
			if waits {
				durable := promise(&g, "data")
				defer durable()
				c.add(g.Ticket())
			}
			b.ReportAllocs()
			for b.Loop() {
				cl := tr.begin(s)
				tr.touch(cl, pipe)
				tr.finish(s, cl)
			}
		})
	}
}

// TestACloneCallHasARuleOnlyForAProcessOrAThread names the clone flags of
// the common ways to make a thread and a process, and some that leave two
// processes with one descriptor table or one working directory.
func TestACloneCallHasARuleOnlyForAProcessOrAThread(t *testing.T) {
	const thread = linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND |
		linux.CLONE_THREAD | linux.CLONE_SYSVSEM | linux.CLONE_SETTLS | linux.CLONE_PARENT_SETTID |
		linux.CLONE_CHILD_CLEARTID
	for _, c := range []struct {
		name  string
		flags uint64
		want  bool
	}{
		{"a thread of the C library", thread, true},
		{"fork", uint64(linux.SIGCHLD) | linux.CLONE_CHILD_SETTID | linux.CLONE_CHILD_CLEARTID, true},
		{"vfork", uint64(linux.SIGCHLD) | linux.CLONE_VM | linux.CLONE_VFORK, true},
		{"a thread with its own descriptors", thread &^ linux.CLONE_FILES, false},
		{"a thread with its own working directory", thread &^ linux.CLONE_FS, false},
		{"a process with the descriptors of its parent", uint64(linux.SIGCHLD) | linux.CLONE_FILES, false},
		{"a process with the memory and the working directory of its parent", uint64(linux.SIGCHLD) | linux.CLONE_VM | linux.CLONE_FS, false},
		{"a new PID namespace", uint64(linux.SIGCHLD) | linux.CLONE_NEWPID, false},
		{"a process that stops its parent at its end", uint64(linux.SIGSTOP), false},
		{"a process without an exit signal", 0, true},
		{"a child of the parent", uint64(linux.SIGCHLD) | linux.CLONE_PARENT, false},
	} {
		if got := cloneHasRule(c.flags); got != c.want {
			t.Errorf("%s: cloneHasRule = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestACallThatCanGiveDataBeforeItsEndIsNeverSkipped names the calls that
// the tracker must see while no promise waits, by their arguments.
func TestACallThatCanGiveDataBeforeItsEndIsNeverSkipped(t *testing.T) {
	args := func(v ...uintptr) (a arch.SyscallArguments) {
		for i, x := range v {
			a[i].Value = x
		}
		return a
	}
	for _, c := range []struct {
		name string
		call string
		args arch.SyscallArguments
		want bool
	}{
		{"a futex of one process", "futex", args(0, linux.FUTEX_WAIT|linux.FUTEX_PRIVATE_FLAG), false},
		{"a futex that two processes can share", "futex", args(0, linux.FUTEX_WAKE), true},
		{"recvfrom", "recvfrom", args(3, 0, 0, 0), false},
		{"recvfrom that waits for all the data", "recvfrom", args(3, 0, 0, linux.MSG_WAITALL), true},
		{"recvmsg that waits for all the data", "recvmsg", args(3, 0, linux.MSG_WAITALL), true},
		{"recvmmsg", "recvmmsg", args(3), true},
		{"a timer with the default signal", "timer_create", args(0, 0), false},
		{"a timer with a signal of the caller", "timer_create", args(0, 0x1000), true},
		{"read", "read", args(3), false},
		{"ioctl", "ioctl", args(3, linux.TCGETS), true},
		{"a lock of the process", "fcntl", args(3, linux.F_SETLK), true},
		{"a lock of the open file", "fcntl", args(3, linux.F_OFD_SETLK), true},
		{"the flags of a descriptor", "fcntl", args(3, linux.F_GETFD), false},
		{"write", "write", args(3), true},
	} {
		s, ok := specs[c.call]
		if !ok {
			t.Fatalf("%s has no rule", c.call)
		}
		if got := needsCell(&s, c.args); got != c.want {
			t.Errorf("%s: needsCell = %v, want %v", c.name, got, c.want)
		}
	}
	if s := specs["futex"]; s.class == self {
		t.Errorf("a futex call never reaches the tracker")
	}
}

// TestTheDescriptorsOfAMessageAreInItsControlData reads control data with
// two SCM_RIGHTS messages around a message of another type.
func TestTheDescriptorsOfAMessageAreInItsControlData(t *testing.T) {
	msg := func(level, typ uint32, data ...uint32) []byte {
		b := make([]byte, 16, 16+4*len(data)+4)
		hostarch.ByteOrder.PutUint64(b, uint64(16+4*len(data)))
		hostarch.ByteOrder.PutUint32(b[8:], level)
		hostarch.ByteOrder.PutUint32(b[12:], typ)
		for _, d := range data {
			b = hostarch.ByteOrder.AppendUint32(b, d)
		}
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
		return b
	}
	control := slices.Concat(
		msg(linux.SOL_SOCKET, linux.SCM_RIGHTS, 5),
		msg(linux.SOL_SOCKET, linux.SCM_CREDENTIALS, 1, 2, 3),
		msg(linux.SOL_SOCKET, linux.SCM_RIGHTS, 7, 9),
	)
	if got, want := rightsIn(control), []int32{5, 7, 9}; !slices.Equal(got, want) {
		t.Errorf("rightsIn = %v, want %v", got, want)
	}
	if got := rightsIn(control[:20]); len(got) != 1 || got[0] != 5 {
		t.Errorf("rightsIn of cut data = %v, want [5]", got)
	}
	if got := rightsIn([]byte{1, 2, 3}); got != nil {
		t.Errorf("rightsIn of short data = %v, want none", got)
	}
}
