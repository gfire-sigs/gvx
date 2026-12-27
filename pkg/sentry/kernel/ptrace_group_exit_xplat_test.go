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

package kernel

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// groupExitExitStatus is the exit status of the group exit in the tests.
const groupExitExitStatus = 7

// groupExitHandler is a signal disposition that is neither SIG_DFL nor SIG_IGN.
// A signal with this disposition stays pending until the test consumes it.
const groupExitHandler = 2

// groupExitTermSignal is the termination signal of the leader's thread group
// in the tests that verify the termination signal. It differs from SIGCHLD,
// which the early notices send, and from SIGUSR1, which a faulty notice could
// send instead.
const groupExitTermSignal = linux.SIGUSR2

// groupExitPlatform is a platform.Context whose Interrupt method does nothing.
// The tests drive the exit path without a task goroutine, so no other method
// of the Context runs.
type groupExitPlatform struct {
	platform.Context
}

// Interrupt implements platform.Context.Interrupt.
func (groupExitPlatform) Interrupt() {}

// groupExitTasks is a thread group with a leader and one sibling thread, and
// the parent of the leader. The tracer is nil when the leader is untraced.
// When the tracer is the parent, both fields hold the same task.
type groupExitTasks struct {
	tracer  *Task
	parent  *Task
	leader  *Task
	sibling *Task
}

// newGroupExitGroup returns a thread group in pidns. The group has a handler
// for SIGCHLD, SIGUSR1, and SIGUSR2, and it terminates with SIGCHLD by default.
func newGroupExitGroup(pidns *PIDNamespace) *ThreadGroup {
	tg := &ThreadGroup{
		pidns: pidns,
		signalHandlers: &SignalHandlers{actions: map[linux.Signal]linux.SigAction{
			linux.SIGCHLD: {Handler: groupExitHandler},
			linux.SIGUSR1: {Handler: groupExitHandler},
			linux.SIGUSR2: {Handler: groupExitHandler},
		}},
		terminationSignal: linux.SIGCHLD,
		// The exit path accumulates the I/O usage of each task into this record.
		ioUsage: &usage.IO{},
	}
	return tg
}

// groupExitCgroupFS is the cgroup v2 filesystem of a test kernel. It reports
// that cgroup v2 is never mounted. Signal delivery then skips the cgroup freezer,
// and a signal with a handler stays pending.
type groupExitCgroupFS struct {
	vfs.FilesystemImpl
	Cgroup2FS
}

// EverMounted implements Cgroup2FS.EverMounted.
func (groupExitCgroupFS) EverMounted() bool { return false }

// setupGroupExitKernel gives k the state that signal delivery reads: a cgroup
// registry with a cgroup v2 filesystem.
func setupGroupExitKernel(tb testing.TB, k *Kernel) {
	tb.Helper()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(k.SupervisorContext()); err != nil {
		tb.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	var fs vfs.Filesystem
	fs.Init(vfsObj, nil, groupExitCgroupFS{})
	k.cgroupRegistry = newCgroupRegistry()
	k.cgroupRegistry.v2fs = &fs
}

// newGroupExitTask returns a task in tg of kernel k. The task has the platform
// stub, root credentials, and the counters that the exit path reads.
func newGroupExitTask(k *Kernel, tg *ThreadGroup) *Task {
	t := &Task{
		tg:           tg,
		k:            k,
		p:            groupExitPlatform{},
		userCounters: &UserCounters{},
		ioUsage:      &usage.IO{},
	}
	t.creds.Store(auth.NewRootCredentials(auth.NewRootUserNamespace()))
	tg.tasks.PushBack(t)
	tg.tasksCount++
	tg.liveTasks++
	tg.activeTasks++
	return t
}

// newGroupExitTopology returns the tasks of a thread group whose leader is a
// child of a parent. The leader is traced when traced is true, and its tracer
// is the parent when parentIsTracer is true. Otherwise the tracer runs in its
// own thread group.
func newGroupExitTopology(tb testing.TB, traced, parentIsTracer bool) groupExitTasks {
	tb.Helper()
	ts := &TaskSet{}
	pidns := &PIDNamespace{
		owner: ts,
		tasks: make(map[ThreadID]*Task),
		tids:  make(map[*Task]ThreadID),
		tgids: make(map[*ThreadGroup]ThreadID),
	}
	ts.Root = pidns
	k := &Kernel{}
	setupGroupExitKernel(tb, k)

	parentGroup := newGroupExitGroup(pidns)
	parent := newGroupExitTask(k, parentGroup)
	parentGroup.leader = parent
	parent.children = make(map[*Task]struct{})

	var tracer *Task
	if traced {
		tracer = parent
		if !parentIsTracer {
			tracerGroup := newGroupExitGroup(pidns)
			tracer = newGroupExitTask(k, tracerGroup)
			tracerGroup.leader = tracer
		}
		tracer.ptraceTracees = make(map[*Task]struct{})
	}

	tracedGroup := newGroupExitGroup(pidns)
	leader := newGroupExitTask(k, tracedGroup)
	tracedGroup.leader = leader
	sibling := newGroupExitTask(k, tracedGroup)

	leader.parent = parent
	parent.children[leader] = struct{}{}
	if traced {
		leader.ptraceTracer.Store(tracer)
		tracer.ptraceTracees[leader] = struct{}{}
	}
	return groupExitTasks{tracer: tracer, parent: parent, leader: leader, sibling: sibling}
}

// newGroupExitTasks returns a traced leader whose tracer is also its parent.
// The tracer runs in the parent's thread group.
func newGroupExitTasks(tb testing.TB) groupExitTasks {
	tb.Helper()
	return newGroupExitTopology(tb, true, true)
}

// newSplitGroupExitTasks returns a traced leader whose tracer runs in a thread
// group other than the parent's.
func newSplitGroupExitTasks(tb testing.TB) groupExitTasks {
	tb.Helper()
	return newGroupExitTopology(tb, true, false)
}

// newUntracedGroupExitTasks returns an untraced leader and its parent, which
// run in different thread groups.
func newUntracedGroupExitTasks(tb testing.TB) groupExitTasks {
	tb.Helper()
	return newGroupExitTopology(tb, false, false)
}

// groupExitThread runs the exit path of t from TaskExitNone to its zombie
// state, as runExitMain and runExitNotify do. The test does not run the
// release of the memory manager and the file table.
func groupExitThread(t *Task) {
	t.exitThreadGroup()
	(*runExitNotify)(nil).execute(t)
}

// groupExitResume ends the ptrace stop of t, as a tracer does with
// PTRACE_CONT.
func groupExitResume(t *Task) {
	t.tg.signalHandlers.mu.Lock()
	t.endInternalStopLocked()
	t.tg.signalHandlers.mu.Unlock()
}

// groupExitWait calls Wait without blocking for tracer, and fails the test if
// no event is waitable.
func groupExitWait(tb testing.TB, tracer *Task, events waiter.EventMask, consume bool) *WaitResult {
	tb.Helper()
	wr, err := tracer.Wait(&WaitOptions{
		Events:        events,
		NonBlock:      true,
		NonCloneTasks: true,
		CloneTasks:    true,
		ConsumeEvent:  consume,
	})
	if err != nil {
		tb.Fatalf("Wait returned %v, want a waitable event", err)
	}
	return wr
}

// groupExitNotifyChannel registers a waiter on the event queue of tg for
// EventExit. The returned channel receives a value when the queue is notified.
func groupExitNotifyChannel(tb testing.TB, tg *ThreadGroup) (chan struct{}, func()) {
	tb.Helper()
	e, ch := waiter.NewChannelEntry(EventExit)
	tg.eventQueue.EventRegister(&e)
	return ch, func() { tg.eventQueue.EventUnregister(&e) }
}

// groupExitCountNotices registers a waiter on the event queue of tg for the
// events in mask. The returned count grows by one for each notification.
func groupExitCountNotices(tb testing.TB, tg *ThreadGroup, mask waiter.EventMask) (*int, func()) {
	tb.Helper()
	var count int
	e := waiter.NewFunctionEntry(mask, func(waiter.EventMask) { count++ })
	tg.eventQueue.EventRegister(&e)
	return &count, func() { tg.eventQueue.EventUnregister(&e) }
}

// groupExitExpectNotified fails the test unless ch received a notification.
func groupExitExpectNotified(tb testing.TB, ch chan struct{}, what string) {
	tb.Helper()
	select {
	case <-ch:
	default:
		tb.Errorf("%s was not notified, so a blocked wait for it never returns", what)
	}
}

// groupExitPending reports whether a signal of sig is pending in tg.
func groupExitPending(tg *ThreadGroup, sig linux.Signal) bool {
	return tg.PendingSignals()&linux.SignalSetOf(sig) != 0
}

// groupExitDiscard discards the pending signals of sig in tg, as a tracer that
// consumes the notice of an earlier event does.
func groupExitDiscard(tg *ThreadGroup, sig linux.Signal) {
	tg.signalHandlers.mu.Lock()
	defer tg.signalHandlers.mu.Unlock()
	tg.discardSpecificLocked(sig)
}

// groupExitDetach detaches the zombie leader g.leader from its tracer, as the
// exit of the tracer thread does.
func groupExitDetach(g groupExitTasks) {
	g.leader.tg.pidns.owner.mu.Lock()
	g.leader.forgetTracerLocked()
	delete(g.tracer.ptraceTracees, g.leader)
	g.leader.tg.pidns.owner.mu.Unlock()
}

// groupExitTracerExit detaches every tracee of g.tracer, as the exit of the
// tracer thread does.
func groupExitTracerExit(g groupExitTasks) {
	owner := g.tracer.tg.pidns.owner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	g.tracer.exitPtraceLocked()
}

// groupExitSetAction sets the SIGCHLD disposition of tg to act.
func groupExitSetAction(tg *ThreadGroup, act linux.SigAction) {
	tg.signalHandlers.mu.Lock()
	defer tg.signalHandlers.mu.Unlock()
	tg.signalHandlers.actions[linux.SIGCHLD] = act
}

// newIgnoredGroupExitTasks returns the tasks of newGroupExitTasks for a parent
// with the SIGCHLD disposition act. The leader has a process group, because the
// kernel can reap the leader in the test.
func newIgnoredGroupExitTasks(tb testing.TB, act linux.SigAction) groupExitTasks {
	tb.Helper()
	g := newGroupExitTasks(tb)
	// The parent holds a second reference, so the process group stays.
	g.leader.tg.processGroup = &ProcessGroup{ancestors: 2}
	g.leader.tg.processGroup.refs.InitRefs()
	g.leader.tg.processGroup.refs.IncRef()
	groupExitSetAction(g.parent.tg, act)
	return g
}

// groupExitSetTerminationSignal sets the termination signal of the thread group
// of t.
func groupExitSetTerminationSignal(t *Task, sig linux.Signal) {
	t.tg.pidns.owner.mu.Lock()
	defer t.tg.pidns.owner.mu.Unlock()
	t.tg.terminationSignal = sig
}

// groupExitDiscardAll discards every pending signal of tg, as a tracer that
// consumes all earlier notices does.
func groupExitDiscardAll(tg *ThreadGroup) {
	tg.signalHandlers.mu.Lock()
	defer tg.signalHandlers.mu.Unlock()
	for sig := linux.Signal(1); sig <= linux.SignalMaximum; sig++ {
		if groupExitPending(tg, sig) {
			tg.discardSpecificLocked(sig)
		}
	}
}

// groupExitExpectNoPending fails the test unless tg has no pending signal.
func groupExitExpectNoPending(tb testing.TB, tg *ThreadGroup, what string) {
	tb.Helper()
	if got := tg.PendingSignals(); got != 0 {
		tb.Errorf("pending signals of %s = %#x, want none", what, uint64(got))
	}
}

// groupExitExpectOnlyPending fails the test unless the pending signals of tg
// are exactly sig.
func groupExitExpectOnlyPending(tb testing.TB, tg *ThreadGroup, sig linux.Signal, what string) {
	tb.Helper()
	if got, want := tg.PendingSignals(), linux.SignalSetOf(sig); got != want {
		tb.Errorf("pending signals of %s = %#x, want exactly %#x (signal %d)", what, uint64(got), uint64(want), sig)
	}
}

// TestTracedGroupExitWakesTracerAfterSiblingExit tests that a traced thread
// group leader becomes waitable for its tracer when the last sibling thread
// exits. The BUGS section of ptrace(2) states that the exit notice of such a
// leader waits until all other threads exit. The tracer gets the exit status
// of the group.
func TestTracedGroupExitWakesTracerAfterSiblingExit(t *testing.T) {
	g := newGroupExitTasks(t)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)

	ch, unregister := groupExitNotifyChannel(t, g.tracer.tg)
	defer unregister()
	groupExitThread(g.sibling)
	groupExitExpectNotified(t, ch, "tracer of the leader when the last sibling exits")

	wr := groupExitWait(t, g.tracer, EventExit, false)
	if wr.Task != g.leader {
		t.Errorf("Wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
	if got, want := wr.Status, linux.WaitStatusExit(groupExitExitStatus); got != want {
		t.Errorf("wait status = %#x, want %#x (exit status %d)", got, want, groupExitExitStatus)
	}
}

// TestTracedGroupExitTraceExitStopBeforeExit tests that a leader with
// PTRACE_O_TRACEEXIT reports PTRACE_EVENT_EXIT to its tracer before the group
// exit completes. The tracer then gets the exit status when the last sibling
// exits.
func TestTracedGroupExitTraceExitStopBeforeExit(t *testing.T) {
	g := newGroupExitTasks(t)
	g.leader.ptraceOpts = ptraceOptions{TraceExit: true}
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	(*runExit)(nil).execute(g.leader)

	wr := groupExitWait(t, g.tracer, EventTraceeStop, true)
	if wr.Task != g.leader {
		t.Errorf("stop reported for task %p, want the leader %p", wr.Task, g.leader)
	}
	if got, want := wr.Status.PtraceEvent(), uint32(linux.PTRACE_EVENT_EXIT); got != want {
		t.Errorf("ptrace event = %d, want PTRACE_EVENT_EXIT (%d)", got, want)
	}
	if got := g.leader.ExitState(); got == TaskExitZombie || got == TaskExitDead {
		t.Errorf("leader exit state = %v during PTRACE_EVENT_EXIT stop, want it before the zombie state", got)
	}

	groupExitResume(g.leader)
	groupExitThread(g.leader)
	ch, unregister := groupExitNotifyChannel(t, g.tracer.tg)
	defer unregister()
	groupExitThread(g.sibling)
	groupExitExpectNotified(t, ch, "tracer of the leader when the last sibling exits")

	wr = groupExitWait(t, g.tracer, EventExit, false)
	if got, want := wr.Status, linux.WaitStatusExit(groupExitExitStatus); got != want {
		t.Errorf("wait status = %#x, want %#x (exit status %d)", got, want, groupExitExitStatus)
	}
}

// TestTracedSiblingGroupExitWakesTracerAfterReap tests that a leader whose
// sibling is also traced becomes waitable for the tracer after the tracer
// reaps the sibling. The sibling is the last task that prevents the leader
// from becoming waitable.
func TestTracedSiblingGroupExitWakesTracerAfterReap(t *testing.T) {
	g := newGroupExitTasks(t)
	g.sibling.ptraceTracer.Store(g.tracer)
	g.tracer.ptraceTracees[g.sibling] = struct{}{}

	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)
	groupExitThread(g.sibling)

	ch, unregister := groupExitNotifyChannel(t, g.tracer.tg)
	defer unregister()
	if wr := groupExitWait(t, g.tracer, EventExit, true); wr.Task != g.sibling {
		t.Errorf("first wait returned task %p, want the sibling %p", wr.Task, g.sibling)
	}
	groupExitExpectNotified(t, ch, "tracer of the leader when the traced sibling is reaped")

	wr := groupExitWait(t, g.tracer, EventExit, false)
	if wr.Task != g.leader {
		t.Errorf("second wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
	if got, want := wr.Status, linux.WaitStatusExit(groupExitExitStatus); got != want {
		t.Errorf("wait status = %#x, want %#x (exit status %d)", got, want, groupExitExitStatus)
	}
}

// TestDetachedGroupExitWakesParentAfterSiblingExit tests that a parent that
// detaches its zombie leader as a tracer still wakes when the last sibling
// exits. The parent was notified when the leader became a zombie, so the
// parent must wait for the empty thread group before it reaps the leader.
func TestDetachedGroupExitWakesParentAfterSiblingExit(t *testing.T) {
	g := newGroupExitTasks(t)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)
	groupExitDetach(g)

	ch, unregister := groupExitNotifyChannel(t, g.tracer.tg)
	defer unregister()
	groupExitThread(g.sibling)
	groupExitExpectNotified(t, ch, "parent of the leader when the last sibling exits")

	wr := groupExitWait(t, g.tracer, EventExit, false)
	if wr.Task != g.leader {
		t.Errorf("Wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
	if got, want := wr.Status, linux.WaitStatusExit(groupExitExitStatus); got != want {
		t.Errorf("wait status = %#x, want %#x (exit status %d)", got, want, groupExitExitStatus)
	}
}

// TestTracedGroupExitSendsSIGCHLDToTracerAfterSiblingExit tests that the tracer
// of a leader gets SIGCHLD when the last sibling exits. A tracer that waits for
// SIGCHLD, and then calls waitpid with WNOHANG, sees the exit only with this
// signal. The tracer runs in a thread group other than the parent's, so the
// parent does not get a notice before the tracer acknowledges the exit.
func TestTracedGroupExitSendsSIGCHLDToTracerAfterSiblingExit(t *testing.T) {
	g := newSplitGroupExitTasks(t)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)
	// The notice that the leader sent while its group was not empty is consumed.
	// So the test observes only the signal that the last sibling exit sends.
	groupExitDiscard(g.tracer.tg, linux.SIGCHLD)

	groupExitThread(g.sibling)
	if !groupExitPending(g.tracer.tg, linux.SIGCHLD) {
		t.Errorf("tracer has no pending SIGCHLD after the last sibling exited, so a tracer that waits for SIGCHLD misses the exit")
	}
	if groupExitPending(g.parent.tg, linux.SIGCHLD) {
		t.Errorf("parent has a pending SIGCHLD before the tracer acknowledged the exit")
	}
	if wr := groupExitWait(t, g.tracer, EventExit, false); wr.Task != g.leader {
		t.Errorf("Wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
}

// TestDetachedGroupExitSendsTerminationSignalToParent tests that a parent that
// detached the leader as its tracer gets the termination signal of the thread
// group when the last sibling exits. The parent was notified with SIGCHLD while
// the group was not empty. The test consumes every pending signal before the
// last sibling exits, so the parent has exactly the termination signal after.
func TestDetachedGroupExitSendsTerminationSignalToParent(t *testing.T) {
	g := newGroupExitTasks(t)
	groupExitSetTerminationSignal(g.leader, groupExitTermSignal)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)
	groupExitDetach(g)

	groupExitDiscardAll(g.parent.tg)
	groupExitThread(g.sibling)
	groupExitExpectOnlyPending(t, g.parent.tg, groupExitTermSignal, "the parent after the detached leader's last sibling exited")
}

// TestSharedParentGroupExitNotifiesParentOnceWithTerminationSignal tests a
// leader whose tracer is also its parent, and whose tracer stays attached. When
// the last sibling exits, the thread group of the tracer and the parent gets one
// exit notice. Its only pending signal is the termination signal. The tracer
// notice is not sent again, because it reaches the same thread group.
func TestSharedParentGroupExitNotifiesParentOnceWithTerminationSignal(t *testing.T) {
	g := newGroupExitTasks(t)
	groupExitSetTerminationSignal(g.leader, groupExitTermSignal)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)

	groupExitDiscardAll(g.parent.tg)
	notices, unregister := groupExitCountNotices(t, g.parent.tg, EventExit)
	defer unregister()
	groupExitThread(g.sibling)
	if *notices != 1 {
		t.Errorf("parent group got %d exit notices when the last sibling exited, want 1", *notices)
	}
	groupExitExpectOnlyPending(t, g.parent.tg, groupExitTermSignal, "the parent group after the last sibling exited")
}

// TestSplitTracerGroupExitNotifiesTracerAfterSiblingExit tests that a tracer in
// a thread group of its own gets a notice on its event queue when the last
// sibling exits. The parent runs in a third thread group.
func TestSplitTracerGroupExitNotifiesTracerAfterSiblingExit(t *testing.T) {
	g := newSplitGroupExitTasks(t)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)

	ch, unregister := groupExitNotifyChannel(t, g.tracer.tg)
	defer unregister()
	groupExitThread(g.sibling)
	groupExitExpectNotified(t, ch, "tracer of the leader in its own thread group when the last sibling exits")

	if wr := groupExitWait(t, g.tracer, EventExit, false); wr.Task != g.leader {
		t.Errorf("Wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
}

// TestUntracedGroupExitNotifiesParentOnce tests that the parent of an untraced
// leader gets one exit notice and one SIGCHLD when the last sibling exits. The
// leader sent no notice while its group was not empty, so the notice of the
// reap is the only one.
func TestUntracedGroupExitNotifiesParentOnce(t *testing.T) {
	g := newUntracedGroupExitTasks(t)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)

	notices, unregister := groupExitCountNotices(t, g.parent.tg, EventExit)
	defer unregister()
	groupExitThread(g.sibling)
	if *notices != 1 {
		t.Errorf("parent got %d exit notices when the last sibling exited, want 1", *notices)
	}
	if !groupExitPending(g.parent.tg, linux.SIGCHLD) {
		t.Errorf("parent has no pending SIGCHLD after the last sibling exited")
	}
	if wr := groupExitWait(t, g.parent, EventExit, false); wr.Task != g.leader {
		t.Errorf("Wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
}

// TestReparentedTracerGroupExitWakesTracerAfterSiblingExit tests a tracer that
// becomes the parent of a zombie leader by a reparent. The tracer is a child
// subreaper, and the parent of the leader exits while the leader is a zombie.
// When the last sibling exits, the tracer gets a notice and SIGCHLD.
func TestReparentedTracerGroupExitWakesTracerAfterSiblingExit(t *testing.T) {
	g := newSplitGroupExitTasks(t)
	g.tracer.children = make(map[*Task]struct{})
	g.tracer.children[g.parent] = struct{}{}
	g.parent.parent = g.tracer
	g.tracer.tg.SetChildSubreaper(true)

	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)

	// The parent of the leader exits, and the subreaper takes over its children.
	g.parent.exitThreadGroup()
	g.parent.tg.pidns.owner.mu.Lock()
	g.parent.exitChildrenLocked()
	g.parent.tg.pidns.owner.mu.Unlock()
	if g.leader.parent != g.tracer {
		t.Fatalf("leader has parent %p after the reparent, want the tracer %p", g.leader.parent, g.tracer)
	}

	groupExitDiscard(g.tracer.tg, linux.SIGCHLD)
	ch, unregister := groupExitNotifyChannel(t, g.tracer.tg)
	defer unregister()
	groupExitThread(g.sibling)
	groupExitExpectNotified(t, ch, "tracer that is now the parent of the leader when the last sibling exits")
	if !groupExitPending(g.tracer.tg, linux.SIGCHLD) {
		t.Errorf("tracer has no pending SIGCHLD after the last sibling exited")
	}
	if wr := groupExitWait(t, g.tracer, EventExit, false); wr.Task != g.leader {
		t.Errorf("Wait returned task %p, want the leader %p", wr.Task, g.leader)
	}
}

// TestDetachedGroupExitReapsLeaderOfIgnoringParent tests a parent that ignores
// SIGCHLD and that detached the leader as its tracer. wait(2) says that the
// children of such a parent do not become zombies. So the kernel reaps the
// leader when the last sibling exits, as it does for a leader without a tracer.
func TestDetachedGroupExitReapsLeaderOfIgnoringParent(t *testing.T) {
	for _, tc := range []struct {
		name string
		act  linux.SigAction
	}{
		{"SIG_IGN", linux.SigAction{Handler: linux.SIG_IGN}},
		{"SA_NOCLDWAIT", linux.SigAction{Handler: groupExitHandler, Flags: linux.SA_NOCLDWAIT}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newIgnoredGroupExitTasks(t, tc.act)
			g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
			groupExitThread(g.leader)
			groupExitDetach(g)
			if got := g.leader.ExitState(); got != TaskExitZombie {
				t.Fatalf("leader has exit state %v while the sibling lives, want %v", got, TaskExitZombie)
			}

			groupExitThread(g.sibling)
			if got := g.leader.ExitState(); got != TaskExitDead {
				t.Errorf("leader has exit state %v after the last sibling exited, want %v", got, TaskExitDead)
			}
			if _, ok := g.parent.children[g.leader]; ok {
				t.Error("the parent still has the leader as a child after the last sibling exited")
			}
		})
	}
}

// TestTracerExitAfterEmptyGroupFollowsSIGCHLDOfParent tests a tracer thread of
// the parent that exits after the thread group of the zombie leader is empty.
// The parent got its signal as the tracer, so the exit sends no second signal.
// wait(2) says that a parent that ignores SIGCHLD gets no zombies, so the kernel
// reaps the leader. It also wakes a blocked waiter, which must get ECHILD.
func TestTracerExitAfterEmptyGroupFollowsSIGCHLDOfParent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		act     linux.SigAction
		want    TaskExitState
		notices int
	}{
		{"SIG_IGN", linux.SigAction{Handler: linux.SIG_IGN}, TaskExitDead, 1},
		{"SA_NOCLDWAIT", linux.SigAction{Handler: groupExitHandler, Flags: linux.SA_NOCLDWAIT}, TaskExitDead, 1},
		{"handler", linux.SigAction{Handler: groupExitHandler}, TaskExitZombie, 0},
		{"SIG_DFL", linux.SigAction{Handler: linux.SIG_DFL}, TaskExitZombie, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newIgnoredGroupExitTasks(t, tc.act)
			g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
			groupExitThread(g.leader)
			groupExitThread(g.sibling)
			if got := g.leader.ExitState(); got != TaskExitZombie {
				t.Fatalf("leader has exit state %v while its tracer lives, want %v", got, TaskExitZombie)
			}
			groupExitDiscardAll(g.parent.tg)

			notices, unregister := groupExitCountNotices(t, g.parent.tg, EventExit)
			defer unregister()
			groupExitTracerExit(g)
			if got := g.leader.ExitState(); got != tc.want {
				t.Errorf("leader has exit state %v after the tracer exited, want %v", got, tc.want)
			}
			if _, ok := g.parent.children[g.leader]; ok != (tc.want == TaskExitZombie) {
				t.Errorf("parent has the leader as a child: %t after the tracer exited, want %t", ok, !ok)
			}
			if *notices != tc.notices {
				t.Errorf("parent got %d exit notices when the tracer exited, want %d", *notices, tc.notices)
			}
			groupExitExpectNoPending(t, g.parent.tg, "the parent after the tracer exited")
		})
	}
}

// TestTracerOfAllThreadsExitReapsLeaderOfIgnoringParent tests a tracer thread
// that traces the leader and the sibling. Both are zombies when the tracer exits.
// The tracer detaches its tracees in a random order, and each order must reap the
// leader of a parent that ignores SIGCHLD.
func TestTracerOfAllThreadsExitReapsLeaderOfIgnoringParent(t *testing.T) {
	const runs = 200
	zombies := 0
	for range runs {
		g := newIgnoredGroupExitTasks(t, linux.SigAction{Handler: linux.SIG_IGN})
		g.sibling.ptraceTracer.Store(g.tracer)
		g.tracer.ptraceTracees[g.sibling] = struct{}{}
		g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
		groupExitThread(g.leader)
		groupExitThread(g.sibling)
		groupExitTracerExit(g)
		if g.leader.ExitState() != TaskExitDead {
			zombies++
		}
	}
	if zombies != 0 {
		t.Errorf("the leader stayed a zombie in %d of %d runs, want 0", zombies, runs)
	}
}

// TestSplitTracerDetachedBeforeEmptyGroupExitNotifiesParentOnce tests a tracer
// in its own thread group that detaches the leader before the group is empty.
// When the last sibling exits, the parent gets one notice and the termination
// signal. The old tracer gets no notice and no signal.
func TestSplitTracerDetachedBeforeEmptyGroupExitNotifiesParentOnce(t *testing.T) {
	g := newSplitGroupExitTasks(t)
	groupExitSetTerminationSignal(g.leader, groupExitTermSignal)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)
	groupExitDetach(g)
	// The earlier notices are consumed, so the test sees only the notices of the
	// last sibling exit.
	groupExitDiscardAll(g.tracer.tg)
	groupExitDiscardAll(g.parent.tg)

	parentNotices, unregisterParent := groupExitCountNotices(t, g.parent.tg, EventExit)
	defer unregisterParent()
	tracerNotices, unregisterTracer := groupExitCountNotices(t, g.tracer.tg, EventExit|EventTraceeStop)
	defer unregisterTracer()
	groupExitThread(g.sibling)

	if *parentNotices != 1 {
		t.Errorf("parent got %d exit notices when the last sibling exited, want 1", *parentNotices)
	}
	groupExitExpectOnlyPending(t, g.parent.tg, groupExitTermSignal, "the parent after the last sibling exited")
	if *tracerNotices != 0 {
		t.Errorf("old tracer got %d notices after it detached, want 0", *tracerNotices)
	}
	groupExitExpectNoPending(t, g.tracer.tg, "the old tracer after the last sibling exited")
}

// TestDetachedGroupExitWithZeroTerminationSignalNotifiesParent tests a parent
// that detached the leader as its tracer. The leader has termination signal 0,
// so the parent gets the exit notice without a signal.
func TestDetachedGroupExitWithZeroTerminationSignalNotifiesParent(t *testing.T) {
	g := newGroupExitTasks(t)
	groupExitSetTerminationSignal(g.leader, 0)
	g.leader.PrepareGroupExit(linux.WaitStatusExit(groupExitExitStatus))
	groupExitThread(g.leader)
	groupExitDetach(g)
	groupExitDiscardAll(g.parent.tg)

	notices, unregister := groupExitCountNotices(t, g.parent.tg, EventExit)
	defer unregister()
	groupExitThread(g.sibling)
	if *notices != 1 {
		t.Errorf("parent got %d exit notices when the last sibling exited, want 1", *notices)
	}
	groupExitExpectNoPending(t, g.parent.tg, "the parent after the detached leader with termination signal 0 exited")
}
