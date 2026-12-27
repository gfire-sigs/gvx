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

import "z.gfire.dev/gvx/pkg/abi/linux"

// ignoreParentNoticeLocked acknowledges the parent notice of t, whose tracer
// detached, when the parent ignores SIGCHLD. It applies to an empty thread group
// whose parent got the notice as the tracer. exitNotifyLocked does not read the
// disposition of SIGCHLD for such a notice. The parent got its signal then, so
// this function sends no signal. It wakes the waiters of the parent, because no
// child can remain for them.
//
// +checklocks:t.tg.pidns.owner.mu
func (t *Task) ignoreParentNoticeLocked() {
	if t != t.tg.leader || t.tg.tasksCount != 1 || t.parent == nil || !t.exitParentNotified || t.exitParentAcked {
		return
	}
	t.parent.tg.signalHandlers.mu.Lock()
	act := t.parent.tg.signalHandlers.actions[linux.SIGCHLD]
	t.parent.tg.signalHandlers.mu.Unlock()
	if act.Handler != linux.SIG_IGN && act.Flags&linux.SA_NOCLDWAIT == 0 {
		return
	}
	t.exitParentAcked = true
	t.parent.tg.eventQueue.Notify(EventExit | EventChildGroupStop | EventGroupContinue)
}

// notifyLeaderOnLastSiblingReapLocked runs exitNotifyLocked on a thread group
// leader after the last non-leader sibling is reaped (tasksCount == 1), then
// repeats any early tracer or parent notifications so blocked waiters wake up.
//
// +checklocks:t.tg.pidns.owner.mu
func (t *Task) notifyLeaderOnLastSiblingReapLocked() {
	earlyParent := t.exitParentNotified && !t.exitParentAcked
	if earlyParent && t.exitTracerAcked {
		// The leader has no tracer now. exitNotifyLocked sends the notice again
		// and applies SIG_IGN and SA_NOCLDWAIT, as for a leader that never had
		// a tracer.
		t.exitParentNotified = false
		earlyParent = false
	}
	// Our fromPtraceDetach does not matter here (in Linux terms, this is via
	// release_task()).
	t.exitNotifyLocked(false)
	t.notifyEmptyGroupLocked(earlyParent)
}

// notifyEmptyGroupLocked repeats the notices of t, a zombie thread group
// leader, after the other tasks of t's thread group have exited. Task.Wait
// does not report t until the thread group is empty. The notices that
// exitNotifyLocked sent earlier do not wake a waiter that blocked in the
// meantime. A waiter that waits for SIGCHLD does not see the exit.
//
// earlyParent reports whether a parent notice was sent while the thread group
// was not empty. It excludes acknowledged notices, so the helper does not test
// the acknowledgements again. A tracer always got a notice while the group was
// not empty. The helper skips the tracer notice only when the tracer shares the
// parent's thread group and earlyParent is set. The parent notice reaches the
// same queue. A reparent can make an attached tracer the parent after the parent
// notice was reset, so the tracer notice is then repeated.
//
// +checklocks:t.tg.pidns.owner.mu
func (t *Task) notifyEmptyGroupLocked(earlyParent bool) {
	if t.exitStateLocked() != TaskExitZombie || t.tg.tasksCount != 1 {
		return
	}
	tracer := t.Tracer()
	sharedParent := tracer != nil && t.parent != nil && tracer.tg == t.parent.tg
	if tracer != nil && !(sharedParent && earlyParent) {
		tracer.tg.signalHandlers.mu.Lock()
		tracer.sendSignalLocked(t.exitNotificationSignal(linux.SIGCHLD, tracer), true /* group */)
		tracer.tg.signalHandlers.mu.Unlock()
		tracer.tg.eventQueue.Notify(EventExit | EventTraceeStop)
	}
	if earlyParent && t.parent != nil {
		// The group is empty, so the parent gets the termination signal, as
		// exitNotifyLocked sends it when the group is empty.
		if sig := t.tg.terminationSignal; sig.IsValid() {
			t.parent.tg.signalHandlers.mu.Lock()
			t.parent.sendSignalLocked(t.exitNotificationSignal(sig, t.parent), true /* group */)
			t.parent.tg.signalHandlers.mu.Unlock()
		}
		t.parent.tg.eventQueue.Notify(EventExit | EventChildGroupStop | EventGroupContinue)
	}
}
