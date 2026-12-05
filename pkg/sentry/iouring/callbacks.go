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

package iouring

import (
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Foreign callback registration.
//
// A foreign callback is engine code that another subsystem calls on a
// goroutine the engine does not own: a waiter.Queue notifier, a ktime timer
// listener, or a kernel.TaskWorker. QuiesceForSave must exclude every such
// source before Kernel.SaveTo. Each source registers only through one wrapper
// in this file. The checkquiesce analyzer of tools/gvisorlint rejects a
// direct call of EventRegister, EventRegisterChildren, RegisterWork,
// ktime.NewSampledTimer, ktime.NewSyntheticTimer, or Clock.NewTimer in other
// non-test files of this package. Each wrapper names the quiesce mechanism that excludes its source:
//
//   - registerGatedWaiter, registerGatedChildWaiter: pollCallback.NotifyEvent
//     enters Registry.cbState, and beginQuiesceCallbacksUntil joins it. The
//     entry stays registered and is saved with its target queue.
//     Registry.gatedWaiters counts the live registrations; verifyQuiesced
//     requires that count to equal the requests with waitRegistered set.
//   - registerTransientWaiter, registerTransientQueueWaiter: a channel entry
//     of a task or worker that blocks inside the engine. The entry is never
//     saved; the caller passes the counter that verifyQuiesced requires to
//     be zero.
//   - newGatedTimer: timeoutListener.NotifyTimer enters Registry.timerCbMu.
//     QuiesceForSave pauses every armed timer and joins the callbacks.
//   - registerTaskWork: taskCtx.TaskWork runs only on its task goroutine,
//     which Kernel.Pause stops before QuiesceForSave runs.
//
// Engine goroutines are the other half of the quiesce rule (spawn.go).

// registerGatedWaiter binds req.waitCB to req, initializes req.waitEntry with
// mask, and registers it on w. On success it sets req.waitRegistered and
// counts the registration in Registry.gatedWaiters.
//
// +checkquiesce:wrapper
func (req *Request) registerGatedWaiter(w waiter.Waitable, mask waiter.EventMask) error {
	req.waitCB.req = req
	req.waitEntry.Init(&req.waitCB, mask)
	if err := w.EventRegister(&req.waitEntry); err != nil {
		return err
	}
	req.markGatedWaiterRegistered()
	return nil
}

// registerGatedChildWaiter is registerGatedWaiter for the child-event queue
// of tg (WAITID).
//
// +checkquiesce:wrapper
func (req *Request) registerGatedChildWaiter(tg *kernel.ThreadGroup, mask waiter.EventMask) {
	req.waitCB.req = req
	req.waitEntry.Init(&req.waitCB, mask)
	tg.EventRegisterChildren(&req.waitEntry)
	req.markGatedWaiterRegistered()
}

func (req *Request) markGatedWaiterRegistered() {
	req.waitRegistered.Store(1)
	if reg := req.gatedWaiterRegistry(); reg != nil {
		reg.gatedWaiters.Add(1)
	}
}

// noteGatedWaiterUnregistered pairs with markGatedWaiterRegistered. Call it
// only after the caller cleared req.waitRegistered from 1 to 0.
func (req *Request) noteGatedWaiterUnregistered() {
	if reg := req.gatedWaiterRegistry(); reg != nil {
		reg.gatedWaiters.Add(-1)
	}
}

func (req *Request) gatedWaiterRegistry() *Registry {
	if req.ring == nil {
		return nil
	}
	return req.ring.registry
}

// registerTransientWaiter counts e in live and registers it on w. The
// returned function unregisters e and drops the count. live may be nil.
//
// +checkquiesce:wrapper
func registerTransientWaiter(w waiter.Waitable, e *waiter.Entry, live *atomicbitops.Int32) (unregister func(), err error) {
	if live != nil {
		live.Add(1)
	}
	if err := w.EventRegister(e); err != nil {
		if live != nil {
			live.Add(-1)
		}
		return nil, err
	}
	return func() {
		w.EventUnregister(e)
		if live != nil {
			live.Add(-1)
		}
	}, nil
}

// registerTransientQueueWaiter is registerTransientWaiter for an engine-owned
// waiter.Queue (Ring.cqQueue or Ring.syncCancelQueue).
//
// +checkquiesce:wrapper
func registerTransientQueueWaiter(q *waiter.Queue, e *waiter.Entry, live *atomicbitops.Int32) transientQueueWaiter {
	live.Add(1)
	q.EventRegister(e)
	return transientQueueWaiter{q: q, e: e, live: live}
}

// transientQueueWaiter is one registration of registerTransientQueueWaiter.
// It is a value, so a deferred unregister allocates nothing.
type transientQueueWaiter struct {
	q    *waiter.Queue
	e    *waiter.Entry
	live *atomicbitops.Int32
}

// unregister removes the registration.
func (w transientQueueWaiter) unregister() {
	w.q.EventUnregister(w.e)
	w.live.Add(-1)
}

// newGatedTimer creates a stopped timer whose expiry calls l.NotifyTimer.
//
// +checkquiesce:wrapper
func newGatedTimer(clock ktime.SampledClock, l *timeoutListener) *ktime.SampledTimer {
	return ktime.NewSampledTimer(clock, l)
}

// registerTaskWork registers tc as task work on t.
//
// +checkquiesce:wrapper
func registerTaskWork(t *kernel.Task, tc *taskCtx) {
	t.RegisterWork(tc)
}
