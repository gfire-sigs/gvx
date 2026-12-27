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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/waiter"
)

// workerPollRig is a DEFER_TASKRUN ring with one request whose worker body
// waits for an eventfd. The test plays the owner task: next takes the request
// from task work and offloads it again.
type workerPollRig struct {
	t    *testing.T
	ctx  context.Context
	ring *Ring
	view *guestRingView
	tc   *taskCtx
	efd  *eventfd.EventFileDescription
	req  *Request
}

// newWorkerPollRig returns a rig whose eventfd is readable all the time. body
// decides the result of each attempt.
func newWorkerPollRig(t *testing.T, body func(rig *workerPollRig, attempt int) Result) *workerPollRig {
	t.Helper()
	ctx, k, _, _ := newTestEnv(t, "iouring-worker-poll")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN}
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { ringFD.DecRef(ctx) })
	ring, _ := FromFile(ringFD)
	event, err := eventfd.New(ctx, k.VFS(), 1, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	rig := &workerPollRig{
		t:    t,
		ctx:  ctx,
		ring: ring,
		view: mapGuestRingView(t, ctx, ringFD, params),
		tc:   ring.registry.acquireTaskCtx(new(kernel.Task)),
		efd:  event.Impl().(*eventfd.EventFileDescription),
	}
	if err := ring.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	attempt := 0
	rig.req = &Request{
		SQE:          linux.IOUringSqe{UserData: 7},
		ring:         ring,
		file:         event,
		ownerTaskCtx: rig.tc,
		desc: OpDesc{
			Name:  "TEST_WORKER_POLL",
			Class: ClassPoll,
			Issue: func(_ *IssueContext, req *Request) Result {
				attempt++
				res := body(rig, attempt)
				if linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
					res.PollFile, res.PollMask = req.file, waiter.ReadableEvents
				}
				return res
			},
		},
	}
	rig.req.state.Store(reqIssuing)
	if !ring.registerInflight(rig.req) {
		t.Fatal("registerInflight failed")
	}
	return rig
}

// next offloads the request, waits until its worker is free, and reports a
// request state other than want.
func (rig *workerPollRig) next(step string, want uint32) {
	rig.t.Helper()
	if rig.req.state.Load() == reqQueued {
		rig.tc.mu.Lock()
		queued := len(rig.tc.deferred)
		rig.tc.deferred = nil
		rig.tc.mu.Unlock()
		if queued != 1 || !rig.req.tryEnterIssuingFromQueued() {
			rig.t.Fatalf("%s: %d requests in task work, want 1", step, queued)
		}
		rig.ring.decPendingTaskWork()
	}
	rig.req.dispatchWorker(rig.ctx)
	for deadline := time.Now().Add(5 * time.Second); rig.ring.registry.workers.runningCount() != 0; time.Sleep(100 * time.Microsecond) {
		if time.Now().After(deadline) {
			rig.t.Fatalf("%s: the request still occupies a worker", step)
		}
	}
	if got := rig.req.state.Load(); got != want {
		rig.t.Fatalf("%s: request state = %d, want %d", step, got, want)
	}
}

// signal makes the eventfd notify its waiters. It stays readable.
func (rig *workerPollRig) signal() {
	rig.t.Helper()
	if err := rig.efd.Signal(1); err != nil {
		rig.t.Errorf("Signal: %v", err)
	}
}

// TestWorkerReturnsToPoll verifies that a worker body that would block frees
// its worker and arms poll. The file reports readiness all the time, as a
// nearly full pipe does, so the request must run once per event. An event
// during the body must not be lost.
func TestWorkerReturnsToPoll(t *testing.T) {
	wouldBlock := Result{Err: linuxerr.ErrWouldBlock}
	rig := newWorkerPollRig(t, func(rig *workerPollRig, attempt int) Result {
		switch attempt {
		case 1, 2:
			return wouldBlock
		case 3:
			rig.signal()
			return wouldBlock
		default:
			return Result{Res: 8}
		}
	})
	rig.next("the first arming tests readiness once", reqQueued)
	rig.next("a second refusal parks", reqArmed)
	rig.signal()
	if got := rig.req.state.Load(); got != reqQueued {
		t.Fatalf("after an event: request state = %d, want reqQueued (%d)", got, reqQueued)
	}
	rig.next("an event during the body", reqQueued)
	rig.next("the last attempt", reqDone)
	if cqes := readAllCQEs(t, rig.ring, rig.view); len(cqes) != 1 || cqes[0].UserData != 7 || cqes[0].Res != 8 {
		t.Fatalf("CQEs = %+v, want one with user_data 7 and res 8", cqes)
	}
}

// TestWorkerReturnsToPollCancelled verifies that a cancel that finds the body
// still running completes the request, although the body then would block.
func TestWorkerReturnsToPollCancelled(t *testing.T) {
	rig := newWorkerPollRig(t, func(rig *workerPollRig, _ int) Result {
		if rig.req.cancel(rig.ctx) {
			rig.t.Error("cancel won a running request")
		}
		return Result{Err: linuxerr.ErrWouldBlock}
	})
	rig.next("cancel during the body", reqDone)
	want := -int32(linuxerr.ECANCELED.Errno())
	if cqes := readAllCQEs(t, rig.ring, rig.view); len(cqes) != 1 || cqes[0].Res != want {
		t.Fatalf("CQEs = %+v, want one with res %d", cqes, want)
	}
}
