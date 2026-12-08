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

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/goid"
)

// TestCallerCapRequiresOwningGoroutine verifies that a dropContext grants
// capDrop, and a contContext capCont, only on the lane worker that runs its
// job, and a workerContext
// grants capWorker only on the goroutine stamped into it. Another goroutine
// that holds the same context, while the job still runs, gets capNoBlock.
func TestCallerCapRequiresOwningGoroutine(t *testing.T) {
	reg := newPoolTestRegistry(t, time.Hour)
	type result struct {
		ctx  context.Context
		kind capKind
	}
	got := make(chan result, 1)
	checked := make(chan struct{})
	reg.pool.submitDrop(context.Background(), func(ctx context.Context) {
		got <- result{ctx: ctx, kind: callerCap(ctx).kind}
		<-checked
	})
	var r result
	select {
	case r = <-got:
	case <-time.After(poolTestWait):
		t.Fatal("laneDrop job did not run")
	}
	if r.kind != capDrop {
		close(checked)
		t.Fatalf("callerCap on the lane worker = %d, want capDrop", r.kind)
	}
	k := callerCap(r.ctx).kind
	close(checked)
	if k != capNoBlock {
		t.Fatalf("callerCap of a worker's dropContext on another goroutine = %d, want capNoBlock", k)
	}

	// A laneCont job gets capCont only on its own worker.
	contChecked := make(chan struct{})
	reg.pool.submitContCtx(context.Background(), func(ctx context.Context) {
		got <- result{ctx: ctx, kind: callerCap(ctx).kind}
		<-contChecked
	})
	select {
	case r = <-got:
	case <-time.After(poolTestWait):
		t.Fatal("laneCont job did not run")
	}
	if r.kind != capCont {
		close(contChecked)
		t.Fatalf("callerCap on the laneCont worker = %d, want capCont", r.kind)
	}
	k = callerCap(r.ctx).kind
	close(contChecked)
	if k != capNoBlock {
		t.Fatalf("callerCap of a laneCont contContext on another goroutine = %d, want capNoBlock", k)
	}

	w := newWorkerContext(nil)
	if k := callerCap(w).kind; k != capNoBlock {
		t.Fatalf("callerCap of an unstamped workerContext = %d, want capNoBlock", k)
	}
	stamped := make(chan struct{})
	release := make(chan struct{})
	go func() {
		w.goid.Store(goid.Get())
		close(stamped)
		<-release
	}()
	<-stamped
	k = callerCap(w).kind
	close(release)
	if k != capNoBlock {
		t.Fatalf("callerCap of a workerContext stamped by another goroutine = %d, want capNoBlock", k)
	}
	w.goid.Store(goid.Get())
	c := callerCap(w)
	if c.kind != capWorker || c.w != w {
		t.Fatalf("callerCap of a workerContext stamped by this goroutine = %+v, want capWorker", c)
	}
	if k := callerCap(context.Background()).kind; k != capNoBlock {
		t.Fatalf("callerCap(Background) = %d, want capNoBlock", k)
	}
	if k := callerCap(nil).kind; k != capNoBlock {
		t.Fatalf("callerCap(nil) = %d, want capNoBlock", k)
	}
}

// TestWorkerDropContextAbortsOnDropAbort verifies that the inline drop
// context of a workerPool worker ends a blocking wait when drops are
// aborted, as PreQuiesceForSave, QuiesceForSave, and Shutdown do, and that
// its Value serves the supervisor context rather than the attempt's
// identity, which the dropped references have already taken.
func TestWorkerDropContextAbortsOnDropAbort(t *testing.T) {
	reg := newPoolTestRegistry(t, time.Hour)
	never := make(chan struct{})
	w := newWorkerContext(nil)
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		w.goid.Store(goid.Get())
		c := callerCap(w)
		if c.kind != capWorker {
			done <- linuxerr.EINVAL
			return
		}
		dctx := c.w.dropCtx(reg)
		if dctx.Context != w.Context {
			done <- linuxerr.EFAULT
			return
		}
		close(started)
		_, err := dctx.BlockWithTimeout(never, true, time.Minute)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("worker drop setup failed: %v", err)
	case <-time.After(poolTestWait):
		t.Fatal("worker drop did not start")
	}
	// Request cancellation does not end a drop.
	w.Interrupt()
	select {
	case err := <-done:
		t.Fatalf("worker drop returned %v after request cancellation, want it blocked", err)
	case <-time.After(50 * time.Millisecond):
	}
	reg.pool.abortDrops()
	defer reg.pool.resumeDrops()
	select {
	case err := <-done:
		if !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			t.Fatalf("aborted worker drop returned %v, want ErrInterrupted", err)
		}
	case <-time.After(poolTestWait):
		t.Fatal("abortDrops did not end the worker drop")
	}
}

// TestDropAbortInterruptsBlockingDropJobs verifies that abortDrops ends a
// laneDrop job's blocking wait early, as QuiesceForSave and Shutdown need,
// and that resumeDrops lets later jobs block again.
func TestDropAbortInterruptsBlockingDropJobs(t *testing.T) {
	reg := newPoolTestRegistry(t, time.Hour)
	never := make(chan struct{})

	blockOnce := func() (<-chan struct{}, <-chan error) {
		started := make(chan struct{})
		done := make(chan error, 1)
		reg.pool.submitDrop(context.Background(), func(ctx context.Context) {
			close(started)
			_, err := ctx.BlockWithTimeout(never, true, time.Minute)
			done <- err
		})
		return started, done
	}

	started, done := blockOnce()
	recvWithin(t, started, poolTestWait, "blocking laneDrop job")
	select {
	case err := <-done:
		t.Fatalf("blocking drop returned %v before abortDrops", err)
	case <-time.After(50 * time.Millisecond):
	}
	reg.pool.abortDrops()
	select {
	case err := <-done:
		if !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			t.Fatalf("aborted drop returned %v, want ErrInterrupted", err)
		}
	case <-time.After(poolTestWait):
		t.Fatal("abortDrops did not interrupt a blocking drop")
	}

	// A job started while aborted returns at once.
	_, done = blockOnce()
	select {
	case err := <-done:
		if !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			t.Fatalf("drop while aborted returned %v, want ErrInterrupted", err)
		}
	case <-time.After(poolTestWait):
		t.Fatal("a drop job blocked while drops were aborted")
	}

	reg.pool.resumeDrops()
	started, done = blockOnce()
	recvWithin(t, started, poolTestWait, "blocking laneDrop job after resumeDrops")
	select {
	case err := <-done:
		t.Fatalf("drop after resumeDrops returned %v, want it blocked", err)
	case <-time.After(50 * time.Millisecond):
	}
	reg.pool.abortDrops()
	select {
	case <-done:
	case <-time.After(poolTestWait):
		t.Fatal("abortDrops did not interrupt a drop after resumeDrops")
	}
}

// TestContContextNilBaseUsesBackground queues a laneCont job with a nil
// base context, as submitContCtx does for a Ring without a kernel. The
// job's context must still answer Value, like a dropContext does.
func TestContContextNilBaseUsesBackground(t *testing.T) {
	reg := newPoolTestRegistry(t, time.Hour)
	done := make(chan bool, 1)
	reg.pool.submitContCtx(nil, func(ctx context.Context) {
		panicked := true
		defer func() {
			recover()
			done <- panicked
		}()
		_ = ctx.Value(0)
		panicked = false
	})
	select {
	case panicked := <-done:
		if panicked {
			t.Fatal("laneCont job context with a nil base panicked in Value")
		}
	case <-time.After(poolTestWait):
		t.Fatal("laneCont job did not run")
	}
}
