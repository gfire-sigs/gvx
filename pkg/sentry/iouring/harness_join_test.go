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
	gocontext "context"
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// drainTestEngine joins every engine goroutine of k before a test destroys
// its MemoryFile. It runs the production Shutdown, which a sandbox runs
// before it destroys its MemoryFile, so tests obey the same contract.
func drainTestEngine(k *kernel.Kernel) {
	Shutdown(gocontext.Background(), k)
}

// waitRingTeardown waits until every ring teardown of reg has run
// releaseResources. Release may leave it to the last teardown reference
// holder (a worker, a futex watcher, a notifier, or the SQPOLL poller).
func waitRingTeardown(t *testing.T, reg *Registry) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for reg.teardownRings.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d ring teardown(s) still pending after 5s", reg.teardownRings.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

// waitWorkersIdle blocks until no worker of reg runs and none is queued.
// Tests that submit synthetic worker requests outside Ring.inflight call it
// before they close the ring, because ring teardown waits only for registered
// requests. Production registers every worker request before dispatch.
func waitWorkersIdle(reg *Registry) {
	for {
		running, idleCh := reg.workers.closeGate()
		reg.workers.openGate()
		if running == 0 && reg.workers.activeCount() == 0 {
			return
		}
		if idleCh != nil {
			<-idleCh
		} else {
			runtime.Gosched()
		}
	}
}

// stalledReleaseFD blocks in Release until release is closed.
type stalledReleaseFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	vfsfd vfs.FileDescription

	started chan struct{}
	release chan struct{}
}

func (f *stalledReleaseFD) Release(context.Context) {
	close(f.started)
	<-f.release
}

// TestDrainTestEngineJoinsWorkerHoldingRingReference pins the contract that
// test cleanup obeys before mf.Destroy, the same one Shutdown gives a
// sandbox. A worker finalizer pins the ring with its own reference
// (finalizeCollect's TryIncRef) while it drops the file of a regular-file
// request inline (capWorker). Closing the ring then drops a reference that
// is not the last, so no teardown starts.
// The drain must still wait for the worker; otherwise the worker reads ring
// memory after the MemoryFile is unmapped.
func TestDrainTestEngineJoinsWorkerHoldingRingReference(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-drain-joins-worker")
	var params linux.IOUringParams
	rfd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(rfd)

	vd := k.VFS().NewAnonVirtualDentry("stalled-release")
	defer vd.DecRef(ctx)
	file := &stalledReleaseFD{started: make(chan struct{}), release: make(chan struct{})}
	if err := file.vfsfd.Init(file, linux.O_RDWR, nil, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("vfsfd.Init: %v", err)
	}
	released := false
	defer func() {
		if !released {
			close(file.release)
		}
	}()

	// The request owns the only reference of its regular file, so the
	// worker drops it after inflightWG.Done while it still holds its ring
	// reference.
	req := &Request{
		ring:        r,
		file:        &file.vfsfd,
		isRegular:   true,
		skipSuccess: true,
		desc: OpDesc{
			Class: ClassWorker,
			Issue: func(*IssueContext, *Request) Result { return Result{} },
		},
	}
	req.state.Store(reqQueued)
	r.submitWorker(req)

	select {
	case <-file.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never dropped the request file")
	}
	// The worker drops inline (capWorker), so no laneDrop worker runs.
	if n := r.registry.goroutines.count(goroutineDropWorker, false); n != 0 {
		t.Fatalf("live laneDrop workers = %d, want 0: the worker drops inline", n)
	}
	if n := r.registry.goroutines.count(goroutineWorker, false); n != 1 {
		t.Fatalf("live workerPool workers = %d, want 1 dropping the file", n)
	}
	// The worker holds a ring reference, so this close is not the last.
	rfd.DecRef(ctx)
	if st := SandboxStats(k); st.Rings != 1 {
		t.Fatalf("stats after close = %+v, want the ring kept alive by the worker", st)
	}

	drained := make(chan struct{})
	go func() {
		drainTestEngine(k)
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("drainTestEngine returned while a worker still holds a ring reference")
	case <-time.After(200 * time.Millisecond):
	}

	close(file.release)
	released = true
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("drainTestEngine did not return after the worker finished")
	}
	if st := SandboxStats(k); st.Rings != 0 || st.Workers != 0 || st.Inflight != 0 {
		t.Fatalf("stats after drain = %+v, want zero", st)
	}
}

// TestDrainTestEngineJoinsDropJobAfterRingClose pins the contract that test
// cleanup obeys before mf.Destroy, the same one Shutdown gives a sandbox. A
// worker sends the file drop of a request that is not a regular-file
// request to laneDrop and finishes, so a lingering socket never holds an
// io-wq slot. The drop job holds no ring reference,
// so closing the ring tears it down. The drain must still wait for the drop
// job, which ignores the drop abort here as a non-interruptible host call
// does.
func TestDrainTestEngineJoinsDropJobAfterRingClose(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-drain-joins-worker")
	var params linux.IOUringParams
	rfd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(rfd)

	vd := k.VFS().NewAnonVirtualDentry("stalled-release")
	defer vd.DecRef(ctx)
	file := &stalledReleaseFD{started: make(chan struct{}), release: make(chan struct{})}
	if err := file.vfsfd.Init(file, linux.O_RDWR, nil, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("vfsfd.Init: %v", err)
	}
	released := false
	defer func() {
		if !released {
			close(file.release)
		}
	}()

	req := &Request{
		ring:        r,
		skipSuccess: true,
		desc: OpDesc{
			Class: ClassWorker,
			Issue: func(*IssueContext, *Request) Result { return Result{} },
		},
	}
	// The request owns the only file reference, so its drop goes to a
	// laneDrop job.
	req.DeferFileDrop(&file.vfsfd)
	req.state.Store(reqQueued)
	r.submitWorker(req)

	select {
	case <-file.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no laneDrop job dropped the request file")
	}
	if n := r.registry.goroutines.count(goroutineDropWorker, false); n != 1 {
		t.Fatalf("live laneDrop workers = %d, want 1 dropping the file", n)
	}
	// No engine goroutine holds a ring reference, so this close is the last.
	waitWorkersIdle(r.registry)
	rfd.DecRef(ctx)
	if st := SandboxStats(k); st.Rings != 0 {
		t.Fatalf("stats after close = %+v, want the ring torn down", st)
	}

	drained := make(chan struct{})
	go func() {
		drainTestEngine(k)
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("drainTestEngine returned while a laneDrop job still drops a file")
	case <-time.After(200 * time.Millisecond):
	}

	close(file.release)
	released = true
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("drainTestEngine did not return after the drop job finished")
	}
	if st := SandboxStats(k); st.Rings != 0 || st.Workers != 0 || st.Inflight != 0 {
		t.Fatalf("stats after drain = %+v, want zero", st)
	}
}

// stalledFileArgs is an OpArgs whose Release drops a file, as spliceArgs
// drops the splice input file.
type stalledFileArgs struct {
	file *vfs.FileDescription
}

func (a *stalledFileArgs) Release(ctx context.Context) {
	if a.file != nil {
		a.file.DecRef(ctx)
		a.file = nil
	}
}

func (a *stalledFileArgs) HoldsFile() bool { return a.file != nil }

// TestWorkerSendsOtherFilesOfRegularRequestToLaneDrop verifies that a
// workerPool worker drops inline only the file of a regular-file request.
// A registered-file node that detachRsrcNode returns after the detach, or
// arguments that hold another file, may be a lingering socket, so the
// worker sends them to laneDrop and finishes.
func TestWorkerSendsOtherFilesOfRegularRequestToLaneDrop(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(req *Request, f *vfs.FileDescription)
	}{
		{"registered-file node", func(req *Request, f *vfs.FileDescription) {
			// The node holds the last table reference, as after
			// IORING_UNREGISTER_FILES, and owns the only file reference.
			req.rsrcNode = newFileRsrcNode(f, 0)
			req.SQE.Flags |= linux.IOSQE_FIXED_FILE
		}},
		{"file-holding args", func(req *Request, f *vfs.FileDescription) {
			req.args = &stalledFileArgs{file: f}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, k, _, _ := newTestEnv(t, "iouring-worker-other-files")
			var params linux.IOUringParams
			rfd, err := New(ctx, 4, &params)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer rfd.DecRef(ctx)
			r, _ := FromFile(rfd)

			vd := k.VFS().NewAnonVirtualDentry("stalled-release")
			defer vd.DecRef(ctx)
			file := &stalledReleaseFD{started: make(chan struct{}), release: make(chan struct{})}
			if err := file.vfsfd.Init(file, linux.O_RDWR, nil, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
				t.Fatalf("vfsfd.Init: %v", err)
			}
			defer close(file.release)

			req := &Request{
				ring:        r,
				isRegular:   true,
				skipSuccess: true,
				desc: OpDesc{
					Class: ClassWorker,
					Issue: func(*IssueContext, *Request) Result { return Result{} },
				},
			}
			tc.setup(req, &file.vfsfd)
			req.state.Store(reqQueued)
			r.submitWorker(req)

			startTimer := time.NewTimer(5 * time.Second)
			select {
			case <-file.started:
				startTimer.Stop()
			case <-startTimer.C:
				t.Fatal("nothing dropped the file")
			}
			idle := make(chan struct{})
			go func() {
				waitWorkersIdle(r.registry)
				close(idle)
			}()
			idleTimer := time.NewTimer(5 * time.Second)
			select {
			case <-idle:
				idleTimer.Stop()
			case <-idleTimer.C:
				t.Fatal("the workerPool worker stayed busy in the release of a file that is not the request's regular file")
			}
			if n := r.registry.goroutines.count(goroutineDropWorker, false); n != 1 {
				t.Fatalf("live laneDrop workers = %d, want 1 dropping the file", n)
			}
		})
	}
}

// TestWorkerSendsLastFDTableReferenceToLanePin runs a worker request that
// holds the last reference of a descriptor table, on a ring whose bound
// worker cap is 1. The table holds a file whose Release blocks, as the
// table of an exited process may hold a lingering socket. The worker must
// hand that last reference to lanePin, so a second worker request still
// gets the only worker slot.
func TestWorkerSendsLastFDTableReferenceToLanePin(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-worker-last-fdtable")
	var params linux.IOUringParams
	rfd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	bound := [2]uint32{1, 0}
	r.workerCap.update(&bound, 8, r.registry.workers)

	vd := k.VFS().NewAnonVirtualDentry("stalled-release")
	defer vd.DecRef(ctx)
	file := &stalledReleaseFD{started: make(chan struct{}), release: make(chan struct{})}
	if err := file.vfsfd.Init(file, linux.O_RDWR, nil, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("vfsfd.Init: %v", err)
	}
	released := false
	defer func() {
		if !released {
			close(file.release)
		}
	}()
	if k.MaxFDLimit.Load() == 0 {
		k.MaxFDLimit.Store(1024)
	}
	fdt := k.NewFDTable()
	if _, err := fdt.NewFD(ctx, 0, &file.vfsfd, kernel.FDFlags{}); err != nil {
		t.Fatalf("NewFD: %v", err)
	}
	file.vfsfd.DecRef(ctx)

	newReq := func(issue func()) *Request {
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result {
					issue()
					return Result{}
				},
			},
		}
		req.state.Store(reqQueued)
		return req
	}
	// The request takes the table's only reference.
	holder := newReq(func() {})
	holder.extraFDTables = []*kernel.FDTable{fdt}
	r.submitWorker(holder)
	select {
	case <-file.started:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing released the descriptor table")
	}

	ran := make(chan struct{})
	next := newReq(func() { close(ran) })
	r.submitWorker(next)
	select {
	case <-ran:
	case <-time.After(3 * time.Second):
		t.Fatal("the second worker request did not run: the worker that dropped the last descriptor table reference holds the only slot")
	}
	waitReqDone(t, next)

	close(file.release)
	released = true
	waitReqDone(t, holder)
}
