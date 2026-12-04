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

// waitWorkersIdle blocks until no worker of reg runs and none is queued.
// Tests that submit synthetic worker requests outside Ring.inflight call it
// before they close the ring, because Release waits only for registered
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
// (finalizeCollect's TryIncRef) while it drops request files. Closing the
// ring then drops a reference that is not the last, so no teardown starts.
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

	req := &Request{
		ring:        r,
		skipSuccess: true,
		desc: OpDesc{
			Class: ClassWorker,
			Issue: func(*IssueContext, *Request) Result { return Result{} },
		},
	}
	// The request owns the only file reference, so the worker drops it
	// after inflightWG.Done while it still holds its ring reference.
	req.DeferFileDrop(&file.vfsfd)
	req.state.Store(reqQueued)
	r.submitWorker(req)

	select {
	case <-file.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never dropped the request file")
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
