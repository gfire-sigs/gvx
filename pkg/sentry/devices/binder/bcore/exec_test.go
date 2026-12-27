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

package bcore

import (
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// execEnv holds one domain with an owner process, a client process, and
// thread 1 of each process. No context manager is set.
type execEnv struct {
	d      *Domain
	owner  *Proc
	oth    *Thread
	client *Proc
	cth    *Thread
}

// newExecEnv creates the processes of one test. The PIDs are 1 and 2.
func newExecEnv() *execEnv {
	d := NewDomain()
	e := &execEnv{
		d:      d,
		owner:  d.OpenProc(ProcOptions{PID: 1}),
		client: d.OpenProc(ProcOptions{PID: 2}),
	}
	e.oth = e.owner.Thread(1)
	e.cth = e.client.Thread(1)
	return e
}

// execNewNode creates a node of p at ptr with the cookie. It takes the lock.
func execNewNode(e *execEnv, p *Proc, ptr, cookie uint64) *node {
	e.d.lock()
	defer e.d.unlock()
	return newNodeLocked(p, ptr, cookie, 0)
}

// execReady sets both flags of n, as if its owner had seen both counts. A
// reference to n then queues no node work, so a test sees only death work.
// It takes the lock.
func execReady(e *execEnv, n *node) {
	e.d.lock()
	defer e.d.unlock()
	n.hasStrong, n.hasWeak = true, true
}

// execKill marks the owner of n as gone, as a closed process does to its nodes.
// It takes the lock.
func execKill(e *execEnv, n *node) {
	e.d.lock()
	defer e.d.unlock()
	n.p = nil
}

// execRef gives p a reference to n with one count of the kind. The node work
// goes to thread th. It takes the lock.
func execRef(t *testing.T, p *Proc, th *Thread, n *node, strong bool) *ref {
	t.Helper()
	p.d.lock()
	defer p.d.unlock()
	r, err := p.incRefForNodeLocked(n, strong, th.enqueue)
	if err != nil {
		t.Fatalf("incRefForNodeLocked(strong=%v) error = %v, want nil", strong, err)
	}
	return r
}

// execManager makes the node at ptr 0x100 of the owner the context manager,
// and it returns that node.
func execManager(t *testing.T, e *execEnv, kuid uint32) *node {
	t.Helper()
	if err := e.owner.SetContextManager(kuid, 0x100, 0x200, 0); err != nil {
		t.Fatalf("SetContextManager(%d) error = %v, want nil", kuid, err)
	}
	return e.d.mgr
}

// execRun runs one command on th and fails the test on an error.
func execRun(t *testing.T, th *Thread, c Command) {
	t.Helper()
	if err := th.Exec(c); err != nil {
		t.Fatalf("Exec(%#x) error = %v, want nil", c.Code, err)
	}
}

// execDeathWork counts the death work of dt in the queues qs.
func execDeathWork(dt *death, qs ...*queue) int {
	total := 0
	for _, q := range qs {
		for _, w := range queueWork(q) {
			if w.kind == workDeath && w.death == dt {
				total++
			}
		}
	}
	return total
}

// execAckNode creates a node of p with both counts at 2 and both pending flags
// set. The other kind of the node stays pending in every acknowledgment test.
func execAckNode(e *execEnv, p *Proc, ptr, cookie uint64) *node {
	n := execNewNode(e, p, ptr, cookie)
	e.d.lock()
	defer e.d.unlock()
	n.hasWeak, n.hasStrong = true, true
	n.pendingWeak, n.pendingStrong = true, true
	n.localWeak, n.localStrong = 2, 2
	return n
}

// execAckState returns the pending flag and the count of one kind of n.
func execAckState(n *node, strong bool) (bool, int) {
	if strong {
		return n.pendingStrong, n.localStrong
	}
	return n.pendingWeak, n.localWeak
}

func TestContextManagerFirst(t *testing.T) {
	e := newExecEnv()
	flags := uint32(linux.FLAT_BINDER_FLAG_ACCEPTS_FDS | linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX)
	if err := e.owner.SetContextManager(1000, 0x100, 0x200, flags); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	n := e.d.mgr
	if n == nil {
		t.Fatal("d.mgr = nil, want the new node")
	}
	if n.ptr != 0x100 || n.cookie != 0x200 {
		t.Errorf("node ptr, cookie = %#x, %#x; want 0x100, 0x200", n.ptr, n.cookie)
	}
	if !n.acceptFDs || !n.txnSecCtx {
		t.Errorf("node acceptFDs, txnSecCtx = %v, %v; want true, true", n.acceptFDs, n.txnSecCtx)
	}
	if n.localStrong != 1 || n.localWeak != 1 {
		t.Errorf("node counts = %d, %d; want 1, 1", n.localStrong, n.localWeak)
	}
	if !n.hasStrong || !n.hasWeak {
		t.Errorf("node hasStrong, hasWeak = %v, %v; want true, true", n.hasStrong, n.hasWeak)
	}
	if !e.d.mgrUIDSet || e.d.mgrUID != 1000 {
		t.Errorf("mgrUID = %d, set %v; want 1000, true", e.d.mgrUID, e.d.mgrUIDSet)
	}
	if e.owner.nodes[0x100] != n {
		t.Error("owner.nodes does not hold the manager node")
	}
}

func TestContextManagerTwice(t *testing.T) {
	e := newExecEnv()
	first := execManager(t, e, 1000)
	for _, tc := range []struct {
		name string
		p    *Proc
	}{
		{"same process", e.owner},
		{"other process", e.client},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.SetContextManager(1000, 0x101, 0x300, 0); !errors.Is(err, linuxerr.EBUSY) {
				t.Fatalf("SetContextManager() error = %v, want EBUSY", err)
			}
			if _, ok := tc.p.nodes[0x101]; ok {
				t.Error("EBUSY created a node")
			}
			if e.d.mgr != first || first.localStrong != 1 || first.localWeak != 1 {
				t.Error("EBUSY changed the first manager")
			}
		})
	}
}

func TestContextManagerOtherUID(t *testing.T) {
	e := newExecEnv()
	execManager(t, e, 1000)
	// Closing the manager clears d.mgr. The UID of the first manager stays.
	e.d.lock()
	e.d.mgr = nil
	e.d.unlock()

	if err := e.client.SetContextManager(2000, 0x100, 0x200, 0); !errors.Is(err, linuxerr.EPERM) {
		t.Fatalf("SetContextManager(2000) error = %v, want EPERM", err)
	}
	if e.d.mgr != nil {
		t.Error("EPERM changed d.mgr")
	}
	if _, ok := e.client.nodes[0x100]; ok {
		t.Error("EPERM created a node")
	}
	if err := e.client.SetContextManager(1000, 0x100, 0x200, 0); err != nil {
		t.Fatalf("SetContextManager(1000) error = %v, want nil", err)
	}
	if e.d.mgr == nil || e.d.mgr != e.client.nodes[0x100] {
		t.Error("the same UID did not become the manager")
	}
}

func TestContextManagerExistingNode(t *testing.T) {
	e := newExecEnv()
	n := execNewNode(e, e.owner, 0x100, 0x200)
	e.d.lock()
	n.localStrong, n.localWeak = 2, 3
	e.d.unlock()

	if err := e.owner.SetContextManager(1000, 0x100, 0x999, linux.FLAT_BINDER_FLAG_ACCEPTS_FDS); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	if e.d.mgr != n {
		t.Fatal("d.mgr is not the existing node")
	}
	if n.localStrong != 3 || n.localWeak != 4 {
		t.Errorf("counts = %d, %d; want 3, 4", n.localStrong, n.localWeak)
	}
	if n.cookie != 0x200 {
		t.Errorf("cookie = %#x, want 0x200 (the existing cookie)", n.cookie)
	}
	if n.acceptFDs {
		t.Error("acceptFDs = true, want the existing flags (false)")
	}
}

func TestContextManagerUIDZero(t *testing.T) {
	e := newExecEnv()
	execManager(t, e, 0)
	e.d.lock()
	e.d.mgr = nil
	e.d.unlock()

	// UID 0 can be the manager UID, so only mgrUIDSet tells it apart from none.
	if err := e.client.SetContextManager(1000, 0x100, 0x200, 0); !errors.Is(err, linuxerr.EPERM) {
		t.Fatalf("SetContextManager(1000) error = %v, want EPERM", err)
	}
	if e.d.mgr != nil {
		t.Error("EPERM changed d.mgr")
	}
	if err := e.client.SetContextManager(0, 0x100, 0x200, 0); err != nil {
		t.Errorf("SetContextManager(0) error = %v, want nil", err)
	}
}

func TestExecAcquireManager(t *testing.T) {
	e := newExecEnv()
	mgr := execManager(t, e, 0)
	handle0 := func() *ref {
		t.Helper()
		r := e.client.refs[0]
		if r == nil {
			t.Fatal("client has no reference 0")
		}
		return r
	}

	execRun(t, e.cth, Command{Code: uint32(linux.BC_INCREFS)})
	r := handle0()
	if r.weak != 1 || r.strong != 0 {
		t.Fatalf("after BC_INCREFS counts = %d strong, %d weak; want 0, 1", r.strong, r.weak)
	}

	execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE)})
	if r.strong != 1 || mgr.internalStrong != 1 {
		t.Fatalf("after BC_ACQUIRE strong = %d, internalStrong = %d; want 1, 1", r.strong, mgr.internalStrong)
	}

	execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE)})
	if r.strong != 2 || mgr.internalStrong != 1 {
		t.Fatalf("after second BC_ACQUIRE strong = %d, internalStrong = %d; want 2, 1", r.strong, mgr.internalStrong)
	}

	execRun(t, e.cth, Command{Code: uint32(linux.BC_RELEASE)})
	execRun(t, e.cth, Command{Code: uint32(linux.BC_RELEASE)})
	if r.strong != 0 || mgr.internalStrong != 0 {
		t.Fatalf("after two BC_RELEASE strong = %d, internalStrong = %d; want 0, 0", r.strong, mgr.internalStrong)
	}
	if e.client.refs[0] != r {
		t.Fatal("the weak count should keep reference 0")
	}

	execRun(t, e.cth, Command{Code: uint32(linux.BC_DECREFS)})
	if len(e.client.refs) != 0 || len(mgr.refs) != 0 {
		t.Errorf("after BC_DECREFS refs = %d, node refs = %d; want 0, 0", len(e.client.refs), len(mgr.refs))
	}
}

func TestExecManagerOwnHandle(t *testing.T) {
	for _, tc := range []struct {
		name string
		code uint32
	}{
		{"BC_ACQUIRE", uint32(linux.BC_ACQUIRE)},
		{"BC_INCREFS", uint32(linux.BC_INCREFS)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExecEnv()
			execManager(t, e, 0)
			if err := e.oth.Exec(Command{Code: tc.code, Handle: 0}); !errors.Is(err, linuxerr.EINVAL) {
				t.Fatalf("Exec() error = %v, want EINVAL", err)
			}
			if len(e.owner.refs) != 0 || len(e.owner.refByNode) != 0 {
				t.Errorf("manager refs = %d, want 0", len(e.owner.refs))
			}
		})
	}
}

func TestExecStaleManagerHandle(t *testing.T) {
	e := newExecEnv()
	mgr := execManager(t, e, 0)
	execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE)})
	r := e.client.refs[0]
	if r == nil || r.strong != 1 {
		t.Fatal("client has no strong reference 0 before the close")
	}

	// The manager process closed: d.mgr is cleared and the node has no owner.
	e.d.lock()
	e.d.mgr = nil
	mgr.p = nil
	e.d.unlock()

	execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE)})
	if e.client.refs[0] != r || r.strong != 2 {
		t.Errorf("stale reference strong = %d, want 2 on the same reference", r.strong)
	}
	if mgr.internalStrong != 1 {
		t.Errorf("internalStrong = %d, want 1 (no new count on the dead node)", mgr.internalStrong)
	}
}

func TestExecAcquireHandle(t *testing.T) {
	t.Run("existing strong reference adds one", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		r := execRef(t, e.client, e.cth, n, true)
		execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE), Handle: r.handle})
		if r.strong != 2 {
			t.Errorf("strong after BC_ACQUIRE = %d, want 2", r.strong)
		}
		execRun(t, e.cth, Command{Code: uint32(linux.BC_INCREFS), Handle: r.handle})
		if r.weak != 1 || r.strong != 2 {
			t.Errorf("counts after BC_INCREFS = %d strong, %d weak; want 2, 1", r.strong, r.weak)
		}
		if n.internalStrong != 1 {
			t.Errorf("internalStrong = %d, want 1", n.internalStrong)
		}
	})

	t.Run("missing handle changes nothing", func(t *testing.T) {
		e := newExecEnv()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 99})
		execRun(t, e.cth, Command{Code: uint32(linux.BC_INCREFS), Handle: 99})
		if len(e.client.refs) != 0 {
			t.Errorf("refs = %d, want 0", len(e.client.refs))
		}
	})

	t.Run("weak only reference stays at strong 0", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		r := execRef(t, e.client, e.cth, n, false)
		execRun(t, e.cth, Command{Code: uint32(linux.BC_ACQUIRE), Handle: r.handle})
		if r.strong != 0 {
			t.Errorf("strong = %d, want 0", r.strong)
		}
		if n.internalStrong != 0 {
			t.Errorf("internalStrong = %d, want 0", n.internalStrong)
		}
	})
}

func TestExecRelease(t *testing.T) {
	t.Run("missing handle changes nothing", func(t *testing.T) {
		e := newExecEnv()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_RELEASE), Handle: 99})
		execRun(t, e.cth, Command{Code: uint32(linux.BC_DECREFS), Handle: 99})
		if len(e.client.refs) != 0 {
			t.Errorf("refs = %d, want 0", len(e.client.refs))
		}
	})

	t.Run("count of 0 changes nothing", func(t *testing.T) {
		e := newExecEnv()
		weakOnly := execRef(t, e.client, e.cth, execNewNode(e, e.owner, 0x100, 0x200), false)
		strongOnly := execRef(t, e.client, e.cth, execNewNode(e, e.owner, 0x300, 0x400), true)

		execRun(t, e.cth, Command{Code: uint32(linux.BC_RELEASE), Handle: weakOnly.handle})
		execRun(t, e.cth, Command{Code: uint32(linux.BC_DECREFS), Handle: strongOnly.handle})
		if weakOnly.strong != 0 || weakOnly.weak != 1 {
			t.Errorf("weak-only counts = %d strong, %d weak; want 0, 1", weakOnly.strong, weakOnly.weak)
		}
		if strongOnly.strong != 1 || strongOnly.weak != 0 {
			t.Errorf("strong-only counts = %d strong, %d weak; want 1, 0", strongOnly.strong, strongOnly.weak)
		}
		if len(e.client.refs) != 2 {
			t.Errorf("refs = %d, want 2", len(e.client.refs))
		}
	})
}

func TestExecDone(t *testing.T) {
	kinds := []struct {
		name   string
		code   uint32
		strong bool
	}{
		{"BC_INCREFS_DONE", uint32(linux.BC_INCREFS_DONE), false},
		{"BC_ACQUIRE_DONE", uint32(linux.BC_ACQUIRE_DONE), true},
	}
	rows := []struct {
		name    string
		ptr     uint64
		cookie  uint64
		pending bool // the pending flag of the kind before the command
		applied bool // the command clears the pending flag
	}{
		{"right cookie", 0x500, 0x600, true, true},
		{"wrong cookie", 0x500, 0x601, true, false},
		{"missing node", 0x501, 0x600, true, false},
		{"not pending", 0x500, 0x600, false, false},
	}
	for _, k := range kinds {
		for _, tc := range rows {
			t.Run(k.name+" "+tc.name, func(t *testing.T) {
				e := newExecEnv()
				n := execAckNode(e, e.owner, 0x500, 0x600)
				e.d.lock()
				if k.strong {
					n.pendingStrong = tc.pending
				} else {
					n.pendingWeak = tc.pending
				}
				e.d.unlock()

				execRun(t, e.oth, Command{Code: k.code, Ptr: tc.ptr, Cookie: tc.cookie})

				wantPending, wantCount := tc.pending, 2
				if tc.applied {
					wantPending, wantCount = false, 1
				}
				if p, c := execAckState(n, k.strong); p != wantPending || c != wantCount {
					t.Errorf("kind state = pending %v, count %d; want pending %v, count %d", p, c, wantPending, wantCount)
				}
				// The other kind keeps its pending flag and its count.
				if p, c := execAckState(n, !k.strong); !p || c != 2 {
					t.Errorf("other kind state = pending %v, count %d; want pending true, count 2", p, c)
				}
			})
		}
	}

	for _, k := range kinds {
		t.Run(k.name+" other process", func(t *testing.T) {
			e := newExecEnv()
			owner := execAckNode(e, e.owner, 0x500, 0x600)
			mine := execAckNode(e, e.client, 0x500, 0x600)
			execRun(t, e.cth, Command{Code: k.code, Ptr: 0x500, Cookie: 0x600})

			if p, c := execAckState(mine, k.strong); p || c != 1 {
				t.Errorf("client node state = pending %v, count %d; want pending false, count 1", p, c)
			}
			if p, c := execAckState(owner, k.strong); !p || c != 2 {
				t.Errorf("owner node state = pending %v, count %d; want pending true, count 2", p, c)
			}
		})
	}
}

func TestLooperRegister(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		looper                      looperFlags
		requested, requestedStarted uint32 // before
		wantLooper                  looperFlags
		wantRequested               uint32
		wantStarted                 uint32
	}{
		{
			name:          "entered with a request",
			looper:        looperEntered,
			requested:     1,
			wantLooper:    looperEntered | looperRegistered,
			wantRequested: 1,
		},
		{
			name:       "no request",
			wantLooper: looperRegistered,
		},
		{
			name:        "one request",
			requested:   1,
			wantLooper:  looperRegistered,
			wantStarted: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExecEnv()
			e.cth.looper = tc.looper
			e.client.requested = tc.requested
			e.client.requestedStarted = tc.requestedStarted
			execRun(t, e.cth, Command{Code: uint32(linux.BC_REGISTER_LOOPER)})
			if e.cth.looper != tc.wantLooper {
				t.Errorf("looper = %#x, want %#x", e.cth.looper, tc.wantLooper)
			}
			if e.client.requested != tc.wantRequested || e.client.requestedStarted != tc.wantStarted {
				t.Errorf("requested, started = %d, %d; want %d, %d",
					e.client.requested, e.client.requestedStarted, tc.wantRequested, tc.wantStarted)
			}
		})
	}
}

func TestLooperEnter(t *testing.T) {
	t.Run("plain", func(t *testing.T) {
		e := newExecEnv()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_ENTER_LOOPER)})
		if e.cth.looper != looperEntered {
			t.Errorf("looper = %#x, want %#x", e.cth.looper, looperEntered)
		}
	})

	t.Run("after register", func(t *testing.T) {
		e := newExecEnv()
		e.client.requested = 1
		execRun(t, e.cth, Command{Code: uint32(linux.BC_REGISTER_LOOPER)})
		execRun(t, e.cth, Command{Code: uint32(linux.BC_ENTER_LOOPER)})
		if want := looperRegistered | looperEntered; e.cth.looper != want {
			t.Errorf("looper = %#x, want %#x", e.cth.looper, want)
		}
		// The enter takes no request, so the counts stay as the register left them.
		if e.client.requested != 0 || e.client.requestedStarted != 1 {
			t.Errorf("requested, started = %d, %d; want 0, 1", e.client.requested, e.client.requestedStarted)
		}
	})
}

func TestLooperExit(t *testing.T) {
	e := newExecEnv()
	e.cth.looper = looperRegistered | looperEntered
	execRun(t, e.cth, Command{Code: uint32(linux.BC_EXIT_LOOPER)})
	if want := looperRegistered | looperEntered; e.cth.looper != want {
		t.Errorf("looper = %#x, want %#x: the exit changes no flag", e.cth.looper, want)
	}
}

func TestExecRequestDeath(t *testing.T) {
	request := func(e *execEnv, handle uint32, cookie uint64) {
		t.Helper()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: handle, Cookie: cookie})
	}

	t.Run("missing reference", func(t *testing.T) {
		e := newExecEnv()
		request(e, 7, 0x10)
		if len(e.client.refs) != 0 || len(queueWork(&e.client.todo)) != 0 || len(queueWork(&e.cth.todo)) != 0 {
			t.Error("a missing reference changed the queues")
		}
	})

	t.Run("new death has no queue", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		request(e, r.handle, 0x10)
		dt := r.death
		if dt == nil {
			t.Fatal("reference has no death")
		}
		if dt.cookie != 0x10 || dt.kind != deathNotify || dt.q != nil {
			t.Errorf("death = cookie %#x, kind %d, q %v; want 0x10, deathNotify, nil", dt.cookie, dt.kind, dt.q != nil)
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 0 {
			t.Error("a live node queued the death")
		}
	})

	t.Run("second request keeps the first death", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		request(e, r.handle, 0x10)
		first := r.death
		request(e, r.handle, 0x20)
		if r.death != first || first.cookie != 0x10 {
			t.Errorf("death changed: cookie %#x, want the first death with cookie 0x10", first.cookie)
		}
	})

	t.Run("dead node queues at once", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		execKill(e, n)
		request(e, r.handle, 0x10)
		dt := r.death
		if dt == nil || dt.q == nil {
			t.Fatal("death of a dead node is not queued")
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 1 {
			t.Error("the death of a dead node is not queued once")
		}
	})
}

func TestExecRequestDeathQueue(t *testing.T) {
	for _, tc := range []struct {
		name     string
		looper   looperFlags
		toThread bool
	}{
		{"registered looper", looperRegistered, true},
		{"entered looper", looperEntered, true},
		{"no looper", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExecEnv()
			n := execNewNode(e, e.owner, 0x100, 0x200)
			execReady(e, n)
			r := execRef(t, e.client, e.cth, n, true)
			execKill(e, n)
			e.cth.looper = tc.looper

			execRun(t, e.cth, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: r.handle, Cookie: 0x10})
			dt := r.death
			if dt == nil {
				t.Fatal("reference has no death")
			}
			if tc.toThread {
				if !e.cth.processTodo {
					t.Error("processTodo = false, want true")
				}
				if execDeathWork(dt, &e.cth.todo) != 1 || execDeathWork(dt, &e.client.todo) != 0 {
					t.Error("the death is not in the thread queue only")
				}
				return
			}
			if execDeathWork(dt, &e.client.todo) != 1 || execDeathWork(dt, &e.cth.todo) != 0 {
				t.Error("the death is not in the process queue only")
			}
		})
	}
}

func TestExecClearDeath(t *testing.T) {
	clearDeath := func(e *execEnv, handle uint32, cookie uint64) {
		t.Helper()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: handle, Cookie: cookie})
	}
	request := func(e *execEnv, handle uint32, cookie uint64) {
		t.Helper()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: handle, Cookie: cookie})
	}

	t.Run("missing reference", func(t *testing.T) {
		e := newExecEnv()
		clearDeath(e, 7, 0x10)
		if len(e.client.refs) != 0 || len(queueWork(&e.client.todo)) != 0 {
			t.Error("a missing reference changed the state")
		}
	})

	t.Run("missing death", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		clearDeath(e, r.handle, 0x10)
		if r.death != nil || len(queueWork(&e.client.todo)) != 0 {
			t.Error("a missing death changed the state")
		}
	})

	t.Run("wrong cookie", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		request(e, r.handle, 0x10)
		dt := r.death
		clearDeath(e, r.handle, 0x11)
		if r.death != dt || dt.kind != deathNotify || dt.q != nil {
			t.Error("a wrong cookie changed the death")
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 0 {
			t.Error("a wrong cookie queued the death")
		}
	})

	t.Run("not queued and not delivered", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		request(e, r.handle, 0x10)
		dt := r.death
		clearDeath(e, r.handle, 0x10)
		if r.death != nil || dt.kind != deathCleared {
			t.Errorf("death = set %v, kind %d; want nil, deathCleared", r.death != nil, dt.kind)
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 1 {
			t.Error("the cleared death is not queued once")
		}
	})

	t.Run("queued", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		execKill(e, n)
		request(e, r.handle, 0x10)
		dt := r.death
		clearDeath(e, r.handle, 0x10)
		if r.death != nil || dt.kind != deathNotifyAndClear {
			t.Errorf("death = set %v, kind %d; want nil, deathNotifyAndClear", r.death != nil, dt.kind)
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 1 {
			t.Error("the queued death does not stay in one queue entry")
		}
	})

	t.Run("delivered", func(t *testing.T) {
		e := newExecEnv()
		n := execNewNode(e, e.owner, 0x100, 0x200)
		execReady(e, n)
		r := execRef(t, e.client, e.cth, n, true)
		request(e, r.handle, 0x10)
		dt := r.death
		// A read of the glue moves a death to delivered. Tests do that step by hand.
		e.client.delivered = append(e.client.delivered, dt)
		dt.kind = deathNotify
		clearDeath(e, r.handle, 0x10)
		if r.death != nil || dt.kind != deathNotifyAndClear {
			t.Errorf("death = set %v, kind %d; want nil, deathNotifyAndClear", r.death != nil, dt.kind)
		}
		if dt.q != nil || execDeathWork(dt, &e.client.todo, &e.cth.todo) != 0 {
			t.Error("a delivered death was queued")
		}
	})
}

func TestExecDeathDone(t *testing.T) {
	done := func(e *execEnv, cookie uint64) {
		t.Helper()
		execRun(t, e.cth, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: cookie})
	}
	delivered := func(e *execEnv, cookie uint64, kind deathKind) *death {
		dt := &death{cookie: cookie, kind: kind}
		e.client.delivered = append(e.client.delivered, dt)
		return dt
	}

	t.Run("unknown cookie changes nothing", func(t *testing.T) {
		e := newExecEnv()
		dt := delivered(e, 0x10, deathNotify)
		done(e, 0x11)
		if len(e.client.delivered) != 1 || e.client.delivered[0] != dt {
			t.Error("an unknown cookie changed the delivered list")
		}
	})

	t.Run("deathNotify is removed and not queued", func(t *testing.T) {
		e := newExecEnv()
		dt := delivered(e, 0x10, deathNotify)
		done(e, 0x10)
		if len(e.client.delivered) != 0 {
			t.Error("delivered entry is not removed")
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 0 {
			t.Error("deathNotify was queued")
		}
	})

	t.Run("deathNotifyAndClear is removed, cleared, and queued once", func(t *testing.T) {
		e := newExecEnv()
		dt := delivered(e, 0x10, deathNotifyAndClear)
		done(e, 0x10)
		if len(e.client.delivered) != 0 {
			t.Error("delivered entry is not removed")
		}
		if dt.kind != deathCleared {
			t.Errorf("kind = %d, want deathCleared", dt.kind)
		}
		if execDeathWork(dt, &e.client.todo, &e.cth.todo) != 1 {
			t.Error("the cleared death is not queued once")
		}
	})

	t.Run("two cookies remove only the right one", func(t *testing.T) {
		e := newExecEnv()
		a := delivered(e, 0x10, deathNotify)
		b := delivered(e, 0x20, deathNotifyAndClear)
		done(e, 0x20)
		if len(e.client.delivered) != 1 || e.client.delivered[0] != a {
			t.Error("only the entry with cookie 0x20 must be removed")
		}
		if b.kind != deathCleared || execDeathWork(b, &e.client.todo, &e.cth.todo) != 1 {
			t.Error("the removed entry is not cleared and queued once")
		}
	})

	t.Run("first of equal cookies is removed", func(t *testing.T) {
		e := newExecEnv()
		first := delivered(e, 0x10, deathNotify)
		second := delivered(e, 0x10, deathNotify)
		done(e, 0x10)
		if len(e.client.delivered) != 1 || e.client.delivered[0] != second {
			t.Errorf("delivered = %d entries, want the second entry only", len(e.client.delivered))
		}
		if first.kind != deathNotify {
			t.Error("the first entry changed kind after removal")
		}
	})
}

func TestExecUnknown(t *testing.T) {
	for _, tc := range []struct {
		name string
		code uint32
	}{
		{"BC_FREE_BUFFER", uint32(linux.BC_FREE_BUFFER)},
		{"BC_TRANSACTION", uint32(linux.BC_TRANSACTION)},
		{"BC_REPLY", uint32(linux.BC_REPLY)},
		{"BC_TRANSACTION_SG", uint32(linux.BC_TRANSACTION_SG)},
		{"BC_REPLY_SG", uint32(linux.BC_REPLY_SG)},
		{"BC_ACQUIRE_RESULT", uint32(linux.BC_ACQUIRE_RESULT)},
		{"BC_ATTEMPT_ACQUIRE", uint32(linux.BC_ATTEMPT_ACQUIRE)},
		{"zero", 0},
		{"all ones", 0xffffffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newExecEnv()
			if err := e.cth.Exec(Command{Code: tc.code}); !errors.Is(err, linuxerr.EINVAL) {
				t.Errorf("Exec(%#x) error = %v, want EINVAL", tc.code, err)
			}
		})
	}
}
