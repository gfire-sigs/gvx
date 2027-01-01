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
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// waitTimeout bounds every wait of a test, so that a deadlock fails the test.
const waitTimeout = 2 * time.Second

// fakeMemory is a Memory that stores nothing. The id tells two values apart.
type fakeMemory struct{ id int }

func (fakeMemory) WriteAt(off uint64, p []byte) error { return nil }

func (fakeMemory) ReadAt(off uint64, p []byte) error { return nil }

// fakeFile is a File that counts its releases.
type fakeFile struct {
	releases  int
	onRelease func()
}

func (f *fakeFile) Release() {
	f.releases++
	if f.onRelease != nil {
		f.onRelease()
	}
}

// callWithin runs f and fails the test when f does not return within waitTimeout.
func callWithin(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatalf("%s did not return within %v (deadlock?)", what, waitTimeout)
	}
}

// tokenWaiting reports whether ch holds a token, and removes the token.
func tokenWaiting(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestThreadGetOrCreate(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	first := p.Thread(1)
	if again := p.Thread(1); again != first {
		t.Fatalf("Thread(1) returned %p, then %p; want the same thread", first, again)
	}
	if other := p.Thread(2); other == first {
		t.Fatal("Thread(2) returned the thread of tid 1")
	}
}

// TestEnterThread checks the first ioctl of a thread. A thread that EnterThread
// creates has a return request, so its first read does not block. EndIoctl
// removes the request. An existing thread keeps its state.
func TestEnterThread(t *testing.T) {
	t.Run("new thread", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		th := p.EnterThread(1)
		if ch := th.PrepareWait(); ch != nil {
			t.Fatal("PrepareWait() waits on a new thread, want nil")
		}
		if !th.HasWork() {
			t.Fatal("HasWork() = false on a new thread, want true")
		}
		if !th.NeedReturn() {
			t.Fatal("NeedReturn() = false on a new thread, want true")
		}
		th.EndIoctl()
		if th.NeedReturn() {
			t.Fatal("NeedReturn() = true after EndIoctl, want false")
		}
		if th.HasWork() {
			t.Fatal("HasWork() = true after EndIoctl, want false")
		}
		if ch := th.PrepareWait(); ch == nil {
			t.Fatal("PrepareWait() = nil after EndIoctl, want a channel that waits")
		}
		th.EndWait()
	})
	t.Run("existing thread", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		th := p.Thread(1)
		if got := p.EnterThread(1); got != th {
			t.Fatalf("EnterThread(1) = %p, want the thread %p of Thread(1)", got, th)
		}
		if th.NeedReturn() {
			t.Fatal("EnterThread set NeedReturn on an existing thread")
		}
	})
	t.Run("Thread does not set the request", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		if p.Thread(2).NeedReturn() {
			t.Fatal("Thread(2) set NeedReturn on a new thread")
		}
	})
}

func TestNotifyRunsWithoutLock(t *testing.T) {
	d := NewDomain()
	got := make(chan bool, 1)
	var p *Proc
	p = d.OpenProc(ProcOptions{Notify: func() { got <- p.PollReady() }})
	callWithin(t, "enqueue with a Notify that calls PollReady", func() {
		d.lock()
		p.enqueue(work{kind: workComplete, code: 1})
		d.unlock()
	})
	select {
	case ready := <-got:
		if !ready {
			t.Fatal("PollReady inside Notify = false, want true")
		}
	default:
		t.Fatal("Notify did not run")
	}
}

func TestNotifyOncePerProc(t *testing.T) {
	d := NewDomain()
	notifies := 0
	p := d.OpenProc(ProcOptions{Notify: func() { notifies++ }})
	t1 := p.Thread(1)
	t2 := p.Thread(2)
	d.lock()
	t1.signal()
	t2.signal()
	d.unlock()
	if notifies != 1 {
		t.Fatalf("Notify ran %d times for two signals of one process, want 1", notifies)
	}
}

func TestNotifyTwoProcs(t *testing.T) {
	d := NewDomain()
	n1, n2 := 0, 0
	p1 := d.OpenProc(ProcOptions{Notify: func() { n1++ }})
	p2 := d.OpenProc(ProcOptions{Notify: func() { n2++ }})
	a, b := p1.Thread(1), p1.Thread(2)
	c, e := p2.Thread(1), p2.Thread(2)
	// The signals alternate between the processes, so the list is not grouped.
	d.lock()
	a.signal()
	c.signal()
	b.signal()
	e.signal()
	d.unlock()
	if n1 != 1 {
		t.Fatalf("Notify of the first process ran %d times, want 1", n1)
	}
	if n2 != 1 {
		t.Fatalf("Notify of the second process ran %d times, want 1", n2)
	}
}

func TestReleaseRunsAfterUnlock(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	f := &fakeFile{onRelease: func() { p.PollReady() }}
	callWithin(t, "unlock with a File whose Release calls PollReady", func() {
		d.lock()
		d.release = append(d.release, f)
		d.unlock()
	})
	if f.releases != 1 {
		t.Fatalf("Release ran %d times, want 1", f.releases)
	}
	callWithin(t, "a second locked section", func() {
		d.lock()
		d.unlock()
	})
	if f.releases != 1 {
		t.Fatalf("Release ran %d times after a second unlock, want 1", f.releases)
	}
}

func TestPollReady(t *testing.T) {
	tests := []struct {
		name  string
		setup func(p *Proc, th *Thread)
		want  bool
	}{
		{
			name:  "no work",
			setup: func(p *Proc, th *Thread) {},
			want:  false,
		},
		{
			name: "process work",
			setup: func(p *Proc, th *Thread) {
				p.todo.push(work{kind: workComplete})
			},
			want: true,
		},
		{
			name: "entered and ready",
			setup: func(p *Proc, th *Thread) {
				th.looper = looperEntered
				th.processTodo = true
			},
			want: true,
		},
		{
			name: "entered and blocked",
			setup: func(p *Proc, th *Thread) {
				th.looper = looperEntered
				th.processTodo = true
				th.blocked = true
			},
			want: false,
		},
		{
			name: "entered without thread work",
			setup: func(p *Proc, th *Thread) {
				th.looper = looperEntered
			},
			want: false,
		},
		{
			name: "registered but not entered",
			setup: func(p *Proc, th *Thread) {
				th.looper = looperRegistered
				th.processTodo = true
			},
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDomain()
			p := d.OpenProc(ProcOptions{})
			th := p.Thread(1)
			d.lock()
			tc.setup(p, th)
			d.unlock()
			var got bool
			callWithin(t, "PollReady", func() { got = p.PollReady() })
			if got != tc.want {
				t.Errorf("PollReady() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPrepareWaitFIFO(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	var waits [3]<-chan struct{}
	for i := range waits {
		th := p.Thread(int32(i + 1))
		th.BeginRead()
		waits[i] = th.PrepareWait()
		if waits[i] == nil {
			t.Fatalf("thread %d: PrepareWait returned nil, want a wait", i+1)
		}
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	for i := range waits {
		d.lock()
		p.enqueue(work{kind: workComplete, code: uint32(i + 1)})
		d.unlock()
		timer.Reset(waitTimeout)
		select {
		case <-waits[i]:
		case <-timer.C:
			t.Fatalf("thread %d was not woken by process work %d", i+1, i+1)
		}
		for j := i + 1; j < len(waits); j++ {
			select {
			case <-waits[j]:
				t.Fatalf("thread %d woke before thread %d", j+1, i+1)
			default:
			}
		}
	}
}

// assertParkedOutsideProcWork sets up one thread with setup, then checks that
// the thread parks outside the waiting list and that process work does not wake it.
func assertParkedOutsideProcWork(t *testing.T, setup func(d *Domain, th *Thread)) {
	t.Helper()
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	th := p.Thread(1)
	d.lock()
	setup(d, th)
	d.unlock()
	th.BeginRead()
	if th.procWork {
		t.Fatal("BeginRead set procWork for a thread that is not free for process work")
	}
	if ch := th.PrepareWait(); ch == nil {
		t.Fatal("PrepareWait returned nil, want a wait")
	}
	if len(p.waiting) != 0 {
		t.Fatalf("waiting has %d threads, want 0", len(p.waiting))
	}
	d.lock()
	p.enqueue(work{kind: workComplete})
	d.unlock()
	if tokenWaiting(th.wake) {
		t.Fatal("process work woke a thread that is not free for process work")
	}
}

func TestPrepareWaitRules(t *testing.T) {
	t.Run("thread with a stack parks outside the waiting list", func(t *testing.T) {
		assertParkedOutsideProcWork(t, func(d *Domain, th *Thread) {
			th.stack = &txn{}
		})
	})
	t.Run("thread with deferred work parks outside the waiting list", func(t *testing.T) {
		assertParkedOutsideProcWork(t, func(d *Domain, th *Thread) {
			th.enqueueDeferred(work{kind: workComplete, code: 3})
		})
	})
	t.Run("processTodo makes PrepareWait return nil", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		th := p.Thread(1)
		d.lock()
		th.processTodo = true
		d.unlock()
		th.BeginRead()
		if ch := th.PrepareWait(); ch != nil {
			t.Fatal("PrepareWait returned a wait for a thread with processTodo, want nil")
		}
		if th.blocked {
			t.Fatal("PrepareWait set blocked for a thread that has work")
		}
	})
	t.Run("stale token is drained", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		th := p.Thread(1)
		th.BeginRead()
		d.lock()
		th.wake <- struct{}{}
		d.unlock()
		ch := th.PrepareWait()
		if ch == nil {
			t.Fatal("PrepareWait returned nil, want a wait")
		}
		if tokenWaiting(ch) {
			t.Fatal("PrepareWait kept a stale token in the wake channel")
		}
	})
	t.Run("second wait keeps one entry", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		th := p.Thread(1)
		th.BeginRead()
		th.PrepareWait()
		th.PrepareWait()
		if len(p.waiting) != 1 || p.waiting[0] != th {
			t.Fatalf("waiting has %d entries after two waits, want one entry for the thread", len(p.waiting))
		}
	})
}

func TestNoLostWake(t *testing.T) {
	const items = 1000
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	th := p.Thread(1)
	consumed := make(chan error, 1)
	go func() {
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		for n := range items {
			th.BeginRead()
			if ch := th.PrepareWait(); ch != nil {
				timer.Reset(time.Second)
				select {
				case <-ch:
				case <-timer.C:
					consumed <- fmt.Errorf("item %d: lost wake", n)
					return
				}
			}
			th.EndWait()
			d.lock()
			_, ok := p.todo.pop()
			d.unlock()
			if !ok {
				consumed <- fmt.Errorf("item %d: the read found no process work", n)
				return
			}
		}
		consumed <- nil
	}()
	go func() {
		for i := range items {
			d.lock()
			p.enqueue(work{kind: workComplete, code: uint32(i)})
			d.unlock()
			if i%10 == 0 {
				runtime.Gosched()
			}
		}
	}()
	if err := <-consumed; err != nil {
		t.Fatal(err)
	}
}

func TestFlushReturns(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	th := p.Thread(1)
	th.BeginRead()
	p.Flush()
	if ch := th.PrepareWait(); ch != nil {
		t.Fatal("PrepareWait after Flush returned a wait, want nil")
	}
	if !th.NeedReturn() {
		t.Fatal("NeedReturn after Flush = false, want true")
	}
	if th.FinishRead(true) {
		t.Fatal("FinishRead spawned a looper for an unregistered thread, want false")
	}
	if th.NeedReturn() {
		t.Fatal("NeedReturn after FinishRead = true, want false")
	}
}

func TestFlushWakesParked(t *testing.T) {
	d := NewDomain()
	notifies := 0
	p := d.OpenProc(ProcOptions{Notify: func() { notifies++ }})
	th := p.Thread(1)
	th.BeginRead()
	if ch := th.PrepareWait(); ch == nil {
		t.Fatal("PrepareWait returned nil, want a wait")
	}
	callWithin(t, "Flush", func() { p.Flush() })
	select {
	case <-th.wake:
	default:
		t.Fatal("Flush did not wake the parked thread")
	}
	if notifies != 1 {
		t.Fatalf("Notify ran %d times after Flush, want 1", notifies)
	}
	if !th.NeedReturn() {
		t.Fatal("NeedReturn after Flush = false, want true")
	}
}

func TestSpawnLooper(t *testing.T) {
	tests := []struct {
		name          string
		allowSpawn    bool
		setup         func(p *Proc, th, other *Thread)
		want          bool
		wantRequested uint32
	}{
		{
			name:          "all conditions with looperEntered",
			allowSpawn:    true,
			setup:         func(p *Proc, th, other *Thread) { th.looper = looperEntered },
			want:          true,
			wantRequested: 1,
		},
		{
			name:          "looperRegistered alone",
			allowSpawn:    true,
			setup:         func(p *Proc, th, other *Thread) { th.looper = looperRegistered },
			want:          true,
			wantRequested: 1,
		},
		{
			name:          "no looper flag",
			allowSpawn:    true,
			setup:         func(p *Proc, th, other *Thread) {},
			want:          false,
			wantRequested: 0,
		},
		{
			name:          "allowSpawn false",
			allowSpawn:    false,
			setup:         func(p *Proc, th, other *Thread) { th.looper = looperEntered },
			want:          false,
			wantRequested: 0,
		},
		{
			name:       "a spawn is already requested",
			allowSpawn: true,
			setup: func(p *Proc, th, other *Thread) {
				th.looper = looperEntered
				p.requested = 1
			},
			want:          false,
			wantRequested: 1,
		},
		{
			name:       "all started threads reach maxThreads",
			allowSpawn: true,
			setup: func(p *Proc, th, other *Thread) {
				th.looper = looperEntered
				p.requestedStarted = 1
			},
			want:          false,
			wantRequested: 0,
		},
		{
			name:       "another thread waits",
			allowSpawn: true,
			setup: func(p *Proc, th, other *Thread) {
				th.looper = looperEntered
				p.waiting = append(p.waiting, other)
			},
			want:          false,
			wantRequested: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDomain()
			p := d.OpenProc(ProcOptions{})
			p.SetMaxThreads(1)
			th := p.Thread(1)
			other := p.Thread(2)
			d.lock()
			tc.setup(p, th, other)
			d.unlock()
			var got bool
			callWithin(t, "FinishRead", func() { got = th.FinishRead(tc.allowSpawn) })
			if got != tc.want {
				t.Errorf("FinishRead(%v) = %v, want %v", tc.allowSpawn, got, tc.want)
			}
			d.lock()
			requested := p.requested
			d.unlock()
			if requested != tc.wantRequested {
				t.Errorf("p.requested = %d, want %d", requested, tc.wantRequested)
			}
		})
	}
}

func TestFinishReadWakes(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	p.SetMaxThreads(1)
	parked := p.Thread(1)
	finisher := p.Thread(2)
	parked.BeginRead()
	if ch := parked.PrepareWait(); ch == nil {
		t.Fatal("PrepareWait returned nil, want a wait")
	}
	// The process work stays queued, so the parked thread must take it.
	d.lock()
	finisher.looper = looperEntered
	p.todo.push(work{kind: workComplete, code: 1})
	d.unlock()

	var spawn bool
	callWithin(t, "FinishRead", func() { spawn = finisher.FinishRead(true) })
	if spawn {
		t.Fatal("FinishRead(true) spawned a looper while another thread waited, want false")
	}
	if !tokenWaiting(parked.wake) {
		t.Fatal("FinishRead did not wake the parked thread")
	}
	d.lock()
	requested := p.requested
	waiting := len(p.waiting)
	d.unlock()
	if requested != 0 || waiting != 0 {
		t.Fatalf("after the wake: p.requested = %d, len(p.waiting) = %d, want 0 and 0", requested, waiting)
	}
	// The parked thread left the waiting list, so the next call may spawn.
	callWithin(t, "second FinishRead", func() { spawn = finisher.FinishRead(true) })
	if !spawn {
		t.Fatal("second FinishRead(true) = false, want true once no thread waits")
	}
}

// TestCancelSpawn verifies that CancelSpawn undoes only the request of the last
// FinishRead of its thread. A registration can take the request in between. Then
// a request of another thread must stay counted, and the cancel must not undo it.
func TestCancelSpawn(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	p.SetMaxThreads(5)
	first := p.Thread(1)
	second := p.Thread(2)
	third := p.Thread(3)
	d.lock()
	first.enterLooperLocked()
	third.enterLooperLocked()
	d.unlock()
	counts := func() (requested, started uint32) {
		d.lock()
		defer d.unlock()
		return p.requested, p.requestedStarted
	}

	// A cancel after a spawn request returns the count to zero.
	if !first.FinishRead(true) {
		t.Fatal("first FinishRead(true) = false, want a spawn")
	}
	first.CancelSpawn()
	if req, _ := counts(); req != 0 {
		t.Fatalf("requested after CancelSpawn = %d, want 0", req)
	}
	// A second cancel has no request left to undo.
	first.CancelSpawn()
	if req, _ := counts(); req != 0 {
		t.Fatalf("requested after a second CancelSpawn = %d, want 0", req)
	}

	// The registration of second takes the request of first.
	if !first.FinishRead(true) {
		t.Fatal("first FinishRead(true) = false, want a spawn")
	}
	d.lock()
	second.registerLooperLocked()
	d.unlock()
	if req, started := counts(); req != 0 || started != 1 {
		t.Fatalf("after the registration: requested, started = %d, %d; want 0, 1", req, started)
	}
	// The third thread spawns again, so one request is pending.
	if !third.FinishRead(true) {
		t.Fatal("third FinishRead(true) = false, want a spawn after the registration")
	}
	// The cancel of first must leave the request of third alone.
	first.CancelSpawn()
	if req, started := counts(); req != 1 || started != 1 {
		t.Fatalf("after first.CancelSpawn: requested, started = %d, %d; want 1, 1", req, started)
	}
	third.CancelSpawn()
	if req, _ := counts(); req != 0 {
		t.Fatalf("after third.CancelSpawn: requested = %d, want 0", req)
	}
}

func TestSharedProcessWorkWakeInvariant(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	first, second := p.Thread(1), p.Thread(2)
	firstWake, secondWake := first.PrepareWait(), second.PrepareWait()
	if firstWake == nil || secondWake == nil {
		t.Fatal("both readers should be waiting before enqueue")
	}

	d.lock()
	p.enqueue(work{kind: workComplete, code: 42})
	d.unlock()
	if errs := wakeupErrors(d, []*Proc{p}); len(errs) != 0 {
		t.Fatalf("shared work woke the oldest waiter, but the wake check reported %v", errs)
	}
	if len(firstWake) != 1 || len(secondWake) != 0 {
		t.Fatal("shared work must wake only the oldest waiter")
	}

	// The enqueue happened between preparing the synthetic wait and aborting it.
	abortStressWait(first)
	if errs := wakeupErrors(d, []*Proc{p}); len(errs) != 0 {
		t.Fatalf("wake check after abort reported %v", errs)
	}
	if !tokenWaiting(secondWake) {
		t.Fatal("aborting the selected read did not wake the next waiter")
	}
	second.EndWait()
	if it := second.Next(MaxItem); it == nil || len(it.Bytes) != 4 || binary.LittleEndian.Uint32(it.Bytes) != 42 {
		t.Fatalf("next reader got %v, want the original work", it)
	}
}

func TestAbortReadPassesWake(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	a := p.Thread(1)
	b := p.Thread(2)
	for _, th := range []*Thread{a, b} {
		th.BeginRead()
		if ch := th.PrepareWait(); ch == nil {
			t.Fatalf("thread %d: PrepareWait returned nil, want a wait", th.tid)
		}
	}
	callWithin(t, "enqueue", func() {
		d.lock()
		p.enqueue(work{kind: workComplete, code: 1})
		d.unlock()
	})
	if len(a.wake) != 1 {
		t.Fatal("enqueue did not select the first waiter")
	}
	if len(b.wake) != 0 {
		t.Fatal("enqueue woke the second waiter too")
	}
	// Thread a ends its read without taking the work.
	a.EndWait()
	callWithin(t, "AbortRead", a.AbortRead)
	select {
	case <-b.wake:
	case <-time.After(waitTimeout):
		t.Fatal("AbortRead did not wake the second waiter")
	}
	d.lock()
	queued := !p.todo.empty()
	d.unlock()
	if !queued {
		t.Fatal("the process work was taken, want it to stay queued")
	}
}

func TestAbortReadIdle(t *testing.T) {
	t.Run("clears needReturn", func(t *testing.T) {
		d := NewDomain()
		p := d.OpenProc(ProcOptions{})
		th := p.Thread(1)
		p.Flush()
		if !th.NeedReturn() {
			t.Fatal("Flush did not set needReturn")
		}
		callWithin(t, "AbortRead", th.AbortRead)
		if th.NeedReturn() {
			t.Fatal("AbortRead left needReturn set")
		}
	})
	t.Run("empty process queue signals nobody", func(t *testing.T) {
		d := NewDomain()
		notifies := 0
		p := d.OpenProc(ProcOptions{Notify: func() { notifies++ }})
		waiter := p.Thread(1)
		caller := p.Thread(2)
		waiter.BeginRead()
		if ch := waiter.PrepareWait(); ch == nil {
			t.Fatal("PrepareWait returned nil, want a wait")
		}
		callWithin(t, "AbortRead", caller.AbortRead)
		if len(waiter.wake) != 0 {
			t.Fatal("AbortRead with an empty process queue woke a waiter")
		}
		if len(p.waiting) != 1 {
			t.Fatalf("waiting has %d threads, want the waiter to stay", len(p.waiting))
		}
		if notifies != 0 {
			t.Fatalf("Notify ran %d times, want 0", notifies)
		}
	})
}

func TestSetBufferTwice(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	if err := p.SetBuffer(4096, fakeMemory{id: 1}); err != nil {
		t.Fatalf("first SetBuffer error = %v, want nil", err)
	}
	firstSpace := p.space
	if firstSpace == nil {
		t.Fatal("SetBuffer did not create a Space")
	}
	if err := p.SetBuffer(8192, fakeMemory{id: 2}); !errors.Is(err, linuxerr.EBUSY) {
		t.Fatalf("second SetBuffer error = %v, want EBUSY", err)
	}
	if p.mem != Memory(fakeMemory{id: 1}) {
		t.Fatal("second SetBuffer replaced the first memory")
	}
	if p.space != firstSpace {
		t.Fatal("second SetBuffer replaced the first Space")
	}
	if got := p.space.FreeBytes(); got != 4096 {
		t.Fatalf("the Space holds %d free bytes, want 4096", got)
	}
}

func TestSetters(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	th := p.Thread(1)

	p.SetBase(0x1000)
	if p.base != 0x1000 || !p.baseSet {
		t.Fatalf("SetBase: base = %#x, baseSet = %v, want 0x1000 and true", p.base, p.baseSet)
	}
	p.ClearBase()
	if p.baseSet {
		t.Fatal("ClearBase left baseSet true")
	}

	p.SetMaxThreads(5)
	if p.maxThreads != 5 {
		t.Fatalf("SetMaxThreads(5): maxThreads = %d, want 5", p.maxThreads)
	}

	if th.WriteStopped() {
		t.Fatal("WriteStopped with no return error = true, want false")
	}
	d.lock()
	th.returnErr = 22
	d.unlock()
	if !th.WriteStopped() {
		t.Fatal("WriteStopped with a return error = false, want true")
	}
}

func TestProcWorkGoesToWaiterFirst(t *testing.T) {
	d := NewDomain()
	notifies := 0
	p := d.OpenProc(ProcOptions{Notify: func() { notifies++ }})
	first := p.Thread(1)
	second := p.Thread(2)
	for _, th := range []*Thread{first, second} {
		th.BeginRead()
		if ch := th.PrepareWait(); ch == nil {
			t.Fatalf("thread %d: PrepareWait returned nil, want a wait", th.tid)
		}
	}
	enqueue := func() {
		d.lock()
		p.enqueue(work{kind: workComplete})
		d.unlock()
	}

	enqueue()
	if !tokenWaiting(first.wake) {
		t.Fatal("first enqueue did not wake the oldest waiter")
	}
	if tokenWaiting(second.wake) {
		t.Fatal("first enqueue woke the second waiter too")
	}
	if len(p.waiting) != 1 || p.waiting[0] != second {
		t.Fatalf("waiting after one wake has %d threads, want only the second", len(p.waiting))
	}
	if notifies != 1 {
		t.Fatalf("Notify ran %d times after one wake, want 1", notifies)
	}

	enqueue()
	if !tokenWaiting(second.wake) {
		t.Fatal("second enqueue did not wake the second waiter")
	}
	if len(p.waiting) != 0 {
		t.Fatalf("waiting after two wakes has %d threads, want 0", len(p.waiting))
	}
	if notifies != 2 {
		t.Fatalf("Notify ran %d times after two wakes, want 2", notifies)
	}

	enqueue()
	if tokenWaiting(first.wake) || tokenWaiting(second.wake) {
		t.Fatal("enqueue without a waiter woke a thread")
	}
	if notifies != 3 {
		t.Fatalf("Notify ran %d times without a waiter, want 3", notifies)
	}
}

func TestEndWaitRemovesFromWaiting(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	threads := []*Thread{p.Thread(1), p.Thread(2), p.Thread(3)}
	for _, th := range threads {
		th.BeginRead()
		if ch := th.PrepareWait(); ch == nil {
			t.Fatalf("thread %d: PrepareWait returned nil, want a wait", th.tid)
		}
	}
	a, b, c := threads[0], threads[1], threads[2]
	b.EndWait()
	if len(p.waiting) != 2 || p.waiting[0] != a || p.waiting[1] != c {
		t.Fatalf("waiting after EndWait of the middle thread has %d threads, want the first and the third", len(p.waiting))
	}
	if b.blocked {
		t.Fatal("thread is still blocked after EndWait")
	}

	d.lock()
	p.enqueue(work{kind: workComplete, code: 1})
	d.unlock()
	if !tokenWaiting(a.wake) {
		t.Fatal("first enqueue did not wake the first thread")
	}
	if tokenWaiting(c.wake) {
		t.Fatal("first enqueue woke the third thread too")
	}

	d.lock()
	p.enqueue(work{kind: workComplete, code: 2})
	d.unlock()
	if !tokenWaiting(c.wake) {
		t.Fatal("second enqueue did not wake the third thread")
	}
	if tokenWaiting(b.wake) {
		t.Fatal("enqueue woke the thread that ended its wait")
	}
	if len(p.waiting) != 0 {
		t.Fatalf("waiting has %d threads at the end, want 0", len(p.waiting))
	}
}

func TestDeferredDoesNotWake(t *testing.T) {
	d := NewDomain()
	p := d.OpenProc(ProcOptions{})
	th := p.Thread(1)
	d.lock()
	th.enqueueDeferred(work{kind: workComplete, code: 7})
	processTodo := th.processTodo
	pending := !th.todo.empty()
	notified := len(d.notify)
	d.unlock()
	if processTodo {
		t.Fatal("enqueueDeferred set processTodo, want false")
	}
	if !pending {
		t.Fatal("enqueueDeferred did not keep the work in the thread queue")
	}
	if notified != 0 {
		t.Fatalf("enqueueDeferred queued %d notifications, want 0", notified)
	}
	if tokenWaiting(th.wake) {
		t.Fatal("enqueueDeferred filled the wake channel")
	}
}

// TestHasWork checks that HasWork reports the work of the thread and of the
// process, and that it never adds the thread to the waiting list.
func TestHasWork(t *testing.T) {
	t.Run("NoWork", func(t *testing.T) {
		e := newPair(t)
		if e.st.HasWork() {
			t.Fatal("HasWork() = true without work")
		}
		if len(e.s.waiting) != 0 {
			t.Fatalf("HasWork put the thread in the waiting list: %d waiters", len(e.s.waiting))
		}
	})
	t.Run("ProcessWork", func(t *testing.T) {
		e := newPair(t)
		// The call is process work of S. The deferred complete is only work of C.
		e.call(0, []byte("call"))
		if !e.st.HasWork() {
			t.Fatal("HasWork() = false with process work")
		}
		if e.ct.HasWork() {
			t.Fatal("HasWork() = true for the sender, which has only a deferred complete")
		}
		if len(e.s.waiting) != 0 || len(e.c.waiting) != 0 {
			t.Fatal("HasWork put a thread in the waiting list")
		}
	})
	t.Run("ThreadWork", func(t *testing.T) {
		e := newPair(t)
		// A one-way call queues its complete on the sender thread at once.
		e.ct.Transact(&TxnInput{Handle: 0, Code: 1, Flags: 1})
		if !e.ct.HasWork() {
			t.Fatal("HasWork() = false with thread work")
		}
	})
	t.Run("Flush", func(t *testing.T) {
		e := newPair(t)
		e.s.Flush()
		if !e.st.HasWork() {
			t.Fatal("HasWork() = false after Flush")
		}
	})
	t.Run("SeesProcessWorkAfterNext", func(t *testing.T) {
		e := newPair(t)
		// Two failed calls from S queue two return errors on its thread. Next
		// takes the first one. The second one leaves t.todo empty without a result.
		e.st.Transact(&TxnInput{Handle: 99, Code: 1})
		e.st.Transact(&TxnInput{Handle: 99, Code: 1})
		// A call from C is process work of S, and nothing waits for it.
		e.ct.Transact(&TxnInput{Handle: 0, Code: 1, Data: []byte("call")})
		if it := e.st.Next(MaxItem); it == nil {
			t.Fatal("the first Next() = nil, want the first return error")
		}
		if it := e.st.Next(MaxItem); it != nil {
			t.Fatalf("the second Next() = %+v, want nil", it)
		}
		if !e.st.HasWork() {
			t.Fatal("HasWork() = false after Next emptied the thread queue, with process work waiting")
		}
		if len(e.s.waiting) != 0 {
			t.Fatal("HasWork put the thread in the waiting list")
		}
	})
}
