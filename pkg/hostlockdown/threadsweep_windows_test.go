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

//go:build windows

package hostlockdown

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows thread IDs are multiples of 4, so these IDs belong to no real thread.
const (
	fakeSweeperTID = 1
	fakeBrokerTID  = 3
	fakePeerTID    = 5
)

// tokenTimeLimit is the time limit for the token of a real thread on a busy
// host. The tests with the fake list prove the exact times.
const tokenTimeLimit = 2 * time.Second

var (
	procCreateThread          = modKernel32.NewProc("CreateThread")
	procExitThread            = modKernel32.NewProc("ExitThread")
	procGetProcessHandleCount = modKernel32.NewProc("GetProcessHandleCount")
)

type fakeThread struct {
	tid   uint32
	bound bool

	// refusals is the number of attach calls that still fail.
	refusals int

	// hidden makes the next calls skip the thread. The sweeper cannot open a
	// thread from before Apply, and an ended thread is only a position.
	hidden bool
}

// fakeThreadList is a list of threads in the order of their creation. It
// records the visits and the open handles.
type fakeThreadList struct {
	t       *testing.T
	threads []*fakeThread

	// visits is the number of threads that the next calls opened or skipped.
	visits    int
	snapshots int

	open       map[windows.Handle]*fakeThread
	lastHandle windows.Handle
	maxOpen    int

	// failures is the number of calls with a previous thread that still fail,
	// and fullFailures is the number of such calls without one.
	failures     int
	fullFailures int

	// broken is a handle that next never accepts.
	broken windows.Handle

	// unsupported makes each call of next fail.
	unsupported bool

	// onNext runs in each next call.
	onNext func(prev windows.Handle)

	// onLast runs at the end of each last call.
	onLast func()

	// onAttach runs in each attach call.
	onAttach func()

	// handover orders each change of the test before the next step of the
	// sweeper. For the race detector, the clock of the bubble gives no order.
	handover atomic.Int64
}

func (l *fakeThreadList) insert(i int, tid uint32) *fakeThread {
	thread := &fakeThread{tid: tid}
	l.threads = slices.Insert(l.threads, i, thread)
	return thread
}

func (l *fakeThreadList) next(prev windows.Handle) (windows.Handle, windows.NTStatus) {
	l.handover.Load()
	if l.onNext != nil {
		l.onNext(prev)
	}
	if l.unsupported {
		return 0, windows.STATUS_NOT_IMPLEMENTED
	}
	if prev == 0 && l.fullFailures > 0 {
		l.fullFailures--
		return 0, windows.STATUS_INSUFFICIENT_RESOURCES
	}
	i := 0
	if prev != 0 {
		if l.failures > 0 || prev == l.broken {
			l.failures = max(l.failures-1, 0)
			return 0, windows.STATUS_INVALID_HANDLE
		}
		thread, ok := l.open[prev]
		if !ok {
			l.t.Errorf("next with the closed handle %d", prev)
			return 0, windows.STATUS_INVALID_HANDLE
		}
		i = slices.Index(l.threads, thread) + 1
	}
	for ; i < len(l.threads); i++ {
		l.visits++
		if !l.threads[i].hidden {
			return l.openThread(l.threads[i]), windows.STATUS_SUCCESS
		}
	}
	return 0, windows.STATUS_NO_MORE_ENTRIES
}

func (l *fakeThreadList) openThread(thread *fakeThread) windows.Handle {
	l.lastHandle++
	l.open[l.lastHandle] = thread
	l.maxOpen = max(l.maxOpen, len(l.open))
	return l.lastHandle
}

func (l *fakeThreadList) last() windows.Handle {
	if l.unsupported || len(l.threads) == 0 {
		return 0
	}
	place := l.openThread(l.threads[len(l.threads)-1])
	if l.onLast != nil {
		l.onLast()
	}
	return place
}

func (l *fakeThreadList) id(thread windows.Handle) uint32 {
	return l.open[thread].tid
}

func (l *fakeThreadList) attach(thread windows.Handle, _ windows.Token) {
	if l.onAttach != nil {
		l.onAttach()
	}
	target := l.open[thread]
	if target.refusals > 0 {
		target.refusals--
		return
	}
	target.bound = true
}

// attachFromSnapshot finds no thread, as the snapshot of a process under the
// lockdown.
func (l *fakeThreadList) attachFromSnapshot(uint32, windows.Token) {
	l.snapshots++
}

func (l *fakeThreadList) close(thread windows.Handle) {
	l.handover.Load()
	if _, ok := l.open[thread]; !ok {
		l.t.Errorf("close of the closed handle %d", thread)
	}
	delete(l.open, thread)
}

type fakeSweep struct {
	list  *fakeThreadList
	stop  func()
	ended chan struct{}
}

// advance moves the clock of the bubble by d and waits for the end of each step.
func (f *fakeSweep) advance(d time.Duration) {
	f.list.handover.Add(1)
	time.Sleep(d)
	synctest.Wait()
}

// startFakeSweep starts a sweeper for a list of peer threads and waits for the
// end of its first visit. Call it in a synctest bubble.
func startFakeSweep(t *testing.T, peers int) *fakeSweep {
	t.Helper()
	return startFakeSweepOf(t, newFakeThreadList(t, peers))
}

func newFakeThreadList(t *testing.T, peers int) *fakeThreadList {
	l := &fakeThreadList{t: t, open: make(map[windows.Handle]*fakeThread)}
	for i := range peers {
		l.insert(i, fakePeerTID)
	}
	return l
}

// startFakeSweepOf is startFakeSweep for a list that the test prepared.
func startFakeSweepOf(t *testing.T, list *fakeThreadList) *fakeSweep {
	t.Helper()
	f := &fakeSweep{list: list, ended: make(chan struct{})}
	s := &winThreadSweeper{stopCh: make(chan struct{}), list: f.list}
	f.stop = sync.OnceFunc(s.stop)

	// A goroutine in a bubble only waits for channels of the same bubble.
	processWake := wakeThreadSweep
	wakeThreadSweep = make(chan struct{}, 1)
	go func() {
		defer close(f.ended)
		s.run(fakeSweeperTID, 0)
	}()
	t.Cleanup(func() {
		f.stop()
		<-f.ended
		wakeThreadSweep = processWake
	})
	synctest.Wait()
	return f
}

func TestThreadSweepVisitsFewThreads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startFakeSweep(t, 160)
		f.advance(time.Second)
		if f.list.visits >= 15_000 {
			t.Errorf("%d visits of 160 threads in 1 s, want fewer than 15000", f.list.visits)
		}
	})
}

// TestThreadSweepKeepsItsPlaceWithoutThread proves that a short step does not
// start at the first thread when the sweeper can open no thread.
func TestThreadSweepKeepsItsPlaceWithoutThread(t *testing.T) {
	tests := []struct {
		name string
		// change prepares the list after the first visit.
		change func(f *fakeSweep)
	}{
		{
			name:   "no thread from after the lockdown",
			change: func(*fakeSweep) {},
		},
		{
			name: "end of the only thread from after the lockdown",
			change: func(f *fakeSweep) {
				thread := f.list.insert(len(f.list.threads), fakePeerTID)
				f.advance(2 * time.Millisecond)
				thread.hidden = true
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				list := newFakeThreadList(t, 160)
				for _, thread := range list.threads {
					thread.hidden = true
				}
				f := startFakeSweepOf(t, list)
				tt.change(f)
				list.visits, list.snapshots = 0, 0
				f.advance(time.Second)
				if list.visits >= 15_000 || list.snapshots != 0 {
					t.Errorf("%d visits of 160 threads and %d snapshots in 1 s, want fewer than 15000 and 0", list.visits, list.snapshots)
				}
				thread := list.insert(len(list.threads), fakePeerTID)
				f.advance(2 * time.Millisecond)
				if !thread.bound {
					t.Error("the new thread has no token after 2 ms")
				}
			})
		})
	}
}

// TestThreadSweepVisitsThreadsAroundItsFirstPlace proves that a thread gets its
// token in time when it starts just before or just after the sweeper opens its
// first place.
func TestThreadSweepVisitsThreadsAroundItsFirstPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		list := newFakeThreadList(t, 3)
		for _, thread := range list.threads {
			thread.hidden = true
		}
		before := list.insert(3, fakePeerTID)
		before.hidden = true
		var after *fakeThread
		list.onLast = func() {
			before.hidden = false
			after = list.insert(len(list.threads), fakePeerTID)
		}
		f := startFakeSweepOf(t, list)
		f.advance(2 * time.Millisecond)
		if after == nil {
			t.Fatal("the sweeper opened no place")
		}
		if !before.bound || !after.bound {
			t.Errorf("token before the place: %v, token after the place: %v, want both", before.bound, after.bound)
		}
	})
}

func TestThreadSweepAttachesTokenInTime(t *testing.T) {
	tests := []struct {
		name string
		// change prepares the list after a full visit. It returns the thread
		// that needs a token.
		change func(l *fakeThreadList) *fakeThread
		within time.Duration
	}{
		{
			name: "new thread after the kept thread",
			change: func(l *fakeThreadList) *fakeThread {
				return l.insert(len(l.threads), fakePeerTID)
			},
			within: 2 * time.Millisecond,
		},
		{
			name: "new thread before the kept thread",
			change: func(l *fakeThreadList) *fakeThread {
				return l.insert(0, fakePeerTID)
			},
			within: 20 * time.Millisecond,
		},
		{
			name: "visited thread that loses its token",
			change: func(l *fakeThreadList) *fakeThread {
				l.threads[1].bound = false
				return l.threads[1]
			},
			within: 20 * time.Millisecond,
		},
		{
			name: "first attach that fails",
			change: func(l *fakeThreadList) *fakeThread {
				thread := l.insert(len(l.threads), fakePeerTID)
				thread.refusals = 1
				return thread
			},
			within: 20 * time.Millisecond,
		},
		{
			name: "error of a tail step",
			change: func(l *fakeThreadList) *fakeThread {
				l.failures = 1
				return l.insert(0, fakePeerTID)
			},
			within: 2 * time.Millisecond,
		},
		{
			name: "error of a tail step and of the full visit after it",
			change: func(l *fakeThreadList) *fakeThread {
				l.failures = 2
				return l.insert(len(l.threads), fakePeerTID)
			},
			within: 4 * time.Millisecond,
		},
		{
			name: "error at the start of a full visit",
			change: func(l *fakeThreadList) *fakeThread {
				l.fullFailures = 1
				return l.insert(0, fakePeerTID)
			},
			within: 22 * time.Millisecond,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := startFakeSweep(t, 3)
				thread := tt.change(f.list)
				f.advance(tt.within)
				if !thread.bound {
					t.Errorf("the thread has no token after %v", tt.within)
				}
			})
		})
	}
}

// TestThreadSweepStartsWaitingFullVisitFirst proves that a full visit that waits
// at the end of a slow tail step starts before the next tail step.
func TestThreadSweepStartsWaitingFullVisitFirst(t *testing.T) {
	tests := []struct {
		name string
		// slow runs during the tail step. A tail tick also waits at its end.
		slow func()
	}{
		{
			name: "end of the full interval",
			slow: func() { time.Sleep(20 * time.Millisecond) },
		},
		{
			name: "new thread that BindThread bound",
			slow: func() {
				wakeThreadSweep <- struct{}{}
				time.Sleep(2 * time.Millisecond)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A select without an order starts the full visit first in half of
			// the rounds.
			for range 50 {
				synctest.Test(t, func(t *testing.T) {
					f := startFakeSweep(t, 3)
					var calls []windows.Handle
					f.list.onNext = func(prev windows.Handle) {
						calls = append(calls, prev)
						if len(calls) == 1 {
							tt.slow()
						}
					}
					f.advance(22 * time.Millisecond)
					if len(calls) < 2 || calls[0] == 0 || calls[1] != 0 {
						t.Fatalf("the steps start after the handles %d, want a kept handle and then 0", calls)
					}
				})
			}
		})
	}
}

// TestThreadSweepReplacesBrokenPlace proves that the sweeper opens a new place when
// its place is broken and it can open no thread.
func TestThreadSweepReplacesBrokenPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		list := newFakeThreadList(t, 3)
		for _, thread := range list.threads {
			thread.hidden = true
		}
		f := startFakeSweepOf(t, list)
		list.broken = list.lastHandle
		full := 0
		list.onNext = func(prev windows.Handle) {
			if prev == 0 {
				full++
			}
		}
		f.advance(10 * time.Millisecond)
		if full != 1 {
			t.Errorf("%d full visits in 10 ms, want 1", full)
		}
	})
}

func TestThreadSweepUsesSnapshotInEachStepWithoutThreadList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startFakeSweep(t, 3)
		f.list.unsupported = true
		f.advance(10 * time.Millisecond)
		if f.list.snapshots != 5 {
			t.Errorf("%d snapshots in 10 ms, want 5", f.list.snapshots)
		}
	})
}

// TestThreadSweepSkipsItselfAndExcludedThreads proves that the sweeper gives no
// token to these threads and to a thread whose ID it cannot read. The visit then
// goes on with the next thread.
func TestThreadSweepSkipsItselfAndExcludedThreads(t *testing.T) {
	excludedTIDsMu.Lock()
	excludedTIDs[fakeBrokerTID] = struct{}{}
	excludedTIDsMu.Unlock()
	t.Cleanup(func() { unexcludeThread(fakeBrokerTID) })

	synctest.Test(t, func(t *testing.T) {
		f := startFakeSweep(t, 3)
		unknown := f.list.insert(len(f.list.threads), 0)
		sweeper := f.list.insert(len(f.list.threads), fakeSweeperTID)
		broker := f.list.insert(len(f.list.threads), fakeBrokerTID)
		peer := f.list.insert(len(f.list.threads), fakePeerTID)
		f.advance(2 * time.Millisecond)
		if unknown.bound || sweeper.bound || broker.bound || !peer.bound {
			t.Errorf("token of the thread without an ID, sweeper, broker, and peer = %t, %t, %t, %t, want false, false, false, true", unknown.bound, sweeper.bound, broker.bound, peer.bound)
		}
	})
}

// TestBindThreadStartsFullVisit proves that BindThread on a new thread makes
// the sweeper visit all threads before the next tick.
func TestBindThreadStartsFullVisit(t *testing.T) {
	if err := initBoundTLSSlot(); err != nil {
		t.Fatal(err)
	}
	var primary, token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE, &primary); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer primary.Close()
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &token); err != nil {
		t.Fatalf("DuplicateTokenEx: %v", err)
	}
	defer token.Close()
	restrictedToken.Store(uintptr(token))
	defer restrictedToken.Store(0)

	synctest.Test(t, func(t *testing.T) {
		f := startFakeSweep(t, 3)
		thread := f.list.insert(0, fakePeerTID)
		bound := make(chan error)
		go func() {
			// The OS thread ends with this goroutine, because the goroutine
			// keeps the lock. So no other test runs with the token.
			runtime.LockOSThread()
			bound <- BindThread()
		}()
		if err := <-bound; err != nil {
			t.Fatalf("BindThread: %v", err)
		}
		synctest.Wait()
		if !thread.bound {
			t.Error("the thread before the kept thread has no token after BindThread")
		}
	})
}

func TestThreadSweepClosesItsHandles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startFakeSweep(t, 3)
		for range 10_000 {
			f.list.threads = f.list.threads[1:]
			f.list.insert(len(f.list.threads), fakePeerTID)
			f.advance(2 * time.Millisecond)
			if n := len(f.list.open); n > 1 {
				t.Fatalf("%d open handles between two steps, want at most 1", n)
			}
		}

		// Stop the sweeper during a move.
		f.list.onAttach = f.stop
		f.list.insert(len(f.list.threads), fakePeerTID)
		f.advance(2 * time.Millisecond)
		select {
		case <-f.ended:
		default:
			t.Fatal("the sweeper still runs after a stop during a move")
		}
		if n := len(f.list.open); n != 0 {
			t.Errorf("%d open handles after the end of the sweeper, want 0", n)
		}
		if f.list.maxOpen > 2 {
			t.Errorf("%d open handles during a move, want at most 2", f.list.maxOpen)
		}
	})
}

// TestHostThreadListContinuesAfterEndedThread proves that the handle of an ended
// thread stays a valid position in the list of Windows.
func TestHostThreadListContinuesAfterEndedThread(t *testing.T) {
	// This call also finds NtGetNextThread.
	if err := initBoundTLSSlot(); err != nil {
		t.Fatal(err)
	}
	var list hostThreadList
	ended, err := newSuspendedThread()
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ended)
	if err := endThread(ended); err != nil {
		t.Fatal(err)
	}
	later, err := newSuspendedThread()
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(later)
	defer endThread(later)

	if !listHolds(t, list, ended, later) {
		t.Error("the list does not hold the later thread after the ended thread")
	}
}

// TestHostThreadListContinuesAfterLastThread proves that the result of last is a
// position before each later thread, and that last leaves no other handle open.
func TestHostThreadListContinuesAfterLastThread(t *testing.T) {
	if err := initBoundTLSSlot(); err != nil {
		t.Fatal(err)
	}
	var threads []windows.Handle
	defer func() {
		for _, thread := range threads {
			_ = endThread(thread)
			_ = windows.CloseHandle(thread)
		}
	}()
	add := func() windows.Handle {
		thread, err := newSuspendedThread()
		if err != nil {
			t.Fatal(err)
		}
		threads = append(threads, thread)
		return thread
	}
	for range 50 {
		add()
	}
	before, err := processHandleCount()
	if err != nil {
		t.Fatal(err)
	}
	var list hostThreadList
	last := list.last()
	if last == 0 {
		t.Fatal("last opened no thread")
	}
	defer list.close(last)
	after, err := processHandleCount()
	if err != nil {
		t.Fatal(err)
	}
	if after > before+25 {
		t.Errorf("last left %d handles open, want 1", after-before)
	}
	if listHolds(t, list, last, threads[len(threads)-1]) {
		t.Error("the list holds an earlier thread after the last thread")
	}
	if !listHolds(t, list, last, add()) {
		t.Error("the list does not hold a later thread after the last thread")
	}
}

// listHolds reports whether thread comes after prev in the list.
func listHolds(t *testing.T, list hostThreadList, prev, thread windows.Handle) (found bool) {
	t.Helper()
	for first := prev; ; {
		next, status := list.next(prev)
		if prev != first {
			list.close(prev)
		}
		if next == 0 {
			if status != windows.STATUS_NO_MORE_ENTRIES {
				t.Errorf("the list ends with %v, want STATUS_NO_MORE_ENTRIES", status)
			}
			return found
		}
		found = found || list.id(next) == list.id(thread)
		prev = next
	}
}

// recordingThreadList is the list of the threads of Windows. It attaches no token
// and records the threads that would get one.
type recordingThreadList struct {
	hostThreadList
	attached map[uint32]bool
}

func (l recordingThreadList) attach(thread windows.Handle, _ windows.Token) {
	l.attached[l.id(thread)] = true
}

// TestShortSweepVisitsNewWindowsThreads proves that a short step finds a new
// thread of Windows, also after the end of the last visited thread.
func TestShortSweepVisitsNewWindowsThreads(t *testing.T) {
	if err := initBoundTLSSlot(); err != nil {
		t.Fatal(err)
	}
	list := recordingThreadList{attached: make(map[uint32]bool)}
	s := &winThreadSweeper{list: list}
	defer s.dropKept()
	s.sweep(0, 0, true)
	for round := range 3 {
		thread, err := newSuspendedThread()
		if err != nil {
			t.Fatal(err)
		}
		s.sweep(0, 0, false)
		if !list.attached[list.id(thread)] {
			t.Errorf("round %d: the short step did not visit the new thread", round)
		}
		if err := endThread(thread); err != nil {
			t.Fatal(err)
		}
		_ = windows.CloseHandle(thread)
	}
}

func TestApplyAttachesTokenToManyNewThreads(t *testing.T) {
	runThreadSweepChild(t, "many-threads")
}

func TestApplyAttachesTokenAfterEndOfLastThread(t *testing.T) {
	runThreadSweepChild(t, "end-of-last-thread")
}

func TestApplyLeavesProcessIdle(t *testing.T) {
	runThreadSweepChild(t, "idle")
}

func runThreadSweepChild(t *testing.T, mode string) {
	t.Helper()
	result := filepath.Join(t.TempDir(), "result.txt")
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childModeEnv+"="+mode, childResultEnv+"="+result)
	if out, err := cmd.CombinedOutput(); err != nil {
		reported, _ := os.ReadFile(result)
		t.Fatalf("lockdown child failed: %v\n%s\nreported: %s", err, out, reported)
	}
}

// newSuspendedThread creates an OS thread outside the Go runtime. The thread
// exists until endThread.
func newSuspendedThread() (windows.Handle, error) {
	h, _, err := procCreateThread.Call(0, 0, procExitThread.Addr(), 0, windows.CREATE_SUSPENDED, 0)
	if h == 0 {
		return 0, fmt.Errorf("CreateThread: %w", err)
	}
	return windows.Handle(h), nil
}

// endThread lets a thread of newSuspendedThread run to its end.
func endThread(thread windows.Handle) error {
	if _, err := windows.ResumeThread(thread); err != nil {
		return fmt.Errorf("ResumeThread: %w", err)
	}
	const limit = 10_000 // milliseconds
	if event, err := windows.WaitForSingleObject(thread, limit); event != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("the thread did not end in 10 s: event %#x: %v", event, err)
	}
	return nil
}

// waitForThreadToken waits until thread has a token, for at most tokenTimeLimit.
func waitForThreadToken(thread windows.Handle) error {
	start := time.Now()
	for {
		waited := time.Since(start)
		var token windows.Token
		err := windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &token)
		if err == nil {
			return token.Close()
		}
		if waited > tokenTimeLimit {
			return fmt.Errorf("no token after %v: %w", waited, err)
		}
		time.Sleep(time.Millisecond)
	}
}

func processHandleCount() (int, error) {
	var count uint32
	if ok, _, err := procGetProcessHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&count))); ok == 0 {
		return 0, fmt.Errorf("GetProcessHandleCount: %w", err)
	}
	return int(count), nil
}

func runManyThreadsChild() error {
	if _, err := Apply(Options{}); err != nil {
		return fmt.Errorf("Apply: %w", err)
	}
	var threads []windows.Handle
	for i := range 500 {
		thread, err := newSuspendedThread()
		if err != nil {
			return err
		}
		if i%2 == 0 {
			threads = append(threads, thread)
			continue
		}
		// Every second thread ends soon, some of them before their first visit.
		time.Sleep(time.Duration(i%4) * time.Millisecond)
		if err := endThread(thread); err != nil {
			return err
		}
		_ = windows.CloseHandle(thread)
	}
	for i, thread := range threads {
		if err := waitForThreadToken(thread); err != nil {
			return fmt.Errorf("thread %d: %w", i, err)
		}
	}

	before, err := processHandleCount()
	if err != nil {
		return err
	}
	for i := range 10 {
		peer := threads[i]
		if err := windows.SetThreadToken(&peer, 0); err != nil {
			return fmt.Errorf("SetThreadToken: %w", err)
		}
		if err := waitForThreadToken(threads[i]); err != nil {
			return fmt.Errorf("thread %d that lost its token: %w", i, err)
		}
	}
	after, err := processHandleCount()
	if err != nil {
		return err
	}
	// Each round needed a full visit of more than 250 threads.
	if after > before+250 {
		return fmt.Errorf("the visits of all threads left %d handles open", after-before)
	}
	return nil
}

func runEndOfLastThreadChild() error {
	if _, err := Apply(Options{}); err != nil {
		return fmt.Errorf("Apply: %w", err)
	}
	// Each round starts a thread after the end of the last thread.
	for round := range 8 {
		thread, err := newSuspendedThread()
		if err != nil {
			return err
		}
		if err := waitForThreadToken(thread); err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		if err := endThread(thread); err != nil {
			return err
		}
		_ = windows.CloseHandle(thread)
	}
	return nil
}

// runIdleChild compares the processor time of a process that only waits with a
// limit. It has no thread that the sweeper can open, and then an ended one.
func runIdleChild() error {
	if _, err := Apply(Options{}); err != nil {
		return fmt.Errorf("Apply: %w", err)
	}
	var list hostThreadList
	last := list.last()
	if last == 0 {
		return errors.New("last opens no thread from before the lockdown")
	}
	list.close(last)
	if err := waitForIdleSecond(); err != nil {
		return fmt.Errorf("before the first new thread: %w", err)
	}
	thread, err := newSuspendedThread()
	if err != nil {
		return err
	}
	if err := waitForThreadToken(thread); err != nil {
		return err
	}
	if err := endThread(thread); err != nil {
		return err
	}
	_ = windows.CloseHandle(thread)
	if err := waitForIdleSecond(); err != nil {
		return fmt.Errorf("after the end of the new thread: %w", err)
	}
	return nil
}

// waitForIdleSecond waits for a second in which the process uses less than 150 ms
// of processor time, for at most 10 s.
func waitForIdleSecond() error {
	const limit = 150 * time.Millisecond
	var used []time.Duration
	for range 10 {
		before, err := processorTime()
		if err != nil {
			return err
		}
		time.Sleep(time.Second)
		after, err := processorTime()
		if err != nil {
			return err
		}
		if after-before < limit {
			return nil
		}
		used = append(used, after-before)
	}
	return fmt.Errorf("the idle process used %v in each second, want less than %v", used, limit)
}

func processorTime() (time.Duration, error) {
	var created, ended, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &created, &ended, &kernel, &user); err != nil {
		return 0, fmt.Errorf("GetProcessTimes: %w", err)
	}
	ticks := func(t windows.Filetime) time.Duration {
		return time.Duration(uint64(t.HighDateTime)<<32|uint64(t.LowDateTime)) * 100
	}
	return ticks(kernel) + ticks(user), nil
}
