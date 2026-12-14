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

package futex

import (
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
)

type fakeTarget struct {
	Target
	mu    sync.Mutex
	words map[hostarch.Addr]*atomic.Uint32
}

func newFakeTarget() *fakeTarget {
	return &fakeTarget{
		words: make(map[hostarch.Addr]*atomic.Uint32),
	}
}

func (f *fakeTarget) word(addr hostarch.Addr) *atomic.Uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.words[addr]
	if w == nil {
		w = &atomic.Uint32{}
		f.words[addr] = w
	}
	return w
}

func (f *fakeTarget) LoadUint32(addr hostarch.Addr) (uint32, error) {
	return f.word(addr).Load(), nil
}

func (f *fakeTarget) SwapUint32(addr hostarch.Addr, val uint32) (uint32, error) {
	return f.word(addr).Swap(val), nil
}

func (f *fakeTarget) CompareAndSwapUint32(addr hostarch.Addr, old, new uint32) (uint32, error) {
	w := f.word(addr)
	for {
		cur := w.Load()
		if cur != old {
			return cur, nil
		}
		if w.CompareAndSwap(old, new) {
			return old, nil
		}
	}
}

func (f *fakeTarget) GetSharedKey(addr hostarch.Addr) (Key, error) {
	return Key{Kind: KindSharedPrivate, Offset: uint64(addr)}, nil
}

// TestCompleteWaitPreservesConcurrentWake verifies that CompleteWait reports
// success when a waker placed a token in w.C while Block returned an error.
func TestCompleteWaitPreservesConcurrentWake(t *testing.T) {
	const addr hostarch.Addr = 0x1000
	const mask uint32 = 0xdeadbeef

	for _, tc := range []struct {
		name     string
		blockErr error
	}{
		{name: "interrupted_after_wake", blockErr: linuxerr.ErrInterrupted},
		{name: "timed_out_after_wake", blockErr: linuxerr.ETIMEDOUT},
		{name: "normal_wake", blockErr: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager()
			target := newFakeTarget()
			w := NewWaiter()

			if err := m.WaitPrepare(w, target, addr, true, 0, mask); err != nil {
				t.Fatalf("WaitPrepare: %v", err)
			}
			n, err := m.Wake(target, addr, true, mask, 1)
			if err != nil || n != 1 {
				t.Fatalf("Wake = (%d, %v); want (1, nil)", n, err)
			}
			if tc.blockErr == nil {
				<-w.C
			}
			if !m.CompleteWait(w, target, tc.blockErr) {
				t.Fatalf("CompleteWait(%v) = false; want true after wake", tc.blockErr)
			}
			if len(w.C) != 0 {
				t.Fatalf("w.C still has %d unread tokens after CompleteWait", len(w.C))
			}
		})
	}
}

// TestCompleteWaitUnqueuesWhenNotWoken verifies that CompleteWait removes the
// waiter and leaves w.C empty when no concurrent wake occurred.
func TestCompleteWaitUnqueuesWhenNotWoken(t *testing.T) {
	const addr hostarch.Addr = 0x2000
	const mask uint32 = 0xdeadbeef

	for _, blockErr := range []error{linuxerr.ErrInterrupted, linuxerr.ETIMEDOUT} {
		m := NewManager()
		target := newFakeTarget()
		w := NewWaiter()

		if err := m.WaitPrepare(w, target, addr, true, 0, mask); err != nil {
			t.Fatalf("WaitPrepare: %v", err)
		}
		if m.CompleteWait(w, target, blockErr) {
			t.Fatalf("CompleteWait(%v) = true without wake; want false", blockErr)
		}
		if len(w.C) != 0 {
			t.Fatalf("w.C still has %d unread tokens after CompleteWait", len(w.C))
		}
		n, err := m.Wake(target, addr, true, mask, 1)
		if err != nil || n != 0 {
			t.Fatalf("Wake after CompleteWait = (%d, %v); want (0, nil)", n, err)
		}
	}
}

// TestCompleteWaitPreservesPIOwnershipOnRace verifies that CompleteWait reports
// acquired ownership after UnlockPI even when Block returned an error.
func TestCompleteWaitPreservesPIOwnershipOnRace(t *testing.T) {
	const addr hostarch.Addr = 0x3000
	const ownerTID uint32 = 101
	const waiterTID uint32 = 202

	for _, blockErr := range []error{linuxerr.ErrInterrupted, linuxerr.ETIMEDOUT} {
		m := NewManager()
		target := newFakeTarget()
		ownerWaiter := NewWaiter()
		locked, err := m.LockPI(ownerWaiter, target, addr, ownerTID, true, false)
		if err != nil || !locked {
			t.Fatalf("owner LockPI = (%v, %v); want (true, nil)", locked, err)
		}

		waiter := NewWaiter()
		locked, err = m.LockPI(waiter, target, addr, waiterTID, true, false)
		if err != nil || locked {
			t.Fatalf("waiter LockPI = (%v, %v); want (false, nil)", locked, err)
		}

		if err := m.UnlockPI(target, addr, ownerTID, true); err != nil {
			t.Fatalf("UnlockPI: %v", err)
		}
		if !m.CompleteWait(waiter, target, blockErr) {
			t.Fatalf("CompleteWait(PI, %v) = false; want true after ownership transfer", blockErr)
		}
		if got := target.word(addr).Load(); got != waiterTID {
			t.Fatalf("PI word = %d; want %d", got, waiterTID)
		}
		if len(waiter.C) != 0 {
			t.Fatalf("waiter.C still has %d unread tokens", len(waiter.C))
		}
	}
}

// TestCompleteWaitConcurrentWakeAndRequeueRace verifies under -race that every
// Wake count matches a waiter observing CompleteWait == true.
func TestCompleteWaitConcurrentWakeAndRequeueRace(t *testing.T) {
	const addr1 hostarch.Addr = 0x4000
	const addr2 hostarch.Addr = 0x4004
	const mask uint32 = 0xffffffff
	const iterations = 500

	m := NewManager()
	target := newFakeTarget()
	w := NewWaiter()

	var wakeTotal atomic.Int64
	var completedTotal atomic.Int64

	for i := range iterations {
		if err := m.WaitPrepare(w, target, addr1, true, 0, mask); err != nil {
			t.Fatalf("iter %d: WaitPrepare: %v", i, err)
		}

		start := make(chan struct{})
		errCh := make(chan error, 3)
		var ready sync.WaitGroup
		var wg sync.WaitGroup
		ready.Add(3)
		wg.Add(3)
		spawnRequeue := func() {
			go func() {
				defer wg.Done()
				ready.Done()
				<-start
				if _, err := m.Requeue(target, addr1, addr2, true, 0, 1); err != nil {
					errCh <- err
				}
			}()
		}
		spawnWake := func() {
			go func() {
				defer wg.Done()
				ready.Done()
				<-start
				n1, err := m.Wake(target, addr1, true, mask, 1)
				if err != nil {
					errCh <- err
					return
				}
				n2, err := m.Wake(target, addr2, true, mask, 1)
				if err != nil {
					errCh <- err
					return
				}
				wakeTotal.Add(int64(n1 + n2))
			}()
		}
		spawnComplete := func() {
			go func() {
				defer wg.Done()
				ready.Done()
				<-start
				if m.CompleteWait(w, target, linuxerr.ErrInterrupted) {
					completedTotal.Add(1)
				}
			}()
		}
		spawnRequeue()
		if i%2 == 0 {
			spawnWake()
			spawnComplete()
		} else {
			spawnComplete()
			spawnWake()
		}
		ready.Wait()
		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("iter %d: concurrent futex op failed: %v", i, err)
		}
		if len(w.C) != 0 {
			t.Fatalf("iter %d: w.C still has %d unread tokens", i, len(w.C))
		}
	}

	if wakeTotal.Load() == 0 {
		t.Fatal("wakeTotal = 0; concurrent Wake never raced ahead of CompleteWait")
	}
	if wakeTotal.Load() != completedTotal.Load() {
		t.Fatalf("wake count %d != completed wakeup count %d (lost wakeups)", wakeTotal.Load(), completedTotal.Load())
	}
}
