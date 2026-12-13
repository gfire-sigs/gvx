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
	"context"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// pollerGate parks the real poller goroutines inside consumeOnce busy
// sections. While armed is true, a poller entering a busy section reports on
// entered and waits for release.
type pollerGate struct {
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (g *pollerGate) hook() {
	if !g.armed.Load() {
		return
	}
	g.entered <- struct{}{}
	<-g.release
}

// park arms the gate, wakes an idle poller, and waits until a poller parks
// in the gate. The ring uses a 1 ms sq_thread_idle, so the poller reaches
// the idle phase, where a wake makes it call consumeOnce.
func (g *pollerGate) park(t *testing.T, sp *sqPoll, what string) {
	t.Helper()
	g.armed.Store(true)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		sp.wake()
		select {
		case <-g.entered:
			return
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s to enter a busy section", what)
		}
	}
}

// unpark disarms the gate and lets the parked poller continue.
func (g *pollerGate) unpark() {
	g.armed.Store(false)
	g.release <- struct{}{}
}

// TestSQPollStopAfterPauseRollbackKeepsPointersWhileResumedPollerRuns covers
// a pause that times out while poller 1 is busy, a rollback that starts
// poller 2 behind it, and poller 1 exiting after that. A stop while poller 2
// runs must not clear the creator pointers that poller 2 reads (M-7). They
// are cleared once the last poller exits.
func TestSQPollStopAfterPauseRollbackKeepsPointersWhileResumedPollerRuns(t *testing.T) {
	gate := &pollerGate{entered: make(chan struct{}), release: make(chan struct{})}

	ctx, k, _, _ := newTestEnv(t, "sqpoll-pause-rollback-stop")
	fdt := k.NewFDTable()
	defer fdt.DecRef(ctx)

	params := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL, SqThreadIdle: 1}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	defer fd.DecRef(ctx)
	ring, _ := FromFile(fd)
	sp := ring.sqPoll
	hook := gate.hook
	sp.busyHook.Store(&hook)
	sp.mu.Lock()
	sp.creatorFDTable = fdt
	done1 := sp.done
	sp.mu.Unlock()

	gate.park(t, sp, "poller 1")
	if err := ring.pauseSQPollUntil(context.Background(), time.Now().Add(20*time.Millisecond)); err == nil {
		t.Fatal("pauseSQPollUntil with poller 1 busy = nil, want a timeout")
	}
	ring.resumeSQPoll()
	sp.mu.Lock()
	done2 := sp.done
	sp.mu.Unlock()

	gate.unpark()
	select {
	case <-done1:
	case <-time.After(5 * time.Second):
		t.Fatal("poller 1 did not exit after the rolled-back pause")
	}
	gate.park(t, sp, "poller 2")

	ring.stopSQPollNoWait()
	sp.mu.Lock()
	got := sp.creatorFDTable
	sp.mu.Unlock()
	gate.unpark()
	if got == nil {
		t.Fatal("stop cleared the creator FDTable while the resumed poller 2 still ran its busy section")
	}

	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("poller 2 did not exit after the stop")
	}
	sp.mu.Lock()
	got = sp.creatorFDTable
	sp.mu.Unlock()
	if got != nil {
		t.Fatal("creator FDTable still set after the last poller exited")
	}
}
