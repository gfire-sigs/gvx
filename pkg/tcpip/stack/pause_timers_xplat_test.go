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

package stack_test

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const (
	// timerHoldWindow is much longer than the timers in this file, so a timer
	// that is not held back fires inside the window.
	timerHoldWindow = 100 * time.Millisecond
	timerWait       = 10 * time.Second
)

// startTimer starts a short timer on the clock of s. The returned channel
// closes when the callback runs.
func startTimer(s *stack.Stack) <-chan struct{} {
	fired := make(chan struct{})
	s.Clock().AfterFunc(time.Millisecond, func() { close(fired) })
	return fired
}

func requireHeld(t *testing.T, fired <-chan struct{}, when string) {
	t.Helper()
	select {
	case <-fired:
		t.Fatalf("a timer callback ran %s", when)
	case <-time.After(timerHoldWindow):
	}
}

func requireFired(t *testing.T, fired <-chan struct{}, when string) {
	t.Helper()
	select {
	case <-fired:
	case <-time.After(timerWait):
		t.Fatalf("no timer callback ran %s", when)
	}
}

func TestPauseHoldsTimerCallbacks(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Destroy()

	for range 2 {
		s.Pause()
		fired := startTimer(s)
		requireHeld(t, fired, "while the stack was paused")
		s.Resume()
		requireFired(t, fired, "after Resume")
	}
}

func TestPauseWaitsForActiveTimerCallback(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Destroy()

	started := make(chan struct{})
	release := make(chan struct{})
	s.Clock().AfterFunc(0, func() {
		close(started)
		<-release
	})
	requireFired(t, started, "before Pause")

	paused := make(chan struct{})
	go func() {
		s.Pause()
		close(paused)
	}()
	select {
	case <-paused:
		close(release)
		t.Fatal("Pause returned while a timer callback was active")
	case <-time.After(timerHoldWindow):
	}
	close(release)
	requireFired(t, paused, "to end Pause after the active callback returned")
	s.Resume()
	requireFired(t, startTimer(s), "after Resume")
}

// bindChildren makes root pause and resume the stacks in children, as the root
// network namespace does for its child namespaces.
func bindChildren(root *stack.Stack, children *[]*stack.Stack) {
	root.SetChildStackCallbacks(
		func() {
			for _, child := range *children {
				child.Pause()
			}
		},
		func() {
			for _, child := range *children {
				child.Resume()
			}
		},
		func() {},
	)
}

func TestPauseHoldsTimersOfChildStackWithOwnClock(t *testing.T) {
	root := stack.New(stack.Options{})
	defer root.Destroy()
	child := stack.New(stack.Options{})
	defer child.Destroy()
	bindChildren(root, &[]*stack.Stack{child})

	root.Pause()
	fired := startTimer(child)
	requireHeld(t, fired, "on a child stack while the root stack was paused")
	root.Resume()
	requireFired(t, fired, "after the root stack resumed")
}

func TestPauseHoldsTimersOfChildStacksWithSharedClock(t *testing.T) {
	root := stack.New(stack.Options{})
	defer root.Destroy()
	kept := stack.New(stack.Options{Clock: root.Clock()})
	defer kept.Destroy()
	removed := stack.New(stack.Options{Clock: root.Clock()})
	defer removed.Destroy()
	children := []*stack.Stack{kept, removed}
	bindChildren(root, &children)

	root.Pause()
	fired := startTimer(kept)
	requireHeld(t, fired, "on a child stack while the root stack was paused")
	kept.Resume()
	requireHeld(t, fired, "after only a child stack resumed")

	// A namespace that goes away during the pause gets no Resume call.
	children = children[:1]
	root.Resume()
	requireFired(t, fired, "after the root stack resumed")
}

func TestResumeWithoutPauseKeepsTimersRunning(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Destroy()

	s.Resume()
	requireFired(t, startTimer(s), "after Resume without Pause")
	s.Pause()
	fired := startTimer(s)
	requireHeld(t, fired, "while the stack was paused")
	s.Resume()
	requireFired(t, fired, "after Resume")
}
