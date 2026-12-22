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

package netbackend

import (
	"bytes"
	"context"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// maxStdClockStep is the largest step that NowMonotonic may take between two
// readings that differ. A host timer interrupt makes a step of 0.3 ms to 15.6 ms,
// which is too coarse for TCP loss detection.
const maxStdClockStep = 100 * time.Microsecond

// TestStdClockMonotonicStepIsFine checks that NowMonotonic changes in steps
// that are finer than one timer interrupt. A Windows host that returns the
// interrupt time lets two events of one burst share one timestamp, and RACK
// then marks every outstanding segment as lost for each acknowledgement.
func TestStdClockMonotonicStepIsFine(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Close()
	clock := s.Clock()
	const wantSteps = 50
	deadline := time.Now().Add(5 * time.Second)
	prev := clock.NowMonotonic()
	smallest := time.Duration(-1)
	steps := 0
	for steps < wantSteps && time.Now().Before(deadline) {
		cur := clock.NowMonotonic()
		if cur.Before(prev) {
			t.Fatalf("NowMonotonic went back from %v to %v", prev, cur)
		}
		if cur != prev {
			steps++
			if step := cur.Sub(prev); smallest < 0 || step < smallest {
				smallest = step
			}
			prev = cur
		}
	}
	if steps < wantSteps {
		t.Fatalf("NowMonotonic changed %d times in 5s, want %d", steps, wantSteps)
	}
	if smallest > maxStdClockStep {
		t.Fatalf("smallest step of NowMonotonic = %v, want at most %v", smallest, maxStdClockStep)
	}
}

// TestStdClockMonotonicRate checks that NowMonotonic advances at the rate of
// the time package. Each NowMonotonic reading sits between two time.Now calls
// so preemption widens the expected interval instead of failing the test.
func TestStdClockMonotonicRate(t *testing.T) {
	const goClockStep = 20 * time.Millisecond
	s := stack.New(stack.Options{})
	defer s.Close()
	clock := s.Clock()
	tStart0 := time.Now()
	cStart := clock.NowMonotonic()
	tStart1 := time.Now()
	time.Sleep(100 * time.Millisecond)
	tEnd0 := time.Now()
	cEnd := clock.NowMonotonic()
	tEnd1 := time.Now()

	gotClock := cEnd.Sub(cStart)
	minTime := tEnd0.Sub(tStart1)
	maxTime := tEnd1.Sub(tStart0)
	if gotClock < minTime-goClockStep || gotClock > maxTime+goClockStep {
		t.Fatalf("NowMonotonic advanced %v outside runtime interval [%v, %v] with step %v",
			gotClock, minTime, maxTime, goClockStep)
	}
}

func TestHostClockSurvivesSaveLoad(t *testing.T) {
	for _, tc := range []struct {
		name  string
		clock tcpip.Clock
	}{
		{name: "hostClock", clock: tcpip.NewHostClock()},
		{name: "legacyStdClock", clock: tcpip.NewStdClock()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := tc.clock
			time.Sleep(10 * time.Millisecond)
			beforeSave := clock.NowMonotonic()

			var buf bytes.Buffer
			ctx := context.Background()
			if _, err := state.Save(ctx, &buf, &clock); err != nil {
				t.Fatalf("state.Save: %v", err)
			}

			var restored tcpip.Clock
			if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			afterLoad := restored.NowMonotonic()
			if afterLoad.Before(beforeSave) {
				t.Fatalf("restored NowMonotonic = %v, went back before saved %v", afterLoad, beforeSave)
			}
			if jump := afterLoad.Sub(beforeSave); jump > 5*time.Second {
				t.Fatalf("restored NowMonotonic jumped forward by %v (possible uninitialized baseTicks)", jump)
			}
		})
	}
}

func TestStackOptionsClockShared(t *testing.T) {
	shared := tcpip.NewHostClock()
	s1, err := NewLoopbackStack(StackOptions{Clock: shared})
	if err != nil {
		t.Fatalf("NewLoopbackStack(s1): %v", err)
	}
	defer s1.Destroy()
	s2, err := NewLoopbackStack(StackOptions{Clock: shared})
	if err != nil {
		t.Fatalf("NewLoopbackStack(s2): %v", err)
	}
	defer s2.Destroy()

	if s1.Clock() != shared || s2.Clock() != shared {
		t.Fatalf("stacks did not adopt StackOptions.Clock: s1=%p s2=%p want=%p", s1.Clock(), s2.Clock(), shared)
	}

	fired := make(chan struct{}, 1)
	s1.Pause()
	defer s1.Resume()
	tm := s2.Clock().AfterFunc(0, func() { fired <- struct{}{} })
	defer tm.Stop()

	quiet := time.NewTimer(25 * time.Millisecond)
	defer quiet.Stop()
	select {
	case <-fired:
		t.Fatal("s2 timer fired while shared clock was paused by s1")
	case <-quiet.C:
	}

	s1.Resume()
	wait := time.NewTimer(3 * time.Second)
	defer wait.Stop()
	select {
	case <-fired:
	case <-wait.C:
		t.Fatal("timed out waiting for s2 timer after s1.Resume")
	}
}
