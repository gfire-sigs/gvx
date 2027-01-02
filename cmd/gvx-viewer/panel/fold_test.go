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

package panel

import (
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

// foldStates is the answer of a guest that folds. The number of its state and the size of its screen follow.
const foldStates = "DeviceState{identifier=0, name='OPENED'},\nDeviceState{identifier=1, name='HALF_OPENED'},\nDeviceState{identifier=2, name='CLOSED'},\n"

// folding returns a server whose guest folds. rest is the end of the answer.
func folding(rest string) *fakeServer {
	s := newServer()
	s.commands["sh"] = func(p *process) (int, string) { p.write(foldStates + rest); return 0, "" }
	return s
}

// The panel shows the posture of a guest that folds, and it changes the posture. Android forgets the state of
// a closed device at a restart, so the panel sets the state again.
func TestFold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("0\nPhysical size: 2208x1840\nOverride size: 1080x2092\n")
		b := start(t, s)
		b.requests("cmd device_state state 2")
		if v := b.View(); v.Posture != "Closed" || v.Status != "" {
			t.Errorf("at the start, the posture is %q with the status %q, want Closed and no status", v.Posture, v.Status)
		}
		for _, p := range android.Postures {
			b.SetPosture(p)
			b.wait(0)
			b.status("Posture: done", "")
			if got := b.View().Posture; got != p.Name {
				t.Errorf("the posture is %q, want %q", got, p.Name)
			}
		}
		b.requests("cmd device_state state 2", "wm size 1080x2092", "wm density 420",
			"cmd device_state state 1", "wm size reset", "wm density reset", "cmd device_state state 0", "wm size reset", "wm density reset")
		s.set("wm", fails("no window manager"))
		b.SetPosture(android.Postures[0])
		b.wait(0)
		b.status("Posture: no window manager", "")
		if got := b.View().Posture; got != "Open" {
			t.Errorf("after a failure, the posture is %q, want Open", got)
		}
	})
}

// After a failure of the question, the panel asks again each second.
func TestFoldAfterFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("0\n")
		answer := s.commands["sh"]
		questions := 0
		s.commands["sh"] = func(*process) (int, string) { questions++; return 1, "no window manager" }
		b := start(t, s)
		b.wait(10*stateRetry - 1)
		if questions != 10 {
			t.Errorf("the panel asked %d times in 10 s, want 10", questions)
		}
		s.set("sh", answer)
		b.wait(stateRetry)
		if got := b.View().Posture; got != "Open" {
			t.Errorf("after the failure, the posture is %q, want Open", got)
		}
	})
}

// When the panel finds a lost connection, it asks again after the next start of Android. It then gives a
// closed device its state again.
func TestFoldAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("0\n")
		b := start(t, s)
		b.SetPosture(android.Postures[0])
		b.wait(0)
		s.stop()
		b.Key(android.Keys[0]) // the panel finds the lost connection
		b.wait(0)
		s.take()
		s.set("sh", folding("0\nOverride size: 1080x2092\n").commands["sh"])
		s.setBoot("")
		s.restart()
		b.wait(5 * stateRetry)
		b.requests()
		s.setBoot("1\n")
		b.wait(2 * stateRetry)
		b.requests("cmd device_state state 2")
		if got := b.View().Posture; got != "Closed" {
			t.Errorf("after the restart, the posture is %q, want Closed", got)
		}
	})
}

// The start of the panel does not change a device that has its state and its size.
func TestFoldWithoutChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for now, want := range map[string]string{"0\n": "Open", "1\n": "Half open", "2\nOverride size: 1080x2092\n": "Closed", "3\n": "Open"} {
			b := start(t, folding("DeviceState{identifier=3, name='TENT'},\n"+now))
			b.requests()
			if got := b.View().Posture; got != want {
				t.Errorf("after the answer %q, the posture is %q, want %q", now, got, want)
			}
		}
	})
}

// The sizes of the screen are off until the panel knows whether the guest folds.
func TestSizesDuringQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("0\n")
		answer := s.commands["sh"]
		s.commands["sh"] = func(p *process) (int, string) { p.sleep(time.Second); return answer(p) }
		b := start(t, s)
		b.SetProfile(android.Profiles[1])
		b.wait(time.Second)
		b.requests()
		if v := b.View(); v.Posture != "Open" || v.Profile != "" || !v.On[ControlProfile] {
			t.Errorf("after the answer, the view is %+v, want the posture Open and no profile", v)
		}
	})
}

// After a failure, the user can use the controls until the next question. The posture is known also when only
// the command for the state failed, and a close does not wait for the next question.
func TestFoldBetweenQuestions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("0\nOverride size: 1080x2092\n")
		s.commands["cmd"] = fails("no state")
		b := start(t, s)
		b.wait(stateRetry / 2)
		b.allOn()
		if got := b.View().Posture; got != "Closed" {
			t.Errorf("after the failure of the command, the posture is %q, want Closed", got)
		}
		began := time.Now()
		if err := b.Finish(); err != nil || time.Since(began) != 0 {
			t.Errorf("the close returned %v after %v, want no error at once", err, time.Since(began))
		}
	})
}

// After a new connection, the question waits for the end of a change of the screen.
func TestQuestionAfterChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("0\n")
		s.commands["wm"] = func(p *process) (int, string) { p.sleep(5 * time.Second); return 0, "" }
		b := start(t, s)
		b.SetPosture(android.Postures[1])
		b.wait(0)
		s.drops = 2
		b.Key(android.Keys[0]) // the panel finds the lost connection
		b.wait(9 * time.Second)
		b.only(true, "the change runs", ControlProfile)
		s.set("sh", folding("2\n").commands["sh"])
		b.wait(2 * time.Second)
		b.allOn()
		if got := b.View().Posture; got != "Closed" {
			t.Errorf("after the change, the posture is %q, want Closed", got)
		}
	})
}

// A guest that does not fold has no posture, and nothing changes its screen.
func TestNoFold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.SetPosture(android.Postures[0])
		b.wait(0)
		b.requests()
		if v := b.View(); v.Posture != "" || v.Status != "" {
			t.Errorf("the posture is %q and the status is %q, want none", v.Posture, v.Status)
		}
	})
}

// When the connection ends during the question, the panel asks again after the next connection.
func TestFoldAfterLostConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := folding("1\n")
		answer := s.commands["sh"]
		s.commands["sh"] = endless
		b := start(t, s)
		s.stop()
		b.wait(0)
		b.Key(android.Keys[0]) // the panel finds the lost connection
		b.wait(0)
		s.set("sh", answer)
		s.restart()
		b.wait(2 * time.Second)
		if got := b.View().Posture; got != "Half open" {
			t.Errorf("the posture is %q, want Half open", got)
		}
	})
}
