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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

func TestStateOfGuest(t *testing.T) {
	const exec, pause = "ctrl: the socket does not allow exec: the policy of the socket refuses it", "Pause"
	for _, tt := range []struct {
		name    string
		boot    string
		paused  bool
		refused string
		state   string
		guest   bool   // the guest actions are on
		sandbox string // the text of the pause button when it is on
	}{
		{"ready", "1\n", false, "", "", true, pause},
		{"the boot runs", "\n", false, "", "Android starts", false, pause},
		{"no getprop", "", false, "", "The guest is not Android", false, pause},
		{"paused", "1\n", true, "", "Paused", false, "Continue"},
		{"the socket refuses a pause", "1\n", false, ctrl.CapPause, "", true, ""},
		{"the socket refuses commands", "1\n", false, ctrl.CapExec, exec, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.boot, s.paused, s.refused = tt.boot, tt.paused, tt.refused
				b := start(t, s)
				b.status("", tt.state)
				v := b.View()
				for c := range v.On {
					want := tt.guest
					if Control(c) == ControlSandbox {
						want = tt.sandbox != ""
					}
					if v.On[c] != want {
						t.Errorf("the control %d is on: %v, want %v", c, v.On[c], want)
					}
				}
				if tt.sandbox != "" && v.Sandbox != tt.sandbox {
					t.Errorf("the pause button is %q, want %q", v.Sandbox, tt.sandbox)
				}
			})
		})
	}
}

// Without the speed of the network, the commands of the guest do not run. A refusal of one capability
// keeps the other actions.
func TestNetworkRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.refused = ctrl.CapNetwork
		b := start(t, s)
		b.SetNetwork(android.Networks[1])
		b.wait(0)
		b.requests()
		b.status("Network: ctrl: the socket does not allow resource.network: the policy of the socket refuses it", "")
		b.allOn()

		// The airplane mode needs no such right, and so does its end.
		b.SetNetwork(android.Networks[len(android.Networks)-1])
		b.wait(0)
		b.requests(airplaneCall+"enable", linkCall+"down")
		b.SetNetwork(android.Networks[0])
		b.wait(0)
		b.requests(linkCall+"up", airplaneCall+"disable")
		b.status("Network: done", "")
	})
}

// A version of gvx that cannot make the network slow answers, so the other actions stay on.
func TestNetworkOldVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.network = ctrl.ErrOldVersion
		s.commands["getprop"] = func(p *process) (int, string) { p.sleep(200 * time.Millisecond); p.write("1\n"); return 0, "" }
		b := start(t, s)
		b.wait(time.Second)
		b.SetNetwork(android.Networks[1])
		b.wait(0)
		b.status("Network: "+ctrl.ErrOldVersion.Error(), "")
		b.allOn()
	})
}

// The panel reads the state each second until Android is ready, and then no more. The
// first good answer starts the removal of the old recordings, one time only.
func TestStateReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.boot = "\n"
		s.commands["find"] = fails("find: no\n")
		b := start(t, s)
		calls := func() (reads, finds int) {
			for _, c := range s.calls {
				if c == stateCall {
					reads++
				}
				if c == strings.Join(android.CleanRecordingsCommand(), " ") {
					finds++
				}
			}
			return reads, finds
		}
		b.wait(3 * time.Second)
		if reads, finds := calls(); reads != 4 || finds != 0 {
			t.Errorf("after 3 s of the boot: %d reads and %d removals, want 4 and 0", reads, finds)
		}
		s.setBoot("1\n")
		b.wait(time.Second)
		b.allOn()
		b.wait(time.Minute)
		if reads, finds := calls(); reads != 5 || finds != 1 {
			t.Errorf("after the boot: %d reads and %d removals, want 5 and 1", reads, finds)
		}
		b.status("", "")
	})
}

func TestServerEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["screencap"] = endless
		b := start(t, s)
		b.Screenshot()
		b.wait(0)
		s.stop()
		b.wait(0)
		b.allOff()
		b.status("Screenshot: ctrl: read the reply: EOF", "ctrl: connect: connection refused")
		b.files(nil)
		b.wait(5 * time.Second)
		b.allOff()
		s.restart()
		b.wait(time.Second)
		b.allOn()
		b.status("Screenshot: ctrl: read the reply: EOF", "")
	})
}

func TestScreenshot(t *testing.T) {
	png := string(pngStart) + "pixels"
	for _, tt := range []struct {
		name  string
		run   fakeCommand // nil for the screenshot of the server
		error string      // empty for a file
	}{
		{"good", nil, ""},
		{"the command fails", fails("\nbad\x1b[31m \xe2\x80\xaedisplay\r\n\nid\n"), "bad[31m display id"},
		{"no text", func(p *process) (int, string) { p.write(png); return 3, "" }, "exit code 3"},
		{"another start", func(p *process) (int, string) { p.write("GIF89a.."); return 0, "" }, "the answer of the guest is not a PNG file"},
		{"a short file", func(p *process) (int, string) { p.write("\x89PNG"); return 0, "" }, "the answer of the guest is not a PNG file"},
		{"small parts", func(p *process) (int, string) {
			for i := range len(png) {
				p.write(png[i : i+1])
			}
			return 0, ""
		}, ""},
		{"above the size limit", func(p *process) (int, string) {
			p.write(png)
			p.write(strings.Repeat("x", 64<<20-len(png)+1))
			return 0, ""
		}, "the answer is above the size limit"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				if tt.run != nil {
					s.commands["screencap"] = tt.run
				}
				b := start(t, s)
				b.Screenshot()
				file := name("screenshot-", ".png")
				b.wait(0)
				b.requests("screencap -p")
				b.allOn()
				if tt.error != "" {
					b.status("Screenshot: "+tt.error, "")
					b.files(nil)
					return
				}
				b.status("Screenshot: "+filepath.Join(b.dir, file), "")
				b.files(map[string]string{file: png})
			})
		})
	}
}

// A command that does not end gives an error after its time limit. Only its own control
// is off until then, and the next press works.
func TestEndlessScreenshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		good := s.commands["screencap"]
		s.commands["screencap"] = endless
		b := start(t, s)
		b.Screenshot()
		b.wait(29 * time.Second)
		b.only(true, "a screenshot runs", ControlScreenshot)
		b.requests("screencap -p")
		b.Key(android.Keys[3])
		b.wait(0)
		b.requests("input keyevent 4")
		b.status("Back: done", "")
		b.Screenshot() // it has no effect
		b.wait(time.Second)
		b.requests()
		b.status("Screenshot: no answer in 30 s", "")
		b.allOn()
		b.files(nil)
		if s.kills != 1 {
			t.Errorf("%d commands got SIGKILL, want 1", s.kills)
		}
		s.commands["screencap"] = good
		b.Screenshot()
		file := name("screenshot-", ".png")
		b.wait(0)
		b.status("Screenshot: "+filepath.Join(b.dir, file), "")
	})
}

// Two panels that take a screenshot at the same time make two complete files.
func TestTwoWriters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s [2]*fakeServer
		var b [2]*bench
		for i := range s {
			s[i] = newServer()
			s[i].commands["screencap"] = func(p *process) (int, string) {
				p.write(string(pngStart))
				for range 100 {
					p.sleep(time.Millisecond)
					p.write(fmt.Sprintf("panel %d,", i))
				}
				return 0, ""
			}
			b[i] = start(t, s[i])
		}
		b[1].dir, b[1].Runner.dir = b[0].dir, b[0].dir
		b[0].Screenshot()
		b[1].Screenshot()
		first := name("screenshot-", ".png")
		second := strings.TrimSuffix(first, ".png") + "-2.png"
		b[0].wait(time.Second)
		text := func(i int) string { return string(pngStart) + strings.Repeat(fmt.Sprintf("panel %d,", i), 100) }
		want := map[string]string{first: text(0), second: text(1)}
		if strings.HasSuffix(b[0].View().Status, "-2.png") {
			want = map[string]string{first: text(1), second: text(0)}
		}
		b[0].files(want)
	})
}

// A folder that cannot exist gives an error, and the guest gets no command.
func TestNoFolder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		b := start(t, s)
		b.Runner.dir = filepath.Join(b.dir, "file")
		if err := os.WriteFile(b.Runner.dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		b.Screenshot()
		b.wait(0)
		b.requests()
		b.allOn()
		if v := b.View(); !strings.HasPrefix(v.Status, "Screenshot: mkdir ") {
			t.Errorf("the status is %q", v.Status)
		}
	})
}

// At most 8 presses wait for the running one, and the panel drops a further press.
func TestKeyQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		release := make(chan struct{})
		s.commands["input"] = func(*process) (int, string) { <-release; return 0, "" }
		b := start(t, s)
		var want []string
		for i := range 10 {
			k := android.Keys[i%len(android.Keys)]
			b.Key(k)
			if i < 9 {
				want = append(want, strings.Join(k.Commands()[0].Argv, " "))
			}
		}
		b.wait(time.Second)
		b.allOn()
		b.requests(want[0])
		close(release)
		b.wait(0)
		b.requests(want[1:]...)
	})
}

// A pause of another program drops the presses that wait.
func TestKeysAfterPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		release := make(chan struct{})
		s.commands["input"] = func(*process) (int, string) { <-release; return 0, "" }
		b := start(t, s)
		for range 5 {
			b.Key(android.Keys[0])
		}
		b.wait(0)
		s.setPaused(true)
		close(release)
		b.wait(0)
		b.requests("input keyevent 26", "input keyevent 26")
		b.status("Power: the sandbox is paused", "Paused")
		s.setPaused(false)
		b.wait(time.Minute)
		b.requests()
		b.allOn()
	})
}

// The commands of an action stop at the first failure. The removal of a provider that is
// absent is no failure.
func TestCommandFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["cmd"] = func(p *process) (int, string) {
			switch p.argv[3] {
			case "remove-test-provider":
				return 1, "no provider\n"
			case "set-test-provider-enabled":
				p.write("not allowed\n")
				return 255, "\n"
			}
			return 0, ""
		}
		b := start(t, s)
		b.SetLocation("1", "2")
		b.wait(0)
		b.requests("cmd location providers remove-test-provider gps",
			"cmd location providers add-test-provider gps",
			"cmd location providers set-test-provider-enabled gps true")
		b.status("Location: not allowed", "")
	})
}

// A text that is not a number gives a message, and no command runs.
func TestBadInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		for _, tt := range []struct {
			press  func()
			status string
		}{
			{func() { b.SetLocation("91", "0") }, "Location: the latitude must be a number from -90 to 90"},
			{func() { b.SetLocation("0", "$(reboot)") }, "Location: the longitude must be a number from -180 to 180"},
			{func() { b.SetBattery("", android.Charges[0]) }, "Battery: the level must be a whole number from 1 to 100"},
			{func() { b.SetBattery("5", android.Charge{}) }, "Battery: unknown state of the battery"},
		} {
			tt.press()
			b.wait(0)
			b.status(tt.status, "")
			b.requests()
		}
	})
}

func TestNoRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["dumpsys"] = nil
		b := start(t, s)
		b.Turn("Rotate left", android.TurnLeft)
		b.wait(0)
		b.requests("dumpsys window displays")
		b.status("Rotate left: the guest gave no rotation", "")
	})
}

// A close ends each request at once, and it removes the incomplete file.
func TestCloseDuringScreenshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["screencap"] = func(p *process) (int, string) { p.write(string(pngStart)); return endless(p) }
		s.commands["wm"] = endless
		b := start(t, s)
		b.Screenshot()
		b.wait(0)
		b.SetProfile(android.Profiles[1])
		b.wait(time.Second)
		b.Close()
		b.wait(0)
		if !b.ended() {
			t.Error("the panel did not end at once")
		}
		b.files(nil)
		if s.open != 0 || s.kills != 2 {
			t.Errorf("%d connections are open and %d commands got SIGKILL, want 0 and 2", s.open, s.kills)
		}
		b.requests("screencap -p", "wm size 1080x2400")
		b.Screenshot()
		b.Key(android.Keys[0])
		b.Record()
		b.Sandbox()
		b.wait(time.Second)
		b.requests()
	})
}

// A dial that ends after the close starts no request.
func TestCloseDuringDial(t *testing.T) {
	for _, press := range []struct {
		name string
		do   func(r *Runner)
	}{
		{"screenshot", (*Runner).Screenshot},
		{"record", (*Runner).Record},
		{"route", func(r *Runner) { r.PlayRoute(track(0), 1) }},
		{"bug report", (*Runner).Report},
		{"pause", (*Runner).Sandbox},
	} {
		t.Run(press.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				b := start(t, s)
				b.wait(0)
				b.Runner.dial = func(capabilities ...string) (Conn, error) {
					time.Sleep(time.Second)
					return s.dial(capabilities...)
				}
				press.do(b.Runner)
				b.Close()
				b.wait(time.Second)
				b.requests()
				b.files(nil)
				if s.open != 0 || !b.ended() {
					t.Errorf("%d connections are open, and the panel ended: %v; want 0 and true", s.open, b.ended())
				}
			})
		})
	}
}

// The screenshot finds a pause of another program. The panel shows it, and its close
// does not end it.
func TestPauseOfAnotherProgram(t *testing.T) {
	for _, press := range []struct {
		name, request, status string
		do                    func(r *Runner)
	}{
		{"screenshot", "screencap -p", "Screenshot: the sandbox is paused", (*Runner).Screenshot},
		{"pause", pauseCall, "Pause: the sandbox is paused", (*Runner).Sandbox},
	} {
		for _, continues := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, continue %v", press.name, continues), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := newServer()
					b := start(t, s)
					s.setPaused(true)
					press.do(b.Runner)
					b.wait(0)
					b.status(press.status, "Paused")
					b.only(false, "another program paused the sandbox", ControlSandbox)
					if text := b.View().Sandbox; text != "Continue" {
						t.Errorf("the pause button is %q, want Continue", text)
					}
					b.requests(press.request)
					b.files(nil)
					if continues {
						s.setPaused(false)
						b.wait(time.Second)
						b.allOn()
						return
					}
					b.wait(10 * time.Second)
					b.Close()
					b.wait(0)
					b.requests()
					if !b.ended() || !s.paused {
						t.Errorf("the panel ended: %v, and the sandbox is paused: %v; want both", b.ended(), s.paused)
					}
				})
			})
		}
	}
}

func TestPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		b := start(t, s)
		b.Sandbox()
		b.wait(0)
		b.status("Pause: done", "Paused")
		b.only(false, "the panel paused the sandbox", ControlSandbox)
		b.Sandbox()
		b.wait(0)
		b.status("Continue: done", "")
		b.allOn()
		b.requests(pauseCall, unpauseCall)
		// Another program continues the sandbox first.
		b.Sandbox()
		b.wait(500 * time.Millisecond)
		s.setPaused(false)
		b.Sandbox()
		b.wait(0)
		b.status("Continue: done", "")
		b.allOn()
		b.requests(pauseCall, unpauseCall)
		// The panel has no pause now, so a later one belongs to another program.
		s.setPaused(true)
		b.Close()
		b.wait(0)
		b.requests()
	})
}

// A read of the state that started before a pause has an old answer. It does not hide the
// pause, and the close still continues the sandbox.
func TestOldAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		answer := "\n"
		s.commands["getprop"] = func(p *process) (int, string) {
			p.sleep(500 * time.Millisecond)
			p.write(answer)
			answer = "1\n"
			return 0, ""
		}
		b := start(t, s)
		b.wait(1600 * time.Millisecond) // the second read runs from 1.5 s to 2 s
		b.status("", "Android starts")
		b.Sandbox()
		b.wait(300 * time.Millisecond)
		b.status("Pause: done", "Paused")
		b.wait(200 * time.Millisecond)
		b.status("Pause: done", "Paused")
		b.Close()
		b.wait(0)
		b.requests(pauseCall, unpauseCall)
	})
}

// A close continues the pause of the panel, also when the reply to the pause comes later.
func TestCloseDuringPause(t *testing.T) {
	for _, wait := range []time.Duration{0, 5 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			s := newServer()
			s.replyIn = 2 * time.Second
			b := start(t, s)
			b.Sandbox()
			b.wait(wait)
			b.Close()
			b.wait(0)
			if b.ended() {
				t.Error("the panel ended before the sandbox continues")
			}
			b.wait(4 * time.Second)
			b.requests(pauseCall, unpauseCall)
			if !b.ended() || s.paused {
				t.Errorf("the panel ended: %v, and the sandbox is paused: %v; want true and false", b.ended(), s.paused)
			}
		})
	}
}

// The effect of a pause without a reply is not known. The panel reads the state, and its
// close continues the sandbox.
func TestPauseWithoutReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.mute = true
		b := start(t, s)
		b.Sandbox()
		b.wait(29 * time.Second)
		b.only(true, "the request runs", ControlSandbox, ControlRecord, ControlRoute)
		b.wait(time.Second)
		b.status("Pause: no answer in 30 s", "Paused")
		b.only(false, "the sandbox is paused", ControlSandbox)
		b.requests(pauseCall)
		b.Close()
		b.wait(0)
		b.requests(unpauseCall)
	})
}

// The connection can end before the reply to a pause. The close then continues the sandbox.
func TestPauseOnLostConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.replyIn = 10 * time.Second
		b := start(t, s)
		b.Sandbox()
		b.wait(time.Second)
		s.stop()
		s.restart()
		b.wait(2 * time.Second)
		b.status("Pause: ctrl: read the reply: EOF", "Paused")
		b.Close()
		b.wait(10 * time.Second)
		b.requests(pauseCall, unpauseCall)
	})
}

// A pause of another program can come between the two commands of Clear. The next press on
// Clear then removes the second provider.
func TestClearAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		set := map[string]bool{"gps": true, "network": true}
		s.commands["cmd"] = func(p *process) (int, string) {
			provider := p.argv[len(p.argv)-1]
			if !set[provider] {
				return 255, "no test provider"
			}
			delete(set, provider)
			s.setPaused(provider == "gps")
			return 0, ""
		}
		b := start(t, s)
		b.ClearLocation()
		b.wait(0)
		b.status("Location: the sandbox is paused", "Paused")
		s.setPaused(false)
		b.wait(time.Second)
		b.ClearLocation()
		b.wait(0)
		b.status("Location: done", "")
		if len(set) != 0 {
			t.Errorf("the test providers %v stay", set)
		}
	})
}

// A recording or a route cannot start while the request of the pause runs, because the panel would
// then pause its own work.
func TestRecordDuringPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.replyIn = 300 * time.Millisecond
		b := start(t, s)
		b.Sandbox()
		b.wait(100 * time.Millisecond)
		b.only(true, "the request runs", ControlSandbox, ControlRecord, ControlRoute)
		b.Record()
		b.wait(time.Second)
		b.requests(pauseCall)
	})
}

// A connection that fails one time says nothing about the button Pause.
func TestPauseAfterLostConnection(t *testing.T) {
	for _, drops := range []int{1, 2, 3} {
		synctest.Test(t, func(t *testing.T) {
			s := newServer()
			s.drops = drops
			b := start(t, s)
			b.wait(5 * time.Second)
			b.allOn()
		})
	}
}

// The sandbox of a pause can end, and another guest can use the same socket. The close of
// the panel sends no request then.
func TestPauseOfOldGuest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		b := start(t, s)
		b.Sandbox()
		b.wait(0)
		s.setPaused(false)
		s.setBoot("")
		b.wait(2 * time.Second)
		s.setPaused(true)
		b.requests(pauseCall)
		b.Close()
		b.wait(0)
		b.requests()
	})
}

func TestExternalPauseAfterBootReset(t *testing.T) {
	for _, tt := range []struct {
		name, answer string
		code         int
	}{
		{"unset property", "", 0},
		{"incomplete boot", "0\n", 0},
		{"command exits nonzero", "", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				booting := make(chan struct{})
				s.commands["getprop"] = func(p *process) (int, string) {
					select {
					case <-booting:
						p.write(tt.answer)
						return tt.code, ""
					default:
						p.write("1\n")
					}
					return 0, ""
				}
				b := start(t, s)
				b.Sandbox()
				b.wait(0)
				b.status("Pause: done", "Paused")
				close(booting)
				s.setPaused(false)
				b.wait(stateRetry)
				b.status("Pause: done", "Android starts")
				s.setPaused(true)
				b.wait(stateRetry)
				b.only(false, "another program paused the sandbox", ControlSandbox)
				b.Close()
				b.wait(0)
				b.requests(pauseCall)
				if !s.paused {
					t.Error("closing the panel continued a sandbox paused by another program")
				}
			})
		})
	}
}

// A short command gives at most 64 KiB.
func TestLongAnswer(t *testing.T) {
	for _, tt := range []struct {
		size   int
		status string
	}{{64 << 10, "Battery: done"}, {64<<10 + 1, "Battery: the answer is above the size limit"}} {
		synctest.Test(t, func(t *testing.T) {
			s := newServer()
			s.commands["cmd"] = func(p *process) (int, string) { p.write(strings.Repeat("a", tt.size)); return 0, "" }
			b := start(t, s)
			b.ResetBattery()
			b.wait(0)
			b.status(tt.status, "")
		})
	}
}

// The panel shows no text of the guest that a window cannot show.
func TestCleanStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["wm"] = fails("a\x07b\xe2\x80\x8f\xffc\n")
		b := start(t, s)
		b.SetProfile(android.Profiles[2])
		b.wait(0)
		b.requests("wm size 720x1280")
		b.status("Profile: abc", "")
	})
}

func TestArgs(t *testing.T) {
	at := Rect{-1.5, 32, 360, 720}
	cfg, err := parseFlags(Args(`C:\a b.sock`, at, 1.25), nil)
	if want := (config{`C:\a b.sock`, at, 1.25}); err != nil || cfg != want {
		t.Errorf("parseFlags gives %+v and %v, want %+v", cfg, err, want)
	}
	for _, tt := range []struct{ args, message string }{
		{"-control a", "the flag -at is required"},
		{"-at 1,2,3,4", "the flag -control is required"},
		{"-control a -at 1,2,3,4 b", `unexpected argument "b"`},
		{"-control a -at 1,2,3", `invalid value "1,2,3" for flag -at: want X,Y,W,H`},
		{"-control a -at 1,2,x,4", `invalid value "1,2,x,4" for flag -at: "x" is not a number`},
		{"-control a -at NaN,2,3,4", `invalid value "NaN,2,3,4" for flag -at: "NaN" is not a number`},
		{"-control a -at 1,2,0,4", `invalid value "1,2,0,4" for flag -at: the size must be at least 1`},
		{"-control a -at 1,2,3,4 -scale 0", "the flag -scale must be above 0 and below 100"},
		{"-control a -at 1,2,3,4 -scale -1", "the flag -scale must be above 0 and below 100"},
		{"-control a -at 1,2,3,4 -scale NaN", "the flag -scale must be above 0 and below 100"},
	} {
		var stderr strings.Builder
		if code := Main(strings.Fields(tt.args), nil, &stderr); code != 2 || stderr.String() != "gvx-viewer: panel: "+tt.message+"\n" {
			t.Errorf("the arguments %q give the exit code %d and %q, want 2 and %q", tt.args, code, stderr.String(), tt.message)
		}
	}
	var usage strings.Builder
	if code := Main([]string{"-h"}, nil, &usage); code != 0 || !slices.Contains(strings.Fields(usage.String()), "-control") {
		t.Errorf("-h gives the exit code %d and %q", code, usage.String())
	}
}
