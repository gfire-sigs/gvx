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
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The requests of a recording.
const (
	recordCall = "screenrecord --time-limit 180 FILE"
	copyCall   = "cat FILE"
	removeCall = "rm FILE"
)

// button verifies the text of the record button and whether it is on.
func (b *bench) button(text string, on bool) {
	b.t.Helper()
	if v := b.View(); v.Record != text || v.On[ControlRecord] != on {
		b.t.Errorf("the record button is %q and on: %v; want %q and %v", v.Record, v.On[ControlRecord], text, on)
	}
}

func TestRecord(t *testing.T) {
	for _, tt := range []struct {
		name string
		stop bool // a press ends the recording, and not Android
	}{{"stop", true}, {"the limit of Android", false}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				b := start(t, s)
				b.Record()
				b.wait(5 * time.Second)
				b.button("Stop", true)
				b.only(true, "a recording runs", ControlSandbox)
				b.requests(recordCall)
				if tt.stop {
					b.Record()
				} else {
					b.wait(175 * time.Second)
				}
				file := name("recording-", ".mp4")
				b.wait(0)
				b.requests(copyCall, removeCall)
				b.status("Recording: "+filepath.Join(b.dir, file), "")
				b.files(map[string]string{file: movie})
				b.button("Record", true)
				b.allOn()
				if want := map[bool]int{true: 1}[tt.stop]; s.ints != want || s.kills != 0 {
					t.Errorf("%d commands got SIGINT and %d got SIGKILL, want %d and 0", s.ints, s.kills, want)
				}
			})
		})
	}
}

// A copy that fails leaves the file in the guest, and the button copies it again.
func TestSaveAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		good := s.commands["cat"]
		s.commands["cat"] = func(p *process) (int, string) { p.write("a part"); return 1, "cat: FILE: No such file\n" }
		b := start(t, s)
		b.Record()
		b.wait(time.Second)
		b.Record()
		b.wait(0)
		b.status("Recording: cat: FILE: No such file", "")
		b.files(nil)
		b.button("Save again", true)
		b.allOn()
		b.requests(recordCall, copyCall)
		dir := b.Runner.dir
		b.Runner.dir = "a\x00b" // this computer cannot make the file
		b.Record()
		b.wait(0)
		b.button("Save again", true)
		b.requests()
		b.Runner.dir = dir
		s.commands["cat"] = good
		b.Record()
		file := name("recording-", ".mp4")
		b.wait(0)
		b.requests(copyCall, removeCall)
		b.status("Recording: "+filepath.Join(b.dir, file), "")
		b.files(map[string]string{file: movie})
		b.button("Record", true)
	})
}

// A recording that fails has no copy.
func TestRecordFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["screenrecord"] = fails("ERROR: no display\n")
		b := start(t, s)
		b.Record()
		b.wait(0)
		b.requests(recordCall)
		b.status("Recording: ERROR: no display", "")
		b.button("Record", true)
		b.files(nil)
	})
}

// The time limit of a recording is 200 seconds. A pause at the end of the limit starts it
// again, and a pause that ended before does not.
func TestRecordLimit(t *testing.T) {
	const ended = "Recording: no answer in 200 s"
	at := func(b *bench, seconds int, pause bool) {
		b.t.Helper()
		b.wait(time.Duration(seconds) * time.Second)
		b.s.setPaused(pause)
	}
	for _, tt := range []struct {
		name   string
		run    func(b *bench)
		status string
		state  string
		kills  int
	}{
		{"before the limit", func(b *bench) { at(b, 199, false) }, "", "", 0},
		{"at the limit", func(b *bench) { at(b, 200, false) }, ended, "", 1},
		{"a pause at the limit", func(b *bench) { at(b, 190, true); at(b, 15, true) }, "", "Paused", 0},
		{"the limit after a pause", func(b *bench) { at(b, 190, true); at(b, 15, false); at(b, 194, false) }, "", "", 0},
		{"the end after a pause", func(b *bench) { at(b, 190, true); at(b, 15, false); at(b, 195, false) }, ended, "", 1},
		{"a short pause before the limit", func(b *bench) { at(b, 20, true); at(b, 60, false); at(b, 120, false) }, ended, "", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["screenrecord"] = endless
				b := start(t, s)
				b.Record()
				tt.run(b)
				b.wait(0)
				b.status(tt.status, tt.state)
				b.requests(recordCall)
				if s.kills != tt.kills {
					t.Errorf("%d commands got SIGKILL, want %d", s.kills, tt.kills)
				}
				if tt.kills > 0 {
					b.button("Record", true)
				}
			})
		})
	}
}

// The copy has 60 seconds for each new byte. After a close, it has 60 seconds in all.
func TestCopyLimit(t *testing.T) {
	// slow writes one part each 40 seconds, and it ends after n parts.
	slow := func(n int) fakeCommand {
		return func(p *process) (int, string) {
			for range n {
				if !p.sleep(40 * time.Second) {
					return 137, ""
				}
				p.write("part")
			}
			return 0, ""
		}
	}
	for _, tt := range []struct {
		name  string
		cat   fakeCommand
		close bool          // the panel closes during the copy
		end   time.Duration // the end of the copy
		saved bool
	}{
		{"slow", slow(5), false, 200 * time.Second, true},
		{"no byte", endless, false, 60 * time.Second, false},
		{"slow and a close", slow(5), true, 70 * time.Second, false},
		{"a close", slow(1), true, 40 * time.Second, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["cat"] = tt.cat
				b := start(t, s)
				b.Record()
				b.wait(time.Second)
				b.Record()
				file := name("recording-", ".mp4")
				b.wait(10 * time.Second)
				b.status(savingText, "")
				b.button("Stop", false)
				if tt.close {
					b.Close()
				}
				b.wait(tt.end - 10*time.Second - 1)
				b.status(savingText, "")
				if b.ended() {
					t.Error("the panel ended before the copy")
				}
				b.wait(1)
				if b.ended() != tt.close {
					t.Errorf("the panel ended: %v, want %v", b.ended(), tt.close)
				}
				if !tt.saved {
					b.files(nil)
					b.requests(recordCall, copyCall)
					b.status("Recording: no answer in 60 s", "")
					return
				}
				b.requests(recordCall, copyCall, removeCall)
				b.status("Recording: "+filepath.Join(b.dir, file), "")
			})
		})
	}
}

// A close of the panel saves the recording first.
func TestCloseDuringRecording(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["screenrecord"] = func(p *process) (int, string) {
			code, stderr := record(p, 180*time.Second)
			p.sleep(3 * time.Second)
			return code, stderr
		}
		b := start(t, s)
		b.Record()
		b.wait(5 * time.Second)
		b.Close()
		b.wait(2 * time.Second)
		b.status(savingText, "")
		b.allOff()
		if b.ended() {
			t.Error("the panel ended before the end of the recording")
		}
		b.wait(time.Second)
		if !b.ended() {
			t.Error("the panel did not end after the copy")
		}
		file := name("recording-", ".mp4")
		b.requests(recordCall, copyCall, removeCall)
		b.files(map[string]string{file: movie})
	})
}

// The viewer closes the standard input of the panel. That has the effect of a close of the
// window: the panel saves a recording, and it continues its pause.
func TestEndOfViewer(t *testing.T) {
	for _, tt := range []struct {
		name  string
		press func(r *Runner)
		want  []string
	}{
		{"recording", (*Runner).Record, []string{recordCall, copyCall, removeCall}},
		{"pause", (*Runner).Sandbox, []string{pauseCall, unpauseCall}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := start(t, newServer())
				stdin, viewer := io.Pipe()
				go closeAtEnd(b.Runner, stdin)
				tt.press(b.Runner)
				b.wait(5 * time.Second)
				if b.ended() {
					t.Error("the panel ended before the viewer")
				}
				viewer.Close()
				b.wait(0)
				if !b.ended() {
					t.Error("the panel did not end")
				}
				b.requests(tt.want...)
			})
		})
	}
}

// The guest can lose the file of a recording. After a second failure of the guest, the user
// can record again.
func TestSaveAgainWithoutFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["cat"] = fails("cat: FILE: No such file\n")
		b := start(t, s)
		b.Record()
		b.wait(time.Second)
		b.Record()
		b.wait(0)
		b.button("Save again", true)
		b.Record()
		b.wait(0)
		b.status("Recording: cat: FILE: No such file", "")
		b.button("Record", true)
		b.requests(recordCall, copyCall, copyCall)
		b.Record()
		b.wait(0)
		b.button("Stop", true)
		b.requests(recordCall)
	})
}

// The end of the viewer, or of the window itself, does not end the work of a close.
func TestEndDuringClose(t *testing.T) {
	for _, tt := range []struct {
		name string
		end  func(b *bench)
	}{
		{"viewer", func(b *bench) { closeAtEnd(b.Runner, strings.NewReader("")) }},
		{"window", func(b *bench) { go b.Finish() }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["cat"] = func(p *process) (int, string) {
					p.sleep(5 * time.Second)
					p.write(movie)
					return 0, ""
				}
				b := start(t, s)
				b.Record()
				b.wait(20 * time.Second)
				b.Close()
				b.wait(2 * time.Second)
				file := name("recording-", ".mp4")
				file = strings.Replace(file, time.Now().Format("150405"), time.Now().Add(-2*time.Second).Format("150405"), 1)
				tt.end(b)
				b.wait(time.Second)
				if b.ended() {
					t.Error("the panel ended before the end of the copy")
				}
				b.wait(2 * time.Second)
				if !b.ended() {
					t.Error("the panel did not end after the copy")
				}
				b.files(map[string]string{file: movie})
				b.requests(recordCall, copyCall, removeCall)
			})
		})
	}
}

// The user closes the panel after the end of the viewer. That is the second close.
func TestCloseAfterEndOfViewer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["cat"] = endless
		b := start(t, s)
		b.Record()
		b.wait(time.Second)
		closeAtEnd(b.Runner, strings.NewReader(""))
		b.wait(time.Second)
		b.Close()
		b.wait(0)
		if !b.ended() {
			t.Error("the panel did not end")
		}
	})
}

// Finish returns the reason of work that failed after the close, because the window is gone.
func TestFinishTellsFailure(t *testing.T) {
	full := func(b *bench) { b.Runner.dir = "a\x00b" }
	for _, tt := range []struct {
		name  string
		press func(r *Runner)
		fault func(b *bench)
		again bool
		want  string // the start of the text; empty for no error
	}{
		{name: "copy", press: (*Runner).Record, fault: func(b *bench) { b.s.commands["cat"] = fails("cat: I/O error\n") }, want: "Recording: cat: I/O error"},
		{name: "file", press: (*Runner).Record, fault: full, want: "Recording: "},
		{name: "recording", press: (*Runner).Record, fault: func(b *bench) { b.s.stop() }, want: "Recording: ctrl: "},
		{name: "continue", press: (*Runner).Sandbox, fault: func(b *bench) { b.s.stop() }, want: "Continue: ctrl: connect: connection refused"},
		{name: "continue without a reply", press: (*Runner).Sandbox, fault: func(b *bench) { b.s.mute = true }, want: "Continue: no answer in 30 s"},
		{name: "continue of a sandbox that runs", press: (*Runner).Sandbox, fault: func(b *bench) { b.s.setPaused(false) }},
		{name: "continue refused", press: (*Runner).Sandbox, fault: func(b *bench) { b.s.broken = true }, want: "Continue: "},
		{name: "second close", press: (*Runner).Record, fault: func(b *bench) { b.s.commands["cat"] = endless }, again: true},
		{name: "screenshot", press: (*Runner).Screenshot, fault: func(*bench) {}},
		{name: "failure before the close", press: (*Runner).ResetBattery, fault: func(b *bench) { b.status("Battery: no service", "") }},
		{name: "good recording", press: (*Runner).Record, fault: func(*bench) {}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["screencap"] = endless
				s.commands["cmd"] = fails("no service\n")
				b := start(t, s)
				tt.press(b.Runner)
				b.wait(time.Second)
				tt.fault(b)
				b.Close()
				b.wait(0)
				if tt.again {
					b.Close()
				}
				err := b.Finish()
				if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.HasPrefix(err.Error(), tt.want)) {
					t.Errorf("Finish gives the error %v, want %q", err, tt.want)
				}
			})
		})
	}
}

// A close during the last read of the state still gives the recording its time to end.
func TestCloseDuringLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		var slow atomic.Bool
		s.commands["getprop"] = func(p *process) (int, string) {
			if slow.Load() {
				p.sleep(5 * time.Second)
			}
			p.write("1\n")
			return 0, ""
		}
		s.commands["screenrecord"] = func(p *process) (int, string) {
			<-p.sigint
			p.sleep(8 * time.Second)
			return 0, ""
		}
		b := start(t, s)
		b.Record()
		slow.Store(true)
		b.wait(recordLimit + time.Second) // the read of the state runs
		b.Close()
		b.wait(8 * time.Second)
		b.files(map[string]string{name("recording-", ".mp4"): movie})
	})
}

// Finish waits at most 3 seconds for a request that does not end.
func TestFinishLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		b := start(t, s)
		b.Runner.dial = func(capabilities ...string) (Conn, error) {
			time.Sleep(time.Minute)
			return s.dial(capabilities...)
		}
		b.Screenshot()
		b.wait(time.Second)
		b.Close()
		start := time.Now()
		b.Finish()
		if took := time.Since(start); took != closeWait {
			t.Errorf("Finish took %v, want %v", took, closeWait)
		}
		time.Sleep(time.Minute)
	})
}

// A close waits at most 10 seconds for the end of the recording.
func TestCloseDuringEndlessRecording(t *testing.T) {
	for _, paused := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s := newServer()
			s.commands["screenrecord"] = endless
			b := start(t, s)
			b.Record()
			b.wait(195 * time.Second)
			s.setPaused(paused)
			b.Close()
			b.wait(10*time.Second - 1)
			if b.ended() {
				t.Error("the panel ended before 10 s")
			}
			b.wait(1)
			if !b.ended() {
				t.Error("the panel did not end after 10 s")
			}
			b.requests(recordCall)
			b.files(nil)
		})
	}
}

// The second close ends the panel at once and removes the incomplete file.
func TestSecondClose(t *testing.T) {
	for _, during := range []string{"screenrecord", "cat"} {
		synctest.Test(t, func(t *testing.T) {
			s := newServer()
			s.commands[during] = func(p *process) (int, string) { p.write("a part"); return endless(p) }
			b := start(t, s)
			b.Record()
			b.wait(time.Second)
			b.Close()
			b.wait(time.Second)
			b.Close()
			b.wait(0)
			if !b.ended() {
				t.Errorf("%s: the panel did not end", during)
			}
			b.Finish()
			b.files(nil)
			if s.open != 0 || s.kills != 1 {
				t.Errorf("%s: %d connections are open and %d commands got SIGKILL, want 0 and 1", during, s.open, s.kills)
			}
		})
	}
}
