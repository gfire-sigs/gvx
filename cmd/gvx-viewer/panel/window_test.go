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
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggui"
)

// panelProbe is the content of a panel without a window, with a fake server.
type panelProbe struct {
	*ggui.Probe
	t *testing.T
	w *window
	s *fakeServer
}

// newPanelProbe returns a panel of 320 x height DIP whose guest is ready.
func newPanelProbe(t *testing.T, s *fakeServer, height float64) *panelProbe {
	w := newWindow()
	p := &panelProbe{Probe: ggui.ProbeBuilder(w.build, ggui.Sz(320, height)), t: t, w: w, s: s}
	p.StrictDiagnostics(t)
	w.connect(p, func(changed func()) *Runner { return Start(s.dial, t.TempDir(), changed) })
	t.Cleanup(func() {
		w.r.Finish()
		p.Close()
	})
	return p
}

// until waits until the window shows text.
func (p *panelProbe) until(text string) {
	p.t.Helper()
	if !p.WaitFor(func() bool { _, ok := p.FindText(text); return ok }, 5*time.Second) {
		p.t.Fatalf("the window does not show %q:\n%s", text, p.Semantics())
	}
}

// ready waits until the button is on.
func (p *panelProbe) ready(button string) {
	p.t.Helper()
	if !p.WaitFor(func() bool { _, ok := p.Find(button); return ok }, 5*time.Second) {
		p.t.Fatalf("the button %q is off:\n%s", button, p.Semantics())
	}
}

// waitDone waits until the window must close.
func (p *panelProbe) waitDone() {
	p.t.Helper()
	select {
	case <-p.w.r.Done():
	case <-time.After(5 * time.Second):
		p.t.Error("the runner did not end")
	}
}

// Each button runs the commands of its action.
func TestButtons(t *testing.T) {
	providers := func(place string) (list []string) {
		for _, p := range []string{"gps", "network"} {
			c := "cmd location providers "
			list = append(list, c+"remove-test-provider "+p, c+"add-test-provider "+p,
				c+"set-test-provider-enabled "+p+" true", c+"set-test-provider-location "+p+" --location "+place)
		}
		return list
	}
	fixed := "cmd window fixed-to-user-rotation "
	lock := "cmd window user-rotation "
	battery := "cmd battery set "
	for _, tt := range []struct {
		name   string
		press  []string // the buttons, the lists, and the fields in their order
		status string
		want   []string
	}{
		{"power", []string{"Power"}, "Power: done", []string{"input keyevent 26"}},
		{"volume up", []string{"Volume up"}, "Volume up: done", []string{"input keyevent 24"}},
		{"volume down", []string{"Volume down"}, "Volume down: done", []string{"input keyevent 25"}},
		{"back", []string{"Back"}, "Back: done", []string{"input keyevent 4"}},
		{"home", []string{"Home"}, "Home: done", []string{"input keyevent 3"}},
		{"overview", []string{"Overview"}, "Overview: done", []string{"input keyevent 187"}},
		{"left", []string{"Rotate left"}, "Rotate left: done", []string{"dumpsys window displays", fixed + "enabled", lock + "lock 3"}},
		{"right", []string{"Rotate right"}, "Rotate right: done", []string{"dumpsys window displays", fixed + "enabled", lock + "lock 1"}},
		{"automatic", []string{"Automatic"}, "Automatic: done", []string{fixed + "default", lock + "free"}},
		{"screenshot", []string{"Screenshot"}, "", []string{"screencap -p"}},
		{"first profile", []string{"Apply"}, "Profile: done", []string{"wm size reset", "wm density reset"}},
		{"tablet", []string{"Profile", "Tablet", "Apply"}, "Profile: done", []string{"wm size 1600x2560", "wm density 320"}},
		{"location", []string{"Latitude", "=37.5", "Longitude", "=-127.25", "Set the location"}, "Location: done", providers("37.500000,-127.250000")},
		{"clear", []string{"Clear the location"}, "Location: done", []string{"cmd location providers remove-test-provider gps", "cmd location providers remove-test-provider network"}},
		{"charging", []string{"Level", "=37", "Set the battery"}, "Battery: done", []string{battery + "level 37", battery + "status 2", battery + "ac 1", battery + "present 1"}},
		{"discharging", []string{"Level", "=5", "Status", "Discharging", "Set the battery"}, "Battery: done", []string{battery + "level 5", battery + "status 3", "cmd battery unplug", battery + "present 1"}},
		{"reset", []string{"Reset the battery"}, "Battery: done", []string{"cmd battery reset"}},
		{"no level", []string{"Set the battery"}, "Battery: the level must be a whole number from 1 to 100", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newPanelProbe(t, newServer(), 1200)
			p.ready("Power")
			for _, press := range tt.press {
				if text, ok := cutText(press); ok {
					p.Text(text)
				} else {
					p.ready(press)
					p.Tap(press)
				}
			}
			if tt.status == "" {
				p.WaitFor(func() bool { return p.w.r.View().Status != "" }, 5*time.Second)
			} else {
				p.until(tt.status)
			}
			if got := p.s.take(); !slices.Equal(got, tt.want) {
				t.Errorf("the requests are %q, want %q", got, tt.want)
			}
		})
	}
}

// cutText returns the text that the user types, when press is not the name of a control.
func cutText(press string) (string, bool) {
	if press[0] != '=' {
		return "", false
	}
	return press[1:], true
}

// The texts of two buttons follow the state. A control that is off takes no press.
func TestChangingButtons(t *testing.T) {
	p := newPanelProbe(t, newServer(), 1200)
	p.ready("Record")
	p.Tap("Record")
	p.ready("Stop")
	if _, ok := p.Find("Pause"); ok {
		t.Error("the button Pause is on during a recording")
	}
	p.Tap("Stop")
	p.ready("Record")
	p.Tap("Pause")
	p.ready("Continue")
	p.until("Paused")
	for _, name := range []string{"Power", "Rotate left", "Screenshot", "Record", "Profile", "Apply", "Latitude", "Set the location", "Level", "Status", "Reset the battery"} {
		if _, ok := p.Find(name); ok {
			t.Errorf("the control %q is on during a pause", name)
		}
	}
	p.Tap("Continue")
	p.ready("Pause")
	p.ready("Power")
	want := []string{recordCall, copyCall, removeCall, pauseCall, unpauseCall}
	if got := p.s.take(); !slices.Equal(got, want) {
		t.Errorf("the requests are %q, want %q", got, want)
	}
}

// The content is higher than the window, so the user scrolls to the last button.
func TestScroll(t *testing.T) {
	p := newPanelProbe(t, newServer(), 640)
	p.ready("Pause")
	visible := func() bool {
		f, _ := p.Find("Pause")
		return f.Rect.Size.H > 0
	}
	if visible() {
		t.Error("the last button needs no scroll")
	}
	p.ScrollPixels(ggui.Pt(160, 400), ggui.Pt(0, -5000), ggui.Mods{})
	if !p.WaitFor(visible, 5*time.Second) {
		t.Fatal("the last button is not visible after the scroll")
	}
	p.Tap("Pause")
	p.until("Paused")
}

// serve ends the window at the end of stdin, and it returns after the last work of the
// runner. A window that ends itself closes the runner.
func TestServe(t *testing.T) {
	errWindow := errors.New("no window")
	for _, tt := range []struct {
		name  string
		stdin bool  // stdin ends
		err   error // the window ends with this error
		cat   fakeCommand
		want  string
	}{
		{name: "end of stdin", stdin: true},
		{name: "end of the window", err: errWindow, want: "no window"},
		{name: "two failures", err: errWindow, cat: fails("cat: I/O error\n"), want: "no window; Recording: cat: I/O error"},
		{name: "failure after the close", stdin: true, cat: fails("cat: I/O error\n"), want: "Recording: cat: I/O error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				if tt.cat != nil {
					s.commands["cat"] = tt.cat
				}
				b := start(t, s)
				b.Record()
				b.wait(time.Second)
				stdin, viewer := io.Pipe()
				quit := make(chan struct{})
				run := func() error {
					if tt.err == nil {
						<-quit
					}
					return tt.err
				}
				if tt.stdin {
					viewer.Close()
				}
				err := serve(b.Runner, stdin, run, func() { close(quit) })
				if got := fmt.Sprint(err); got != tt.want && !(err == nil && tt.want == "") {
					t.Errorf("serve gives the error %v, want %q", err, tt.want)
				}
				if !b.ended() {
					t.Error("the runner did not end")
				}
				b.requests(append([]string{recordCall, copyCall}, map[bool][]string{true: {removeCall}}[tt.cat == nil]...)...)
				viewer.Close()
			})
		})
	}
}

// The window opens at its place without the keyboard focus.
func TestAppConfig(t *testing.T) {
	c := appConfig(config{screen: "monitor 1", at: Rect{-1.5, 32, 320, 600}})
	if c.Position == nil || *c.Position != ggui.Pt(-1.5, 32) || c.Width != 320 || c.Height != 600 || c.Screen != "monitor 1" || !c.Unfocused || c.Resizable {
		t.Errorf("the settings of the window are %+v", c)
	}
}

// The scroll bar covers no button, so a press on the right side of a button reaches it.
func TestRightSide(t *testing.T) {
	p := newPanelProbe(t, newServer(), 640)
	p.ready("Volume up")
	f, _ := p.Find("Volume up")
	p.Click(ggui.Pt(f.Rect.Origin.X+f.Rect.Size.W-3, f.Rect.Origin.Y+f.Rect.Size.H/2))
	p.until("Volume up: done")
}

// recordingProbe returns a panel that records. The recording ends after a value of ends,
// and its copy ends after a value of copies.
func recordingProbe(t *testing.T) (p *panelProbe, ends, copies chan struct{}) {
	ends, copies = make(chan struct{}, 1), make(chan struct{}, 1)
	started := make(chan struct{})
	s := newServer()
	s.commands["screenrecord"] = func(p *process) (int, string) {
		close(started)
		<-p.sigint
		select {
		case <-ends:
		case <-p.killed:
		}
		return 0, ""
	}
	s.commands["cat"] = func(p *process) (int, string) {
		select {
		case <-copies:
			p.write(movie)
		case <-p.killed:
		}
		return 0, ""
	}
	p = newPanelProbe(t, s, 640)
	t.Cleanup(func() { // before the cleanup of the probe
		close(ends)
		close(copies)
	})
	p.ready("Record")
	p.Tap("Record")
	p.ready("Stop")
	<-started // the button changes before the guest records
	return p, ends, copies
}

// files returns the number of the files in the folder of the panel.
func (p *panelProbe) files() int {
	list, err := os.ReadDir(p.w.r.dir)
	if err != nil {
		p.t.Error(err)
	}
	return len(list)
}

// The window shows the copy of a recording.
func TestSavingText(t *testing.T) {
	p, ends, copies := recordingProbe(t)
	p.Tap("Stop")
	ends <- struct{}{}
	p.until(savingText)
	copies <- struct{}{}
	p.ready("Record")
}

// The first press on the close button of the window saves the recording, and the window
// shows it at once. The second press ends the work.
func TestCloseButton(t *testing.T) {
	for _, tt := range []struct {
		name    string
		presses int
		files   int
	}{{"one press", 1, 1}, {"two presses", 2, 0}} {
		t.Run(tt.name, func(t *testing.T) {
			p, ends, copies := recordingProbe(t)
			p.RequestClose()
			p.until(savingText)
			select {
			case <-p.w.r.Done():
				t.Error("the runner ended before the recording")
			default:
			}
			if tt.presses == 2 {
				p.RequestClose()
			} else {
				ends <- struct{}{}
				copies <- struct{}{}
			}
			p.waitDone()
			if err := p.w.r.Finish(); err != nil {
				t.Error(err)
			}
			if got := p.files(); got != tt.files {
				t.Errorf("the folder has %d files, want %d", got, tt.files)
			}
		})
	}
}

// A request to close the window closes the runner. The window stays until Done.
func TestCloseRequest(t *testing.T) {
	p := newPanelProbe(t, newServer(), 640)
	p.ready("Power")
	if p.RequestClose() {
		t.Error("the window closed before the runner")
	}
	p.waitDone()
}
