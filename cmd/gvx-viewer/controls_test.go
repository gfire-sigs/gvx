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

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

// The first arguments of the test program that start interruptedViewer and the real panel.
const (
	viewerCommand    = "interrupted-viewer"
	realPanelCommand = "real-panel"
)

// TestMain is the control panel when panels.start starts the test program again. It is also
// the viewer of TestInterrupt and the panel of TestBrokenPipe. It must not run the tests then, because one of them would
// start the program again.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 {
		switch os.Args[1] {
		case panelCommand:
			os.Exit(fakePanel(os.Args[2:]))
		case viewerCommand:
			fmt.Println(interruptedViewer(os.Args[2]))
			os.Exit(1)
		case realPanelCommand:
			os.Exit(run(append([]string{panelCommand}, os.Args[2:]...), os.Stderr))
		}
	}
	os.Exit(m.Run())
}

// fakePanel is the control panel of TestStartPanel and of TestInterrupt.
func fakePanel(args []string) int {
	switch args[0] {
	case "fails":
		fmt.Fprintln(os.Stderr, "a line of the graphics backend")
		fmt.Fprintln(os.Stderr, "gvx-viewer: panel: no window")
		fmt.Fprintln(os.Stderr, "one more line")
		return 1
	case "ends":
		return 7
	case "notes":
		return notePanel(args[1])
	}
	n, err := io.Copy(io.Discard, os.Stdin)
	fmt.Fprintf(os.Stderr, "the input ended after %d bytes: %v\n", n, err)
	return 0
}

// The lines that notePanel writes.
const (
	noteReady = "ready\n"
	noteEnded = "the input ended\n"
)

// notePanel writes one line to file at its start and one line at the end of its input.
func notePanel(file string) int {
	f, err := os.Create(file)
	if err != nil {
		return 1
	}
	defer f.Close()
	f.WriteString(noteReady)
	io.Copy(io.Discard, os.Stdin)
	f.WriteString(noteEnded)
	return 0
}

// waitNote waits at most 10 seconds until file has the text want. It returns the last text.
func waitNote(file, want string) string {
	for range 200 {
		if text, _ := os.ReadFile(file); string(text) == want {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	text, _ := os.ReadFile(file)
	return string(text)
}

// interruptedViewer starts notePanel as the viewer does, and then it interrupts each
// program of its terminal. The interrupt also ends interruptedViewer, so it returns only
// after a failure.
func interruptedViewer(file string) error {
	if err := allowInterrupt(); err != nil {
		return err
	}
	if _, err := new(panels).start([]string{"notes", file}, io.Discard, func(string) {}); err != nil {
		return err
	}
	if got := waitNote(file, noteReady); got != noteReady {
		return fmt.Errorf("the panel wrote %q at its start", got)
	}
	if err := interrupt(); err != nil {
		return err
	}
	time.Sleep(10 * time.Second)
	return errors.New("the interrupt did not end the viewer")
}

// Ctrl+C in the terminal of the viewer ends the viewer, but not the panel. The panel gets
// the end of its input and can save its recording.
func TestInterrupt(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	file := filepath.Join(t.TempDir(), "panel.txt")
	cmd := exec.CommandContext(ctx, exe, viewerCommand, file)
	cmd.SysProcAttr = ownTerminal()
	if out, err := cmd.CombinedOutput(); err == nil || len(out) != 0 {
		t.Fatalf("the viewer ended with the error %v and the text %q", err, out)
	}
	if got := waitNote(file, noteReady+noteEnded); got != noteReady+noteEnded {
		t.Errorf("the panel wrote %q, want %q", got, noteReady+noteEnded)
	}
}

// The panel can write to standard error after the end of the viewer. A broken pipe must not
// end it, because it can still save a recording.
func TestBrokenPipe(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, realPanelCommand, "-unknown")
	cmd.Stderr = w
	if err := cmd.Run(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 {
		t.Errorf("the panel ended with %v, want the exit code 2 for an unknown flag", err)
	}
}

// panelStarts records the starts of the control panel.
type panelStarts struct {
	args   [][]string
	at     []time.Time
	err    error  // of the start
	reason string // the panel fails with this reason after one second
	closed []time.Time
	stderr io.Writer
}

// start is viewer.panel.
func (p *panelStarts) start(args []string, stderr io.Writer, failed func(string)) (io.Closer, error) {
	p.args, p.at, p.stderr = append(p.args, args), append(p.at, time.Now()), stderr
	if p.err != nil {
		return nil, p.err
	}
	if p.reason != "" {
		time.AfterFunc(time.Second, func() { failed(p.reason) })
	}
	return p, nil
}

// Close is the end of the standard input of the panel.
func (p *panelStarts) Close() error {
	p.closed = append(p.closed, time.Now())
	return nil
}

// The panel waits until the window has the shape of the picture, so it does not cover the
// picture.
func TestPanelPlace(t *testing.T) {
	const (
		portrait  = "-1354,148,360,828"
		landscape = "-1004,148,360,828"
	)
	rotated := func() (string, error) { time.Sleep(time.Second); return "    mRotation=1 a\n", nil }
	for _, tt := range []struct {
		name     string
		getprop  func() (string, error)
		dumpsys  func() (string, error)
		at       string
		min, max time.Duration // the time of the start after the first size of the window
	}{
		{name: "portrait", at: portrait, min: windowQuiet, max: time.Second},
		{name: "landscape", dumpsys: rotated, at: landscape, min: time.Second, max: 2 * time.Second},
		{name: "no rotation", dumpsys: func() (string, error) { time.Sleep(time.Minute); return "", nil }, at: portrait, min: 4 * time.Second, max: 6 * time.Second},
		{name: "Android starts", getprop: startsFor(time.Hour), at: portrait, min: windowQuiet, max: time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := panelStarts{}
				d := &fakeDesktop{g: &fakeGuest{getprop: tt.getprop, dumpsys: tt.dumpsys}, panel: p.start}
				var sized time.Time
				d.run = func(d *fakeDesktop, h ggwd.Handler) {
					w := d.host.win
					w.x, w.y, w.w, w.h = 100, 80, 450, 800
					w.onSize = func(w, h float64) {
						time.AfterFunc(50*time.Millisecond, func() { d.events <- ggwd.ResizeEvent{Width: w, Height: h} })
					}
					sized = time.Now()
					d.events <- ggwd.ResizeEvent{Width: 450, Height: 800}
					time.Sleep(20 * time.Second)
				}
				d.start(t, "-android")
				time.Sleep(time.Minute) // the last answer of dumpsys
				if len(p.args) != 1 || p.args[0][len(p.args[0])-1] != tt.at {
					t.Fatalf("the starts of the panel are %q, want one at %s", p.args, tt.at)
				}
				if after := p.at[0].Sub(sized); after < tt.min || after > tt.max {
					t.Errorf("the panel started %v after the first size, want %v to %v", after, tt.min, tt.max)
				}
			})
		})
	}
}

// The viewer starts the panel one time, after the first size of its window, and it closes
// the panel after its own window.
func TestViewerStartsPanel(t *testing.T) {
	const title = "gvx-viewer: test"
	for _, tt := range []struct {
		name    string
		args    []string
		panel   panelStarts
		getprop func() (string, error)
		starts  bool
		titles  []string // after the first one
	}{
		{name: "with -android", args: []string{"-android"}, starts: true},
		{name: "without -android"},
		{name: "with -snapshot", args: []string{"-android", "-snapshot", "out.png"}},
		{
			name: "no program", args: []string{"-android"}, panel: panelStarts{err: errors.New("no\x1b program")}, starts: true,
			titles: []string{title + ": no program"},
		},
		{
			name: "a panel without a window", args: []string{"-android"}, panel: panelStarts{reason: "panel: no window"}, starts: true,
			titles: []string{title + ": panel: no window"},
		},
		{
			name: "a failure while Android starts", args: []string{"-android"}, panel: panelStarts{reason: "panel: no window"}, starts: true,
			getprop: startsFor(5 * time.Second),
			titles:  []string{title + ": Android starts", title + ": panel: no window", title + ": panel: no window"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := tt.panel
				d := &fakeDesktop{g: &fakeGuest{getprop: tt.getprop}, panel: p.start}
				d.run = func(d *fakeDesktop, h ggwd.Handler) {
					time.Sleep(time.Second)
					if len(p.args) != 0 {
						t.Error("the panel started before the first size of the window")
					}
					d.host.win.x, d.host.win.y = 100, 80
					d.events <- ggwd.ResizeEvent{Width: 450, Height: 800}
					time.Sleep(10 * time.Second)
					d.events <- ggwd.ResizeEvent{Width: 500, Height: 800}
					time.Sleep(10 * time.Second)
					if len(p.closed) != 0 {
						t.Error("the panel closed before the viewer")
					}
				}
				code, stderr, _ := d.start(t, tt.args...)
				if code != 0 && !slices.Contains(tt.args, "-snapshot") {
					t.Errorf("the code %d, want 0; stderr: %q", code, stderr)
				}
				var want [][]string
				if tt.starts {
					want = [][]string{{"-control", "c.sock", "-scale", "1.25", "-at", "-1354,148,360,828"}}
				}
				if !slices.EqualFunc(p.args, want, slices.Equal) {
					t.Errorf("the starts of the panel are %q, want %q", p.args, want)
				}
				if closes := len(p.closed); closes != len(want) && p.err == nil || closes != 0 && p.err != nil {
					t.Errorf("the input of the panel closed %d times", closes)
				}
				if titles := d.host.win.titles[1:]; !slices.Equal(titles, tt.titles) && !slices.Contains(tt.args, "-snapshot") {
					t.Errorf("the titles are %q, want %q", titles, tt.titles)
				}
			})
		})
	}
}

// startsFor returns the answers of a guest that is ready after d.
func startsFor(d time.Duration) func() (string, error) {
	var start time.Time
	return func() (string, error) {
		if start.IsZero() {
			start = time.Now()
		}
		if time.Since(start) < d {
			return "\n", nil
		}
		return "1\n", nil
	}
}

// panels.start starts the program again, gives the reason of a failure, and ends the panel
// with its standard input.
func TestStartPanel(t *testing.T) {
	for _, tt := range []struct{ arg, stderr, reason string }{
		{"fails", "a line of the graphics backend\ngvx-viewer: panel: no window\none more line\n", "panel: no window"},
		{"ends", "", "the control panel ended: exit status 7"},
	} {
		t.Run(tt.arg, func(t *testing.T) {
			var stderr strings.Builder
			failed := make(chan string, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if _, err := new(panels).start([]string{tt.arg}, &stderr, func(reason string) { failed <- reason }); err != nil {
				t.Fatal(err)
			}
			select {
			case reason := <-failed:
				if reason != tt.reason || stderr.String() != tt.stderr {
					t.Errorf("the reason is %q and the text is %q, want %q and %q", reason, stderr.String(), tt.reason, tt.stderr)
				}
			case <-ctx.Done():
				t.Fatal("the panel gave no reason in 10 s")
			}
		})
	}
	t.Run("the input ends the panel", func(t *testing.T) {
		text, stderr := io.Pipe()
		p := new(panels)
		input, err := p.start([]string{"waits"}, stderr, func(reason string) { t.Errorf("the panel failed: %s", reason) })
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(30*time.Second, func() { text.Close() })
		if err := input.Close(); err != nil {
			t.Error(err)
		}
		line, err := bufio.NewReader(text).ReadString('\n')
		if want := "the input ended after 0 bytes: <nil>\n"; line != want || err != nil {
			t.Errorf("the panel printed %q and %v, want %q", line, err, want)
		}
		p.Wait() // no panel runs
	})
}

// The first argument "panel" runs the control panel.
func TestRunPanel(t *testing.T) {
	var stderr strings.Builder
	code := run([]string{"panel"}, &stderr)
	if want := "gvx-viewer: panel: the flag -control is required\n"; code != 2 || stderr.String() != want {
		t.Errorf("run gives the code %d and %q, want 2 and %q", code, stderr.String(), want)
	}
}

// A window without a monitor is closed, so the app starts no panel then, and also not
// while it closes the window. The end of the session stays in the title.
func TestPanelAfterEnd(t *testing.T) {
	const ended = "gvx-viewer: disconnected: the end"
	for _, tt := range []struct {
		name   string
		change func(a *app, w *fakeWindow)
		starts int
		title  string // the last title
	}{
		{"a window", func(*app, *fakeWindow) {}, 1, "gvx-viewer: test: no program"},
		{"a closed window", func(_ *app, w *fakeWindow) { w.closed = true }, 0, ""},
		{"a window that closes", func(a *app, _ *fakeWindow) { a.closeWindow() }, 0, ""},
		{"the end of the session", func(a *app, _ *fakeWindow) { a.s.fail(errors.New("the end")); a.onWake() }, 1, ended},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := guestApp(t, guestState{state: android.Ready, found: true})
				a.s = liveSession(t, 0)
				p := &panelStarts{err: errors.New("no program")}
				a.controls = newControls(p.start, io.Discard)
				w := a.win.(*fakeWindow)
				tt.change(a, w)
				a.HandleEvent(ggwd.ResizeEvent{Width: 450, Height: 800})
				time.Sleep(windowQuiet)
				a.onWake()
				a.onWake()
				if len(p.args) != tt.starts {
					t.Errorf("the starts of the panel are %q, want %d", p.args, tt.starts)
				}
				if got := append([]string{""}, w.titles...); got[len(got)-1] != tt.title {
					t.Errorf("the titles are %q, want the last one %q", w.titles, tt.title)
				}
			})
		})
	}
}
