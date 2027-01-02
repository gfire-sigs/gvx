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
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/device"
	"z.gfire.dev/gvx/cmd/gvx-viewer/panel"
)

// startFunc starts the control panel as another process with the arguments args. The
// panel closes when input closes. Its text goes to stderr. When it fails, failed gets the
// reason on another goroutine.
type startFunc func(args []string, stderr io.Writer, failed func(reason string)) (input io.Closer, err error)

// controls is the control panel beside the window of an Android guest. The zero value is
// a viewer without a panel.
type controls struct {
	start  func(args []string, failed func(reason string)) (io.Closer, error) // nil after the first call
	limit  time.Time                                                          // the end of the wait for the rotation
	input  io.Closer                                                          // nil for no panel
	failed chan string                                                        // gets the reason of a failure
}

// rotationWait is the longest time that the panel waits for the rotation of a guest that
// is ready. The window can turn after the first rotation.
const rotationWait = 5 * time.Second

// newControls returns the controls of a panel that openControls starts with start.
func newControls(start startFunc, stderr io.Writer) controls {
	return controls{
		start: func(args []string, failed func(string)) (io.Closer, error) {
			return start(args, stderr, failed)
		},
		failed: make(chan string, 1),
	}
}

// awaitControls starts the time of rotationWait.
func (a *app) awaitControls() {
	if a.controls.start != nil {
		a.controls.limit = time.Now().Add(rotationWait)
		a.timers = append(a.timers, time.AfterFunc(rotationWait, a.wake))
	}
}

// openControls starts the control panel beside the window, one time. Before that, it
// waits until the window is quiet. For a guest that is ready, it also waits for the rotation,
// at most rotationWait. After a failure, there is no second try.
func (a *app) openControls() {
	if a.controls.start == nil || a.winW <= 0 || a.winH <= 0 || time.Since(a.windowEvent) < windowQuiet {
		return
	}
	if a.guest.state == android.Ready && !a.guest.found && time.Now().Before(a.controls.limit) {
		return
	}
	m, ok := a.win.Monitor()
	if !ok || !(m.scale > 0) || math.IsInf(m.scale, 1) {
		return
	}
	x, y := a.win.Position()
	at := panel.Place(panel.Rect{X: x, Y: y, W: a.winW, H: a.winH}, m.work)
	if at.W <= 0 || at.H <= 0 {
		return
	}
	at.X, at.Y = at.X+m.x, at.Y+m.y
	start := a.controls.start
	a.controls.start = nil
	failed := func(reason string) {
		a.controls.failed <- reason // the first and only failure
		a.wake()
	}
	input, err := start(panel.Args(a.cfg.control, at, m.scale), failed)
	if err != nil {
		failed(err.Error())
		return
	}
	a.controls.input = input
}

// showControls shows the reason of a panel that failed.
func (a *app) showControls() {
	select {
	case reason := <-a.controls.failed:
		a.showMessage(note{fromPanel, android.CleanText(reason)})
	default:
	}
}

// closeControls closes the panel without a wait. The panel can stay for the time that it
// needs to save a recording and to continue the sandbox.
func (a *app) closeControls() {
	if a.controls.input != nil {
		a.controls.input.Close()
	}
}

// panelCommand is the first argument of the program that starts the control panel.
const panelCommand = "panel"

// panels are the control panels that run. The zero value is ready for use.
type panels struct{ sync.WaitGroup }

// waitFor waits until no panel runs, for at most limit. It reports whether no panel runs. A panel can need
// this time to save a recording.
func (p *panels) waitFor(limit time.Duration) bool {
	ended := make(chan struct{})
	go func() {
		p.Wait()
		close(ended)
	}()
	select {
	case <-ended:
		return true
	case <-time.After(limit):
		return false
	}
}

// start starts this program again as the control panel. It is the production value of
// startFunc. Ctrl+C in the terminal of the viewer does not reach the panel, so the
// panel can save a recording and continue the sandbox.
func (p *panels) start(args []string, stderr io.Writer, failed func(reason string)) (io.Closer, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("start the control panel: %w", err)
	}
	cmd := exec.Command(exe, append([]string{panelCommand}, args...)...) //nolint:gosec // This program starts itself, without a shell.
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("start the control panel: %w", err)
	}
	cmd.SysProcAttr = device.OwnSession()
	reason := ""
	cmd.Stderr = &lineWriter{line: func(line string) {
		fmt.Fprintln(stderr, line)
		if text, ok := strings.CutPrefix(line, "gvx-viewer: "); ok {
			reason = text
		}
	}}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the control panel: %w", err)
	}
	p.Go(func() {
		err := cmd.Wait() // it also waits for the last line of the text
		if err == nil {
			return
		}
		if reason == "" {
			reason = "the control panel ended: " + err.Error()
		}
		failed(reason)
	})
	return input, nil
}
