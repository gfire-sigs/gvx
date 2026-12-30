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
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

// The limits of the runner.
const (
	// stateRetry is the wait before the runner reads the state of the guest again.
	stateRetry = time.Second
	// commandLimit is the longest time of a short command, of a screenshot, of a pause,
	// and of the end of a pause.
	commandLimit = 30 * time.Second
	// commandBytes is the size of the longest output of a short command.
	commandBytes = 64 << 10
	// screenshotBytes is the size of the largest screenshot.
	screenshotBytes = 64 << 20
	// waitingKeys is the largest number of key presses that wait for the running one.
	waitingKeys = 8
	// closeWait is the longest time that Finish waits for the last requests. After the end
	// of its context, a request ends within 2.1 seconds.
	closeWait = 3 * time.Second
	// removeWait is the longer time after a bug report. The copy ends first, and then the removal has its own limit.
	removeWait = 2*closeWait + commandLimit
)

// errNoRotation tells that the answer of the guest has no rotation.
var errNoRotation = errors.New("the guest gave no rotation")

// Control is a group of controls that act as one button.
type Control int

// names are the names of the groups in the page.
var names = [controls]string{"keys", "rotation", "screenshot", "record", "microphone", "profile", "location", "route", "battery", "heat", "network", "report", "sandbox"}

// The groups of controls.
const (
	ControlKeys Control = iota
	ControlRotation
	ControlScreenshot
	ControlRecord
	ControlMicrophone
	ControlProfile
	ControlLocation
	ControlRoute
	ControlBattery
	ControlHeat
	ControlNetwork
	ControlReport
	ControlSandbox
	controls // the number of groups
)

// Switches tells for each group of controls whether the user can use it.
type Switches [controls]bool

// MarshalJSON returns the list of the names of the groups that the user can use.
func (s Switches) MarshalJSON() ([]byte, error) {
	on := []string{}
	for c, usable := range s {
		if usable {
			on = append(on, names[c])
		}
	}
	return json.Marshal(on)
}

// View is what the page of the panel shows. The page reads its JSON form.
type View struct {
	Mode       string    `json:"mode"`            // starting, ready, paused, foreign, or lost
	State      string    `json:"state"`           // why the actions are off, or empty
	Status     string    `json:"status"`          // the result of the last action
	File       string    `json:"file"`            // the file of the last action, or empty
	On         Switches  `json:"on"`              // the controls that the user can use
	Record     string    `json:"record"`          // the text of the record button
	Began      time.Time `json:"began,omitzero"`  // the start of the recording that runs, or zero
	Sandbox    string    `json:"sandbox"`         // the text of the pause button
	Profile    string    `json:"profile"`         // the last profile that the panel set, or empty
	Posture    string    `json:"posture"`         // the posture of a device that folds, or empty
	Route      string    `json:"route"`           // the text of the route button
	Played     int       `json:"played"`          // the part of the route that is over, in percent
	Report     time.Time `json:"report,omitzero"` // the start of the bug report that runs, or zero
	Microphone bool      `json:"microphone"`      // the microphone of Android is on
}

// modes are the names of the states of the guest in the page.
var modes = map[android.State]string{
	android.Starting: "starting", android.Ready: "ready", android.Paused: "paused", android.NotAndroid: "foreign",
}

// Conn is a connection to the control socket of a sandbox. *ctrl.Client satisfies it.
type Conn interface {
	request.Execer
	SetNetwork(ctx context.Context, up, down uint64, delay time.Duration) error
	Pause(ctx context.Context) error
	Unpause(ctx context.Context) error
	Close() error
}

// Runner runs the actions of the control panel, and it knows the state of the guest. It
// has no window, and each method is safe from any goroutine. Each action has its own
// connection to the control socket.
type Runner struct {
	dial    func(capabilities ...string) (Conn, error)
	dir     string // the folder of the screenshots and of the recordings
	changed func() // tells the page that View gives another value

	// actions ends at the close of the panel. The recording and the request of the pause
	// button do not use it, because they end in their own way.
	actions     context.Context
	stopActions context.CancelFunc

	jobs sync.WaitGroup // the goroutines of the actions
	kept sync.WaitGroup // the goroutines that a close waits for
	look chan struct{}  // asks for a read of the state at once
	done chan struct{}  // closed after the work of the close

	mu      sync.Mutex
	state   android.State
	lost    string   // why there is no connection, or empty
	reads   int      // changes when each read of the state that runs is too old
	pauses  bool     // the socket allows the pause button
	mine    bool     // the panel paused the sandbox
	closed  bool     // the close of the panel started
	failed  []string // the failures after the close
	status  string
	file    string // the file that status names, or empty
	profile string // the name of the last profile that the panel set
	busy    [controls]bool
	keys    []android.Key // the running key press and the waiting ones
	rec     recording
	route   playing
	voice   speaking
	reports time.Time // the start of the bug report that runs, or zero
	leaves  bool      // a bug report was in the guest, and its removal can run
	posture string    // the name of the posture, or empty for a guest that does not fold
	fold    android.Fold
	// cleaned tells that the removal of the old recordings started, and asked that readFold started.
	cleaned, asked bool
}

// Start returns a runner and starts its reads of the state. dial connects to the control
// socket and fails when the socket does not allow each of the capabilities. The files go
// to the folder dir. The runner calls changed after each change of View.
func Start(dial func(capabilities ...string) (Conn, error), dir string, changed func()) *Runner {
	r := &Runner{dial: dial, dir: dir, changed: changed, look: make(chan struct{}, 1), done: make(chan struct{})}
	r.actions, r.stopActions = context.WithCancel(context.Background())
	r.jobs.Go(r.follow)
	return r
}

// View returns what the page shows now.
func (r *Runner) View() View {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := View{
		Mode: "lost", State: r.lost, Status: r.status, File: r.file,
		Record: r.rec.text(), Began: r.rec.began, Sandbox: "Pause", Profile: r.profile, Posture: r.posture,
		Route: r.route.text(), Played: r.route.played, Report: r.reports, Microphone: r.voice.stop != nil,
	}
	if v.State == "" {
		v.Mode, v.State = modes[r.state], r.state.Message()
	}
	if r.state == android.Paused {
		v.Sandbox = "Continue"
	}
	for c := range v.On {
		v.On[c] = r.on(Control(c))
	}
	return v
}

// on reports whether the user can use the control c. The caller holds mu.
func (r *Runner) on(c Control) bool {
	switch {
	case r.closed || r.busy[c]:
		return false
	case c == ControlMicrophone && r.voice.stop != nil:
		return true // also during a pause, and without a new connection
	case r.lost != "":
		return false
	case c == ControlSandbox:
		return r.pauses && (r.state == android.Paused || r.rec.phase == recordIdle && r.route.stop == nil)
	case c == ControlRecord && (r.rec.phase == recordSaves || r.busy[ControlSandbox]):
		return false
	case c == ControlLocation && r.route.stop != nil, c == ControlRoute && (r.busy[ControlLocation] || r.busy[ControlSandbox]):
		return false
	}
	return r.state == android.Ready
}

// follow reads the state of the guest each stateRetry until Android is ready and readFold
// runs. After that, it waits for lookNow.
func (r *Runner) follow() {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-r.actions.Done():
			return
		case <-r.look:
		case <-t.C:
		}
		t.Stop()
		r.readState()
		r.mu.Lock()
		if r.state != android.Ready || !r.asked {
			t.Reset(stateRetry)
		}
		r.mu.Unlock()
	}
}

// lookNow asks follow for a read of the state. A read that runs already gives an old
// answer, so that answer has no effect. The caller holds mu.
func (r *Runner) lookNow() {
	r.reads++
	select {
	case r.look <- struct{}{}:
	default:
	}
}

// readState asks the guest for its state on a new connection, and it stores the answer
// unless a newer one is there. A close ends the question. The first answer that Android
// is ready starts the removal of the old recordings.
func (r *Runner) readState() android.State {
	r.mu.Lock()
	reads := r.reads
	r.mu.Unlock()
	state, running := android.Starting, false
	c, pauses, err := r.dialState()
	if err == nil {
		out, runErr := request.Command(r.actions, c, android.StateCommand(), request.AnswerLimit, request.AnswerBytes)
		c.Close()
		switch refusal, _ := errors.AsType[*request.Error](runErr); {
		case runErr == nil:
			state = android.ParseState(out, "")
			running = true
		case refusal != nil:
			state = android.ParseState("", refusal.Code)
			running = state == android.NotAndroid
		default:
			// Even a nonzero exit proves another controller resumed the guest.
			_, running = errors.AsType[request.ExitError](runErr)
		}
	}
	r.mu.Lock()
	if r.closed || reads != r.reads {
		r.mu.Unlock()
		return state
	}
	r.reads++
	r.state, r.pauses, r.lost = state, pauses, ""
	if err != nil {
		r.lost = request.NoConnection(err).Error()
	}
	if running {
		r.mine = false
	}
	if state == android.Ready && !r.cleaned {
		r.cleaned = true
		r.jobs.Go(r.removeOld)
	}
	if state == android.Starting {
		r.asked = false // Android can have another posture after a restart
	}
	if state == android.Ready && !r.asked && !r.busy[ControlProfile] {
		r.asked, r.busy[ControlProfile] = true, true
		r.jobs.Go(r.readFold)
	}
	r.mu.Unlock()
	r.changed()
	return state
}

// pausedNow asks the guest whether the sandbox is paused. The answer can turn the actions
// off, so follow must read the state again.
func (r *Runner) pausedNow() bool {
	state := r.readState()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookNow()
	return state == android.Paused
}

// dialState opens a connection for a read of the state. It reports whether the socket
// also allows the pause button.
func (r *Runner) dialState() (c Conn, pauses bool, err error) {
	c, err = r.dial(ctrl.CapExec, ctrl.CapPause)
	if errors.Is(err, ctrl.ErrNotAllowed) {
		c, err = r.dial(ctrl.CapExec)
		return c, false, err
	}
	return c, err == nil, err
}

// removeOld removes the old recordings in the guest. A failure has no effect.
func (r *Runner) removeOld() {
	r.connect(ctrl.CapExec, func(c Conn) (string, error) {
		return r.command(c, android.CleanRecordingsCommand())
	})
}

// connect opens a connection that allows capability, and it calls f with it.
func (r *Runner) connect(capability string, f func(c Conn) (string, error)) (string, error) {
	c, err := r.dial(capability)
	if errors.Is(err, ctrl.ErrNotAllowed) {
		return "", err // the server answers, so the other actions stay on
	}
	if err != nil {
		return "", request.NoConnection(err)
	}
	defer c.Close()
	return f(c)
}

// report shows the result of an action: the file text, or err when it is not nil. An action
// without a file is done. An error of the connection turns all actions off, and so does
// a pause of another program. The end of an action by a close has no line. After a close,
// nobody reads the line, so Finish also returns the error. The caller holds mu.
func (r *Runner) report(name, text string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	if e, ok := errors.AsType[*request.Error](err); ok && e.Code == request.CodePaused {
		r.state = android.Paused
		r.lookNow()
	} else if ok && e.Code == "" {
		r.lost = e.Error()
		r.lookNow()
	}
	r.file = ""
	switch {
	case err != nil:
		text = err.Error()
	case text == "":
		text = "done"
	default:
		r.file = text
	}
	r.status = name + ": " + text
	if r.closed && err != nil {
		r.failed = append(r.failed, r.status)
	}
}

// Close closes the panel. It ends each action, but it saves a recording and continues a
// pause of the panel. A second close has no effect. See Done for the end of this work.
func (r *Runner) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.stopActions()
	if r.rec.phase == recordRuns {
		r.endRecording()
	}
	if r.rec.phase == recordSaves {
		r.saving()
	}
	r.mu.Unlock()
	r.changed()
	go func() {
		r.kept.Wait()
		r.continueMine()
		close(r.done)
	}()
}

// Done returns a channel that closes after the work of the close.
func (r *Runner) Done() <-chan struct{} { return r.done }

// Finish calls Close and waits for Done. Then it waits until each request ended and its
// incomplete file is gone, but at most closeWait or removeWait. It returns the failures of the
// work after the close.
func (r *Runner) Finish() error {
	r.Close()
	<-r.done
	limit := closeWait
	r.mu.Lock()
	if r.leaves {
		limit = removeWait
	}
	r.mu.Unlock()
	ended := make(chan struct{})
	go func() {
		r.jobs.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(limit):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.failed) == 0 {
		return nil
	}
	return errors.New(strings.Join(r.failed, "; "))
}
