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
)

// errNoRotation tells that the answer of the guest has no rotation.
var errNoRotation = errors.New("the guest gave no rotation")

// Control is a group of controls that act as one button.
type Control int

// The groups of controls.
const (
	ControlKeys Control = iota
	ControlRotation
	ControlScreenshot
	ControlRecord
	ControlProfile
	ControlLocation
	ControlBattery
	ControlSandbox
	controls // the number of groups
)

// View is what the window of the panel shows.
type View struct {
	State   string         // why the actions are off, or empty
	Status  string         // the result of the last action
	On      [controls]bool // the controls that the user can use
	Record  string         // the text of the record button
	Sandbox string         // the text of the pause button
}

// Conn is a connection to the control socket of a sandbox. *ctrl.Client satisfies it.
type Conn interface {
	request.Execer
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
	changed func() // tells the window that View gives another value

	// actions ends at the first close, and all ends at the second one. The recording and
	// the request of the pause button use all, because they end in their own way.
	actions, all         context.Context
	stopActions, stopAll context.CancelFunc

	jobs sync.WaitGroup // the goroutines of the runner
	kept sync.WaitGroup // the goroutines that use all
	look chan struct{}  // asks for a read of the state at once
	done chan struct{}  // closed when the window must close
	end  sync.Once      // closes done

	mu     sync.Mutex
	state  android.State
	lost   string   // why there is no connection, or empty
	reads  int      // changes when each read of the state that runs is too old
	pauses bool     // the socket allows the pause button
	mine   bool     // the panel paused the sandbox
	closed bool     // the close of the panel started
	failed []string // the failures after the close
	status string
	busy   [controls]bool
	keys   []android.Key // the running key press and the waiting ones
	rec    recording
	// cleaned tells that the removal of the old recordings started.
	cleaned bool
}

// Start returns a runner and starts its reads of the state. dial connects to the control
// socket and fails when the socket does not allow each of the capabilities. The files go
// to the folder dir. The runner calls changed after each change of View.
func Start(dial func(capabilities ...string) (Conn, error), dir string, changed func()) *Runner {
	r := &Runner{dial: dial, dir: dir, changed: changed, look: make(chan struct{}, 1), done: make(chan struct{})}
	r.all, r.stopAll = context.WithCancel(context.Background())
	r.actions, r.stopActions = context.WithCancel(r.all)
	r.jobs.Go(r.follow)
	return r
}

// View returns what the window shows now.
func (r *Runner) View() View {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := View{State: r.lost, Status: r.status, Record: r.rec.text(), Sandbox: "Pause"}
	if v.State == "" {
		v.State = r.state.Message()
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
	case r.closed || r.busy[c] || r.lost != "":
		return false
	case c == ControlSandbox:
		return r.pauses && (r.state == android.Paused || r.rec.phase == recordIdle)
	case c == ControlRecord && (r.rec.phase == recordSaves || r.busy[ControlSandbox]):
		return false
	}
	return r.state == android.Ready
}

// follow reads the state of the guest each stateRetry until Android is ready. After
// that, it waits for lookNow.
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
		if r.View().State != "" {
			t.Reset(stateRetry)
		}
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
	state := android.Starting
	c, pauses, err := r.dialState()
	if err == nil {
		state = android.ParseState(request.Ask(r.actions, c, android.StateCommand()))
		c.Close()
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
	if state == android.Ready || state == android.NotAndroid {
		r.mine = false // the sandbox runs
	}
	if state == android.Ready && !r.cleaned {
		r.cleaned = true
		r.jobs.Go(r.removeOld)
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
	if err != nil {
		return "", request.NoConnection(err)
	}
	defer c.Close()
	return f(c)
}

// report shows the result of an action: text, or err when it is not nil. An action
// without a text is done. An error of the connection turns all actions off, and so does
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
	switch {
	case err != nil:
		text = err.Error()
	case text == "":
		text = "done"
	}
	r.status = name + ": " + text
	if r.closed && err != nil {
		r.failed = append(r.failed, r.status)
	}
}

// Close closes the panel for the user. The first close ends each action. It keeps a
// recording, saves it, and continues a pause of the panel. The second close ends also this
// work at once. An earlier End counts as the first close. See Done for the end.
func (r *Runner) Close() {
	if !r.close() {
		r.stopAll()
		r.end.Do(func() { close(r.done) })
	}
}

// End closes the panel after the end of the viewer or of the window. It is never the
// second close, so it ends no work of an earlier close.
func (r *Runner) End() { r.close() }

// close starts the first close. It reports false when the first close started before.
func (r *Runner) close() bool {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false
	}
	r.closed = true
	r.stopActions()
	if r.rec.phase == recordRuns {
		r.endRecording()
	}
	if r.rec.phase == recordSaves {
		r.status = savingText
	}
	r.mu.Unlock()
	r.changed()
	go func() {
		r.kept.Wait()
		r.continueMine()
		r.end.Do(func() { close(r.done) })
	}()
	return true
}

// Done returns a channel that closes when the window must close: after the work of the
// first close, or after the second close.
func (r *Runner) Done() <-chan struct{} { return r.done }

// Finish ends the runner after the end of its window, and it calls End. Finish waits for
// Done. Then it waits until each request ended and its incomplete file is gone, but at most
// closeWait. It returns the failures of the work after the close.
func (r *Runner) Finish() error {
	r.End()
	<-r.done
	ended := make(chan struct{})
	go func() {
		r.jobs.Wait()
		r.kept.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(closeWait):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.failed) == 0 {
		return nil
	}
	return errors.New(strings.Join(r.failed, "; "))
}
