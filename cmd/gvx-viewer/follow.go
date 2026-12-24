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
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// The limits of the questions to the guest and of the follower.
const (
	// guestRetry is the wait before a question to the guest is asked again. It is
	// also the wait before the next try of the screen connection, and before the next
	// start of logcat.
	guestRetry = time.Second
	// answerLimit is the longest time that a question waits for its answer, and
	// that a start of logcat waits for its reply.
	answerLimit = 10 * time.Second
	// answerBytes is the size of the longest answer.
	answerBytes = 4 << 20
	// lineBytes is the size of the longest line of logcat that the viewer reads.
	lineBytes = 4 << 10
	// maxRestarts is the largest number of restarts of logcat in a row.
	maxRestarts = 10
	// goodRun is the time of a run of logcat that sets the number of restarts to 0.
	goodRun = 60 * time.Second
)

var (
	errAnswerBytes = errors.New("the answer is above the size limit")
	errLogcatEnded = errors.New("logcat ended")
	errLogcatStart = errors.New("the sandbox gave no reply to the start of logcat")
)

// guest asks an Android guest through the control socket.
type guest struct {
	dial func() (control, error) // opens a connection that allows commands
}

// ask runs argv in the guest on a new connection and returns its standard output.
// When the server refuses the command, ask returns the error code of the server
// and no output. A command that fails, or that ends too late, gives no output and
// no code. ask returns an error only when the connection does not open.
func (g guest) ask(ctx context.Context, argv []string) (out, code string, err error) {
	c, err := g.dial()
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, answerLimit)
	defer cancel()
	var a answer
	res, err := c.Exec(ctx, ctrl.ExecRequest{Argv: argv, Stdout: &a})
	if refusal, ok := errors.AsType[*ctrl.Error](err); ok {
		return "", refusal.Code, nil
	}
	if err != nil || res.ExitCode != 0 {
		return "", "", nil
	}
	return a.b.String(), "", nil
}

// state asks the guest for its state. It returns an error only when the connection
// does not open.
func (g guest) state(ctx context.Context) (android.State, error) {
	out, code, err := g.ask(ctx, android.StateCommand())
	return android.ParseState(out, code), err
}

// rotation asks the guest for the rotation of display 0. It reports false when the
// answer has none. It returns an error only when the connection does not open.
func (g guest) rotation(ctx context.Context) (int, bool, error) {
	out, _, err := g.ask(ctx, android.DisplaysCommand())
	r, ok := android.ParseDisplays(out)
	return r, ok, err
}

// answer keeps at most answerBytes bytes.
type answer struct{ b bytes.Buffer }

// Write appends p. It returns an error when the answer gets too long.
func (a *answer) Write(p []byte) (int, error) {
	if a.b.Len()+len(p) > answerBytes {
		return 0, errAnswerBytes
	}
	return a.b.Write(p)
}

// guestState is what the viewer knows about an Android guest.
type guestState struct {
	state    android.State // the last answer to the question for the state
	rotation int           // the rotation of display 0, from 0 to 3
	found    bool          // the guest gave the rotation, or the guest is not Android
	message  string        // the text for the title of the window; empty for none
}

// answer stores the state of the guest and its message.
func (s *guestState) answer(state android.State) {
	s.state, s.message = state, state.Message()
	if state == android.NotAndroid {
		s.rotation, s.found = 0, true
	}
}

// follower follows the rotation of an Android guest on its own goroutine. While
// Android runs, the goroutine reads the rotation events of logcat. A follower with
// once starts no logcat. When wait after its start ended, it asks for the rotation until
// an answer gives it.
type follower struct {
	guest    guest
	once     bool
	wait     time.Duration
	due      time.Time          // the end of wait
	wake     func()             // tells the app that the state changed
	cancel   context.CancelFunc // ends the goroutine; nil before start
	done     chan struct{}      // closed when the goroutine returns
	restarts int                // the restarts of logcat in a row; only for the goroutine

	mu    sync.Mutex
	state guestState
	event bool // this run of logcat gave an event
}

// newFollower returns a follower of g. state is an answer from before its start.
func newFollower(g guest, state android.State, once bool) *follower {
	f := &follower{guest: g, once: once, done: make(chan struct{})}
	f.state.answer(state)
	return f
}

// start starts the goroutine, which calls wake after each change. A guest that is
// not Android gets no more questions.
func (f *follower) start(wake func()) {
	f.wake, f.due = wake, time.Now().Add(f.wait)
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	if f.now().state == android.NotAndroid {
		close(f.done)
	} else {
		go f.run(ctx)
	}
	wake()
}

// now returns what the follower knows.
func (f *follower) now() guestState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

// stop ends the goroutine without a wait. The input of logcat ends at once.
func (f *follower) stop() {
	if f.cancel != nil {
		f.cancel()
	}
}

// close ends the goroutine and waits for it, but at most closeWait.
func (f *follower) close() {
	if f.cancel == nil {
		return
	}
	f.cancel()
	select {
	case <-f.done:
	case <-time.After(closeWait):
	}
}

// update changes the state with change and wakes the app.
func (f *follower) update(change func(s *guestState)) {
	f.mu.Lock()
	change(&f.state)
	f.mu.Unlock()
	f.wake()
}

// say stores a text for the title of the window.
func (f *follower) say(text string) {
	f.update(func(s *guestState) { s.message = text })
}

// run asks for the state each guestRetry until Android is ready, and then it starts
// logcat. After the end of logcat it does the same again, at most maxRestarts times
// in a row. A control connection that does not open counts as such an end.
func (f *follower) run(ctx context.Context) {
	defer close(f.done)
	for {
		done, err := f.step(ctx)
		if done {
			return
		}
		if err != nil && !f.once {
			if f.restarts == maxRestarts {
				f.say("The rotation stays: " + err.Error())
				return
			}
			f.restarts++
		}
		if !pause(ctx, guestRetry) {
			return
		}
	}
}

// step asks for the state one time. When Android is ready, step then asks for the
// rotation, or it runs logcat until its end. It reports true when the goroutine has
// no more work. The error is the reason of the end of logcat, or of a connection that
// did not open.
func (f *follower) step(ctx context.Context) (done bool, err error) {
	state, err := f.guest.state(ctx)
	if ctx.Err() != nil {
		return true, err
	}
	if err != nil {
		f.say(err.Error())
		return false, err
	}
	f.update(func(s *guestState) { s.answer(state) })
	if state != android.Ready {
		return state == android.NotAndroid, nil
	}
	if f.once {
		return !pause(ctx, time.Until(f.due)) || f.readRotation(ctx), nil
	}
	start := time.Now()
	err = f.readEvents(ctx)
	if time.Since(start) >= goodRun {
		f.restarts = 0
	}
	return false, err
}

// pause waits for d. It returns false at once when ctx ends.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// readRotation asks for the present rotation and stores it. An event of logcat that
// came first is newer, so it stays. readRotation reports whether this run knows the
// rotation now.
func (f *follower) readRotation(ctx context.Context) (known bool) {
	r, ok, err := f.guest.rotation(ctx)
	f.update(func(s *guestState) {
		switch {
		case f.event:
			known = true
		case err != nil:
			s.message = err.Error()
		case ok:
			s.rotation, s.found, s.message = r, true, ""
			known = true
		}
	})
	return known
}

// readEvents runs logcat in the guest and stores the rotation of each event. It asks
// for the present rotation after the start, because logcat gives only new events. It
// asks again each guestRetry until an answer or an event gives the rotation. It returns
// the reason of the end, which is never nil.
//
// The end of ctx ends the input of the command, and the command then ends logcat. The
// context of the command never ends, because SIGKILL reaches only its shell.
func (f *follower) readEvents(ctx context.Context) error {
	c, err := f.guest.dial()
	if err != nil {
		f.say(err.Error())
		return err
	}
	defer c.Close()
	if ctx.Err() != nil {
		return ctx.Err() // the end came during the dial
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.mu.Lock()
	f.event = false
	f.mu.Unlock()

	in := &heldInput{started: make(chan struct{}), end: ctx.Done()}
	ended := make(chan error, 1)
	go func() {
		_, err := c.Exec(context.WithoutCancel(ctx), ctrl.ExecRequest{
			Argv:   android.RotationCommand(),
			Stdin:  in,
			Stdout: &lineWriter{line: f.readLine},
		})
		if err == nil {
			err = errLogcatEnded
		}
		ended <- err
	}()
	select {
	case <-in.started:
	case err := <-ended:
		if err == errLogcatEnded {
			f.readRotation(ctx) // logcat ran, but it ended at once
		}
		return err
	case <-time.After(answerLimit):
		return errLogcatStart
	case <-ctx.Done():
	}
	for ctx.Err() == nil && !f.readRotation(ctx) && pause(ctx, guestRetry) {
		select {
		case err := <-ended:
			return err
		default:
		}
	}
	return awaitEnd(ctx, ended)
}

// awaitEnd waits for the end of logcat and returns its reason. After the end of ctx, it
// waits at most closeWait.
func awaitEnd(ctx context.Context, ended <-chan error) error {
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
	}
	select {
	case err := <-ended:
		return err
	case <-time.After(closeWait):
		return ctx.Err()
	}
}

// readLine stores the rotation of an event line. Another line has no effect.
func (f *follower) readLine(line string) {
	r, ok := android.ParseRotation(line)
	if !ok {
		return
	}
	f.update(func(s *guestState) {
		f.event = true
		s.rotation, s.found, s.message = r, true, ""
	})
}

// heldInput is a standard input without data that stays open until end closes. The
// first Read closes started: ctrl reads the input only after the server started the
// command.
type heldInput struct {
	once    sync.Once
	started chan struct{}
	end     <-chan struct{}
}

// Read waits for the end and returns io.EOF.
func (h *heldInput) Read([]byte) (int, error) {
	h.once.Do(func() { close(h.started) })
	<-h.end
	return 0, io.EOF
}

// lineWriter calls line for each line, without its line feed. It drops a line above
// lineBytes. Write never fails, because an error ends the command.
type lineWriter struct {
	line func(string)
	buf  []byte
	long bool // the present line is above lineBytes
}

// Write adds p to the present line.
func (w *lineWriter) Write(p []byte) (int, error) {
	n := len(p)
	for {
		part, rest, full := bytes.Cut(p, []byte{'\n'})
		if w.long = w.long || len(w.buf)+len(part) > lineBytes; !w.long {
			w.buf = append(w.buf, part...)
		}
		if !full {
			return n, nil
		}
		if !w.long {
			w.line(string(w.buf))
		}
		w.buf, w.long = w.buf[:0], false
		p = rest
	}
}
