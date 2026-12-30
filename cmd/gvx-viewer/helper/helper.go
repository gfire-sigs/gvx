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

// Package helper runs a small program of gvx-viewer in an Android guest. The program
// gives the sound of Android, exchanges the text of the clipboard, and gives a voice to
// the microphone of Android, because Android has no command for them.
//
// The program is in src, and scripts/android/build-viewer-helper.sh builds helper.dex
// from it. It runs as the user shell of Android and has no port and no installed app.
// The viewer writes it to the guest for each start, and the program removes its file.
package helper

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

//go:embed helper.dex
var program []byte

const (
	// shellUser is the user and the group shell of Android.
	shellUser = "2000:2000"
	// launch runs the program from $1, which has it in base64. The other arguments are the
	// functions of the program. It opens and removes the file before it writes to it, so no file stays.
	launch = `f=/data/local/tmp/gvx-viewer-$$.dex; { rm "$f"; echo "$1" | base64 -d >&4; shift; CLASSPATH=/proc/self/fd/3 exec app_process / dev.gfire.gvx.viewer.Helper "$@" 4>&-; } 4>"$f" 3<"$f"`

	// firstRetry is the wait before the second start of the program. Each start that
	// fails doubles the wait, up to lastRetry.
	firstRetry = 2 * time.Second
	lastRetry  = time.Minute
	// goodRun is the time of a run that works. It is long, because a start on a slow
	// computer can fail late.
	goodRun = time.Minute

	// maxText is the size of the largest text that the clipboard shares. Android takes twice
	// as much, but such a text fills the messages of its system server. Other programs then
	// fail, and after some failures the status bar and the home screen stay away.
	maxText = 500_000

	// maxProblems is the largest number of calls of Problem. The guest decides the text of
	// some of them.
	maxProblems = 100
)

// MaxVoice is the size of the largest part of a voice, and the size of the voice that can wait:
// 200 ms.
const MaxVoice = 48000 * 2 / 5

// Conn is a connection that allows commands. *ctrl.Client satisfies it.
type Conn interface {
	request.Execer
	Close() error
}

// Config tells what a Helper does. Its functions run on the goroutines of the Helper, and
// a function that blocks also blocks the program. SetText can also call Problem.
type Config struct {
	Dial func(context.Context) (Conn, error)
	// Sound gets parts of the sound: 16 bits, little-endian, two channels, 48,000 Hz. It
	// gets nothing during silence. It must not keep pcm. A nil Sound leaves the sound in
	// Android.
	Sound func(pcm []byte)
	// Text gets each new text of the clipboard of Android. A nil Text does not touch the
	// clipboard.
	Text func(text string)
	// Microphone gives the voice of the method Play to each app that records. The program
	// then does not start again after its end, so the voice goes to one program only.
	Microphone bool
	// Problem gets the reason, in one line, when the program or one of its functions does
	// not work. It gets no reason two times in a row.
	Problem func(line string)
}

// Helper runs the program until Close. After an end of the program, for example with a
// restart of Android, it starts the program again, except with a microphone.
type Helper struct {
	cfg    Config
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	in       *input // the input of the program while it runs, or nil
	text     string // the last text of the clipboard of either side
	last     string // the last problem
	problems int    // the number of the calls of Problem
}

// Start starts the program for the functions of cfg.
func Start(cfg Config) *Helper {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Helper{cfg: cfg, cancel: cancel, done: make(chan struct{})}
	go h.run(ctx)
	return h
}

// Stop ends the program without a wait.
func (h *Helper) Stop() { h.cancel() }

// Close ends the program and waits for its end.
func (h *Helper) Close() {
	h.cancel()
	<-h.done
}

// SetText gives the clipboard of Android a new text. It does not wait. A text above
// maxText is only a problem.
func (h *Helper) SetText(text string) {
	if !h.fits(text) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.text = text
	if h.in != nil {
		h.in.add(appendMessage(nil, typeText, []byte(text)))
	}
}

// Play gives a part of the voice to the microphone: 16 bits, little-endian, one channel,
// 48,000 Hz. It does not wait. It drops a part above MaxVoice, and it drops the voice while the
// program does not read.
func (h *Helper) Play(pcm []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.in != nil && len(pcm) <= MaxVoice {
		h.in.addVoice(appendMessage(nil, typeVoice, pcm))
	}
}

// fits reports whether the clipboard shares text.
func (h *Helper) fits(text string) bool {
	if len(text) > maxText {
		h.problem("the clipboard shares no text above 500 KB")
		return false
	}
	return true
}

// problem gives a reason to the Config.
func (h *Helper) problem(line string) {
	h.mu.Lock()
	skip := line == h.last || h.problems == maxProblems
	if !skip {
		h.last = line
		h.problems++
	}
	h.mu.Unlock()
	if !skip {
		h.cfg.Problem(line)
	}
}

func (h *Helper) run(ctx context.Context) {
	defer close(h.done)
	next := time.NewTimer(0)
	defer next.Stop()
	for wait := firstRetry; ; {
		began := time.Now()
		err := h.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		h.problem(err.Error())
		if h.cfg.Microphone {
			return
		}
		if time.Since(began) >= goodRun {
			wait = firstRetry
		}
		next.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
		wait = min(2*wait, lastRetry)
	}
}

// runOnce runs the program one time. It always returns an error.
func (h *Helper) runOnce(ctx context.Context) error {
	c, err := h.cfg.Dial(ctx)
	if err != nil {
		return request.NoConnection(err)
	}
	defer c.Close()
	// Only root can read the class path of Android.
	paths, err := request.Command(ctx, c, []string{"/system/bin/cat", "/data/system/environ/classpath"}, request.AnswerLimit, request.AnswerBytes)
	if err != nil {
		return fmt.Errorf("the class path of Android: %w", err)
	}
	argv := []string{"/system/bin/sh", "-c", launch, "sh", base64.StdEncoding.EncodeToString(program)}
	if h.cfg.Sound != nil {
		argv = append(argv, "sound")
	}
	if h.cfg.Text != nil {
		argv = append(argv, "clipboard")
	}
	if h.cfg.Microphone {
		argv = append(argv, "microphone")
	}
	in := newInput()
	h.use(in)
	defer h.use(nil)
	defer in.close()
	res, err := c.Exec(ctx, ctrl.ExecRequest{
		Argv: argv, Env: environment(paths), User: shellUser, Stdin: in, Stdout: &reader{receive: h.receive},
	})
	if err := request.Result(ctx, err); err != nil {
		return err
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(res.Stderr)), "\n")
	return fmt.Errorf("the program in Android ended with the exit code %d: %s", res.ExitCode, android.CleanText(line))
}

// use stores the input of the program. A new program gets the last text.
func (h *Helper) use(in *input) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.in = in
	if in != nil && h.cfg.Text != nil && h.text != "" {
		in.add(appendMessage(nil, typeText, []byte(h.text)))
	}
}

// environment returns the variables that app_process needs. paths has lines of the form
// "export NAME VALUE".
func environment(paths string) []string {
	env := []string{
		"ANDROID_DATA=/data", "ANDROID_ROOT=/system", "ANDROID_ART_ROOT=/apex/com.android.art",
		"ANDROID_I18N_ROOT=/apex/com.android.i18n", "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
	}
	for line := range strings.Lines(paths) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "export" {
			env = append(env, f[1]+"="+f[2])
		}
	}
	return env
}

var errMessage = errors.New("the program in Android sent a wrong message")

// receive takes one message of the program. Android is not trusted.
func (h *Helper) receive(kind byte, data []byte) error {
	switch {
	case kind == typeSound && h.cfg.Sound != nil && len(data)%4 == 0:
		h.cfg.Sound(data)
	case kind == typeText && h.cfg.Text != nil:
		text := strings.ToValidUTF8(string(data), "\uFFFD")
		if text == "" || !h.fits(text) {
			return nil // Android clears its clipboard after some time, but the desktop keeps its text
		}
		h.mu.Lock()
		h.text = text
		h.mu.Unlock()
		h.cfg.Text(text)
	case kind == typeProblem:
		h.problem(android.CleanText(string(data)))
	default:
		return errMessage
	}
	return nil
}

// input is the standard input of the program. A Read waits for data.
type input struct {
	mu     sync.Mutex
	more   sync.Cond
	data   []byte
	closed bool
}

func newInput() *input {
	in := new(input)
	in.more.L = &in.mu
	return in
}

func (in *input) add(data []byte) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.data = append(in.data, data...)
	in.more.Signal()
}

// addVoice adds a message, or nothing when more than MaxVoice bytes wait.
func (in *input) addVoice(data []byte) {
	in.mu.Lock()
	waits := len(in.data)
	in.mu.Unlock()
	if waits <= MaxVoice {
		in.add(data)
	}
}

func (in *input) close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.closed = true
	in.more.Signal()
}

func (in *input) Read(p []byte) (int, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for len(in.data) == 0 && !in.closed {
		in.more.Wait()
	}
	if in.closed {
		return 0, io.EOF
	}
	n := copy(p, in.data)
	in.data = in.data[n:]
	return n, nil
}
