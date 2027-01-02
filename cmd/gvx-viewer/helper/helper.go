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

// Package helper runs small programs of gvx-viewer in an Android guest, because Android has no
// command for their functions. The program Helper gives the sound of Android, exchanges the text
// of the clipboard, and gives a voice to the microphone of Android. The program Bluetooth joins
// the Bluetooth of the guest to the one of another Android.
//
// The programs are in src, and scripts/android/build-viewer-helper.sh builds helper.dex from
// them. They have no port and no installed app. Helper runs as the user shell of Android. The
// viewer writes the file to the guest for each start, and the shell removes it.
package helper

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"sync"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

//go:embed helper.dex
var programs []byte

const (
	// shellUser is the user and the group shell of Android.
	shellUser = "2000:2000"
	// launch runs the program from $1, which has it in base64. The other arguments are the
	// functions of the program. It opens and removes the file before it writes to it, so no file stays.
	launch = `f=/data/local/tmp/gvx-viewer-$$.dex; { rm "$f"; echo "$1" | base64 -d >&4; shift; CLASSPATH=/proc/self/fd/3 exec app_process / dev.gfire.gvx.viewer.Helper "$@" 4>&-; } 4>"$f" 3<"$f"`

	// maxText is the size of the largest text that the clipboard shares. Android takes twice
	// as much, but such a text fills the messages of its system server. Other programs then
	// fail, and after some failures the status bar and the home screen stay away.
	maxText = 500_000
)

// MaxVoice is the size of the largest part of a voice, and the size of the voice that can wait:
// 200 ms.
const MaxVoice = 48000 * 2 / 5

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
	runner
	cfg Config

	mu   sync.Mutex
	in   *input // the input of the program while it runs, or nil
	text string // the last text of the clipboard of either side
}

// Start starts the program for the functions of cfg.
func Start(cfg Config) *Helper {
	h := &Helper{cfg: cfg}
	h.start(cfg.Problem, !cfg.Microphone, h.runOnce)
	return h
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
		h.in.addWithin(MaxVoice, appendMessage(nil, typeVoice, pcm))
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

// runOnce runs the program one time. It always returns an error.
func (h *Helper) runOnce(ctx context.Context) error {
	c, err := h.cfg.Dial(ctx)
	if err != nil {
		return request.NoConnection(err)
	}
	defer c.Close()
	var functions []string
	if h.cfg.Sound != nil {
		functions = append(functions, "sound")
	}
	if h.cfg.Text != nil {
		functions = append(functions, "clipboard")
	}
	if h.cfg.Microphone {
		functions = append(functions, "microphone")
	}
	in := newInput()
	h.use(in)
	defer h.use(nil)
	defer in.close()
	req, err := newProgram(ctx, c, launch, functions...)
	if err != nil {
		return err
	}
	req.User, req.Stdin, req.Stdout = shellUser, in, &splitter{size: messageSize, receive: h.receive}
	return runProgram(ctx, c, req)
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

var errMessage = errors.New("the program in Android sent a wrong message")

// receive takes one message of the program. Android is not trusted.
func (h *Helper) receive(message []byte) error {
	kind, data := message[0], message[headSize:]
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
