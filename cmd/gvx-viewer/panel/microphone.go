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
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
)

// voiceLimit is the longest time between two parts of the voice. After it, the page is closed,
// or it loaded again.
const voiceLimit = 2 * time.Second

// errNoVoice ends the microphone after voiceLimit.
var errNoVoice = errors.New("the page gives no voice")

// speaking is the state of the microphone button.
type speaking struct {
	stop    context.CancelCauseFunc // ends the microphone; nil while it is off
	program *helper.Helper          // nil after a press that ends the microphone
	late    *time.Timer             // fires after voiceLimit
}

// Microphone turns the microphone of Android on or off. While it is on, each app that records gets
// the voice of Voice. An error of the program in Android turns it off.
func (r *Runner) Microphone() {
	r.mu.Lock()
	if r.voice.stop != nil {
		r.voice.stop(errStopped)
		r.voice.program = nil
	}
	if r.voice.stop != nil || !r.on(ControlMicrophone) {
		r.mu.Unlock()
		return
	}
	ctx, stop := context.WithCancelCause(r.actions)
	program := helper.Start(helper.Config{
		Dial:       func(context.Context) (helper.Conn, error) { return r.dial(ctrl.CapExec) },
		Microphone: true,
		Problem:    func(line string) { stop(errors.New(line)) },
	})
	r.voice = speaking{stop: stop, program: program, late: time.AfterFunc(voiceLimit, func() { stop(errNoVoice) })}
	r.jobs.Go(func() {
		<-ctx.Done()
		program.Close()
		err := context.Cause(ctx)
		if errors.Is(err, errStopped) {
			err = nil
		}
		r.mu.Lock()
		r.voice = speaking{}
		r.report("Microphone", "", err)
		if err != nil {
			r.lookNow() // a reason of the program is only a line, also when the sandbox is paused or ended
		}
		r.mu.Unlock()
		r.changed()
	})
	r.mu.Unlock()
	r.changed()
}

// Voice gives a part of the voice to the microphone of Android, see [helper.Helper.Play]. It returns
// false while the microphone is off.
func (r *Runner) Voice(pcm []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.voice.program == nil {
		return false
	}
	r.voice.late.Reset(voiceLimit)
	if r.state != android.Paused { // else the voice waits, and Android gets it after the pause
		r.voice.program.Play(pcm)
	}
	return true
}
