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
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// The limits of a recording.
const (
	// recordLimit is the longest time of a recording. Android ends it after 180 seconds.
	recordLimit = 200 * time.Second
	// stopLimit is the longest time that a close waits for the end of the recording.
	stopLimit = 10 * time.Second
	// copyLimit is the longest time without a new byte of the copy. After a close, it is
	// the longest time of the copy.
	copyLimit = 60 * time.Second
	// copyBytes is the size of the largest recording.
	copyBytes = 4 << 30
)

// savingText is the status while the panel copies a recording.
const savingText = "Saving the recording"

// recordPhase is a phase of a recording.
type recordPhase int

// The phases of a recording.
const (
	recordIdle  recordPhase = iota
	recordRuns              // the guest records, and the user can stop it
	recordSaves             // the recording ends, or the panel copies it
)

// recording is the state of the record button.
type recording struct {
	phase recordPhase
	stop  chan struct{} // ends the recording when it closes
	file  string        // the file in the guest whose copy failed, or empty
}

// text returns the text of the record button.
func (r recording) text() string {
	switch {
	case r.file != "":
		return "Save again"
	case r.phase != recordIdle:
		return "Stop"
	}
	return "Record"
}

// Record starts a recording, ends it, or copies it again, as the text of its button says.
func (r *Runner) Record() {
	r.mu.Lock()
	if !r.on(ControlRecord) {
		r.mu.Unlock()
		return
	}
	switch file := r.rec.file; {
	case r.rec.phase == recordRuns:
		r.endRecording()
	case file != "":
		r.rec.phase = recordSaves
		r.startRecording(func(c Conn) (string, error) { return r.save(c, file) })
	default:
		stop := make(chan struct{})
		r.rec = recording{phase: recordRuns, stop: stop}
		r.startRecording(func(c Conn) (string, error) { return r.record(c, stop) })
	}
	r.mu.Unlock()
	r.changed()
}

// endRecording asks the guest for the end of the recording. The caller holds mu.
func (r *Runner) endRecording() {
	r.rec.phase = recordSaves
	close(r.rec.stop)
}

// startRecording runs f on its own goroutine with a new connection. The caller holds mu.
func (r *Runner) startRecording(f func(c Conn) (string, error)) {
	r.kept.Go(func() {
		text, err := r.connect(ctrl.CapExec, f)
		r.mu.Lock()
		r.rec.phase = recordIdle
		r.report("Recording", text, err)
		r.mu.Unlock()
		r.changed()
	})
}

// record records the screen in the guest until stop closes, or until Android ends the
// recording. Then it saves the recording.
func (r *Runner) record(c Conn, stop <-chan struct{}) (string, error) {
	if r.actions.Err() != nil {
		return "", context.Cause(r.actions) // the close came during the dial
	}
	file := android.RecordingFile(time.Now())
	var out bytes.Buffer
	res, err := r.runLong(c, ctrl.ExecRequest{Argv: android.RecordCommand(file), Stdout: &out, Interrupt: stop},
		commandBytes, budget{limit: recordLimit, last: stopLimit, pause: true})
	if err == nil {
		err = exit(out.Bytes(), res)
	}
	if err != nil {
		return "", err
	}
	return r.save(c, file)
}

// save copies the recording file of the guest to a new file on this computer, and it
// removes file. When the copy fails, file stays, and the user can save it again. After a
// second failure of the guest, the file can be gone, so the user can record again.
func (r *Runner) save(c Conn, file string) (string, error) {
	r.mu.Lock()
	r.rec.phase, r.status = recordSaves, savingText
	r.mu.Unlock()
	r.changed()
	path, err := r.copyFile(c, file)
	r.mu.Lock()
	_, refused := errors.AsType[exitError](err)
	if err == nil || refused && r.rec.file != "" {
		r.rec.file = ""
	} else {
		r.rec.file = file
	}
	r.mu.Unlock()
	if err != nil {
		return "", err
	}
	if _, err := command(r.all, c, android.RemoveCommand(file), commandLimit, commandBytes); err != nil {
		return "", fmt.Errorf("%s: the file in the guest stays: %w", path, err)
	}
	return path, nil
}

// copyFile copies the recording file of the guest to a new file and returns its path.
func (r *Runner) copyFile(c Conn, file string) (string, error) {
	out, err := create(r.dir, "recording-", ".mp4", nil)
	if err != nil {
		return "", err
	}
	res, err := r.runLong(c, ctrl.ExecRequest{Argv: android.CopyCommand(file), Stdout: out},
		copyBytes, budget{limit: copyLimit, last: copyLimit, grew: out.grew})
	if err == nil {
		err = exit(nil, res)
	}
	return out.finish(err)
}

// budget is the time of a command that a close does not end at once.
type budget struct {
	limit time.Duration   // the longest time without a signal of grew
	last  time.Duration   // the longest time after a close of the panel
	grew  <-chan struct{} // starts limit again; nil for none
	pause bool            // a pause of the sandbox at the end of limit starts limit again
}

// runLong runs a command with the time of b. The second close of the panel ends it.
func (r *Runner) runLong(c Conn, req ctrl.ExecRequest, size int64, b budget) (ctrl.ExecResult, error) {
	ctx, cancel := context.WithCancelCause(r.all)
	defer cancel(nil)
	go r.watch(ctx, cancel, b)
	return run(ctx, c, req, size)
}

// watch calls end at the end of the time of b. It returns at the end of ctx.
func (r *Runner) watch(ctx context.Context, end context.CancelCauseFunc, b budget) {
	closing := r.actions.Done()
	t := time.NewTimer(b.limit)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.grew:
			t.Reset(b.limit)
		case <-closing:
			closing = nil
			b = budget{limit: b.last}
			t.Reset(b.limit)
		case <-t.C:
			if b.pause && r.pausedNow() {
				t.Reset(b.limit)
			} else if closing == nil || r.actions.Err() == nil {
				end(limitError(b.limit))
				return
			}
		}
	}
}
