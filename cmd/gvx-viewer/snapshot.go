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
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// noUpdateLimit is the time after the start of the session when a snapshot run
// without any update ends.
const noUpdateLimit = 60 * time.Second

// rotationLimit returns the time after the start of the session when a snapshot run without
// the rotation of the guest ends. The viewer asks for the rotation when the delay after
// ended, so a long delay gives a later limit.
func rotationLimit(after time.Duration) time.Duration {
	return max(noUpdateLimit, after+answerLimit)
}

// snapAction is what a snapshot run does at one moment.
type snapAction int

const (
	snapWait       snapAction = iota // keep waiting
	snapTake                         // take the snapshot from the session frame
	snapTimeout                      // close the window: no pixels came in time
	snapNoRotation                   // close the window: no rotation of the guest came in time
)

// snapshotState returns what a snapshot run does after elapsed time from the start
// of the session. The snapshot is due after the delay after, once the frame holds
// painted pixels. A frame without painted pixels times out at noUpdateLimit after the
// start. A painted frame never times out, so a resize that clears the frame does not
// start a new limit.
func snapshotState(elapsed, after time.Duration, painted bool) snapAction {
	if painted {
		if elapsed >= after {
			return snapTake
		}
		return snapWait
	}
	if elapsed >= noUpdateLimit {
		return snapTimeout
	}
	return snapWait
}

// runEnd is the state of a run when its window closed.
type runEnd struct {
	snapshot   bool          // -snapshot is set
	saved      bool          // the snapshot file was written
	snapErr    error         // the snapshot file or its PNG failed
	timedOut   bool          // no pixels came in time
	noRotation time.Duration // the time that ended without a rotation of the guest, or 0
	sessErr    error         // the error of the session, or nil
}

// exitStatus returns the exit code of a run and the text of its stderr line, which
// follows "gvx-viewer: ". The text is empty when the run prints no line.
func exitStatus(e runEnd) (int, string) {
	switch {
	case e.saved:
		return 0, ""
	case e.snapErr != nil:
		return 1, "snapshot: " + e.snapErr.Error()
	case e.timedOut:
		return 3, fmt.Sprintf("no pixels in %ds", int(noUpdateLimit/time.Second))
	case e.noRotation > 0:
		return 3, fmt.Sprintf("no rotation in %ds", int(e.noRotation/time.Second))
	case e.sessErr != nil:
		return 1, "disconnected: " + e.sessErr.Error()
	case e.snapshot:
		return 1, "snapshot not written: the window closed first"
	}
	return 0, ""
}

// encodePNG returns the PNG file of a w x h image. The pixels in pix are in the
// order R, G, B, A, and each pixel has alpha 255. An error reports a size below
// 1 x 1 or a length of pix that is not 4 * w * h.
func encodePNG(pix []byte, w, h int) ([]byte, error) {
	if w < 1 || h < 1 {
		return nil, fmt.Errorf("the image size %d x %d is below 1 x 1", w, h)
	}
	if w > len(pix)/4 || h > len(pix)/(4*w) || len(pix) != 4*w*h {
		return nil, fmt.Errorf("the pixels are %d bytes, want %d for %d x %d", len(pix), 4*w*h, w, h)
	}
	img := &image.NRGBA{Pix: pix, Stride: 4 * w, Rect: image.Rect(0, 0, w, h)}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeAtomic replaces path only after a complete write in the same directory.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".gvx-snapshot-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// snapshotOn reports whether the run takes a snapshot.
func (a *app) snapshotOn() bool {
	return a.cfg.snapshot != ""
}

// snapNow returns what the snapshot needs now, given whether the frame holds painted
// pixels. It returns snapWait when the run takes no snapshot, when the window is
// closing, when the snapshot was taken, and when the session has ended. With -android,
// the snapshot also needs the rotation of the guest, at most until rotationLimit.
func (a *app) snapNow(painted bool) snapAction {
	if !a.snapshotOn() || a.closing || a.snapped || a.s.ended() != nil {
		return snapWait
	}
	elapsed := time.Since(a.started)
	if a.cfg.android && !a.guest.found {
		if elapsed >= rotationLimit(a.cfg.snapshotAfter) {
			return snapNoRotation
		}
		if !painted && elapsed >= noUpdateLimit {
			return snapTimeout
		}
		return snapWait
	}
	return snapshotState(elapsed, a.cfg.snapshotAfter, painted)
}

// snapshotWake applies the snapshot rules at a wake. The window closes when the
// session has ended, when no pixels or no rotation came in time, or after the snapshot
// file is written directly from the session frame.
func (a *app) snapshotWake() {
	if a.s.ended() != nil {
		a.closeWindow()
		return
	}
	switch a.snapNow(a.s.paintedNow()) {
	case snapTimeout:
		a.timedOut = true
		a.closeWindow()
	case snapNoRotation:
		a.noRotation = rotationLimit(a.cfg.snapshotAfter)
		a.closeWindow()
	case snapTake:
		a.takeSnapshot()
	}
}

// takeSnapshot copies the painted frame from the session, encodes and writes it
// as a PNG file, and closes the window. With -android, the picture has the direction
// that the user sees. If a concurrent resize cleared the frame or the session ended
// before the copy, the snapshot stays untaken and the new state is handled.
func (a *app) takeSnapshot() {
	if !a.snapshotOn() || a.closing || a.snapped {
		return
	}
	pix, w, h, ok := a.s.snapshotFrame()
	if !ok {
		if a.s.ended() != nil {
			a.closeWindow()
		} else if a.snapNow(a.s.paintedNow()) == snapTimeout {
			a.timedOut = true
			a.closeWindow()
		} else if a.updateDeadline.IsZero() {
			a.updateDeadline = time.Now().Add(noUpdateLimit)
			a.timers = append(a.timers, time.AfterFunc(noUpdateLimit, a.wake))
		} else if !time.Now().Before(a.updateDeadline) {
			a.snapErr = fmt.Errorf("framebuffer update did not finish within %s", noUpdateLimit)
			a.closeWindow()
		}
		return
	}
	if a.cfg.android {
		pix, w, h = screen.Picture(pix, w, h, a.guest.rotation)
	}
	a.snapped = true
	a.saveSnapshot(pix, w, h)
}

// saveSnapshot encodes pix as a w x h PNG, writes it atomically to the snapshot
// path, and closes the window.
func (a *app) saveSnapshot(pix []byte, w, h int) {
	data, err := encodePNG(pix, w, h)
	if err == nil {
		err = writeAtomic(a.cfg.snapshot, data)
	}
	if err != nil {
		a.snapErr = err
	} else {
		a.saved = true
	}
	a.closeWindow()
}

// closeWindow closes the window one time. It stops the timers first, so that the
// timers wake the app no more. A wake of the reader can still arrive after the close.
func (a *app) closeWindow() {
	if a.closing {
		return
	}
	a.closing = true
	a.stopTimers()
	a.win.Close()
}

// startTimers starts the timers of the snapshot delay, of the no-update limit, and of the
// limit for the rotation. Each timer calls the wake function of the app.
func (a *app) startTimers() {
	a.timers = append(
		a.timers,
		time.AfterFunc(a.cfg.snapshotAfter, a.wake),
		time.AfterFunc(noUpdateLimit, a.wake),
	)
	if limit := rotationLimit(a.cfg.snapshotAfter); a.cfg.android && limit > noUpdateLimit {
		a.timers = append(a.timers, time.AfterFunc(limit, a.wake))
	}
}

// stopTimers cancels delayed wakes for window changes, controls and snapshots.
func (a *app) stopTimers() {
	if a.windowTimer != nil {
		a.windowTimer.Stop()
		a.windowTimer = nil
	}
	for _, t := range a.timers {
		t.Stop()
	}
	a.timers = nil
}

// end returns how the run ended. It is the input of exitStatus.
func (a *app) end() runEnd {
	return runEnd{
		snapshot:   a.snapshotOn(),
		saved:      a.saved,
		snapErr:    a.snapErr,
		timedOut:   a.timedOut,
		noRotation: a.noRotation,
		sessErr:    a.err,
	}
}
