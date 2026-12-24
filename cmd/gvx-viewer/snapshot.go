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
	snapTake                         // take the snapshot in the next frame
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
	if len(pix) != 4*w*h {
		return nil, fmt.Errorf("the pixels are %d bytes, want %d for %d x %d", len(pix), 4*w*h, w, h)
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	copy(img.Pix, pix)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeAtomic writes data to the temporary file path + ".tmp" in the directory of
// path, then renames it to path. A failed write leaves the file at path unchanged.
// On a failure after the temporary file is made, the temporary file is removed.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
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

// claimSnapshot reports whether the caller takes the snapshot now. It reads the
// pixels of the image, which the snapshot file holds. It returns true one time only:
// the first call that finds the snapshot due marks it as taken.
func (a *app) claimSnapshot() bool {
	if a.snapNow(a.painted) != snapTake {
		return false
	}
	a.snapped = true
	return true
}

// askSnapshot asks ggwd for one background frame, unless one is on its way. The snapshot
// is taken in that frame, or in a frame of the window, whichever comes first. A resize
// before that frame clears the pixels, and then the next wake asks again.
func (a *app) askSnapshot() {
	if a.asked {
		return
	}
	a.asked = true
	a.host.RequestBackgroundFrame()
}

// snapshotWake applies the snapshot rules at a wake. The window closes when the
// session has ended, or when no pixels or no rotation came in time. The rules read
// the frame as the session holds it now, not the last upload: a wake can come after a
// resize cleared the frame, and no later frame may come. The background frame is asked
// for when the snapshot is due.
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
		a.askSnapshot()
	}
}

// saveSnapshot reads the image back, writes it as a PNG file, and closes the window.
// It runs in a frame, after the newest parts reached the image. With -android, it
// first draws the image in the direction that the user sees, at its full size.
func (a *app) saveSnapshot() {
	img, w, h := a.img, a.iw, a.ih
	if a.cfg.android {
		v := a.snapshotView()
		w, h = v.WindowW, v.WindowH
		img = newImage(w, h)
		defer img.Deallocate()
		a.draw(img, v)
	}
	pix := make([]byte, 4*w*h)
	img.ReadPixels(pix)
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

// snapshotView returns the geometry of the picture of the snapshot. The picture fills an
// image of its own size.
func (a *app) snapshotView() screen.View {
	w, h := screen.Size(a.iw, a.ih, a.guest.rotation)
	return screen.View{FrameW: a.iw, FrameH: a.ih, WindowW: w, WindowH: h, Rotation: a.guest.rotation}
}

// startTimers starts the timers of the snapshot delay, of the no-update limit, and of the
// limit for the rotation. Each timer calls the wake function of the app.
func (a *app) startTimers() {
	a.timers = append(
		a.timers,
		time.AfterFunc(a.cfg.snapshotAfter, a.wake),
		time.AfterFunc(noUpdateLimit, a.wake),
		time.AfterFunc(rotationLimit(a.cfg.snapshotAfter), a.wake),
	)
}

// stopTimers stops the timers of the snapshot run.
func (a *app) stopTimers() {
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
