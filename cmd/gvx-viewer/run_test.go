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
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// fakeDesktop is the window system and the RFB server of a viewer under test. The
// server refuses the first refusals connections. Then it answers, or it accepts the
// connection and stays silent.
type fakeDesktop struct {
	t        *testing.T
	g        *fakeGuest
	refusals int
	silent   bool
	run      func(d *fakeDesktop, h ggwd.Handler) // runs after the window opened
	panel    startFunc                            // starts the control panel
	sharing  *fakeSharing                         // gets the sound and the clipboard text; nil for a new one

	server net.Conn // the last screen connection
	sent   []byte   // the bytes that the viewer sent on it, without those of the handshake

	host   fakeHost
	wakes  chan struct{}
	events chan ggwd.Event // the events that run gives to the loop
	opened time.Duration   // the time of the window since the start; 0 for no window

	mu    sync.Mutex
	tries []time.Duration // the times of the screen connections
}

// connect is viewer.connect.
func (d *fakeDesktop) connect(_, _ string, limit time.Duration) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.g.mu.Lock()
	d.g.dialed = append(d.g.dialed, "screen")
	d.g.mu.Unlock()
	d.tries = append(d.tries, time.Since(d.g.start))
	if limit <= 0 {
		d.t.Errorf("a screen connection with the limit %v", limit)
	}
	if len(d.tries) <= d.refusals {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	d.server = server
	go func() {
		defer server.Close()
		if !d.silent {
			fakeHandshake(d.t, server, 720, 1280)
		}
		// The server reads the requests until the client closes.
		for b := make([]byte, 64); ; {
			n, err := server.Read(b)
			if err != nil {
				return
			}
			d.mu.Lock()
			d.sent = append(d.sent, b[:n]...)
			d.mu.Unlock()
		}
	}()
	return client, nil
}

// loop is viewer.loop. It sends the start event, runs d.run beside the wake events, and
// then sends the closed event.
func (d *fakeDesktop) loop(h ggwd.Handler, _ *ggwd.RunOptions) error {
	if err := h.HandleEvent(ggwd.StartEvent{}); err != nil {
		return err
	}
	d.opened = time.Since(d.g.start)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if d.run != nil {
			d.run(d, h)
		}
	}()
	for {
		select {
		case <-d.wakes:
			h.HandleEvent(ggwd.WakeEvent{})
		case ev := <-d.events:
			h.HandleEvent(ev)
		case <-done:
			return h.HandleEvent(ggwd.ClosedEvent{})
		}
	}
}

// viewer returns the viewer of the desktop.
func (d *fakeDesktop) viewer(t *testing.T) viewer {
	d.t = t
	d.wakes = make(chan struct{}, 1)
	d.events = make(chan ggwd.Event)
	d.host.onWake = func() {
		select {
		case d.wakes <- struct{}{}:
		default:
		}
	}
	d.g.start = time.Now()
	if d.sharing == nil {
		d.sharing = new(fakeSharing)
	}
	return viewer{
		connect: d.connect, control: d.g.dial, loop: d.loop, host: &d.host, panel: d.panel,
		helper: d.sharing.helper, player: d.sharing.player, bluetooth: d.sharing.bluetooth,
	}
}

// start runs the viewer with args and returns its exit code, its stderr text, and the
// time that it took.
func (d *fakeDesktop) start(t *testing.T, args ...string) (int, string, time.Duration) {
	v := d.viewer(t)
	var stderr bytes.Buffer
	code := v.run(append([]string{"-connect", testLocal, "-control", "c.sock"}, args...), &stderr)
	took := time.Since(d.g.start)
	synctest.Wait()
	d.g.wantClosed(t)
	return code, stderr.String(), took
}

// TestAndroidScreen covers the way to the screen connection with -android.
func TestAndroidScreen(t *testing.T) {
	starts := func() (string, error) { return "\n", nil }
	for _, tt := range []struct {
		name     string
		getprop  func() (string, error)
		dialErr  func(n int) error // the error of the control connection n, from 0
		refusals int
		silent   bool
		code     int
		stderr   []string // the start of each line after "gvx-viewer: "
		took     time.Duration
		opened   time.Duration // 0 for no window
		dialed   []string      // the first connections
	}{
		{
			name: "35 refusals while Android starts", getprop: starts, refusals: 35,
			stderr: []string{"Android starts, and the viewer waits for its screen: connect: connection refused"},
			took:   35*time.Second + time.Minute, opened: 35 * time.Second,
			dialed: []string{ctrl.CapTouch, ctrl.CapExec, "screen", ctrl.CapExec, "screen"},
		},
		{
			name: "no answer in 180 s", getprop: starts, silent: true, code: 1,
			stderr: []string{"Android starts, and the viewer waits for its screen: ", "no screen of Android in 180s: "},
			took:   180 * time.Second,
		},
		{
			name: "no connection in 180 s", getprop: starts, refusals: 1000, code: 1,
			stderr: []string{"Android starts, and the viewer waits for its screen: connect: connection refused", "no screen of Android in 180s: connect: connection refused"},
			took:   180 * time.Second,
		},
		{
			name: "Android is ready and the server does not answer", silent: true, code: 1,
			stderr: []string{"rfb: "}, took: 10 * time.Second,
			dialed: []string{ctrl.CapTouch, ctrl.CapExec, "screen"},
		},
		{
			name: "the guest is not Android and the server refuses", refusals: 1000, code: 1,
			getprop: func() (string, error) { return "", errNotFound },
			stderr:  []string{"connect: connection refused"},
			dialed:  []string{ctrl.CapTouch, ctrl.CapExec, "screen"},
		},
		{
			name: "Android is ready", took: time.Minute, opened: 1,
			dialed: []string{ctrl.CapTouch, ctrl.CapExec, "screen", ctrl.CapExec},
		},
		{
			name: "paused", code: 1,
			getprop: func() (string, error) { return "", errPausedBy },
			stderr:  []string{"The sandbox is paused. Continue it with `rungvx unpause`"},
			dialed:  []string{ctrl.CapTouch, ctrl.CapExec},
		},
		{
			name: "no touch screen", code: 1,
			dialErr: func(int) error { return errors.New("ctrl: the socket does not allow input.touch") },
			stderr:  []string{"ctrl: the socket does not allow input.touch"},
			dialed:  []string{ctrl.CapTouch},
		},
		{
			name: "no commands", code: 1,
			dialErr: func(n int) error {
				if n == 0 {
					return nil
				}
				return errors.New("ctrl: the socket does not allow exec")
			},
			stderr: []string{"ctrl: the socket does not allow exec"},
			dialed: []string{ctrl.CapTouch, ctrl.CapExec},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &fakeDesktop{g: &fakeGuest{getprop: tt.getprop}, refusals: tt.refusals, silent: tt.silent}
				if tt.dialErr != nil {
					n := -1
					d.g.dialErr = func() error { n++; return tt.dialErr(n) }
				}
				d.run = func(*fakeDesktop, ggwd.Handler) { time.Sleep(time.Minute) }
				code, stderr, took := d.start(t, "-android")
				if code != tt.code || took != tt.took {
					t.Errorf("the viewer ended with the code %d after %v, want %d after %v", code, took, tt.code, tt.took)
				}
				lines := strings.FieldsFunc(stderr, func(r rune) bool { return r == '\n' })
				if !slices.EqualFunc(lines, tt.stderr, func(line, want string) bool { return strings.HasPrefix(line, "gvx-viewer: "+want) }) {
					t.Errorf("stderr = %q, want %d lines that start with %q", stderr, len(tt.stderr), tt.stderr)
				}
				if open := d.host.win != nil; open != (tt.opened != 0) || (open && tt.opened > 1 && d.opened != tt.opened) {
					t.Errorf("a window: %v, after %v; want %v", open, d.opened, tt.opened)
				}
				// Without a window, no other connection follows.
				got := d.g.connections()
				if tt.opened != 0 {
					got = got[:min(len(tt.dialed), len(got))]
				}
				if tt.dialed != nil && !slices.Equal(got, tt.dialed) {
					t.Errorf("connections %q, want %q", got, tt.dialed)
				}
				if tt.opened == 0 {
					if lists, _ := d.g.touches.sent(); len(lists) != 0 {
						t.Errorf("%d touch lists without a window, want none", len(lists))
					}
				}
			})
		})
	}
}

// TestAndroidReadyDuringRetry gives the answer that Android is ready after the first
// failed try. The viewer must try one time more.
func TestAndroidReadyDuringRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGuest{}
		g.getprop = func() (string, error) {
			if len(g.times("getprop")) == 1 {
				return "\n", nil
			}
			return "1\n", nil
		}
		d := &fakeDesktop{g: g, silent: true}
		code, stderr, took := d.start(t, "-android")
		if want := 21 * time.Second; code != 1 || took != want || !slices.Equal(d.tries, []time.Duration{0, 11 * time.Second}) {
			t.Errorf("the code %d after %v with tries at %v, want 1 after %v with 0s and 11s; stderr: %q", code, took, d.tries, want, stderr)
		}
		if strings.Contains(stderr, "180s") {
			t.Errorf("stderr = %q, want the error of the last try", stderr)
		}
	})
}

// TestAndroidTouchStart covers the start of the touch sender with -android. Android is
// ready 2 seconds after the screen connection.
func TestAndroidTouchStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGuest{}
		d := &fakeDesktop{g: g, refusals: 35}
		var ready time.Time // the time of the first answer 1
		g.getprop = func() (string, error) {
			if time.Since(g.start) < 37*time.Second {
				return "\n", nil
			}
			if ready.IsZero() {
				ready = time.Now()
			}
			return "1\n", nil
		}
		d.run = func(_ *fakeDesktop, h ggwd.Handler) { time.Sleep(10 * time.Second) }
		if code, stderr, _ := d.start(t, "-android"); code != 0 {
			t.Fatalf("the code %d, want 0; stderr: %q", code, stderr)
		}
		if d.opened != 35*time.Second {
			t.Errorf("the window opened after %v, want 35s", d.opened)
		}
		lists, times := g.touches.sent()
		if len(lists) == 0 {
			t.Fatal("no touch list, want the empty list")
		}
		wantLists(t, "touch lists", lists, [][]ctrl.Contact{none})
		if ready.IsZero() || times[0].Before(ready) {
			t.Errorf("the first touch list came after %v, want it after the answer at %v", times[0].Sub(g.start), ready.Sub(g.start))
		}
	})
}

// TestTouchStart covers the runs whose touch sender starts at another time.
func TestTouchStart(t *testing.T) {
	never := func() (string, error) { return "\n", nil }
	t.Run("without -android, at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := &fakeDesktop{g: &fakeGuest{}}
			d.run = func(*fakeDesktop, ggwd.Handler) { time.Sleep(time.Second) }
			if code, stderr, _ := d.start(t); code != 0 {
				t.Errorf("the code %d, want 0; stderr: %q", code, stderr)
			}
			if got, want := d.g.connections(), []string{"screen", ctrl.CapTouch}; !slices.Equal(got, want) {
				t.Errorf("connections %q, want %q", got, want)
			}
			wantLists(t, "touch lists", d.g.touches.got(), [][]ctrl.Contact{none})
		})
	})
	for _, args := range [][]string{{"-android"}, {"-android", "-snapshot", "out.png"}} {
		t.Run("not while Android starts, "+strings.Join(args, " "), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &fakeDesktop{g: &fakeGuest{getprop: never}}
				d.run = func(_ *fakeDesktop, h ggwd.Handler) { time.Sleep(10 * time.Second) }
				d.start(t, args...)
				if lists, _ := d.g.touches.sent(); len(lists) != 0 || !d.g.touches.isClosed() {
					t.Errorf("touch lists %v and a closed connection: %v, want none and true", lists, d.g.touches.isClosed())
				}
			})
		})
	}
	t.Run("never with -snapshot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := &fakeDesktop{g: &fakeGuest{}}
			d.run = func(_ *fakeDesktop, h ggwd.Handler) { time.Sleep(10 * time.Second) }
			d.start(t, "-android", "-snapshot", "out.png")
			if lists, _ := d.g.touches.sent(); len(lists) != 0 {
				t.Errorf("touch lists %v, want none", lists)
			}
			d.g.wantTimes(t, "logcat", nil)
			d.g.wantTimes(t, "dumpsys", []time.Duration{defaultSnapshotAfter})
		})
	})
}
