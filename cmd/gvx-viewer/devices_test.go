// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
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
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"

	"z.gfire.dev/gvx/cmd/gvx-viewer/device"
)

// Ctrl+C closes the window of a device, also while the viewer waits for the screen and before the window is
// open. The device can stop only after the control panel ended, because the panel can still save a recording.
func TestShowDevice(t *testing.T) {
	why := errors.New("interrupt")
	at := device.Address{Control: "c.sock", Screen: testLocal}
	for _, tt := range []struct {
		name     string
		refusals int           // the screen server does not start
		interval time.Duration // from the start until Ctrl+C
		early    bool          // Ctrl+C comes directly before the loop of the window
		panel    time.Duration // the time of the panel
		code     int
		closes   int
		waits    bool // the terminal tells about the wait for the panel
		took     time.Duration
		mute     bool // the device plays no sound, shares the clipboard text, and has the radio of another one
	}{
		{name: "a window", interval: 5 * time.Second, panel: 30 * time.Second, closes: 1, waits: true, took: 30 * time.Second},
		{name: "a panel that does not end", mute: true, interval: 5 * time.Second, panel: time.Hour, closes: 1, waits: true, took: 7*time.Second + panelLimit},
		{name: "before the window", early: true, interval: time.Hour, closes: 1, took: time.Second},
		{name: "before the screen", refusals: 1000, interval: 5500 * time.Millisecond, code: 1, took: 5500 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer time.AfterFunc(tt.interval, func() { cancel(why) }).Stop()
				d := &fakeDesktop{g: &fakeGuest{}, refusals: tt.refusals, panel: (&panelStarts{}).start}
				if tt.refusals > 0 {
					d.g.getprop = func() (string, error) { return "\n", nil }
				}
				d.run = func(*fakeDesktop, ggwd.Handler) { <-ctx.Done(); time.Sleep(time.Second) }
				v := d.viewer(t)
				v.panels = new(panels)
				v.panels.Go(func() { time.Sleep(tt.panel) })
				defer func() { v.panels.Wait(); synctest.Wait() }()
				v.loop = func(h ggwd.Handler, o *ggwd.RunOptions) error {
					if tt.early {
						cancel(why)
						synctest.Wait()
						<-d.wakes // the loop does not run yet, so this wake is lost
					}
					return d.loop(h, o)
				}
				at := at
				want := []string{"helper sound"}
				if tt.mute {
					at.Bluetooth = "other.sock"
					want = []string{"helper clipboard", "bluetooth"}
				}
				var stderr bytes.Buffer
				start := time.Now()
				code := v.showDevice(ctx, "Phone", device.Device{Mute: tt.mute, Clipboard: tt.mute}, at, &stderr)
				if took := time.Since(start); code != tt.code || took != tt.took {
					t.Errorf("the code is %d after %v, want %d after %v; stderr %q", code, took, tt.code, tt.took, stderr.String())
				}
				if text := "waits at most 2m0s for the control panel"; strings.Contains(stderr.String(), text) != tt.waits {
					t.Errorf("stderr is %q; want %q in it: %v", stderr.String(), text, tt.waits)
				}
				if tt.code != 0 {
					if d.host.win != nil || !bytes.HasSuffix(stderr.Bytes(), []byte("gvx-viewer: interrupt\n")) {
						t.Errorf("a window: %v, and stderr is %q", d.host.win != nil, stderr.String())
					}
					return
				}
				if w := d.host.win; w.closes != tt.closes {
					t.Errorf("the viewer closed the window %d times, want %d", w.closes, tt.closes)
				}
				for _, want := range want {
					if calls := d.sharing.calls; !tt.early && !slices.Contains(calls, want) {
						t.Errorf("the calls of the programs in Android are %q, want %q in them", calls, want)
					}
				}
				if slices.Contains(d.sharing.calls, "bluetooth") != tt.mute {
					t.Errorf("the calls of the programs in Android are %q, but the device has the radio %q", d.sharing.calls, at.Bluetooth)
				}
				synctest.Wait()
				d.g.wantClosed(t)
			})
		})
	}
}

// The first argument "device" runs a command for the devices.
func TestDeviceCommand(t *testing.T) {
	t.Setenv("GVX_DEVICE_DIR", t.TempDir())
	var stderr bytes.Buffer
	if code := run([]string{"device", "show", "Phone"}, &stderr); code != 1 || stderr.String() != "gvx-viewer: no device has the name Phone\n" {
		t.Errorf("the code is %d, and stderr is %q", code, stderr.String())
	}
}
