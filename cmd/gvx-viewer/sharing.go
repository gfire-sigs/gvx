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
	"context"
	"fmt"
	"io"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
	"z.gfire.dev/gvx/cmd/gvx-viewer/sound"
)

// program is a program in Android. Stop ends it without a wait.
type program interface {
	Stop()
	Close()
}

// exchange is the program in Android that gives the sound and the clipboard text.
// *helper.Helper satisfies it.
type exchange interface {
	program
	SetText(text string)
}

// player plays the sound of Android. *sound.Player satisfies it.
type player interface {
	Play(pcm []byte)
	Close()
}

// The constructors of the program.
func startHelper(cfg helper.Config) exchange { return helper.Start(cfg) }
func newPlayer(problem func(string)) player  { return sound.New(problem) }

func startBluetooth(cfg helper.BluetoothConfig) program { return helper.StartBluetooth(cfg) }

// sharing is the sound, the clipboard text, and the Bluetooth of an Android guest. The zero
// value is a viewer without them.
type sharing struct {
	start     func() // nil after the first call
	helper    exchange
	player    player
	bluetooth program
}

// newSharing returns the sharing that applyGuest starts when Android is ready.
func (v viewer) newSharing(a *app, stderr io.Writer) sharing {
	exchanges := !a.cfg.mute || a.cfg.clipboard
	if !exchanges && a.cfg.bluetooth == "" {
		return sharing{}
	}
	dial := func(ctx context.Context) (control, error) { return v.dialExec(ctx, a.cfg.control) }
	report := func(part string) func(string) {
		return func(reason string) { fmt.Fprintf(stderr, "gvx-viewer: %s: %s\n", part, reason) }
	}
	return sharing{start: func() {
		if a.cfg.bluetooth != "" {
			a.sharing.bluetooth = v.bluetooth(helper.BluetoothConfig{
				Dial: func(ctx context.Context) (helper.Conn, error) { return dial(ctx) },
				Other: func(ctx context.Context) (helper.Peer, error) {
					return v.control(ctx, a.cfg.bluetooth, ctrl.CapDial, ctrl.CapExec)
				},
				Problem: report("the Bluetooth of Android"),
			})
		}
		if !exchanges {
			return
		}
		cfg := helper.Config{
			Dial:    func(ctx context.Context) (helper.Conn, error) { return dial(ctx) },
			Problem: report("the sound or the clipboard of Android"),
		}
		if !a.cfg.mute {
			a.sharing.player = v.player(report("the sound of this computer"))
			cfg.Sound = a.sharing.player.Play
		}
		if a.cfg.clipboard {
			cfg.Text = a.receiveClipboard
		}
		a.sharing.helper = v.helper(cfg)
		if a.cfg.clipboard && a.focused {
			a.sendClipboard()
		}
	}}
}

// startSharing starts the programs in Android, one time.
func (a *app) startSharing() {
	if start := a.sharing.start; start != nil {
		a.sharing.start = nil
		start()
	}
}

// stop ends the programs in Android without a wait. They do not start after it.
func (s *sharing) stop() {
	s.start = nil
	if s.bluetooth != nil {
		s.bluetooth.Stop()
	}
	if s.helper != nil {
		s.helper.Stop()
	}
}

// close waits for the end of the programs in Android. Then it stops the sound.
func (s *sharing) close() {
	s.stop()
	if s.bluetooth != nil {
		s.bluetooth.Close()
	}
	if s.helper != nil {
		s.helper.Close()
	}
	if s.player != nil {
		s.player.Close()
	}
}
