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
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
)

// fakeSharing is the programs in Android and the player. It notes their calls.
type fakeSharing struct {
	cfg   helper.Config
	radio helper.BluetoothConfig

	mu    sync.Mutex
	calls []string
}

func (s *fakeSharing) note(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
}

func (s *fakeSharing) helper(cfg helper.Config) exchange {
	s.cfg = cfg
	call := "helper"
	if cfg.Sound != nil {
		call += " sound"
	}
	if cfg.Text != nil {
		call += " clipboard"
	}
	s.note(call)
	return fakeHelper{s}
}

func (s *fakeSharing) player(problem func(string)) player {
	s.note("player")
	return &fakePlayer{s, problem}
}

func (s *fakeSharing) bluetooth(cfg helper.BluetoothConfig) program {
	s.radio = cfg
	s.note("bluetooth")
	return fakeBluetooth{s}
}

type fakeBluetooth struct{ s *fakeSharing }

func (b fakeBluetooth) Stop()  { b.s.note("stop bluetooth") }
func (b fakeBluetooth) Close() { b.s.note("close bluetooth") }

type fakeHelper struct{ s *fakeSharing }

func (h fakeHelper) SetText(text string) { h.s.note("set " + text) }
func (h fakeHelper) Stop()               { h.s.note("stop") }
func (h fakeHelper) Close()              { h.s.note("close helper") }

type fakePlayer struct {
	s       *fakeSharing
	problem func(string)
}

func (p *fakePlayer) Play(pcm []byte) {
	p.s.note("play " + string(pcm))
	p.problem("no device")
}
func (p *fakePlayer) Close() { p.s.note("close player") }

// The viewer plays the sound of an Android guest and shares the clipboard text with it. The
// program in Android starts one time, when Android is ready.
func TestSharing(t *testing.T) {
	focus := func(d *fakeDesktop, text string) {
		d.events <- ggwd.FocusEvent{}
		d.host.clip = text
		d.events <- ggwd.FocusEvent{Focused: true}
	}
	late := func(wait time.Duration) func() (string, error) {
		begin := sync.OnceValue(time.Now)
		return func() (string, error) {
			if time.Since(begin()) < wait {
				return "\n", nil
			}
			return "1\n", nil
		}
	}
	for _, tt := range []struct {
		name    string
		args    string
		getprop func() (string, error)
		early   func(*fakeDesktop)               // runs after 1 second
		run     func(*fakeDesktop, *fakeSharing) // runs after 4 seconds
		calls   []string
		stderr  string
	}{
		{
			name: "sound", args: "-android",
			run: func(d *fakeDesktop, s *fakeSharing) {
				focus(d, "secret")
				s.cfg.Sound([]byte("abcd"))
				s.cfg.Problem("no permission")
			},
			calls:  []string{"player", "helper sound", "play abcd", "stop", "stop", "close helper", "close player"},
			stderr: "gvx-viewer: the sound of this computer: no device\ngvx-viewer: the sound or the clipboard of Android: no permission\n",
		},
		{
			name: "clipboard", args: "-android -mute -clipboard",
			run: func(d *fakeDesktop, s *fakeSharing) {
				focus(d, "one")
				focus(d, "two")
				focus(d, "two")
				focus(d, "three\r\nfour\rfive\n") // Android ends a line with LF
				focus(d, "three\r\nfour\rfive\n")
				s.cfg.Text("한글")
				synctest.Wait()
				if want := []string{"한글"}; !slices.Equal(d.host.writes, want) {
					t.Errorf("the desktop got the texts %q, want %q", d.host.writes, want)
				}
				focus(d, "한글")
				writeAll(t, d.server, cutText("from the screen server"))
				synctest.Wait()
				if d.host.clip != "한글" {
					t.Errorf("the desktop has the text %q, but the screen server of Android gives no text", d.host.clip)
				}
				if bytes.Contains(d.sent, []byte("two")) {
					t.Error("the screen server also got the text")
				}
			},
			calls: []string{"helper clipboard", "set one", "set two", "set three\nfour\rfive\n", "stop", "stop", "close helper"},
		},
		{
			name: "both", args: "-android -clipboard",
			calls: []string{"player", "helper sound clipboard", "stop", "stop", "close helper", "close player"},
		},
		{
			name: "the focus before Android is ready", args: "-android -clipboard -mute", getprop: late(2 * time.Second),
			early: func(d *fakeDesktop) { focus(d, "early") },
			calls: []string{"helper clipboard", "set early", "stop", "stop", "close helper"},
		},
		{
			name: "no focus when Android is ready", args: "-android -clipboard -mute", getprop: late(2 * time.Second),
			early: func(d *fakeDesktop) {
				focus(d, "early")
				d.events <- ggwd.FocusEvent{}
				d.host.clip = "secret"
			},
			calls: []string{"helper clipboard", "stop", "stop", "close helper"},
		},
		{
			name: "Bluetooth", args: "-android -mute -bluetooth other.sock",
			run: func(d *fakeDesktop, s *fakeSharing) {
				focus(d, "secret")
				s.radio.Problem("no radio")
			},
			calls:  []string{"bluetooth", "stop bluetooth", "stop bluetooth", "close bluetooth"},
			stderr: "gvx-viewer: the Bluetooth of Android: no radio\n",
		},
		{
			name: "everything", args: "-android -clipboard -bluetooth other.sock",
			calls: []string{
				"bluetooth", "player", "helper sound clipboard", "stop bluetooth", "stop", "stop bluetooth", "stop",
				"close bluetooth", "close helper", "close player",
			},
		},
		{name: "nothing", args: "-android -mute"},
		{name: "without -android", args: "-clipboard"},
		{name: "a snapshot", args: "-android -clipboard -bluetooth other.sock -snapshot out.png"},
		{name: "not Android", args: "-android -clipboard", getprop: func() (string, error) { return "", errNotFound }},
		{
			name: "Android starts", args: "-android -clipboard", getprop: func() (string, error) { return "\n", nil },
			run: func(d *fakeDesktop, _ *fakeSharing) { focus(d, "early") },
		},
		{
			name: "the end of the screen connection", args: "-android",
			run: func(d *fakeDesktop, s *fakeSharing) {
				d.server.Close()
				synctest.Wait()
				if want := []string{"player", "helper sound", "stop"}; !slices.Equal(s.calls, want) {
					t.Errorf("before the window closes, the calls are %q, want %q", s.calls, want)
				}
			},
			calls: []string{"player", "helper sound", "stop", "stop", "stop", "close helper", "close player"},
		},
		{
			name: "the end of the screen connection before Android is ready", args: "-android", getprop: late(2 * time.Second),
			early: func(d *fakeDesktop) { d.server.Close() },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := new(fakeSharing)
				d := &fakeDesktop{g: &fakeGuest{getprop: tt.getprop}, panel: (&panelStarts{}).start, sharing: s}
				d.host.clip = "start"
				d.run = func(d *fakeDesktop, _ ggwd.Handler) {
					time.Sleep(time.Second)
					if tt.early != nil {
						tt.early(d)
					}
					time.Sleep(3 * time.Second)
					if tt.run != nil {
						tt.run(d, s)
					}
					time.Sleep(time.Second)
				}
				_, stderr, _ := d.start(t, strings.Fields(tt.args)...)
				if !slices.Equal(s.calls, tt.calls) {
					t.Errorf("the calls are %q, want %q", s.calls, tt.calls)
				}
				if stderr = strings.TrimPrefix(stderr, "gvx-viewer: the connection ended"); tt.stderr != "" && stderr != tt.stderr {
					t.Errorf("stderr is %q, want %q", stderr, tt.stderr)
				}
				dialed := func(c interface{ Close() error }, err error, want ...string) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
					c.Close()
					if got := []string{d.g.path, d.g.connections()[len(d.g.dialed)-1]}; !slices.Equal(got, want) {
						t.Errorf("the connection is %q, want %q", got, want)
					}
				}
				if s.cfg.Dial != nil {
					c, err := s.cfg.Dial(t.Context())
					dialed(c, err, "c.sock", ctrl.CapExec)
				}
				if s.radio.Dial != nil {
					c, err := s.radio.Dial(t.Context())
					dialed(c, err, "c.sock", ctrl.CapExec)
					other, err := s.radio.Other(t.Context())
					dialed(other, err, "other.sock", ctrl.CapDial+" "+ctrl.CapExec)
				}
			})
		})
	}
}
