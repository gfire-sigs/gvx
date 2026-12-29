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

// Command helper runs the program of the package helper in a real sandbox with Android, without a
// window and without a sound on the computer.
//
// Usage: helper -control PATH
//
// PATH is the control socket of the sandbox. The command prints one line for each step. It exits with
// 0 when each step gave the expected result, and with 1 after the first step that failed. Android has
// no command that records, so the command verifies only that the microphone is there.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

const (
	// stepLimit is the time limit of each step.
	stepLimit = 2 * time.Minute
	// tick is the time between two questions to Android.
	tick = time.Second
	// minPeak is the peak of a sound that a user can hear. The largest value is 32,767.
	minPeak = 100
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run runs the steps on the sandbox that args names and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("helper", flag.ContinueOnError)
	flags.SetOutput(stderr)
	control := flags.String("control", "", "the control `socket` of the sandbox")
	if err := flags.Parse(args); err != nil || *control == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: helper -control PATH")
		return 2
	}
	s := sandbox(*control)
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"sound", s.sound},
		{"microphone", s.microphone},
		{"clipboard", s.clipboard},
		{"end", s.end},
	} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), stepLimit)
		err := step.run(ctx)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "helper: %s: %v\n", step.name, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: ok after %.1f s\n", step.name, time.Since(start).Seconds())
	}
	return 0
}

// sandbox is the path of a control socket.
type sandbox string

// command runs a command of Android and returns its output.
func (s sandbox) command(ctx context.Context, argv ...string) (string, error) {
	c, err := ctrl.DialContext(ctx, string(s), ctrl.CapExec)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return request.Command(ctx, c, argv, stepLimit, 1<<20)
}

// start starts a helper. Its first problem goes to failed.
func (s sandbox) start(cfg helper.Config, failed chan<- error) *helper.Helper {
	cfg.Dial = func(ctx context.Context) (helper.Conn, error) { return ctrl.DialContext(ctx, string(s), ctrl.CapExec) }
	cfg.Problem = func(line string) {
		select {
		case failed <- errors.New(line):
		default:
		}
	}
	return helper.Start(cfg)
}

// sound listens to the clicks of the direction keys. The image has them off.
func (s sandbox) sound(ctx context.Context) error {
	if _, err := s.command(ctx, "/system/bin/settings", "put", "system", "sound_effects_enabled", "1"); err != nil {
		return err
	}
	failed, heard := make(chan error, 1), make(chan struct{}, 1)
	h := s.start(helper.Config{Sound: func(pcm []byte) {
		for ; len(pcm) >= 2; pcm = pcm[2:] {
			if int16(binary.LittleEndian.Uint16(pcm)) >= minPeak {
				select {
				case heard <- struct{}{}:
				default:
				}
			}
		}
	}}, failed)
	defer h.Close()
	again := time.NewTicker(tick)
	defer again.Stop()
	for {
		if _, err := s.command(ctx, "/system/bin/input", "keyevent", "DPAD_DOWN", "DPAD_UP"); err != nil {
			return err
		}
		select {
		case <-heard:
			return nil
		case err := <-failed:
			return err
		case <-again.C:
		}
	}
}

// clipboard sends texts between two programs in both directions, and once more after an end of the
// services of Android.
func (s sandbox) clipboard(ctx context.Context) error {
	failed := make(chan error, 1)
	texts := [2]chan string{make(chan string, 8), make(chan string, 8)}
	one := s.start(helper.Config{Text: func(text string) { texts[0] <- text }}, failed)
	defer one.Close()
	two := s.start(helper.Config{Text: func(text string) { texts[1] <- text }}, failed)
	defer two.Close()
	both := func(name string, failed <-chan error) error {
		if err := give(ctx, one, name+" one", texts[1], failed); err != nil {
			return err
		}
		return give(ctx, two, name+" two", texts[0], failed)
	}
	if err := both("한글 😀", failed); err != nil {
		return err
	}
	if _, err := s.command(ctx, "/system/bin/sh", "-c", "kill -9 $(pidof system_server)"); err != nil {
		return err
	}
	return both("after the end", nil) // the programs find no services at first
}

// give gives a text to a program until the other program reports it.
func give(ctx context.Context, h *helper.Helper, text string, reports <-chan string, failed <-chan error) error {
	again := time.NewTicker(tick)
	defer again.Stop()
	for n := 0; ; n++ {
		h.SetText(fmt.Sprint(text, n)) // the other program possibly did not see an earlier text
		select {
		case got := <-reports:
			if strings.HasPrefix(got, text) {
				return nil
			}
		case err := <-failed:
			return err
		case <-ctx.Done():
			return fmt.Errorf("the other program did not report the text %q", text)
		case <-again.C:
		}
	}
}

// microphone waits for the microphone of the program, and for the end of it.
func (s sandbox) microphone(ctx context.Context) error {
	failed := make(chan error, 1)
	h := s.start(helper.Config{Microphone: true}, failed)
	defer h.Close()
	for _, there := range []bool{true, false} {
		if !there {
			h.Stop()
		}
		err := s.until(ctx, failed, func(out string) bool { return strings.Contains(out, "mixr:") == there }, "/system/bin/dumpsys", "media.audio_policy")
		if err != nil {
			return fmt.Errorf("the microphone is there, want %v: %w", there, err)
		}
	}
	return nil
}

// end verifies that no program runs any more, and that Android has no file of it.
func (s sandbox) end(ctx context.Context) error {
	return s.until(ctx, nil, func(out string) bool { return !strings.Contains(out, "gvx") },
		"/system/bin/sh", "-c", "ps -A -o ARGS | grep '[g]vx.viewer.Helper'; ls /data/local/tmp")
}

// until runs a command until its output satisfies done.
func (s sandbox) until(ctx context.Context, failed <-chan error, done func(out string) bool, argv ...string) error {
	again := time.NewTicker(tick)
	defer again.Stop()
	for {
		out, err := s.command(ctx, argv...)
		if err != nil {
			return err
		}
		if done(out) {
			return nil
		}
		select {
		case err := <-failed:
			return err
		case <-again.C:
		}
	}
}
