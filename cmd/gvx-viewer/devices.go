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
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/device"
)

// deviceCommand is the first argument of the program for a command of the saved devices.
const deviceCommand = "device"

// panelLimit is the longest time that a device waits for its control panel after the window closed. The
// panel saves a recording in this time.
const panelLimit = 2 * time.Minute

// runDevice runs a command for the saved devices. Ctrl+C closes the window of a device, so the device
// then ends as after a close by the user.
func runDevice(args []string, stdout, stderr io.Writer) int {
	// The reader of the output can end first, for example with the terminal. A line of text must not end the
	// program before it stops the device.
	signal.Ignore(syscall.SIGPIPE)
	ctx, cancel := untilInterrupt()
	defer cancel()
	return device.Main(ctx, args, stdout, stderr, func(ctx context.Context, name string, d device.Device, at device.Address) int {
		return newViewer().showDevice(ctx, name, d, at, stderr)
	})
}

// untilInterrupt returns a context that ends with the first Ctrl+C. The second one ends the program at once.
// The context also ends when the terminal closes.
func untilInterrupt() (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, cancel)       // this ends the capture of the signals
	if !signal.Ignored(syscall.SIGHUP) { // the command nohup ignores it
		closed := make(chan os.Signal, 1)
		signal.Notify(closed, syscall.SIGHUP) // it stays, because the shell and the system can each send the signal
		go func() {
			select {
			case <-closed:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

// showDevice shows the window of a device until it closes or ctx ends. It returns after the control
// panel ended.
func (v viewer) showDevice(ctx context.Context, name string, d device.Device, at device.Address, stderr io.Writer) int {
	args := []string{
		"-connect", at.Screen, "-control", at.Control, "-android", "-title", name,
		fmt.Sprintf("-mute=%t", d.Mute), fmt.Sprintf("-clipboard=%t", d.Clipboard),
	}
	if at.Bluetooth != "" {
		args = append(args, "-bluetooth", at.Bluetooth)
	}
	code := v.runUntil(ctx, args, stderr)
	if !v.panels.waitFor(time.Second) {
		fmt.Fprintf(stderr, "gvx-viewer: the device waits at most %v for the control panel to save its files\n", panelLimit)
		v.panels.waitFor(panelLimit)
	}
	return code
}
