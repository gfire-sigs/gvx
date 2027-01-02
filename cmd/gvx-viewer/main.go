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
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/ironpark/ggui/wdfx"
	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/drop"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
	"z.gfire.dev/gvx/cmd/gvx-viewer/panel"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run starts the viewer with the command line arguments args and returns the exit
// code. Each error goes to stderr in one line that starts with "gvx-viewer: ". With the
// first argument "panel", it runs the control panel, which the viewer starts. With the first
// argument "device", it runs a command for the saved devices.
func run(args []string, stderr io.Writer) int {
	switch {
	case len(args) > 0 && args[0] == panelCommand:
		return panel.Main(args[1:], os.Stdin, stderr)
	case len(args) > 0 && args[0] == deviceCommand:
		return runDevice(args[1:], os.Stdout, stderr)
	}
	return newViewer().run(args, stderr)
}

// viewer holds the calls of run that reach the network and the windows. A test
// replaces them.
type viewer struct {
	connect connectFunc // connects to the RFB server
	control func(ctx context.Context, path string, capabilities ...string) (control, error)
	loop    func(h ggwd.Handler, o *ggwd.RunOptions) error
	host    host
	panel   startFunc // starts the control panel
	panels  *panels   // the control panels that run
	helper  func(helper.Config) exchange
	player  func(problem func(line string)) player

	bluetooth func(helper.BluetoothConfig) program
}

// newViewer returns the viewer of the program.
func newViewer() viewer {
	started := new(panels)
	return viewer{
		connect: net.DialTimeout,
		control: func(ctx context.Context, path string, capabilities ...string) (control, error) {
			c, err := ctrl.DialContext(ctx, path, capabilities...)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		loop:   func(h ggwd.Handler, o *ggwd.RunOptions) error { return wdfx.Run(h, o, nil) },
		host:   ggwdHost{},
		panel:  started.start,
		panels: started,
		helper: startHelper,
		player: newPlayer,

		bluetooth: startBluetooth,
	}
}

// control is a connection to the control socket. *ctrl.Client satisfies it.
type control interface {
	toucher
	Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error)
	Import(ctx context.Context, dir, name string, size int64, src io.Reader) error
	Connect(ctx context.Context, t ctrl.Tunnel) error
}

// run is the function run with the calls of v.
func (v viewer) run(args []string, stderr io.Writer) int {
	return v.runUntil(context.Background(), args, stderr)
}

// runUntil is run with a window that also closes at the end of ctx.
func (v viewer) runUntil(ctx context.Context, args []string, stderr io.Writer) int {
	stderr, touchLog := outputs(stderr)
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 2
	}
	a := &app{cfg: cfg, host: v.host, touchLog: touchLog}
	defer func() {
		if line := a.finish(); line != "" {
			fmt.Fprintf(stderr, "gvx-viewer: %s\n", line)
		}
	}()
	if err := v.open(ctx, a, stderr); err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 1
	}
	defer context.AfterFunc(ctx, a.interrupt)()
	if err := v.loop(a, runOptions(cfg)); err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 1
	}
	code, line := exitStatus(a.end())
	if line != "" {
		fmt.Fprintf(stderr, "gvx-viewer: %s\n", line)
	}
	return code
}

// open opens the connections of a. Without -android, the screen comes first, and the
// touch sender starts at once.
//
// With -android, the touch connection comes first, and it only opens. A touch list
// that comes before Android made its own input device leaves Android without a touch
// screen. So the app starts the sender later. The state of the guest comes before
// the screen, because a paused sandbox gives no answer to a new screen connection.
func (v viewer) open(ctx context.Context, a *app, stderr io.Writer) error {
	if a.cfg.android {
		if err := v.dialTouch(a); err != nil {
			return err
		}
		g := guest{dial: func(ctx context.Context) (control, error) { return v.dialExec(ctx, a.cfg.control) }}
		s, state, err := v.waitScreen(ctx, a.cfg.addr, g, stderr)
		if err != nil {
			return err
		}
		a.s = s
		a.follow = newFollower(g, state, a.snapshotOn())
		a.follow.wait = a.cfg.snapshotAfter // the snapshot has the rotation at its own time
		if !a.snapshotOn() {
			a.controls = newControls(v.panel, stderr)
			a.sharing = v.newSharing(a, stderr)
			a.drops = drop.New(func(capabilities ...string) (drop.Conn, error) {
				return v.control(context.Background(), a.cfg.control, capabilities...)
			}, a.wake)
		}
		return nil
	}
	s, err := dial(v.connect, a.cfg.addr, time.Now().Add(dialTimeout))
	if err != nil {
		return err
	}
	a.s = s
	if a.cfg.control == "" {
		return nil
	}
	if err := v.dialTouch(a); err != nil {
		return err
	}
	a.startTouch()
	return nil
}

// dialExec opens a connection that allows commands.
func (v viewer) dialExec(ctx context.Context, path string) (control, error) {
	return v.control(ctx, path, ctrl.CapExec)
}

// dialTouch opens the touch connection of a and sends nothing on it.
func (v viewer) dialTouch(a *app) error {
	c, err := v.control(context.Background(), a.cfg.control, ctrl.CapTouch)
	if err != nil {
		return err
	}
	a.touchConn = c
	return nil
}

// screenLimit is the longest time that the viewer waits for the screen of a guest
// that starts.
const screenLimit = 180 * time.Second

// errPaused ends the viewer when the sandbox is paused before the window opens.
var errPaused = errors.New("The sandbox is paused. Continue it with `rungvx unpause`")

// waitScreen connects to the RFB server at addr and returns the last state of the
// guest. The server is a program of Android. So while Android starts, waitScreen
// tries again each guestRetry for at most screenLimit, and it asks for the state
// before each try. It writes one line to stderr after the first failed try. In any
// other state, a failed try is the last one.
func (v viewer) waitScreen(ctx context.Context, addr string, g guest, stderr io.Writer) (*session, android.State, error) {
	end := time.Now().Add(screenLimit)
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	retry := time.NewTimer(guestRetry)
	defer retry.Stop()
	for first := true; ; first = false {
		state, err := g.state(ctx)
		if err != nil {
			return nil, state, err
		}
		if state == android.Paused {
			return nil, state, errPaused
		}
		deadline := time.Now().Add(dialTimeout)
		if deadline.After(end) {
			deadline = end
		}
		s, err := dial(v.connect, addr, deadline)
		if err == nil || state != android.Starting {
			return s, state, err
		}
		if first {
			fmt.Fprintf(stderr, "gvx-viewer: Android starts, and the viewer waits for its screen: %v\n", err)
		}
		retry.Reset(guestRetry)
		select {
		case <-ctx.Done():
		case <-retry.C:
		}
		if err := ctx.Err(); errors.Is(err, context.Canceled) {
			return nil, state, context.Cause(ctx)
		}
		if time.Until(end) <= 0 {
			return nil, state, fmt.Errorf("no screen of Android in %ds: %w", int(screenLimit/time.Second), err)
		}
	}
}

// outputs puts stderr in a lockedWriter. It returns that writer for the lines of
// run, and the log function of the touch sender. The goroutine of the sender
// calls the log function, which writes to the same lockedWriter.
func outputs(stderr io.Writer) (io.Writer, func(line string)) {
	w := &lockedWriter{w: stderr}
	return w, func(line string) {
		fmt.Fprintf(w, "gvx-viewer: touch: %s\n", line)
	}
}

// lockedWriter lets goroutines share one writer. Each Write goes to w whole, and
// no other Write runs at the same time.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// Write writes p to the shared writer.
func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// runOptions returns the ggwd options of the viewer. With -control, a touch of the
// window gives a TouchEvent and no mouse events, so a touch reaches the sandbox
// only through the control socket. Without -control, a touch stays a mouse input.
func runOptions(cfg config) *ggwd.RunOptions {
	return &ggwd.RunOptions{Windows: ggwd.WindowsOptions{TouchEvents: cfg.control != ""}}
}
