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
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

const (
	pauseCall    = "lifecycle.pause"
	unpauseCall  = "lifecycle.unpause"
	stateCall    = "getprop sys.boot_completed"
	linkCall     = "ip link set eth0 "
	airplaneCall = "cmd connectivity airplane-mode "
	movie        = "the recording"
)

// fakeServer is the control server of a sandbox with an Android guest.
type fakeServer struct {
	// commands replaces the answer of a program. The name is the first argument.
	commands map[string]fakeCommand
	refused  string        // a capability that the socket does not allow
	network  error         // the answer to SetNetwork
	drops    int           // the next connections that fail
	broken   bool          // the server cannot continue the sandbox
	mute     bool          // the server pauses and continues, but it gives no reply
	replyIn  time.Duration // the time until the reply to a pause

	mu     sync.Mutex
	boot   string // the answer of getprop; empty for a guest without getprop
	paused bool
	down   chan struct{} // closed while the server does not run
	calls  []string      // the requests in their order
	open   int           // the open connections
	kills  int           // the commands that got SIGKILL
	ints   int           // the commands that got SIGINT
}

// fakeCommand is a program of the guest. It returns the exit code and standard error.
type fakeCommand func(p *process) (code int, stderr string)

// process is one run of a program.
type process struct {
	argv   []string
	stdin  io.Reader
	stdout io.Writer
	sigint <-chan struct{}
	killed <-chan struct{}
	err    error // of stdout
}

// write writes s to standard output.
func (p *process) write(s string) {
	if p.err == nil {
		_, p.err = io.WriteString(p.stdout, s)
	}
}

// sleep waits for d. It returns false at once after SIGKILL.
func (p *process) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-p.killed:
		return false
	}
}

// newServer returns a server whose guest is ready.
func newServer() *fakeServer {
	return &fakeServer{boot: "1\n", down: make(chan struct{}), commands: map[string]fakeCommand{
		"dumpsys": func(p *process) (int, string) {
			p.write("  Display: mDisplayId=0\n    mRotation=2 a\n")
			return 0, ""
		},
		"screencap": func(p *process) (int, string) { p.write(string(pngStart) + "pixels"); return 0, "" },
		"cat": func(p *process) (int, string) {
			if strings.HasSuffix(p.argv[1], ".zip") {
				p.write(zip)
			} else {
				p.write(movie)
			}
			return 0, ""
		},
		"bugreportz":   writesReport("OK:" + guestReport + "\n"),
		"screenrecord": func(p *process) (int, string) { return record(p, 180*time.Second) },
	}}
}

// record is screenrecord with the time limit d.
func record(p *process, d time.Duration) (int, string) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-p.sigint:
	case <-p.killed:
		return 137, ""
	}
	return 0, ""
}

// endless is a program that ends only after SIGKILL.
func endless(p *process) (int, string) {
	<-p.killed
	return 137, ""
}

// fails returns a program that fails with the text stderr.
func fails(stderr string) fakeCommand {
	return func(*process) (int, string) { return 1, stderr }
}

// stop ends the server and its connections.
func (s *fakeServer) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.down)
}

// restart starts the server again.
func (s *fakeServer) restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = make(chan struct{})
}

// setPaused pauses or continues the sandbox, as another program does it.
func (s *fakeServer) setPaused(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused = v
}

// setBoot changes the answer of getprop.
func (s *fakeServer) setBoot(answer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.boot = answer
}

// set replaces the program name.
func (s *fakeServer) set(name string, f fakeCommand) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands[name] = f
}

// foldCall asks the guest whether it folds.
var foldCall = strings.Join(android.FoldCommand(), " ")

// take returns the requests since the last take without the reads of the state. The name
// of each recording file is FILE.
func (s *fakeServer) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var calls []string
	for _, c := range s.calls {
		if i := strings.Index(c, "/data/local/tmp/gvx-record-"); i >= 0 {
			c = c[:i] + "FILE"
		}
		if c != stateCall && c != foldCall && !strings.HasPrefix(c, "find ") {
			calls = append(calls, c)
		}
	}
	s.calls = nil
	return calls
}

// dial is the dial function of a runner.
func (s *fakeServer) dial(capabilities ...string) (Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.down:
		return nil, errors.New("ctrl: connect: connection refused")
	default:
	}
	if s.drops > 0 {
		s.drops--
		return nil, errors.New("ctrl: read HELLO: i/o timeout")
	}
	if slices.Contains(capabilities, s.refused) {
		return nil, fmt.Errorf("%w %s: the policy of the socket refuses it", ctrl.ErrNotAllowed, s.refused)
	}
	s.open++
	return &fakeConn{s: s, down: s.down}, nil
}

// fakeConn is one connection to a fakeServer. It ends a request as ctrl.Client does it.
type fakeConn struct {
	s      *fakeServer
	down   <-chan struct{}
	closed sync.Once
	dead   bool // Exec closed the connection after an error, as ctrl.Client does
}

// Close closes the connection.
func (c *fakeConn) Close() error {
	c.closed.Do(func() {
		c.s.mu.Lock()
		defer c.s.mu.Unlock()
		c.s.open--
	})
	return nil
}

// begin notes a request. It gives the refusal of a paused sandbox.
func (c *fakeConn) begin(ctx context.Context, call string) error {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ctrl: %s: %w", call, err)
	}
	if c.dead {
		return errors.New("ctrl: set the deadline: use of closed network connection")
	}
	c.s.calls = append(c.s.calls, call)
	switch {
	case call == stateCall && c.s.boot == "" && !c.s.paused:
		return &ctrl.Error{Code: "NOT_FOUND", Message: "getprop: no such file"}
	case call == unpauseCall && c.s.broken:
		return &ctrl.Error{Code: "INTERNAL", Message: "no thread"}
	case call == unpauseCall && !c.s.paused:
		return &ctrl.Error{Code: "NOT_PAUSED", Message: "the sandbox is not paused"}
	case call != unpauseCall && c.s.paused:
		return &ctrl.Error{Code: "ALREADY_PAUSED", Message: "the sandbox is paused"}
	}
	return nil
}

// Exec runs a program of the guest.
func (c *fakeConn) Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	if err := c.begin(ctx, strings.Join(req.Argv, " ")); err != nil {
		return ctrl.ExecResult{}, err
	}
	killed := make(chan struct{})
	p := &process{argv: req.Argv, stdin: req.Stdin, stdout: req.Stdout, sigint: req.Interrupt, killed: killed}
	var res ctrl.ExecResult
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		var stderr string
		res.ExitCode, stderr = c.program(req.Argv[0])(p)
		res.Stderr = []byte(stderr)
	}()
	interrupt := req.Interrupt
	for {
		select {
		case <-interrupt:
			interrupt = nil
			c.s.count(&c.s.ints)
		case <-exited:
			if p.err != nil {
				c.s.count(&c.s.kills)
				c.dead = true
				return ctrl.ExecResult{}, fmt.Errorf("ctrl: exec.start: write standard output: %w", p.err)
			}
			return res, nil
		case <-ctx.Done():
			c.s.count(&c.s.kills)
			close(killed)
			<-exited
			c.dead = true
			return ctrl.ExecResult{}, fmt.Errorf("ctrl: exec.start: %w", context.Cause(ctx))
		case <-c.down:
			close(killed)
			<-exited
			return ctrl.ExecResult{}, fmt.Errorf("ctrl: read the reply: %w", io.EOF)
		}
	}
}

// program returns the program name.
func (c *fakeConn) program(name string) fakeCommand {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if f := c.s.commands[name]; f != nil {
		return f
	}
	if name == "getprop" {
		boot := c.s.boot
		return func(p *process) (int, string) { p.write(boot); return 0, "" }
	}
	return func(*process) (int, string) { return 0, "" }
}

// count adds 1 to one of the numbers of s.
func (s *fakeServer) count(n *int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*n++
}

// SetNetwork changes the speed and the delay of the network.
func (c *fakeConn) SetNetwork(ctx context.Context, up, down uint64, delay time.Duration) error {
	return cmp.Or(c.begin(ctx, fmt.Sprintf("network %d %d %v", up, down, delay)), c.s.network)
}

// Pause pauses the sandbox.
func (c *fakeConn) Pause(ctx context.Context) error { return c.lifecycle(ctx, pauseCall, true) }

// Unpause continues the sandbox.
func (c *fakeConn) Unpause(ctx context.Context) error { return c.lifecycle(ctx, unpauseCall, false) }

// lifecycle pauses or continues the sandbox and gives the reply.
func (c *fakeConn) lifecycle(ctx context.Context, call string, paused bool) error {
	if err := c.begin(ctx, call); err != nil {
		return err
	}
	c.s.setPaused(paused)
	reply := time.NewTimer(c.s.replyIn)
	defer reply.Stop()
	if c.s.mute {
		reply.Stop()
	}
	select {
	case <-reply.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("ctrl: %s: %w", call, context.Cause(ctx))
	case <-c.down:
		return fmt.Errorf("ctrl: read the reply: %w", io.EOF)
	}
}

// bench is a runner with a fake server, inside a synctest bubble.
type bench struct {
	*Runner
	t   *testing.T
	s   *fakeServer
	dir string
}

// start starts a runner for the server s and waits until it read the state of the guest.
func start(t *testing.T, s *fakeServer) *bench {
	b := &bench{t: t, s: s, dir: t.TempDir()}
	b.Runner = Start(s.dial, b.dir, func() {})
	t.Cleanup(func() { b.Finish() })
	b.wait(0)
	return b
}

// wait waits for d and then until each goroutine waits.
func (b *bench) wait(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// files verifies the content of each file in the folder of the panel.
func (b *bench) files(want map[string]string) {
	b.t.Helper()
	got := map[string]string{}
	list, err := os.ReadDir(b.dir)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, e := range list {
		data, err := os.ReadFile(filepath.Join(b.dir, e.Name()))
		if err != nil {
			b.t.Fatal(err)
		}
		got[e.Name()] = string(data)
	}
	if !maps.Equal(got, want) {
		b.t.Errorf("the files are %q, want %q", got, want)
	}
}

// name returns the name of a file that the panel makes now.
func name(prefix, suffix string) string {
	return prefix + time.Now().Format("20060102-150405") + suffix
}

// ended reports whether the window must close.
func (b *bench) ended() bool {
	select {
	case <-b.Done():
		return true
	default:
		return false
	}
}

// status verifies the status line and the state line.
func (b *bench) status(status, state string) {
	b.t.Helper()
	if v := b.View(); v.Status != status || v.State != state {
		b.t.Errorf("the status is %q and the state is %q, want %q and %q", v.Status, v.State, status, state)
	}
}

// allOn and allOff verify the controls.
func (b *bench) allOn()  { b.t.Helper(); b.only(true, "all actions are on") }
func (b *bench) allOff() { b.t.Helper(); b.only(false, "all actions are off") }

// only verifies that each control except those of others has the state on.
func (b *bench) only(on bool, text string, others ...Control) {
	b.t.Helper()
	v := b.View()
	for c := range v.On {
		if want := on != slices.Contains(others, Control(c)); v.On[c] != want {
			b.t.Errorf("%s: the control %d is on: %v, want %v", text, c, v.On[c], want)
		}
	}
}

// requests verifies the requests since the last call.
func (b *bench) requests(want ...string) {
	b.t.Helper()
	if got := b.s.take(); !slices.Equal(got, want) {
		b.t.Errorf("the requests are %q, want %q", got, want)
	}
}
