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

package drop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// The requests of a drop, as fakeGuest names them.
const (
	cleanTemp      = "clean /data/local/tmp"
	cleanDownloads = "clean /sdcard/Download"
	importFile     = "import"
	installFile    = "install"
	placeFile      = "place"
	removeFile     = "remove"
	readState      = "state"
)

// program is a program of the guest or an import. It returns the exit code and standard
// error. For an import, a code that is not 0 is an error of the server.
type program func(p *running) (code int, stderr string)

// running is one run of a program.
type running struct {
	argv   []string // for an import: its folder, its name, and its size
	stdin  io.Reader
	stdout io.Writer
	killed <-chan struct{}
	usual  program // the program of the guest that this one replaces
}

// sleep waits for d, or until the end of the request.
func (p *running) sleep(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-p.killed:
	}
}

// endless is a program that ends only with its request.
func endless(p *running) (int, string) {
	<-p.killed
	return 137, ""
}

// fails returns a program that fails with the text stderr.
func fails(stderr string) program {
	return func(*running) (int, string) { return 1, stderr }
}

// fakeGuest is the control server of a sandbox with an Android guest.
type fakeGuest struct {
	t *testing.T
	// programs replaces the answer to a request.
	programs map[string]program
	refused  string        // a capability that the socket does not allow
	hangs    chan struct{} // a dial returns when it closes; nil for no wait

	mu     sync.Mutex
	start  time.Time
	paused bool
	down   chan struct{} // closed when the server does not run
	calls  []string      // the requests and the ends of requests by the client
	times  []time.Duration
	temp   string            // the name of the last import
	files  map[string]string // the files of the guest
	open   int               // the open connections
}

func newGuest(t *testing.T) *fakeGuest {
	return &fakeGuest{t: t, start: time.Now(), down: make(chan struct{}), programs: map[string]program{}, files: map[string]string{}}
}

// note adds a call. The caller holds mu.
func (g *fakeGuest) note(call string) {
	g.calls = append(g.calls, call)
	g.times = append(g.times, time.Since(g.start))
}

// setPaused pauses or continues the sandbox, as another program does it.
func (g *fakeGuest) setPaused(v bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.paused = v
}

// stop ends the server and its connections.
func (g *fakeGuest) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.down)
}

// dial is the dial function of a Sender.
func (g *fakeGuest) dial(capabilities ...string) (Conn, error) {
	if g.hangs != nil {
		<-g.hangs
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-g.down:
		return nil, errors.New("ctrl: connect: connection refused")
	default:
	}
	if slices.Contains(capabilities, g.refused) {
		return nil, fmt.Errorf("%w %s", ctrl.ErrNotAllowed, g.refused)
	}
	g.open++
	return &fakeConn{g: g, capabilities: capabilities}, nil
}

// fakeConn is one connection to a fakeGuest. It ends a request as ctrl.Client does it.
type fakeConn struct {
	g            *fakeGuest
	capabilities []string
	used, closed bool
}

func (c *fakeConn) Close() error {
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	if !c.closed {
		c.g.open--
	}
	c.closed = true
	return nil
}

// kind returns the name of the command argv, and its arguments that a test needs.
func kind(argv []string) (name, args string) {
	switch {
	case argv[0] == "find":
		return "clean " + argv[1], ""
	case argv[0] == "rm":
		return removeFile, ""
	case argv[0] == "getprop":
		return readState, ""
	case strings.Contains(argv[2], "cmd package install"):
		return installFile, " " + argv[4]
	}
	return placeFile, " " + argv[5] + argv[6]
}

// begin notes a request. It gives the refusal of a paused sandbox.
func (c *fakeConn) begin(ctx context.Context, name, args string) error {
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ctrl: %s: %w", name, err)
	}
	want := []string{ctrl.CapExec, ctrl.CapImport}
	if name == readState {
		want = want[:1]
	}
	if c.used || !slices.Equal(c.capabilities, want) {
		c.g.t.Errorf("%s: a connection with an earlier request (%v) or the capabilities %q", name, c.used, c.capabilities)
	}
	c.used = true
	c.g.note(name + args)
	if c.g.paused && name != importFile {
		return &ctrl.Error{Code: "ALREADY_PAUSED", Message: "the sandbox is paused"}
	}
	return nil
}

func (c *fakeConn) Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	name, args := kind(req.Argv)
	if err := c.begin(ctx, name, args); err != nil {
		return ctrl.ExecResult{}, err
	}
	code, stderr, err := c.run(ctx, name, &running{argv: req.Argv, stdin: req.Stdin, stdout: req.Stdout})
	return ctrl.ExecResult{ExitCode: code, Stderr: []byte(stderr)}, err
}

func (c *fakeConn) Import(ctx context.Context, dir, name string, size int64, src io.Reader) error {
	if err := c.begin(ctx, importFile, ""); err != nil {
		return err
	}
	c.g.mu.Lock()
	c.g.temp = dir + "/" + name
	c.g.mu.Unlock()
	argv := []string{dir, name, strconv.FormatInt(size, 10)}
	code, stderr, err := c.run(ctx, importFile, &running{argv: argv, stdin: src})
	if err == nil && code != 0 {
		return &ctrl.Error{Code: "INTERNAL", Message: stderr}
	}
	return err
}

// run runs the program name until its end, the end of ctx, an error of standard input, or
// the end of the server.
func (c *fakeConn) run(ctx context.Context, name string, p *running) (code int, stderr string, err error) {
	killed, exited := make(chan struct{}), make(chan struct{})
	broken := make(chan error, 1)
	p.killed, p.usual = killed, c.g.usual(name)
	if p.stdin != nil {
		p.stdin = &brokenReader{Reader: p.stdin, broken: broken, killed: killed}
	}
	f := c.g.programs[name]
	if f == nil {
		f = p.usual
	}
	go func() {
		defer close(exited)
		code, stderr = f(p)
	}()
	end := func(cause error) (int, string, error) {
		c.g.mu.Lock()
		c.g.note("end " + name)
		c.g.mu.Unlock()
		close(killed)
		<-exited
		return 0, "", fmt.Errorf("ctrl: %s: %w", name, cause)
	}
	select {
	case <-ctx.Done():
		return end(context.Cause(ctx))
	case err := <-broken:
		return end(err)
	case <-c.g.down:
		close(killed)
		<-exited
		return 0, "", fmt.Errorf("ctrl: read the reply: %w", io.EOF)
	case <-exited:
		return code, stderr, nil
	}
}

// brokenReader gives the error of its reader to broken. The program gets the error only
// after the end of the request.
type brokenReader struct {
	io.Reader
	broken chan<- error
	killed <-chan struct{}
}

func (r *brokenReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		r.broken <- err
		<-r.killed
	}
	return n, err
}

// usual returns the program name of the guest.
func (g *fakeGuest) usual(name string) program {
	switch name {
	case importFile:
		return g.receive
	case installFile:
		return g.install
	case placeFile:
		return g.place
	case removeFile:
		return g.remove
	}
	return func(*running) (int, string) { return 0, "" }
}

// tempName is the form of the name of an import, and tempPart finds it in a text.
var (
	tempName = regexp.MustCompile(`^gvx-import-[0-9a-f]{16}$`)
	tempPart = regexp.MustCompile("gvx-import-[0-9a-f]{16}")
)

// receive is an import. A broken import leaves a part of the file.
func (g *fakeGuest) receive(p *running) (int, string) {
	data, err := io.ReadAll(p.stdin)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !tempName.MatchString(p.argv[1]) || err == nil && strconv.Itoa(len(data)) != p.argv[2] {
		g.t.Errorf("the import %q has %d bytes", p.argv, len(data))
	}
	g.files[g.temp] = string(data)
	return 0, ""
}

// install is cmd package install.
func (g *fakeGuest) install(p *running) (int, string) {
	data, err := io.ReadAll(p.stdin)
	if err != nil || strconv.Itoa(len(data)) != p.argv[4] {
		return 1, fmt.Sprintf("the size is %d", len(data))
	}
	io.WriteString(p.stdout, "Success\n")
	g.mu.Lock()
	defer g.mu.Unlock()
	g.files["app"] = string(data)
	return 0, ""
}

// place is the script that moves an import to its new name.
func (g *fakeGuest) place(p *running) (int, string) {
	if data, err := io.ReadAll(p.stdin); err != nil || len(data) != 0 {
		g.t.Errorf("the input of the script is %q and %v", data, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	data, ok := g.files[p.argv[4]]
	if !ok {
		return 5, "no temporary file"
	}
	delete(g.files, p.argv[4])
	name := p.argv[5] + p.argv[6]
	for i := 2; ; i++ {
		if _, exists := g.files[name]; !exists {
			break
		}
		name = fmt.Sprintf("%s-%d%s", p.argv[5], i, p.argv[6])
	}
	g.files[name] = data
	return 0, ""
}

// remove is rm -f with the two temporary names.
func (g *fakeGuest) remove(p *running) (int, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	want := []string{"rm", "-f", g.temp, "/sdcard/Download/." + path.Base(g.temp)}
	if g.temp != "" && !slices.Equal(p.argv, want) {
		g.t.Errorf("the removal is %q, want %q", p.argv, want)
	}
	for _, f := range p.argv[2:] {
		delete(g.files, f)
	}
	return 0, ""
}

// bench is a Sender with a fakeGuest, inside a synctest bubble.
type bench struct {
	*Sender
	g *fakeGuest

	mu    sync.Mutex
	shown string // the text at the last change
}

// start returns a bench for the guest g.
func start(g *fakeGuest) *bench {
	b := &bench{g: g}
	b.Sender = New(g.dial, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.shown, _ = b.Message()
	})
	g.t.Cleanup(func() {
		b.Close()
		synctest.Wait()
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.open != 0 {
			g.t.Errorf("%d connections are open at the end", g.open)
		}
	})
	return b
}

// pass waits for d and then until each goroutine waits.
func (b *bench) pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// title verifies the message of the Sender, and that the window knows it. HEX in want
// stands for the random part of the name of an import.
func (b *bench) title(want string) {
	b.g.t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	hex := func(text string) string { return tempPart.ReplaceAllString(text, "gvx-import-HEX") }
	if got, _ := b.Message(); hex(got) != want || hex(b.shown) != want {
		b.g.t.Errorf("the message is %q and the window shows %q, want %q", got, b.shown, want)
	}
}

// calls verifies the requests since the last call of this function.
func (b *bench) calls(want ...string) {
	b.g.t.Helper()
	b.g.mu.Lock()
	defer b.g.mu.Unlock()
	if !slices.Equal(b.g.calls, want) {
		b.g.t.Errorf("the requests are %q, want %q", b.g.calls, want)
	}
	b.g.calls, b.g.times = nil, nil
}

// at verifies the time of the first request name since the start.
func (b *bench) at(name string, want time.Duration) {
	b.g.t.Helper()
	b.g.mu.Lock()
	defer b.g.mu.Unlock()
	if i := slices.Index(b.g.calls, name); i < 0 || b.g.times[i] != want {
		b.g.t.Errorf("the requests are %q at %v, want %q at %v", b.g.calls, b.g.times, name, want)
	}
}

// files verifies the files of the guest.
func (b *bench) files(want map[string]string) {
	b.g.t.Helper()
	b.g.mu.Lock()
	defer b.g.mu.Unlock()
	if !maps.Equal(b.g.files, want) {
		b.g.t.Errorf("the guest has the files %q, want %q", b.g.files, want)
	}
}
