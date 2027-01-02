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

package ctrl

import (
	"archive/tar"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// killWait is the longest time that Exec waits for the end of the process
	// after SIGKILL.
	killWait = 2 * time.Second
	// cancelWait bounds a final write after the request stops reading.
	cancelWait = 100 * time.Millisecond
	// stderrLimit is the number of bytes of standard error that Exec keeps.
	stderrLimit = 4 << 10
)

// errGoingAway tells that the server sent GOAWAY. The request then sends nothing.
var errGoingAway = errors.New("ctrl: the server ends the connection and takes no new request")

// ExecRequest is one command for the guest.
type ExecRequest struct {
	// Argv holds the program and its arguments.
	Argv []string
	// Env adds variables to the environment of the sandbox, as NAME=VALUE.
	Env []string
	// User is the user and the group of the process, as UID:GID. An empty User is the
	// user of the sandbox.
	User string
	// Stdin is the standard input of the process. A nil Stdin is an empty input.
	// Exec reads nothing from Stdin before the server accepts the command. When
	// the process ends before the input, one Read can still run after Exec
	// returned.
	Stdin io.Reader
	// Stdout gets the standard output of the process. A nil Stdout drops it. A
	// Write that blocks also blocks the guest and the return of Exec.
	Stdout io.Writer
	// Interrupt sends SIGINT to the process when it closes.
	Interrupt <-chan struct{}
}

// ExecResult is the result of a command.
type ExecResult struct {
	// ExitCode is the exit code of the process, or 128 plus the number of the
	// signal that ended it.
	ExitCode int
	// Stderr holds the first 4 KiB of the standard error.
	Stderr []byte
}

// execParams is the params object of exec.start.
type execParams struct {
	Argv  []string `json:"argv"`
	Env   []string `json:"env,omitempty"`
	User  string   `json:"user,omitempty"`
	Stdin bool     `json:"stdin,omitempty"`
}

// exitEvent is the part of an EVENT frame that Exec reads. The data has an exit
// code only in the event eventExit.
type exitEvent struct {
	Type string `json:"type"`
	Data struct {
		ExitCode int `json:"exit_code"`
	} `json:"data"`
}

// importParams is the params object of fs.import.
type importParams struct {
	DestPath string `json:"dest_path"`
}

// Exec runs one command in the guest and waits for the end of its process. A
// refusal of the server gives an *Error. An exit code that is not 0 gives no
// error.
//
// When ctx ends first, Exec sends SIGKILL to the process and waits at most 2
// seconds for its end. Then it closes the connection and returns the cause of
// the end of ctx. An error of Stdin or Stdout has the same effect. The signal
// reaches only the process, not its children. After any other error, Exec sends
// no signal, and the process can stay in the guest.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	x := execution{stdin: req.Stdin, stdout: req.Stdout}
	if x.stdout == nil {
		x.stdout = io.Discard
	}
	params := execParams{Argv: req.Argv, Env: req.Env, User: req.User, Stdin: req.Stdin != nil}
	var interrupted chan struct{}
	err := c.do(ctx, methodExec, params, func(ctx context.Context, r *request) error {
		if req.Interrupt != nil {
			interrupted = make(chan struct{})
			go func() {
				defer close(interrupted)
				select {
				case <-req.Interrupt:
					r.writeInput(ctx, r.signal("SIGINT"))
				case <-ctx.Done():
				}
			}()
		}
		return x.run(ctx, r)
	})
	if interrupted != nil {
		<-interrupted
	}
	return x.res, err
}

// execution is the state of one command.
type execution struct {
	// stdin is nil when the command has no input or its copy started.
	stdin  io.Reader
	stdout io.Writer
	res    ExecResult
}

// run reads the frames of the command until its process ends.
func (x *execution) run(ctx context.Context, r *request) error {
	for {
		f, err := r.next()
		if err != nil {
			return err
		}
		exited := false
		switch f.typ {
		case frameResponse:
			err = x.started(ctx, r, f.payload)
		case frameData:
			// The server starts the process before it sends RESPONSE, so DATA
			// can come first.
			err = x.output(r, f)
		case frameEvent:
			exited, err = x.event(f.payload)
		}
		if err != nil || exited {
			return err
		}
	}
}

// started reads the reply of the server and starts the copy of the input.
func (x *execution) started(ctx context.Context, r *request, reply []byte) error {
	if err := decodeReply(reply); err != nil {
		return err
	}
	if x.stdin != nil {
		go r.sendInput(ctx, channelStdin, x.stdin)
		x.stdin = nil
	}
	return nil
}

// output stores one part of the output and gives its credit back.
func (x *execution) output(r *request, f frame) error {
	w := io.Discard
	switch f.channel {
	case channelStdout:
		return r.receive(f, &x.stdout)
	case channelStderr:
		w = (*stderr)(&x.res)
	}
	return r.receive(f, &w)
}

// stderr keeps the start of the standard error in an ExecResult.
type stderr ExecResult

func (e *stderr) Write(p []byte) (int, error) {
	n := min(len(p), stderrLimit-len(e.Stderr))
	e.Stderr = append(e.Stderr, p[:n]...)
	return len(p), nil
}

// event reports whether the event is the end of the process, and it stores the
// exit code.
func (x *execution) event(payload []byte) (exited bool, err error) {
	var e exitEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return false, fmt.Errorf("ctrl: decode the event: %w", err)
	}
	if e.Type != eventExit {
		return false, nil
	}
	x.res.ExitCode = e.Data.ExitCode
	return true, nil
}

// Import writes the file name into the guest folder dir. The file has the size
// bytes of src, the mode 0644, and the present time. An existing file gets the
// new content. src must have exactly size bytes. When Import returns an error,
// a part of the file can stay in the guest, and one Read of src can still run.
//
// When ctx ends first, Import cancels the request, closes the connection, and
// returns the cause of the end of ctx. An error of src has the same effect.
func (c *Client) Import(ctx context.Context, dir, name string, size int64, src io.Reader) error {
	// The server accepts an empty name and ".", but it writes no file. It also
	// changes a backslash to a slash, so the file would get a different path.
	if name == "." || !fs.ValidPath(name) || strings.Contains(name, "\\") {
		return fmt.Errorf("ctrl: %q is not a file name", name)
	}
	return c.do(ctx, methodImport, importParams{DestPath: dir}, func(ctx context.Context, r *request) error {
		go func() {
			w := &dataWriter{ctx: ctx, r: r, channel: channelGeneric}
			if err := writeTar(w, name, size, inputReader{ctx, src}); err != nil {
				r.fail(fmt.Errorf("send the file: %w", err))
				return
			}
			w.end()
		}()
		return r.reply()
	})
}

// Pause pauses the sandbox. Its network also pauses, as with rungvx pause. When
// ctx ends first, Pause cancels the request, closes the connection, and returns
// the cause of the end of ctx. The sandbox can then be paused or not.
func (c *Client) Pause(ctx context.Context) error {
	return c.unary(ctx, methodPause, nil)
}

// Unpause continues a paused sandbox. The end of ctx has the effect that Pause
// describes.
func (c *Client) Unpause(ctx context.Context) error {
	return c.unary(ctx, methodUnpause, nil)
}

// networkParams is the params object of resource.update for the network.
type networkParams struct {
	Up    uint64 `json:"eth0_tx_bps"`
	Down  uint64 `json:"eth0_rx_bps"`
	Delay int64  `json:"eth0_delay_usec"`
}

// SetNetwork limits the speeds of the network to up and down bits per second, and it delays each answer. The
// value 0 is no limit and no delay. The published ports keep their speed. A server without the feature ignores
// the request, so SetNetwork then gives an error, or it sends nothing for a network without a limit. The end
// of ctx has the effect that Pause describes.
func (c *Client) SetNetwork(ctx context.Context, up, down uint64, delay time.Duration) error {
	p := networkParams{up, down, delay.Microseconds()}
	if !slices.Contains(c.features, featureLink) {
		if p == (networkParams{}) {
			return nil
		}
		return ErrOldVersion
	}
	return c.unary(ctx, methodUpdate, p)
}

// unary sends a request with params, or nil for none, and waits for its RESPONSE.
func (c *Client) unary(ctx context.Context, method string, params any) error {
	return c.do(ctx, method, params, func(_ context.Context, r *request) error { return r.reply() })
}

// Tunnel is a TCP connection to a port of the guest.
type Tunnel struct {
	Port uint16
	// Opened runs when the guest accepted the connection, before the first Read and Write.
	Opened func()
	// In is the data for the guest. After its end, the guest can still send. One Read can still
	// run after Connect returned.
	In io.Reader
	// Out gets the data of the guest. A Write that blocks also blocks the guest and the return
	// of Connect.
	Out io.Writer
}

// dialParams is the params object of net.dial.
type dialParams struct {
	Port uint16 `json:"guest_port"`
}

// Connect connects to a port of the guest and returns nil when the guest ends the connection. A
// refusal of the server or of the guest gives an *Error.
//
// When ctx ends first, Connect ends the connection and returns the cause of the end of ctx. An
// error of In or Out has the same effect.
func (c *Client) Connect(ctx context.Context, t Tunnel) error {
	return c.do(ctx, methodDial, dialParams{t.Port}, func(ctx context.Context, r *request) error {
		if err := r.reply(); err != nil {
			return err
		}
		t.Opened()
		go r.sendInput(ctx, channelGeneric, t.In)
		out := t.Out
		for {
			f, err := r.next()
			if err != nil {
				return err
			}
			if f.typ != frameData {
				continue
			}
			if err := r.receive(f, &out); err != nil {
				return err
			}
			if f.flags&flagEndStream != 0 {
				return nil
			}
		}
	})
}

// request is one active request.
type request struct {
	c       *Client
	stream  uint32
	fail    context.CancelCauseFunc // ends the request with an error
	writing chan struct{}           // occupied while writing one frame

	window int           // the DATA bytes that the server can still send
	credit atomic.Int64  // the DATA bytes that the client can still send
	more   chan struct{} // holds a signal after a WINDOW_UPDATE
}

// newRequest returns a request on the next stream.
func (c *Client) newRequest() *request {
	r := &request{
		c: c, stream: c.next, writing: make(chan struct{}, 1),
		window: streamCredit, more: make(chan struct{}, 1),
	}
	r.credit.Store(streamCredit)
	c.next += 2
	return r
}

// do sends a request and calls body, which reads the frames of the request until
// its end. The context of body ends when do returns.
//
// When ctx ends or r.fail runs before the end of body, do ends the request. It
// first makes the reads of body end: after killWait for exec.start, and at once
// for each other method. Then it sends CANCEL and closes the connection. It
// returns the cause of the end.
func (c *Client) do(ctx context.Context, method string, params any, body func(context.Context, *request) error) error {
	if c.goingAway {
		return errGoingAway
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ctrl: %s: %w", method, err)
	}
	p, err := json.Marshal(requestPayload{Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("ctrl: encode the request: %w", err)
	}
	// The deadline of the handshake or of the last touch list still applies.
	if err := c.nc.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("ctrl: set the deadline: %w", err)
	}
	r := c.newRequest()
	ctx, r.fail = context.WithCancelCause(ctx)

	ended := make(chan struct{})
	// The server drops SIGKILL for a stream whose REQUEST it has not read.
	r.writing <- struct{}{}
	stop := context.AfterFunc(ctx, func() {
		defer close(ended)
		r.end(method)
	})
	err = c.write(frame{typ: frameRequest, stream: r.stream, payload: p})
	<-r.writing
	if err != nil {
		err = fmt.Errorf("ctrl: write the request: %w", err)
	} else {
		err = body(ctx, r)
	}
	if stop() {
		r.fail(nil)
		r.finishWrites()
		return c.closeAfter(err)
	}
	<-ended
	c.nc.SetWriteDeadline(time.Now().Add(cancelWait))
	r.write(frame{typ: frameCancel, stream: r.stream})
	c.nc.Close()
	return fmt.Errorf("ctrl: %s: %w", method, context.Cause(ctx))
}

// end limits the reads and the writes of a request whose context ended. It sends
// SIGKILL to the process of exec.start.
func (r *request) end(method string) {
	now := time.Now()
	if method != methodExec {
		r.c.nc.SetReadDeadline(now)
		r.c.nc.SetWriteDeadline(now.Add(cancelWait))
		return
	}
	r.c.nc.SetDeadline(now.Add(killWait))
	r.write(r.signal("SIGKILL"))
}

// signal builds an EVENT for the process of exec.start.
func (r *request) signal(name string) frame {
	p := []byte(`{"type":"` + eventSignal + `","data":{"signal":"` + name + `"}}`)
	return frame{typ: frameEvent, stream: r.stream, payload: p}
}

func (r *request) write(f frame) error {
	r.writing <- struct{}{}
	defer func() { <-r.writing }()
	return r.c.write(f)
}

// writeInput serializes asynchronous input with other frames. Cancellation must
// be checked inside the gate, even if the worker woke before the request ended.
func (r *request) writeInput(ctx context.Context, f frame) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r.writing <- struct{}{}:
	}
	defer func() { <-r.writing }()
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.c.write(f)
}

// finishWrites waits only for a frame already being written, not a blocked
// caller Read. A peer that stops reading may leave a partial frame, so the
// write timeout closes the connection before it can serve another request.
func (r *request) finishWrites() {
	select {
	case r.writing <- struct{}{}:
	default:
		r.c.nc.SetWriteDeadline(time.Now().Add(cancelWait))
		r.writing <- struct{}{}
	}
	<-r.writing
}

// next returns the next RESPONSE, DATA, or EVENT of the request. It takes the
// credit of a WINDOW_UPDATE. A CANCEL gives an error.
func (r *request) next() (frame, error) {
	for {
		f, err := r.read()
		if err != nil {
			return frame{}, err
		}
		switch f.typ {
		case frameWindowUpdate:
			if err := r.addCredit(f.payload); err != nil {
				return frame{}, err
			}
		case frameCancel:
			return frame{}, fmt.Errorf("ctrl: the server canceled the request: %q", f.payload)
		default:
			return f, nil
		}
	}
}

func (r *request) addCredit(payload []byte) error {
	if len(payload) != 4 {
		return fmt.Errorf("ctrl: a WINDOW_UPDATE has %d bytes, want 4", len(payload))
	}
	delta := binary.BigEndian.Uint32(payload)
	if delta == 0 {
		return errors.New("ctrl: a WINDOW_UPDATE must give positive credit")
	}
	r.credit.Add(int64(delta))
	select {
	case r.more <- struct{}{}:
	default:
	}
	return nil
}

// reply reads frames until the RESPONSE of the request, and returns its error.
// DATA and EVENT have no effect.
func (r *request) reply() error {
	for {
		f, err := r.next()
		if err != nil {
			return err
		}
		if f.typ == frameResponse {
			return decodeReply(f.payload)
		}
	}
}

// receive writes the data of f to w and gives its credit back. An error of w ends the request. The
// frames until the end still come, and they go nowhere.
func (r *request) receive(f frame, w *io.Writer) error {
	if len(f.payload) == 0 {
		return nil // the end of the channel
	}
	if len(f.payload) > r.window {
		return fmt.Errorf("ctrl: the server sent %d bytes, above its credit of %d bytes", len(f.payload), r.window)
	}
	if _, err := (*w).Write(f.payload); err != nil {
		r.fail(fmt.Errorf("write the output: %w", err))
		*w = io.Discard
	}
	return r.consume(len(f.payload))
}

// consume takes n bytes from the credit of the server. When creditStep bytes are
// used, it gives the full credit back with a WINDOW_UPDATE.
func (r *request) consume(n int) error {
	r.window -= n
	used := streamCredit - r.window
	if used < creditStep {
		return nil
	}
	r.window = streamCredit
	p := binary.BigEndian.AppendUint32(nil, uint32(used))
	if err := r.write(frame{typ: frameWindowUpdate, stream: r.stream, payload: p}); err != nil {
		return fmt.Errorf("ctrl: write WINDOW_UPDATE: %w", err)
	}
	return nil
}

// sendInput sends src on a channel, and then the end of the channel.
func (r *request) sendInput(ctx context.Context, channel uint16, src io.Reader) {
	w := &dataWriter{ctx: ctx, r: r, channel: channel}
	if _, err := io.Copy(w, inputReader{ctx, src}); err != nil {
		r.fail(fmt.Errorf("send the input: %w", err))
		return
	}
	w.end()
}

// inputReader checks cancellation between reads. It cannot stop a Read already
// in progress.
type inputReader struct {
	ctx context.Context
	src io.Reader
}

func (r inputReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

// writeTar writes a tar stream with one file to w.
func writeTar(w io.Writer, name string, size int64, src io.Reader) error {
	tw := tar.NewWriter(w)
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o644, ModTime: time.Now()}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	if _, err := io.Copy(tw, src); err != nil {
		return err
	}
	return tw.Close()
}

// dataWriter sends DATA frames on one channel of a request. It obeys the credit
// of the server. A request has at most one dataWriter.
type dataWriter struct {
	ctx     context.Context
	r       *request
	channel uint16
}

// Write sends p. It waits for credit until ctx ends.
func (w *dataWriter) Write(p []byte) (int, error) {
	sent := 0
	for sent < len(p) {
		if err := w.ctx.Err(); err != nil {
			return sent, err
		}
		n := int(min(int64(len(p)-sent), int64(w.r.c.sendLimit()), w.r.credit.Load()))
		if n == 0 {
			select {
			case <-w.r.more:
			case <-w.ctx.Done():
			}
			continue
		}
		w.r.credit.Add(-int64(n))
		f := frame{typ: frameData, channel: w.channel, stream: w.r.stream, payload: p[sent : sent+n]}
		if err := w.r.writeInput(w.ctx, f); err != nil {
			return sent, err
		}
		sent += n
	}
	return sent, nil
}

// end ends the data of the channel, unless ctx ended. After a failed write, the
// connection is closed, so the next read gives the error.
func (w *dataWriter) end() {
	w.r.writeInput(w.ctx, frame{typ: frameData, flags: flagEndStream, channel: w.channel, stream: w.r.stream})
}
