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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// The limits of one question to the guest, see Ask.
const (
	AnswerLimit = 10 * time.Second // the longest time until the answer
	AnswerBytes = 4 << 20          // the size of the longest answer
)

// errTooLong ends a command that writes more than its limit.
var errTooLong = errors.New("the answer is above the size limit")

// The error codes of the control server that change the state of the panel.
const (
	codePaused    = "ALREADY_PAUSED"
	codeNotPaused = "NOT_PAUSED"
)

// Execer runs commands in the guest. *ctrl.Client satisfies it.
type Execer interface {
	Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error)
}

// Conn is a connection to the control socket of a sandbox. *ctrl.Client satisfies it.
type Conn interface {
	Execer
	Pause(ctx context.Context) error
	Unpause(ctx context.Context) error
	Close() error
}

// Ask runs argv in the guest and returns its standard output. When the server refuses
// the command, Ask returns the error code of the server and no output. A command that
// fails, or that is above a limit, gives no output and no code.
func Ask(ctx context.Context, c Execer, argv []string) (out, code string) {
	b, err := command(ctx, c, argv, AnswerLimit, AnswerBytes)
	if e, ok := errors.AsType[*requestError](err); ok {
		return "", e.code
	}
	if err != nil {
		return "", ""
	}
	return b, ""
}

// requestError is the end of a request without a result of the guest.
type requestError struct {
	text string // safe for the window
	code string // the error code of the server; empty when there is no connection
}

// Error returns the text for the window.
func (e *requestError) Error() string { return e.text }

// limitError is the end of a time limit.
type limitError time.Duration

// Error returns the text for the window.
func (e limitError) Error() string {
	return fmt.Sprintf("no answer in %d s", int(time.Duration(e)/time.Second))
}

// exitError is the reason of a command with an exit code that is not 0.
type exitError string

// Error returns the text for the window.
func (e exitError) Error() string { return string(e) }

// noConnection returns the error for a connection that did not open or that ended.
func noConnection(err error) *requestError {
	return &requestError{text: android.CleanText(err.Error())}
}

// request returns the error of a request on an open connection. After the end of ctx,
// it is the cause of that end.
func request(ctx context.Context, err error) error {
	refusal, refused := errors.AsType[*ctrl.Error](err)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case !refused:
		return noConnection(err)
	case refusal.Code == codePaused:
		return &requestError{text: "the sandbox is paused", code: codePaused}
	}
	return &requestError{text: android.CleanText(refusal.Error()), code: refusal.Code}
}

// run runs a command that writes at most size bytes to req.Stdout. An exit code that is
// not 0 gives no error.
func run(ctx context.Context, c Execer, req ctrl.ExecRequest, size int64) (ctrl.ExecResult, error) {
	out := &limitWriter{w: req.Stdout, left: size}
	req.Stdout = out
	res, err := c.Exec(ctx, req)
	if out.err != nil {
		return res, out.err
	}
	return res, request(ctx, err)
}

// command runs argv within limit and returns its standard output, which has at most size
// bytes. An exit code that is not 0 gives an exitError.
func command(ctx context.Context, c Execer, argv []string, limit time.Duration, size int64) (string, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, limit, limitError(limit))
	defer cancel()
	var out bytes.Buffer
	res, err := run(ctx, c, ctrl.ExecRequest{Argv: argv, Stdout: &out}, size)
	if err != nil {
		return "", err
	}
	return out.String(), exit(out.Bytes(), res)
}

// exit returns nil for the exit code 0, and an exitError for each other one. stdout is nil
// when it is a file.
func exit(stdout []byte, res ctrl.ExecResult) error {
	if res.ExitCode == 0 {
		return nil
	}
	return exitError(android.FailureText(stdout, res.Stderr, res.ExitCode))
}

// limitWriter gives at most left bytes to w. After its first error, it gives no more.
type limitWriter struct {
	w    io.Writer
	left int64
	err  error
}

// Write writes p to w. It writes nothing when p is above the limit.
func (l *limitWriter) Write(p []byte) (n int, err error) {
	if l.err != nil {
		return 0, l.err
	}
	if l.left -= int64(len(p)); l.left < 0 {
		l.err = errTooLong
		return 0, l.err
	}
	n, l.err = l.w.Write(p)
	return n, l.err
}
