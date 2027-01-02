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

// Package request holds the rules of a request to an Android guest. The follower of the
// rotation, the control panel, and the drop of files share them. The package gives the
// reason of a failure as a text that is safe for a window. It has no window code.
//
// The package holds only the limits of one question: 10 seconds and 4 MiB. Its type Budget
// measures a time limit that can start again. The caller sets the time of that limit and
// the limits of each other request.
package request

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

// The error codes of the control server that tell the state of the sandbox.
const (
	CodePaused    = "ALREADY_PAUSED"
	CodeNotPaused = "NOT_PAUSED"
)

// Execer runs commands in the guest. *ctrl.Client satisfies it.
type Execer interface {
	Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error)
}

// Ask runs argv in the guest and returns its standard output. When the server refuses
// the command, Ask returns the error code of the server and no output. A command that
// fails, or that is above a limit, gives no output and no code.
func Ask(ctx context.Context, c Execer, argv []string) (out, code string) {
	b, err := Command(ctx, c, argv, AnswerLimit, AnswerBytes)
	if e, ok := errors.AsType[*Error](err); ok {
		return "", e.Code
	}
	if err != nil {
		return "", ""
	}
	return b, ""
}

// Error is the end of a request without a result of the guest.
type Error struct {
	Code string // the error code of the server; empty when there is no connection
	text string // safe for the window
}

// Error returns the text for the window.
func (e *Error) Error() string { return e.text }

// LimitError is the end of a time limit.
type LimitError time.Duration

// Error returns the text for the window.
func (e LimitError) Error() string {
	return fmt.Sprintf("no answer in %d s", int(time.Duration(e)/time.Second))
}

// ExitError is the reason of a command with an exit code that is not 0.
type ExitError string

// Error returns the text for the window.
func (e ExitError) Error() string { return string(e) }

// NoConnection returns the error for a connection that did not open or that ended.
func NoConnection(err error) *Error {
	return &Error{text: android.CleanText(err.Error())}
}

// Result returns the error of a request on an open connection. After the end of ctx,
// it is the cause of that end.
func Result(ctx context.Context, err error) error {
	refusal, refused := errors.AsType[*ctrl.Error](err)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case errors.Is(err, ctrl.ErrOldVersion):
		return err // the client sent nothing, and the connection stays usable
	case !refused:
		return NoConnection(err)
	case refusal.Code == CodePaused:
		return &Error{text: "the sandbox is paused", Code: CodePaused}
	}
	text := android.CleanText(refusal.Message) // a prefix can hide the end of a long reason
	if text == "" {
		text = android.CleanText(refusal.Code)
	}
	return &Error{text: text, Code: refusal.Code}
}

// Run runs a command that writes at most size bytes to req.Stdout. An exit code that is
// not 0 gives no error.
func Run(ctx context.Context, c Execer, req ctrl.ExecRequest, size int64) (ctrl.ExecResult, error) {
	out := &limitWriter{w: req.Stdout, left: size}
	req.Stdout = out
	res, err := c.Exec(ctx, req)
	if out.err != nil {
		return res, out.err
	}
	return res, Result(ctx, err)
}

// Command runs argv within limit and returns its standard output, which has at most size
// bytes. An exit code that is not 0 gives an ExitError.
func Command(ctx context.Context, c Execer, argv []string, limit time.Duration, size int64) (string, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, limit, LimitError(limit))
	defer cancel()
	var out bytes.Buffer
	res, err := Run(ctx, c, ctrl.ExecRequest{Argv: argv, Stdout: &out}, size)
	if err != nil {
		return "", err
	}
	return out.String(), Exit(out.Bytes(), res)
}

// Exit returns nil for the exit code 0, and an ExitError for each other one. stdout is nil
// when it is a file.
func Exit(stdout []byte, res ctrl.ExecResult) error {
	if res.ExitCode == 0 {
		return nil
	}
	return ExitError(android.FailureText(stdout, res.Stderr, res.ExitCode))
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

// Budget is the time of a request that can take long.
type Budget struct {
	Limit time.Duration   // the longest time without a signal of Grew
	Grew  <-chan struct{} // starts Limit again; nil for none
	// Paused reports whether the sandbox is paused. A paused sandbox at the end of Limit
	// starts Limit again. A nil Paused asks nothing.
	Paused func() bool
	// Each is the time without a signal of Grew before a call of Paused, and between two
	// calls. With 0, Watch calls Paused only at the end of Limit.
	Each    time.Duration
	Closing <-chan struct{} // starts Last in place of all other fields; nil for none
	Last    time.Duration   // the longest time after Closing
}

// Watch calls end at the end of the time of b. It returns at the end of ctx.
func (b Budget) Watch(ctx context.Context, end context.CancelCauseFunc) {
	begin := time.Now()
	t := time.NewTimer(b.next(begin))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.Grew:
			begin = time.Now()
		case <-b.Closing:
			b, begin = Budget{Limit: b.Last}, time.Now()
		case <-t.C:
			over := time.Since(begin) >= b.Limit
			paused := b.Paused != nil && b.Paused()
			if over && !paused && !b.changed() {
				end(LimitError(b.Limit))
				return
			}
			if over {
				begin = time.Now()
			}
		}
		t.Reset(b.next(begin))
	}
}

// next returns the time until the next call of Paused, or until the end of Limit when that
// is earlier. Limit started at begin.
func (b Budget) next(begin time.Time) time.Duration {
	left := b.Limit - time.Since(begin)
	if b.Each > 0 {
		left = min(left, b.Each)
	}
	return left
}

// changed reports whether Grew or Closing gave a signal during a call of Paused.
func (b Budget) changed() bool {
	select {
	case <-b.Grew:
		return true
	case <-b.Closing: // Last starts now
		return true
	default:
		return false
	}
}
