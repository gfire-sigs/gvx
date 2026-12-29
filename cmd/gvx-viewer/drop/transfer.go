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
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

const (
	// transferLimit is the longest time without progress of an install and of an import. The
	// script that moves an import has more time, see placeLimit.
	transferLimit = 5 * time.Minute
	// placeRate is the slowest copy of the script in bytes per second.
	placeRate = 4 << 20
	// cleanLimit is the longest time of a command that removes temporary files.
	cleanLimit = 30 * time.Second
	// lastLimit is the longest time of such a command after Stop.
	lastLimit = 2 * time.Second
	// stateTime is the time without progress before a question about the state of the
	// sandbox, and between two questions.
	stateTime = 5 * time.Second
	// pauseRetry is the time between two starts of a command during a pause.
	pauseRetry = time.Second
	// outputBytes is the size of the longest output of a command.
	outputBytes = 64 << 10
)

// errChanged tells that a host file got another size.
var errChanged = errors.New("the file changed during the transfer")

// clean removes the old temporary files of the guest. A failure has no effect.
func (s *Sender) clean() {
	for _, argv := range android.CleanImportsCommands() {
		s.short(s.ctx, argv, cleanLimit)
	}
}

// transfer sends the file f to the guest.
func (s *Sender) transfer(dropped fs.FS, f File) error {
	file, err := dropped.Open(f.path)
	if err != nil {
		return hostError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return hostError(err)
	}
	if !info.Mode().IsRegular() {
		return errNotFile
	}
	src := newSource(file, info.Size())
	if strings.EqualFold(path.Ext(f.Name), ".apk") {
		return s.command(android.InstallCommand(info.Size()), src)
	}
	temp := android.NewImport()
	place := android.PlaceCommand(temp, f.Name)
	if place == nil {
		return errName
	}
	started := false
	err = s.long(src, func(ctx context.Context, c Conn) error {
		s.mu.Lock()
		if ctx.Err() != nil {
			s.mu.Unlock()
			return context.Cause(ctx)
		}
		s.importPending = true
		s.mu.Unlock()
		started = true
		return request.Result(ctx, c.Import(ctx, android.ImportFolder, temp, info.Size(), src))
	})
	if err == nil {
		script := newSource(strings.NewReader(""), 0)
		script.limit = placeLimit(info.Size())
		err = s.command(place, script)
	}
	if err == nil {
		s.mu.Lock()
		s.importPending = false
		s.mu.Unlock()
	} else if started {
		s.remove(temp)
	}
	return err
}

// placeLimit returns the longest time of the script that moves an import with size bytes.
// The two folders can be on different file systems, and then the script copies the data. It
// gives no sign of its progress, so a large file has more time.
func placeLimit(size int64) time.Duration {
	return transferLimit + time.Duration(size/placeRate)*time.Second
}

// remove removes the temporary file of a failed import. If Stop interrupts cleanup,
// retry within the remaining shutdown budget.
func (s *Sender) remove(temp string) {
	argv := android.RemoveImportCommand(temp)
	err := s.short(s.ctx, argv, cleanLimit)
	s.mu.Lock()
	if err == nil || s.ctx.Err() == nil {
		s.importPending = false
		s.mu.Unlock()
		return
	}
	deadline := s.end
	s.mu.Unlock()

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	err = s.short(ctx, argv, lastLimit)
	s.mu.Lock()
	s.cleanupErr = err
	s.importPending = false
	s.mu.Unlock()
}

// short runs a command that removes temporary files.
func (s *Sender) short(ctx context.Context, argv []string, limit time.Duration) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	c, err := s.dial(ctrl.CapExec, ctrl.CapImport)
	if err != nil {
		return err
	}
	defer c.Close()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	_, err = request.Command(ctx, c, argv, limit, outputBytes)
	return err
}

// command runs argv with the standard input src. While the sandbox is paused, it starts the
// command again each second.
func (s *Sender) command(argv []string, src *source) error {
	var retry *time.Ticker
	defer func() {
		if retry != nil {
			retry.Stop()
		}
	}()
	for {
		err := s.long(src, func(ctx context.Context, c Conn) error {
			var out bytes.Buffer
			res, err := request.Run(ctx, c, ctrl.ExecRequest{Argv: argv, Stdin: src, Stdout: &out}, outputBytes)
			if err != nil {
				return err
			}
			return request.Exit(out.Bytes(), res)
		})
		if e, ok := errors.AsType[*request.Error](err); !ok || e.Code != request.CodePaused {
			return err
		}
		s.wait(s.ctx, true) // a third drop can replace the text
		if retry == nil {
			retry = time.NewTicker(pauseRetry)
		}
		select {
		case <-retry.C:
		case <-s.ctx.Done():
			return err
		}
	}
}

// long runs a request that reads src on a new connection. The request ends src.limit after
// the last read of src, unless the sandbox is paused at that time.
func (s *Sender) long(src *source, f func(ctx context.Context, c Conn) error) error {
	c, err := s.dial(ctrl.CapExec, ctrl.CapImport)
	if err != nil {
		return request.NoConnection(err)
	}
	defer c.Close()
	ctx, end := context.WithCancelCause(s.ctx)
	defer end(nil)
	src.fail = end
	src.accepted = func() { s.wait(ctx, false) }
	paused := func() bool { return s.paused(ctx) }
	go request.Budget{Limit: src.limit, Grew: src.grew, Paused: paused, Each: stateTime}.Watch(ctx, end)
	return f(ctx, c)
}

// paused reports whether the sandbox is paused during the request with the context ctx. The
// message then tells it.
func (s *Sender) paused(ctx context.Context) bool {
	c, err := s.dial(ctrl.CapExec)
	if err != nil {
		return false
	}
	defer c.Close()
	_, code := request.Ask(ctx, c, android.StateCommand())
	s.wait(ctx, code == request.CodePaused)
	return code == request.CodePaused
}

// wait shows waitText or removes it. It does nothing after the end of ctx, because the
// message can be the result of the drop then.
func (s *Sender) wait(ctx context.Context, v bool) {
	s.mu.Lock()
	change := ctx.Err() == nil && v != (s.message == waitText)
	switch {
	case change && v:
		s.say(waitText)
	case change:
		s.say("")
	}
	s.mu.Unlock()
	if change {
		s.notify()
	}
}

// source is the input of a request. An error of the input ends the request, and so does an
// input with another size.
type source struct {
	io.Reader
	left     int64                   // the bytes until the end
	limit    time.Duration           // the longest time without a read
	grew     chan struct{}           // holds a signal after a read
	accepted func()                  // the server accepted the request, so it reads
	fail     context.CancelCauseFunc // ends the request
}

// newSource returns a source with the size bytes of r and the limit transferLimit.
func newSource(r io.Reader, size int64) *source {
	return &source{Reader: r, left: size, limit: transferLimit, grew: make(chan struct{}, 1)}
}

// Read reads the next part of the input.
func (r *source) Read(p []byte) (int, error) {
	r.accepted()
	select {
	case r.grew <- struct{}{}:
	default:
	}
	n, err := r.Reader.Read(p)
	r.left -= int64(n)
	if r.left < 0 || err == io.EOF && r.left > 0 {
		err = errChanged
	}
	if err != nil && err != io.EOF {
		r.fail(hostError(err))
	}
	return n, err
}
