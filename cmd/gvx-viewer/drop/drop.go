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

// Package drop sends the files that the user drops on the window of the viewer to an
// Android guest. It installs an APK file, and it puts each other file into the folder
// Download. It has no window code, so the programs of the gate use the same code.
package drop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

const (
	// maxFiles is the largest number of regular files in a drop.
	maxFiles = 100
	// closeLimit is the longest time from Stop to the end of Close. The last request ends
	// within 2.1 seconds, and the removal of its temporary file has 2 seconds more.
	closeLimit = 4500 * time.Millisecond
	// waitText is the message while the drop waits for the end of a pause.
	waitText = "Waits for Continue"
)

// Conn is a connection to the control socket of a sandbox. *ctrl.Client satisfies it.
type Conn interface {
	request.Execer
	Import(ctx context.Context, dir, name string, size int64, src io.Reader) error
	Close() error
}

// Sender sends dropped files one after the other. Each request has its own connection to
// the control socket. Each method is safe from any goroutine.
type Sender struct {
	dial    func(capabilities ...string) (Conn, error)
	changed func()

	ctx  context.Context // ends at Stop
	stop context.CancelFunc

	mu      sync.Mutex
	done    <-chan struct{} // completion of the latest batch of drops
	queue   []fs.FS         // the drop that runs and the one that waits
	message string
	number  int // the number of messages until now
	// The result of all drops since the queue was empty.
	arrived int       // the files that arrived
	total   int       // the entries
	failure string    // the first failure, or the lost connection
	broken  bool      // a drop ran at Stop
	end     time.Time // the end of Close

	importPending bool  // the active transfer can still have a temporary file in the guest
	cleanupErr    error // failure of the final removal after Stop
}

// New returns a Sender. dial connects to the control socket and fails when the socket does
// not allow each of the capabilities. The Sender calls changed after each change of
// Message until Stop.
func New(dial func(capabilities ...string) (Conn, error), changed func()) *Sender {
	s := &Sender{dial: dial, changed: changed}
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s
}

// Drop sends the files of a drop. A second drop waits until the first one ends, and it adds
// its files to the result of the first one. A third drop at that time sends no file.
func (s *Sender) Drop(dropped fs.FS) {
	s.mu.Lock()
	switch {
	case s.ctx.Err() != nil:
	case len(s.queue) == 2:
		s.say("One drop waits already")
	default:
		s.queue = append(s.queue, dropped)
		if len(s.queue) == 1 {
			s.arrived, s.total, s.failure = 0, 0, ""
			s.say("")
			done := make(chan struct{})
			s.done = done
			go s.run(done)
		}
	}
	s.mu.Unlock()
	s.notify()
}

// Message returns the newest text for the title of the window: the result of the drops, or
// why a drop does not go on. It is empty when there is none. The number changes with each
// new message, also when the text is the same.
func (s *Sender) Message() (text string, number int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.message, s.number
}

// say sets the message. The caller holds mu.
func (s *Sender) say(text string) {
	s.message = text
	s.number++
}

// Wait waits for the active batch, including any drop queued before that batch finishes.
func (s *Sender) Wait() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

// Stop ends the drop that runs and drops the waiting one. It does not wait.
func (s *Sender) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() == nil {
		s.broken = len(s.queue) > 0
		s.end = time.Now().Add(closeLimit)
		s.stop()
	}
}

// Close calls Stop and waits for the active drop and its cleanup. The wait ends 4.5 seconds
// after Stop. Close returns a line for standard error when a drop ran at Stop.
func (s *Sender) Close() string {
	s.Stop()
	s.mu.Lock()
	done, deadline := s.done, s.end
	s.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		default:
			limit := time.NewTimer(time.Until(deadline))
			defer limit.Stop()
			select {
			case <-done:
			case <-limit.C:
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.broken {
		return ""
	}
	line := "the window closed before the first file"
	if s.total != 0 {
		line = s.count() + ", then the window closed"
	}
	switch {
	case s.cleanupErr != nil:
		line += "; could not remove the temporary file: " + android.CleanText(s.cleanupErr.Error())
	case s.importPending:
		line += "; timed out waiting to remove the temporary file"
	}
	return line
}

// count returns the number of files that arrived as a text. The caller holds mu.
func (s *Sender) count() string { return fmt.Sprintf("%d of %d files arrived", s.arrived, s.total) }

// result returns the message for the end of the last drop. The caller holds mu.
func (s *Sender) result() string {
	switch {
	case s.failure == "":
		return s.count()
	case s.total == 0: // each drop had too many files
		return s.failure
	}
	return s.count() + ": " + s.failure
}

// notify tells the window that Message changed.
func (s *Sender) notify() {
	if s.ctx.Err() == nil {
		s.changed()
	}
}

// run sends the drops of the queue until it is empty. Then it gives the result.
func (s *Sender) run(done chan<- struct{}) {
	defer close(done)
	for more := true; more; {
		s.mu.Lock()
		dropped := s.queue[0]
		s.mu.Unlock()
		failure, lost := s.send(dropped)
		s.mu.Lock()
		if s.failure == "" || lost {
			s.failure = failure
		}
		s.queue[0] = nil
		s.queue = s.queue[1:]
		more = len(s.queue) > 0 && s.ctx.Err() == nil
		text := ""
		if !more {
			s.queue = nil
			text = s.result()
		}
		s.say(text)
		s.mu.Unlock()
		s.notify()
	}
}

// send sends the files of a drop and returns the values of sendFiles.
func (s *Sender) send(dropped fs.FS) (failure string, lost bool) {
	files := Walk(dropped)
	regular := 0
	for _, f := range files {
		if !errors.Is(f.Err, errNotFile) {
			regular++
		}
	}
	if regular > maxFiles {
		return fmt.Sprintf("A drop has at most %d files", maxFiles), false
	}
	s.mu.Lock()
	s.total += len(files)
	s.mu.Unlock()
	if slices.ContainsFunc(files, func(f File) bool { return f.Err == nil }) {
		s.clean()
	}
	return s.sendFiles(dropped, files)
}

// sendFiles sends files until Stop or until a connection fails. It returns the name and the
// reason of the first failure. A lost connection replaces that failure.
func (s *Sender) sendFiles(dropped fs.FS, files []File) (failure string, lost bool) {
	for _, f := range files {
		if s.ctx.Err() != nil {
			break
		}
		err := f.Err
		if err == nil {
			err = s.transfer(dropped, f)
		}
		if err == nil {
			s.mu.Lock()
			s.arrived++
			s.mu.Unlock()
			continue
		}
		refusal, ok := errors.AsType[*request.Error](err)
		lost = ok && refusal.Code == ""
		if failure == "" || lost {
			failure = android.CleanText(f.Name) + ": " + android.CleanText(err.Error())
		}
		if lost {
			break
		}
	}
	return failure, lost
}
