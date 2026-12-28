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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/ironpark/ggui/wdfx"
	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run starts the viewer with the command line arguments args and returns the exit
// code. Each error goes to stderr in one line that starts with "gvx-viewer: ".
func run(args []string, stderr io.Writer) int {
	stderr, touchLog := outputs(stderr)
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 2
	}
	s, err := dial(cfg.addr)
	if err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 1
	}
	defer func() {
		s.close()
		s.wg.Wait()
	}()

	var touch *touchSender
	if cfg.control != "" {
		c, err := ctrl.Dial(cfg.control)
		if err != nil {
			fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
			return 1
		}
		touch = newTouchSender(c, touchLog)
		// The deferred close sends the last touch list after the window closes.
		defer touch.close()
	}

	a := &app{cfg: cfg, s: s, host: ggwdHost{}, touch: touch}
	defer a.stopTimers()
	if err := wdfx.Run(a, runOptions(cfg), nil); err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
		return 1
	}
	code, line := exitStatus(a.end())
	if line != "" {
		fmt.Fprintf(stderr, "gvx-viewer: %s\n", line)
	}
	return code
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
