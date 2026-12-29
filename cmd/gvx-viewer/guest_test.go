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
	"bytes"
	"context"
	"flag"
	"io"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

var guestControl = flag.String("guest-control", "", "the control `socket` of a sandbox with Android, for TestGuestInputEnd")

// TestGuestInputEnd ends the input of the rotation command directly after the reply
// to its start, ten times. Each time, no logcat of the command can stay in the guest.
// The test needs a sandbox with Android, so only gate/android.sh runs it.
func TestGuestInputEnd(t *testing.T) {
	if *guestControl == "" {
		t.Skip("the flag -guest-control names no sandbox")
	}
	run := func(argv []string, stdin io.Reader) (string, int, error) {
		c, err := ctrl.Dial(*guestControl, ctrl.CapExec)
		if err != nil {
			return "", 0, err
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var out bytes.Buffer
		res, err := c.Exec(ctx, ctrl.ExecRequest{Argv: argv, Stdin: stdin, Stdout: &out})
		return out.String(), res.ExitCode, err
	}
	// The brackets keep the pattern from its own command line.
	find := []string{"pgrep", "-f", "[r]otation changed to"}

	// First show that find sees a logcat that runs.
	end := make(chan struct{})
	in := &heldInput{started: make(chan struct{}), end: end}
	ended := make(chan error, 1)
	go func() {
		_, _, err := run(android.RotationCommand(), in)
		ended <- err
	}()
	select {
	case <-in.started:
	case err := <-ended:
		t.Fatalf("the command did not start: %v", err)
	}
	time.Sleep(2 * time.Second)
	if out, code, err := run(find, nil); code != 0 || out == "" || err != nil {
		t.Errorf("pgrep gave %q, the exit code %d, and the error %v while logcat runs; want a process", out, code, err)
	}
	close(end)
	if err := <-ended; err != nil {
		t.Errorf("the command gave the error %v after the end of its input", err)
	}

	for i := range 10 {
		if _, _, err := run(android.RotationCommand(), strings.NewReader("")); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		time.Sleep(3 * time.Second)
		if out, code, err := run(find, nil); code != 1 || out != "" || err != nil {
			t.Fatalf("start %d: pgrep gave %q, the exit code %d, and the error %v 3 s after the end; want no process and the code 1", i, out, code, err)
		}
	}
}
