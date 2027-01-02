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

package helper

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

const (
	// firstRetry is the wait before the second start of a program. Each start that
	// fails doubles the wait, up to lastRetry.
	firstRetry = 2 * time.Second
	lastRetry  = time.Minute
	// goodRun is the time of a run that works. It is long, because a start on a slow
	// computer can fail late.
	goodRun = time.Minute

	// maxProblems is the largest number of the reasons that a runner reports. The guest
	// decides the text of some of them.
	maxProblems = 100
)

// Conn is a connection that allows commands. *ctrl.Client satisfies it.
type Conn interface {
	request.Execer
	Close() error
}

// runner runs a program again and again until Close.
type runner struct {
	report func(line string)
	cancel context.CancelFunc
	done   chan struct{}

	lines sync.Mutex
	last  string // the last problem
	count int    // the number of the calls of report
}

// start runs the program with run, which always returns an error. After an error, it runs the
// program again when again is set. report gets each error, but not two times in a row.
func (r *runner) start(report func(line string), again bool, run func(context.Context) error) {
	ctx, cancel := context.WithCancel(context.Background())
	r.report, r.cancel, r.done = report, cancel, make(chan struct{})
	go r.repeat(ctx, again, run)
}

// Stop ends the program without a wait.
func (r *runner) Stop() { r.cancel() }

// Close ends the program and waits for its end.
func (r *runner) Close() {
	r.cancel()
	<-r.done
}

func (r *runner) repeat(ctx context.Context, again bool, run func(context.Context) error) {
	defer close(r.done)
	for wait := firstRetry; ; wait = min(2*wait, lastRetry) {
		began := time.Now()
		err := run(ctx)
		if ctx.Err() != nil {
			return
		}
		r.problem(err.Error())
		if !again {
			return
		}
		if time.Since(began) >= goodRun {
			wait = firstRetry
		}
		if !sleep(ctx, wait) {
			return
		}
	}
}

// sleep reports whether ctx did not end in the time d.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// problem reports a reason.
func (r *runner) problem(line string) {
	r.lines.Lock()
	skip := line == r.last || r.count == maxProblems
	if !skip {
		r.last = line
		r.count++
	}
	r.lines.Unlock()
	if !skip {
		r.report(line)
	}
}

// newProgram returns the request for a shell script that runs a program. The arguments of the script
// are the file with the programs in base64, and then args.
func newProgram(ctx context.Context, c Conn, script string, args ...string) (ctrl.ExecRequest, error) {
	// Only root can read the class path of Android.
	paths, err := request.Command(ctx, c, []string{"/system/bin/cat", "/data/system/environ/classpath"}, request.AnswerLimit, request.AnswerBytes)
	if err != nil {
		return ctrl.ExecRequest{}, fmt.Errorf("the class path of Android: %w", err)
	}
	return ctrl.ExecRequest{
		Argv: append([]string{"/system/bin/sh", "-c", script, "sh", base64.StdEncoding.EncodeToString(programs)}, args...),
		Env:  environment(paths),
	}, nil
}

// runProgram runs a program until its end. It always returns an error.
func runProgram(ctx context.Context, c Conn, req ctrl.ExecRequest) error {
	res, err := c.Exec(ctx, req)
	if err := request.Result(ctx, err); err != nil {
		return err
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(res.Stderr)), "\n")
	return fmt.Errorf("the program in Android ended with the exit code %d: %s", res.ExitCode, android.CleanText(line))
}

// environment returns the variables that app_process needs. paths has lines of the form
// "export NAME VALUE".
func environment(paths string) []string {
	env := []string{
		"ANDROID_DATA=/data", "ANDROID_ROOT=/system", "ANDROID_ART_ROOT=/apex/com.android.art",
		"ANDROID_I18N_ROOT=/apex/com.android.i18n", "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
	}
	for line := range strings.Lines(paths) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "export" {
			env = append(env, f[1]+"="+f[2])
		}
	}
	return env
}

// input is a queue of data for a guest. A Read waits for data.
type input struct {
	mu     sync.Mutex
	change sync.Cond
	data   []byte
	closed bool
}

func newInput() *input {
	in := new(input)
	in.change.L = &in.mu
	return in
}

func (in *input) add(data []byte) { in.addWithin(math.MaxInt, data) }

// addWithin adds data and reports true, or it reports false when more than limit bytes wait.
func (in *input) addWithin(limit int, data []byte) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.data) > limit {
		return false
	}
	in.data = append(in.data, data...)
	in.change.Broadcast()
	return true
}

func (in *input) close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.closed = true
	in.change.Broadcast()
}

func (in *input) Read(p []byte) (int, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for len(in.data) == 0 && !in.closed {
		in.change.Wait()
	}
	if in.closed {
		return 0, io.EOF
	}
	n := copy(p, in.data)
	in.data = in.data[n:]
	in.change.Broadcast()
	return n, nil
}
