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
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

const (
	// reportLimit is the longest time without a new line while Android writes a bug report. One
	// step of it can take 30 seconds and more.
	reportLimit = 3 * time.Minute
	// reportBytes is the size of the largest bug report.
	reportBytes = 1 << 30
)

// notes is an output that also gives a signal after each write.
type notes struct {
	bytes.Buffer
	grew chan struct{}
}

// Write adds p to the output.
func (n *notes) Write(p []byte) (int, error) {
	select {
	case n.grew <- struct{}{}:
	default:
	}
	return n.Buffer.Write(p)
}

// Report writes a bug report of Android to a new ZIP file. It can take some minutes. A close of the
// panel ends it.
func (r *Runner) Report() {
	r.act(ControlReport, "Bug report", func(c Conn) (string, error) {
		r.setReports(time.Now())
		defer r.setReports(time.Time{})
		return r.saveReport(c)
	})
}

// setReports shows the start of the bug report that runs, or that none runs.
func (r *Runner) setReports(began time.Time) {
	r.mu.Lock()
	r.reports = began
	r.mu.Unlock()
	r.changed()
}

// saveReport makes a bug report in the guest, copies it to a new file, and removes it in the guest. It
// makes the new file first, because the guest needs minutes. The report has personal data, so it also
// goes from the guest after a copy that fails.
func (r *Runner) saveReport(c Conn) (string, error) {
	out, err := create(r.dir, "bugreport-", ".zip", zipStart)
	if err != nil {
		return "", err
	}
	file, err := r.makeReport(c)
	if err != nil {
		return out.finish(err)
	}
	r.mu.Lock()
	r.leaves = true
	r.mu.Unlock()
	path, err := out.finish(r.copyReport(c, file, out))
	if stays := r.removeReport(file); stays != nil {
		text := path
		if errors.Is(err, context.Canceled) {
			text = "the panel closed"
		} else if err != nil {
			text = err.Error()
		}
		return "", fmt.Errorf("%s: the file in the guest stays: %w", text, stays)
	}
	return path, err
}

// makeReport makes a bug report in the guest and returns its path there.
func (r *Runner) makeReport(c Conn) (string, error) {
	out := &notes{grew: make(chan struct{}, 1)}
	res, err := r.runNow(c, ctrl.ExecRequest{Argv: android.ReportCommand(), Stdout: out},
		commandBytes, request.Budget{Limit: reportLimit, Grew: out.grew, Paused: r.pausedNow})
	if err == nil {
		err = request.Exit(out.Bytes(), res)
	}
	if err != nil {
		return "", err
	}
	return android.ParseReport(out.String())
}

// copyReport copies the bug report file of the guest to out.
func (r *Runner) copyReport(c Conn, file string, out *output) error {
	res, err := r.runNow(c, ctrl.ExecRequest{Argv: android.CopyCommand(file), Stdout: out},
		reportBytes, request.Budget{Limit: copyLimit, Grew: out.grew, Paused: r.pausedNow})
	if err != nil {
		return err
	}
	return request.Exit(nil, res)
}

// removeReport removes the bug report file of the guest, also after the close of the panel. A copy that fails
// also ends its connection, so the removal has its own.
func (r *Runner) removeReport(file string) error {
	_, err := r.connect(ctrl.CapExec, func(c Conn) (string, error) {
		return request.Command(context.Background(), c, android.RemoveReportCommand(file), commandLimit, commandBytes)
	})
	return err
}

// runNow runs a command with the time of b. The close of the panel ends it at once.
func (r *Runner) runNow(c Conn, req ctrl.ExecRequest, size int64, b request.Budget) (ctrl.ExecResult, error) {
	ctx, cancel := context.WithCancelCause(r.actions)
	defer cancel(nil)
	go b.Watch(ctx, cancel)
	return request.Run(ctx, c, req, size)
}
