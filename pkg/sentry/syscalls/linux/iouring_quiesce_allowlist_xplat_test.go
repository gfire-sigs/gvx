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

package linux

import (
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringQuiesceTrackedRejectsLocalFiles verifies with real tmpfs and pipe
// files that neither filesystem reports side effects, so a WRITE or FALLOCATE
// on them is never soft-interrupted: tmpfs commits a fallocate range before it
// checks for interruption, and a pipe write can be partial.
func TestIOUringQuiesceTrackedRejectsLocalFiles(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-quiesce-tracked-local")
	h.run(t, func(task *kernel.Task) error {
		fd, err := openTmpfsFileFD(task, "/tracked.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		file := task.GetFile(fd)
		if file == nil {
			return fmt.Errorf("fd %d missing", fd)
		}
		defer file.DecRef(task)
		if iouring.FileReportsSideEffects(file) {
			return fmt.Errorf("tmpfs file reports side effects")
		}
		r, w, err := pipefs.NewConnectedPipeFDs(task, task.Kernel().PipeMount(), 0)
		if err != nil {
			return err
		}
		defer r.DecRef(task)
		defer w.DecRef(task)
		if iouring.FileReportsSideEffects(w) {
			return fmt.Errorf("pipe reports side effects")
		}
		return nil
	})
}
