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

// ioUringQuiesceTrackedOps lists the opcodes allowed to declare
// OpDesc.QuiesceTracked (Section 9.2): read and write bodies whose only
// guest-visible change is through their file and its position. Every other
// non-idempotent ClassWorker opcode (FALLOCATE, FTRUNCATE, the path mutations,
// and the xattr setters) must run to completion during quiesce.
var ioUringQuiesceTrackedOps = map[uint8]bool{
	linux.IORING_OP_READ:         true,
	linux.IORING_OP_READV:        true,
	linux.IORING_OP_WRITE:        true,
	linux.IORING_OP_WRITEV:       true,
	linux.IORING_OP_READ_FIXED:   true,
	linux.IORING_OP_READV_FIXED:  true,
	linux.IORING_OP_WRITE_FIXED:  true,
	linux.IORING_OP_WRITEV_FIXED: true,
}

// TestIOUringQuiesceAllowlistAudit audits the registered opcode table against
// the Section 9.2 allowlist, so a new opcode cannot become soft-interruptible
// without review.
func TestIOUringQuiesceAllowlistAudit(t *testing.T) {
	for op := 0; op < linux.IORING_OP_LAST; op++ {
		desc, ok := iouring.LookupOp(uint8(op))
		if !ok {
			continue
		}
		if got, want := desc.QuiesceTracked != nil, ioUringQuiesceTrackedOps[uint8(op)]; got != want {
			t.Errorf("opcode %d (%s): QuiesceTracked set = %v, want %v", op, desc.Name, got, want)
		}
	}
	for _, op := range []uint8{
		linux.IORING_OP_FALLOCATE,
		linux.IORING_OP_FTRUNCATE,
		linux.IORING_OP_MKDIRAT,
		linux.IORING_OP_RENAMEAT,
		linux.IORING_OP_UNLINKAT,
		linux.IORING_OP_SYMLINKAT,
		linux.IORING_OP_LINKAT,
		linux.IORING_OP_FSETXATTR,
		linux.IORING_OP_SETXATTR,
	} {
		desc, ok := iouring.LookupOp(op)
		if !ok {
			t.Errorf("opcode %d is not registered", op)
			continue
		}
		if desc.Caps&iouring.OpCapCheckpointRestartable != 0 || desc.QuiesceTracked != nil {
			t.Errorf("opcode %d (%s) is soft-interruptible during checkpoint quiesce; its interruption error does not prove zero side effects", op, desc.Name)
		}
	}
}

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
