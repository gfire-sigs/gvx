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
	"slices"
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

// ioUringQuiesceTrackedOps lists the opcodes allowed to declare
// OpDesc.QuiesceTracked: reads and writes, whose bodies report every side
// effect before an interruption (Section 9.2.1).
var ioUringQuiesceTrackedOps = map[uint8]bool{
	linux.IORING_OP_READ:         true,
	linux.IORING_OP_READV:        true,
	linux.IORING_OP_READ_FIXED:   true,
	linux.IORING_OP_READV_FIXED:  true,
	linux.IORING_OP_WRITE:        true,
	linux.IORING_OP_WRITEV:       true,
	linux.IORING_OP_WRITE_FIXED:  true,
	linux.IORING_OP_WRITEV_FIXED: true,
}

// ioUringRestartableOps lists every opcode that declares
// OpCapCheckpointRestartable. Checkpoint quiesce may interrupt and requeue it
// after its body starts. The value reports whether the opcode also declares a
// CheckpointRestartable predicate, because only some of its requests are
// idempotent. A new entry needs an audit of its body (Section 9.2.1).
var ioUringRestartableOps = map[uint8]bool{
	linux.IORING_OP_READ:            true, // Not at the file position.
	linux.IORING_OP_READV:           true,
	linux.IORING_OP_READ_FIXED:      true,
	linux.IORING_OP_READV_FIXED:     true,
	linux.IORING_OP_OPENAT:          true, // Without O_CREAT, O_TRUNC, and O_TMPFILE.
	linux.IORING_OP_OPENAT2:         true,
	linux.IORING_OP_SPLICE:          true, // From a file at a fixed offset.
	linux.IORING_OP_FSYNC:           false,
	linux.IORING_OP_SYNC_FILE_RANGE: false,
	linux.IORING_OP_STATX:           false,
	linux.IORING_OP_FGETXATTR:       false,
	linux.IORING_OP_GETXATTR:        false,
}

// ioUringUnregisteredOps lists the opcodes that the engine refuses.
var ioUringUnregisteredOps = []uint8{linux.IORING_OP_URING_CMD, linux.IORING_OP_RECV_ZC}

// TestIOUringQuiesceAllowlistAudit verifies for every opcode whether checkpoint
// quiesce may interrupt it after its body starts. An opcode that changes a file,
// a directory, a socket, or a descriptor table must stay out, because its
// interruption error does not prove that it had no side effects.
func TestIOUringQuiesceAllowlistAudit(t *testing.T) {
	for op := range uint8(linux.IORING_OP_LAST) {
		desc, ok := iouring.LookupOp(op)
		if want := !slices.Contains(ioUringUnregisteredOps, op); ok != want {
			t.Errorf("opcode %d (%s): registered = %v, want %v", op, desc.Name, ok, want)
		}
		if !ok {
			continue
		}
		if got, want := desc.QuiesceTracked != nil, ioUringQuiesceTrackedOps[op]; got != want {
			t.Errorf("opcode %d (%s): QuiesceTracked set = %v, want %v", op, desc.Name, got, want)
		}
		predicate, want := ioUringRestartableOps[op]
		if got := desc.Caps&iouring.OpCapCheckpointRestartable != 0; got != want {
			t.Errorf("opcode %d (%s): OpCapCheckpointRestartable = %v, want %v", op, desc.Name, got, want)
		}
		if got := desc.CheckpointRestartable != nil; got != predicate {
			t.Errorf("opcode %d (%s): CheckpointRestartable set = %v, want %v", op, desc.Name, got, predicate)
		}
	}
}

// ioUringPathRequeueOps lists the path-based opcodes that checkpoint quiesce
// may requeue after the body resolved its path (Section 9.2.1). A requeue
// resolves the path again, so it is sound only for a body that changes no
// inode state on any inode that the path may name: STATX and GETXATTR read,
// and OPENAT and OPENAT2 qualify only without O_CREAT, O_TRUNC, and O_TMPFILE
// (openatCheckpointRestartable).
var ioUringPathRequeueOps = map[uint8]bool{
	linux.IORING_OP_OPENAT:   true,
	linux.IORING_OP_OPENAT2:  true,
	linux.IORING_OP_STATX:    true,
	linux.IORING_OP_GETXATTR: true,
}

// ioUringQuiesceAbortableOps lists the opcodes allowed to declare
// OpDesc.QuiesceAbortableWait: OPENAT and OPENAT2 complete with EINTR while
// they wait in the open of a FIFO for its peer (Section 9.2.2).
var ioUringQuiesceAbortableOps = map[uint8]bool{
	linux.IORING_OP_OPENAT:  true,
	linux.IORING_OP_OPENAT2: true,
}

// TestIOUringQuiescePathRequeueAudit audits every path-based opcode against
// the Section 9.2.1 table. A path-based opcode outside ioUringPathRequeueOps
// must be neither restartable nor tracked, so quiesce never requeues it after
// path resolution; it is requeued only before its body starts.
func TestIOUringQuiescePathRequeueAudit(t *testing.T) {
	for op := range uint8(linux.IORING_OP_LAST) {
		desc, ok := iouring.LookupOp(op)
		if !ok {
			continue
		}
		if got, want := desc.QuiesceAbortableWait != nil, ioUringQuiesceAbortableOps[op]; got != want {
			t.Errorf("opcode %d (%s): QuiesceAbortableWait set = %v, want %v", op, desc.Name, got, want)
		}
		if desc.Caps&iouring.OpCapNeedPath == 0 {
			continue
		}
		requeues := desc.Caps&iouring.OpCapCheckpointRestartable != 0 || desc.QuiesceTracked != nil
		if want := ioUringPathRequeueOps[op]; requeues != want {
			t.Errorf("path opcode %d (%s): requeue after resolution = %v, want %v", op, desc.Name, requeues, want)
		}
	}
	for _, op := range []uint8{linux.IORING_OP_OPENAT, linux.IORING_OP_OPENAT2} {
		desc, _ := iouring.LookupOp(op)
		if desc.CheckpointRestartable == nil {
			t.Errorf("opcode %d (%s) has no CheckpointRestartable predicate; O_CREAT and O_TRUNC opens must not be requeued", op, desc.Name)
		}
	}
}
