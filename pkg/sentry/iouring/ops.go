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

package iouring

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// ExecClass selects the execution site for an opcode.
type ExecClass uint8

const (
	// ClassInline runs the opcode body directly on the submission site.
	ClassInline ExecClass = iota
	// ClassPoll attempts non-blocking I/O and arms readiness on ErrWouldBlock.
	ClassPoll
	// ClassWorker dispatches the opcode body to a bounded worker goroutine.
	ClassWorker
	// ClassWait arms a timer, poll, futex, or child-event wait.
	ClassWait
)

// OpCaps describes static opcode capabilities.
type OpCaps uint32

const (
	// OpCapIOPrio permits a nonzero sqe.IoPrio field for the opcode.
	OpCapIOPrio OpCaps = 1 << iota
	// OpCapNeedFile instructs the engine to resolve sqe.Fd into req.File()
	// before calling Issue.
	OpCapNeedFile
	// OpCapNeedPath instructs identity capture to retain FSContext root,
	// working directory, and mount namespace references.
	OpCapNeedPath
	// OpCapNeedDataIO instructs identity capture to retain the caller's
	// MemoryManager reference for user data buffer transfers.
	OpCapNeedDataIO
	// OpCapAllowRingFD permits an io_uring file descriptor as the target of
	// the request without rejecting it to prevent reference cycles.
	OpCapAllowRingFD
	// OpCapNeedFDTable instructs identity capture to retain the caller's
	// FDTable reference for deferred, linked, or async execution.
	OpCapNeedFDTable
	// OpCapBufferSelect permits IOSQE_BUFFER_SELECT on the opcode.
	OpCapBufferSelect
	// OpCapCheckpointRestartable marks blocking ClassWorker opcodes whose body
	// is idempotent when interrupted with zero reported progress (optionally
	// gated per-request by OpDesc.CheckpointRestartable), permitting checkpoint
	// quiesce to interrupt and requeue the request instead of failing with
	// ErrBusy (C-1, Q-2).
	OpCapCheckpointRestartable
	// OpCapFixedBuffer instructs the engine to pin the registered buffer that
	// sqe.BufIndexOrGroup names after it resolves the file. As in Linux v6.18
	// io_import_reg_buf, an empty slot fails the request with EFAULT at issue.
	OpCapFixedBuffer
)

// PrepContext provides submit-time user memory copies and credentials to Prep.
type PrepContext interface {
	context.Context
	CopyInBytes(addr hostarch.Addr, dst []byte) (int, error)
	CopyInString(addr hostarch.Addr, maxLen int) (string, error)
	CopyInIovecs(addr hostarch.Addr, n int) ([]hostarch.AddrRange, error)
	AccessOK(addr hostarch.Addr, size uint64) bool
	Credentials() *auth.Credentials
}

// IssueContext passes execution state to an opcode Issue callback.
type IssueContext struct {
	Ctx         context.Context
	Task        *kernel.Task // Non-nil only on the owner task goroutine.
	Ring        *Ring
	IsRegular   bool
	FromSQPoll  bool
	WroteToCQ   bool
	FutexResume bool
	// Woken reports that the waiter of an armed request fired after the last
	// readiness test of the request. Only task work sets it.
	Woken bool
}

// Result reports the outcome of one opcode Issue call.
type Result struct {
	Res     int32
	Flags   uint32
	Err     error
	More    bool
	ShortIO bool
	// Parked reports that Issue transitioned the request into an armed or
	// queued asynchronous state (such as POLL_ADD) and relinquished reqIssuing
	// ownership; callers must not re-inspect req.state or finalize req (M-2).
	Parked bool
	// Offload reports that a ClassPoll body did nothing and must run on a
	// worker, because its next step can wait for storage or a guest daemon.
	// Only an Issue with a non-nil IssueContext.Task may set it. A worker
	// body must not wait for a file that can poll. It returns ErrWouldBlock
	// with PollFile set, and the engine arms poll and frees the worker
	// (Request.returnToPoll).
	Offload bool
	// partner is set with Parked by an inline opcode whose CQE must follow
	// the CQEs of targets that publish from their futex watchers. The
	// issuer passes the result to Request.releaseParked (Section 2.4).
	partner *partner
	// EtimeSuccess marks a -ETIME timeout completion carrying
	// IORING_TIMEOUT_ETIME_SUCCESS so it posts -ETIME without breaking links
	// (Linux io_uring/timeout.c:io_timeout_fn).
	EtimeSuccess bool
	// LinkFail marks a final IORING_CQE_F_NOTIF completion (Res >= 0) whose
	// preceding F_MORE result CQE reported an error, so non-hard linked
	// successors cancel with ECANCELED.
	LinkFail bool
	// HasAuxCQE and AuxCQE carry the IORING_CQE_F_MORE result CQE of a
	// SEND_ZC or SENDMSG_ZC request. The completer writes AuxCQE right
	// before the primary F_NOTIF CQE in the same Ring.mu section, so no
	// other CQE lands between them (Linux v6.12 io_uring/net.c:io_send_zc).
	HasAuxCQE bool
	AuxCQE    linux.IOUringCqe
	// PollFile and PollMask optionally override the wait target when Err is
	// linuxerr.ErrWouldBlock. Zero values default to req.File() and desc.PollMask.
	// On a worker, only a result with PollFile arms poll.
	PollFile *vfs.FileDescription
	PollMask waiter.EventMask
	// postFinish completes a secondary request (such as a cancelled timeout
	// target in TIMEOUT_REMOVE) strictly after req's own CQE is posted.
	postFinish    *Request
	postFinishErr error
}

// OpArgs owns submit-time copied arguments attached to a Request.
type OpArgs interface {
	Release(ctx context.Context)
}

// FileHoldingArgs is implemented by OpArgs whose Release can drop a file
// reference. HoldsFile reports whether it still holds one. A workerPool
// worker never drops such arguments inline, because the file may be a
// lingering socket.
type FileHoldingArgs interface {
	OpArgs
	HoldsFile() bool
}

// OpDesc describes one registered io_uring opcode.
type OpDesc struct {
	Name                  string
	Class                 ExecClass
	NeedsTask             bool
	PollMask              waiter.EventMask
	Caps                  OpCaps
	Prep                  func(pc PrepContext, sqe *linux.IOUringSqe, req *Request) error
	Issue                 func(ic *IssueContext, req *Request) Result
	CancelResult          func(ctx context.Context, req *Request, offload bool) (Result, bool)
	FailResult            func(ic *IssueContext, req *Request, err error) (Result, bool)
	CheckpointRestartable func(req *Request) bool
	// QuiesceTracked reports whether checkpoint quiesce may soft-interrupt
	// the running body of a request that is not checkpoint-restartable
	// (Section 9.2). It returns true only when the body changes state through
	// one filesystem that reports every change with MarkSideEffect (see
	// SideEffectReporter), so an interruption error without a mark proves
	// that the body changed nothing and may run again. Nil means false.
	QuiesceTracked func(req *Request) bool
	// QuiesceAbortableWait reports whether a wait of the running body on w
	// may be soft-interrupted by checkpoint quiesce although the request is
	// neither checkpoint-restartable nor tracked (Section 9.2). It returns
	// true only for a wait that a signal would also end with EINTR, where an
	// interruption has the effects of that signal on the task path. A requeue is unsound because the body already
	// resolved its target, so quiesce completes the request with EINTR before
	// the save. The worker context evaluates it in BlockOn on the body's own
	// goroutine. Nil means no abortable wait.
	QuiesceAbortableWait func(w waiter.Waitable) bool
	// InlineMayBlock reports whether an inline Issue of a ClassInline request
	// can wait for storage or a guest daemon. Such a request runs on a worker,
	// as if it had IOSQE_ASYNC. t is the submitting task, or nil off-task, and
	// fdt is the descriptor table that Issue uses. The target can change
	// between this check and Issue, so the check bounds the common case only.
	// Nil means false.
	InlineMayBlock func(t *kernel.Task, fdt *kernel.FDTable, req *Request) bool
}

// SideEffectReporter is implemented by a vfs.FilesystemImpl whose operations
// call MarkSideEffect on a caller context that implements it (for example
// rpcfs.SideEffectTracker) before any change to guest-visible state, and that
// return an interruption error after a mark only when the caller abandons the
// operation. Checkpoint quiesce may requeue an interrupted body on such a
// filesystem when the body made no mark (Section 9.2).
type SideEffectReporter interface {
	ReportsSideEffects() bool
}

// FileReportsSideEffects reports whether the filesystem of file implements
// SideEffectReporter and reports side effects.
func FileReportsSideEffects(file *vfs.FileDescription) bool {
	if file == nil {
		return false
	}
	mnt := file.Mount()
	if mnt == nil {
		return false
	}
	r, ok := mnt.Filesystem().Impl().(SideEffectReporter)
	return ok && r.ReportsSideEffects()
}

// Code-only registries filled once from package init functions.
// They store no per-sandbox or guest-visible mutable state.
var (
	opTable           [linux.IORING_OP_LAST]OpDesc
	opRegistered      [linux.IORING_OP_LAST]bool
	allowedSetupMask  uint32
	advertisedFeatBit uint32
)

// RegisterOp registers d for opcode op. Call it only from package init.
func RegisterOp(op uint8, d OpDesc) {
	if int(op) >= len(opTable) {
		panic(fmt.Sprintf("iouring: opcode %d exceeds table size %d", op, len(opTable)))
	}
	if opRegistered[op] {
		panic(fmt.Sprintf("iouring: duplicate opcode registration %d (%s)", op, d.Name))
	}
	opTable[op] = d
	opRegistered[op] = true
}

// LookupOp returns the descriptor registered for opcode op. Opcode packages
// use it to audit their registrations.
func LookupOp(op uint8) (OpDesc, bool) {
	if int(op) >= len(opTable) || !opRegistered[op] {
		return OpDesc{}, false
	}
	return opTable[op], true
}

// AllowSetupFlags adds mask to the set of accepted io_uring_setup flags.
// Call it only from package init.
func AllowSetupFlags(mask uint32) {
	allowedSetupMask |= mask
}

// AdvertiseFeatures adds mask to the IOUringParams.Features bitmask.
// Call it only from package init.
func AdvertiseFeatures(mask uint32) {
	advertisedFeatBit |= mask
}

func lookupOp(op uint8) (OpDesc, bool) {
	if int(op) >= len(opTable) || !opRegistered[op] {
		return OpDesc{}, false
	}
	return opTable[op], true
}

func hasOp(op uint8) bool {
	return int(op) < len(opTable) && opRegistered[op]
}

func init() {
	AllowSetupFlags(
		linux.IORING_SETUP_CQSIZE |
			linux.IORING_SETUP_CLAMP |
			linux.IORING_SETUP_SUBMIT_ALL |
			linux.IORING_SETUP_R_DISABLED |
			linux.IORING_SETUP_NO_SQARRAY |
			linux.IORING_SETUP_COOP_TASKRUN |
			linux.IORING_SETUP_TASKRUN_FLAG |
			linux.IORING_SETUP_SINGLE_ISSUER |
			linux.IORING_SETUP_DEFER_TASKRUN,
	)
	AdvertiseFeatures(
		linux.IORING_FEAT_SINGLE_MMAP |
			linux.IORING_FEAT_NODROP |
			linux.IORING_FEAT_SUBMIT_STABLE |
			linux.IORING_FEAT_RW_CUR_POS |
			linux.IORING_FEAT_CUR_PERSONALITY |
			linux.IORING_FEAT_FAST_POLL |
			linux.IORING_FEAT_EXT_ARG |
			linux.IORING_FEAT_NATIVE_WORKERS,
	)
	RegisterOp(linux.IORING_OP_NOP, OpDesc{
		Name:  "NOP",
		Class: ClassInline,
		Prep:  prepNOP,
		Issue: issueNOP,
	})
}

func prepNOP(_ PrepContext, sqe *linux.IOUringSqe, _ *Request) error {
	if sqe.OpFlags() != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

func issueNOP(_ *IssueContext, _ *Request) Result {
	return Result{}
}
