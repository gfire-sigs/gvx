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
	"errors"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/usermem"
)

const validWaitidOptions = linux.WNOHANG |
	linux.WEXITED |
	linux.WSTOPPED |
	linux.WCONTINUED |
	linux.WNOWAIT |
	linux.WNOTHREAD |
	linux.WALL |
	linux.WCLONE

// waitidArgs holds submit-time parameters and resolved target state for
// IORING_OP_WAITID.
//
// +stateify savable
type waitidArgs struct {
	IDType        int32
	ID            int32
	Options       uint32
	InfoP         hostarch.Addr
	InfoAccessOK  bool
	TargetTG      *kernel.ThreadGroup
	PIDFDNonBlock bool
	ResolvedPGID  kernel.ProcessGroupID
	Initialized   bool
}

func (a *waitidArgs) Release(context.Context) {
	a.TargetTG = nil
}

func init() {
	iouring.RegisterOp(linux.IORING_OP_WAITID, iouring.OpDesc{
		Name:      "WAITID",
		Class:     iouring.ClassWait,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable,
		Prep:      prepIOUringWaitid,
		Issue:     issueIOUringWaitid,
	})
}

// prepIOUringWaitid follows Linux v6.18 io_uring/waitid.c:io_waitid_prep. It
// ignores IOSQE_FIXED_FILE, because the opcode has no needs_file.
func prepIOUringWaitid(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.AddrOrSpliceOff != 0 || sqe.BufIndexOrGroup != 0 || sqe.Addr3() != 0 || sqe.OpFlags() != 0 {
		return linuxerr.EINVAL
	}
	infop := hostarch.Addr(sqe.OffOrAddrOrCmdOp)
	req.SetArgs(&waitidArgs{
		IDType:       int32(sqe.Len),
		ID:           sqe.Fd,
		Options:      uint32(sqe.SpliceFDOrFileIndex()),
		InfoP:        infop,
		InfoAccessOK: pc.AccessOK(infop, uint64((*linux.SignalInfo)(nil).SizeBytes())),
	})
	return nil
}

// validate checks the arguments in the order of Linux v6.18
// kernel/exit.c:kernel_waitid_prepare.
func (a *waitidArgs) validate() error {
	if a.Options&^uint32(validWaitidOptions) != 0 {
		return linuxerr.EINVAL
	}
	if a.Options&(linux.WEXITED|linux.WSTOPPED|linux.WCONTINUED) == 0 {
		return linuxerr.EINVAL
	}
	valid := false
	switch a.IDType {
	case linux.P_ALL:
		valid = true
	case linux.P_PID:
		valid = a.ID > 0
	case linux.P_PGID, linux.P_PIDFD:
		valid = a.ID >= 0
	}
	if !valid {
		return linuxerr.EINVAL
	}
	return nil
}

// resolve finds the process group or the pidfd target of a once.
func (a *waitidArgs) resolve(ic *iouring.IssueContext, req *iouring.Request, tg *kernel.ThreadGroup) error {
	if a.Initialized {
		return nil
	}
	switch a.IDType {
	case linux.P_PGID:
		a.ResolvedPGID = kernel.ProcessGroupID(a.ID)
		if a.ID == 0 {
			a.ResolvedPGID = tg.PIDNamespace().IDOfProcessGroup(tg.ProcessGroup())
		}
	case linux.P_PIDFD:
		file, release := ioUringTableFile(ic, req, a.ID)
		defer release()
		if file == nil {
			return linuxerr.EBADF
		}
		var err error
		a.TargetTG, a.PIDFDNonBlock, err = kernel.ThreadGroupFromPIDFDFile(file)
		if err != nil {
			return err
		}
	}
	a.Initialized = true
	return nil
}

func buildWaitidOptions(args *waitidArgs) kernel.WaitOptions {
	options := int(args.Options)
	wopts := kernel.WaitOptions{
		Events:       kernel.EventTraceeStop,
		ConsumeEvent: options&linux.WNOWAIT == 0,
		NonBlock:     true,
	}
	switch options & (linux.WCLONE | linux.WALL) {
	case 0:
		wopts.NonCloneTasks = true
	case linux.WCLONE:
		wopts.CloneTasks = true
	default:
		// Linux eligible_child tests __WALL first, so __WALL|__WCLONE is
		// the same as __WALL.
		wopts.NonCloneTasks = true
		wopts.CloneTasks = true
	}
	if options&linux.WNOTHREAD == 0 {
		wopts.SiblingChildren = true
	}
	if options&linux.WEXITED != 0 {
		wopts.Events |= kernel.EventExit
	}
	if options&linux.WSTOPPED != 0 {
		wopts.Events |= kernel.EventChildGroupStop
	}
	if options&linux.WCONTINUED != 0 {
		wopts.Events |= kernel.EventGroupContinue
	}
	switch args.IDType {
	case linux.P_PID:
		wopts.SpecificTID = kernel.ThreadID(args.ID)
	case linux.P_PGID:
		wopts.SpecificPGID = args.ResolvedPGID
	case linux.P_PIDFD:
		wopts.SpecificThreadGroup = args.TargetTG
	}
	return wopts
}

// waitidSigInfo returns the siginfo of wr, or zeroes for a nil wr.
func waitidSigInfo(wr *kernel.WaitResult) linux.SignalInfo {
	var si linux.SignalInfo
	if wr == nil {
		return si
	}
	si.Signo = int32(linux.SIGCHLD)
	si.SetPID(int32(wr.TID))
	si.SetUID(int32(wr.UID))
	s := wr.Status
	switch {
	case s.Exited():
		si.Code = linux.CLD_EXITED
		si.SetStatus(int32(s.ExitStatus()))
	case s.Signaled():
		si.Code = linux.CLD_KILLED
		if s.CoreDumped() {
			si.Code = linux.CLD_DUMPED
		}
		si.SetStatus(int32(s.TerminationSignal()))
	case s.Stopped() && wr.Event == kernel.EventTraceeStop:
		si.Code = linux.CLD_TRAPPED
		si.SetStatus(int32(s.PtraceEvent()))
	case s.Stopped():
		si.Code = linux.CLD_STOPPED
		si.SetStatus(int32(s.StopSignal()))
	case s.Continued():
		si.Code = linux.CLD_CONTINUED
		si.SetStatus(int32(linux.SIGCONT))
	}
	return si
}

// copyOutWaitidSigInfo writes the fields that Linux v6.18
// io_uring/waitid.c:io_waitid_copy_si writes: si_signo, si_errno, and si_code,
// then si_pid, si_uid, and si_status. Every other byte keeps its value.
func copyOutWaitidSigInfo(ctx context.Context, uio usermem.IO, args *waitidArgs, wr *kernel.WaitResult) error {
	if args.InfoP == 0 {
		return nil
	}
	if uio == nil || !args.InfoAccessOK {
		return linuxerr.EFAULT
	}
	si := waitidSigInfo(wr)
	buf := make([]byte, si.SizeBytes())
	si.MarshalBytes(buf)
	for _, field := range [][2]int{{0, 12}, {16, 28}} {
		if _, err := uio.CopyOut(ctx, args.InfoP+hostarch.Addr(field[0]), buf[field[0]:field[1]], usermem.IOOpts{}); err != nil {
			return linuxerr.EFAULT
		}
	}
	return nil
}

// finishWaitid completes a request with the child wr, or without a child for
// the reason err. Like Linux v6.18 io_uring/waitid.c:io_waitid_finish, it writes
// the siginfo in both cases, and a fault replaces err.
func finishWaitid(ic *iouring.IssueContext, req *iouring.Request, args *waitidArgs, wr *kernel.WaitResult, err error) iouring.Result {
	if args.InfoP == 0 {
		return iouring.Result{Err: err}
	}
	uio, mmErr := req.ActiveMM()
	if mmErr != nil {
		return iouring.Result{Err: mmErr}
	}
	if copyErr := copyOutWaitidSigInfo(ic.Ctx, uio, args, wr); copyErr != nil {
		err = copyErr
	}
	return iouring.Result{Err: err}
}

// checkWaitid looks for a waitable child once. It reports false if the request
// has to wait.
func checkWaitid(ic *iouring.IssueContext, req *iouring.Request, tg *kernel.ThreadGroup, args *waitidArgs, wopts *kernel.WaitOptions) (iouring.Result, bool) {
	parent := req.OwnerTask()
	if parent == nil {
		parent = ic.Task
	}
	wr, err := tg.WaitOnce(parent, wopts)
	if errors.Is(err, kernel.ErrNoWaitableEvent) {
		// Linux kernel_waitid_prepare sets WNOHANG for a pidfd with
		// O_NONBLOCK, so the request completes with 0 instead of EAGAIN.
		if args.Options&linux.WNOHANG == 0 && !args.PIDFDNonBlock {
			return iouring.Result{}, false
		}
		err = nil
	}
	return finishWaitid(ic, req, args, wr, err), true
}

func issueIOUringWaitid(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*waitidArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if req.Cancelled() {
		return iouring.Result{Err: linuxerr.ECANCELED}
	}
	if err := args.validate(); err != nil {
		return iouring.Result{Err: err}
	}
	tg := req.ThreadGroup()
	if tg == nil && ic.Task != nil {
		tg = ic.Task.ThreadGroup()
	}
	if tg == nil {
		return iouring.Result{Err: linuxerr.ECHILD}
	}
	if err := args.resolve(ic, req, tg); err != nil {
		if linuxerr.Equals(linuxerr.ECHILD, err) {
			// The process of the pidfd is already reaped. Linux finds
			// this in its search for a child.
			return finishWaitid(ic, req, args, nil, err)
		}
		return iouring.Result{Err: err}
	}

	wopts := buildWaitidOptions(args)
	if res, done := checkWaitid(ic, req, tg, args, &wopts); done {
		return res
	}
	if err := req.ArmThreadGroupWait(tg, wopts.Events); err != nil {
		return iouring.Result{Err: err}
	}
	// Look again after the registration with the wake flag cleared, so that a
	// child state change between the first look and the registration counts.
	req.ClearWoken()
	if res, done := checkWaitid(ic, req, tg, args, &wopts); done {
		return res
	}
	return req.ParkWaitArmed(ic.Ctx)
}
