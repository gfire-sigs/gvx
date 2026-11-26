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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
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

// prepIOUringWaitid validates SQE fields per Linux v6.12
// io_uring/waitid.c:io_waitid_prep.
func prepIOUringWaitid(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.AddrOrSpliceOff != 0 || sqe.BufIndexOrGroup != 0 || sqe.Addr3() != 0 || sqe.OpFlags() != 0 {
		return linuxerr.EINVAL
	}

	idtype := int32(sqe.Len)
	id := sqe.Fd
	options := uint32(sqe.SpliceFDOrFileIndex())

	if options&^uint32(validWaitidOptions) != 0 {
		return linuxerr.EINVAL
	}
	if options&(linux.WEXITED|linux.WSTOPPED|linux.WCONTINUED) == 0 {
		return linuxerr.EINVAL
	}
	if options&(uint32(linux.WCLONE)|uint32(linux.WALL)) == (uint32(linux.WCLONE) | uint32(linux.WALL)) {
		return linuxerr.EINVAL
	}

	switch idtype {
	case linux.P_ALL:
	case linux.P_PID:
		if id <= 0 {
			return linuxerr.EINVAL
		}
	case linux.P_PGID:
		if id < 0 {
			return linuxerr.EINVAL
		}
	case linux.P_PIDFD:
		if id < 0 {
			return linuxerr.EINVAL
		}
	default:
		return linuxerr.EINVAL
	}

	req.SetArgs(&waitidArgs{
		IDType:  idtype,
		ID:      id,
		Options: options,
		InfoP:   hostarch.Addr(sqe.OffOrAddrOrCmdOp),
	})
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
	case linux.WALL:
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

func copyOutWaitidSigInfo(ctx context.Context, uio usermem.IO, infop hostarch.Addr, wr *kernel.WaitResult) error {
	if infop == 0 {
		return nil
	}
	if uio == nil {
		return linuxerr.EFAULT
	}
	var si linux.SignalInfo
	if wr != nil {
		si.Signo = int32(linux.SIGCHLD)
		si.SetPID(int32(wr.TID))
		si.SetUID(int32(wr.UID))
		s := wr.Status
		switch {
		case s.Exited():
			si.Code = linux.CLD_EXITED
			si.SetStatus(int32(s.ExitStatus()))
		case s.Signaled():
			if s.CoreDumped() {
				si.Code = linux.CLD_DUMPED
			} else {
				si.Code = linux.CLD_KILLED
			}
			si.SetStatus(int32(s.TerminationSignal()))
		case s.Stopped():
			if wr.Event == kernel.EventTraceeStop {
				si.Code = linux.CLD_TRAPPED
				si.SetStatus(int32(s.PtraceEvent()))
			} else {
				si.Code = linux.CLD_STOPPED
				si.SetStatus(int32(s.StopSignal()))
			}
		case s.Continued():
			si.Code = linux.CLD_CONTINUED
			si.SetStatus(int32(linux.SIGCONT))
		}
	}
	buf := make([]byte, si.SizeBytes())
	si.MarshalBytes(buf)
	if _, err := uio.CopyOut(ctx, infop, buf, usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

func issueIOUringWaitid(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*waitidArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if req.Cancelled() {
		return iouring.Result{Err: linuxerr.ECANCELED}
	}

	tg := req.ThreadGroup()
	if tg == nil && ic.Task != nil {
		tg = ic.Task.ThreadGroup()
	}
	if tg == nil {
		return iouring.Result{Err: linuxerr.ECHILD}
	}

	if !args.Initialized {
		if args.IDType == linux.P_PGID {
			if args.ID == 0 {
				args.ResolvedPGID = tg.PIDNamespace().IDOfProcessGroup(tg.ProcessGroup())
			} else {
				args.ResolvedPGID = kernel.ProcessGroupID(args.ID)
			}
		} else if args.IDType == linux.P_PIDFD {
			var file *vfs.FileDescription
			if fdt := req.FDTable(); fdt != nil {
				file, _ = fdt.Get(args.ID)
			} else if ic.Task != nil {
				file = ic.Task.GetFile(args.ID)
			}
			if file == nil {
				return iouring.Result{Err: linuxerr.EBADF}
			}
			targetTG, nonblock, err := kernel.ThreadGroupFromPIDFDFile(file)
			if ic.Task == nil {
				req.DeferFileDrop(file)
			} else {
				file.DecRef(ic.Ctx)
			}
			if err != nil {
				return iouring.Result{Err: err}
			}
			args.TargetTG = targetTG
			args.PIDFDNonBlock = nonblock
		}
		args.Initialized = true
	}

	parent := req.OwnerTask()
	if parent == nil {
		parent = ic.Task
	}
	wopts := buildWaitidOptions(args)

	checkOnce := func() (done bool, res iouring.Result) {
		wr, err := tg.WaitOnce(parent, &wopts)
		if err == nil {
			if copyErr := copyOutWaitidSigInfo(ic.Ctx, req.DataIO(), args.InfoP, wr); copyErr != nil {
				return true, iouring.Result{Err: copyErr}
			}
			return true, iouring.Result{Res: 0}
		}
		if err != kernel.ErrNoWaitableEvent {
			return true, iouring.Result{Err: err}
		}
		// Linux kernel/exit.c:kernel_waitid sets WNOHANG when the pidfd carries
		// O_NONBLOCK, zeroing *infop and returning 0 instead of EAGAIN.
		if args.Options&linux.WNOHANG != 0 || args.PIDFDNonBlock {
			if copyErr := copyOutWaitidSigInfo(ic.Ctx, req.DataIO(), args.InfoP, nil); copyErr != nil {
				return true, iouring.Result{Err: copyErr}
			}
			return true, iouring.Result{Res: 0}
		}
		return false, iouring.Result{}
	}

	if done, res := checkOnce(); done {
		return res
	}

	if err := req.ArmThreadGroupWait(tg, wopts.Events); err != nil {
		return iouring.Result{Err: err}
	}
	// Re-test once after registration with req.woken cleared so no child
	// state transition between checkOnce and ArmThreadGroupWait can be lost.
	req.ClearWoken()
	if done, res := checkOnce(); done {
		return res
	}
	return req.ParkWaitArmed(ic.Ctx)
}
