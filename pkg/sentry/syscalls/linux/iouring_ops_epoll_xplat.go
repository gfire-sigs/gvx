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
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// epollCtlArgs holds submit-time copied arguments for IORING_OP_EPOLL_CTL.
//
// +stateify savable
type epollCtlArgs struct {
	EpFD   int32
	Op     int32
	FD     int32
	Events uint32
	Data   [2]int32
}

func (*epollCtlArgs) Release(context.Context) {}

// epollWaitArgs holds submit-time parameters for IORING_OP_EPOLL_WAIT.
//
// +stateify savable
type epollWaitArgs struct {
	EventsAddr hostarch.Addr
	MaxEvents  uint32
	// AccessOK is the result of access_ok for the event array. Linux checks
	// it at issue time.
	AccessOK bool
}

func (*epollWaitArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_EPOLL_CTL, iouring.OpDesc{
		Name:  "EPOLL_CTL",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedFDTable,
		Prep:  prepIOUringEpollCtl,
		Issue: issueIOUringEpollCtl,
	})
	iouring.RegisterOp(linux.IORING_OP_EPOLL_WAIT, iouring.OpDesc{
		Name:     "EPOLL_WAIT",
		Class:    iouring.ClassPoll,
		PollMask: waiter.ReadableEvents,
		Caps:     iouring.OpCapNeedFile | iouring.OpCapNeedDataIO,
		Prep:     prepIOUringEpollWait,
		Issue:    issueIOUringEpollWait,
	})
}

// prepIOUringEpollCtl follows Linux v6.18 io_uring/epoll.c:io_epoll_ctl_prep,
// which does not look at sqe.rw_flags.
func prepIOUringEpollCtl(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	op := int32(sqe.Len)

	var ev linux.EpollEvent
	if op != linux.EPOLL_CTL_DEL {
		buf := make([]byte, ev.SizeBytes())
		if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), buf); err != nil {
			return err
		}
		ev.UnmarshalBytes(buf)
	}

	req.SetArgs(&epollCtlArgs{
		EpFD:   sqe.Fd,
		Op:     op,
		FD:     int32(sqe.OffOrAddrOrCmdOp),
		Events: ev.Events,
		Data:   ev.Data,
	})
	return nil
}

// ioUringTableFile returns the file of fd in the descriptor table of the
// submitter, or nil. Like Linux fdget, it refuses an O_PATH file. The caller
// calls release after it uses the file.
func ioUringTableFile(ic *iouring.IssueContext, req *iouring.Request, fd int32) (file *vfs.FileDescription, release func()) {
	if fdt := req.FDTable(); fdt != nil {
		file, _ = fdt.Get(fd)
	} else if ic.Task != nil {
		file = ic.Task.GetFile(fd)
	}
	if file == nil {
		return nil, func() {}
	}
	release = func() {
		if ic.Task == nil {
			req.DeferFileDrop(file)
		} else {
			file.DecRef(ic.Ctx)
		}
	}
	if file.StatusFlags()&linux.O_PATH != 0 {
		release()
		return nil, func() {}
	}
	return file, release
}

// issueIOUringEpollCtl follows Linux v6.18 fs/eventpoll.c:do_epoll_ctl. Linux
// takes the epoll descriptor from the descriptor table and ignores
// IOSQE_FIXED_FILE, because the opcode has no needs_file.
func issueIOUringEpollCtl(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*epollCtlArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	epfile, releaseEP := ioUringTableFile(ic, req, args.EpFD)
	defer releaseEP()
	if epfile == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	target, releaseTarget := ioUringTableFile(ic, req, args.FD)
	defer releaseTarget()
	if target == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}

	if !target.Epollable() {
		return iouring.Result{Err: linuxerr.EPERM}
	}
	ep, ok := epfile.Impl().(*vfs.EpollInstance)
	if !ok || epfile == target {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	ev := linux.EpollEvent{Events: args.Events, Data: args.Data}
	switch args.Op {
	case linux.EPOLL_CTL_ADD:
		return iouring.Result{Err: ep.AddInterest(target, args.FD, ev)}
	case linux.EPOLL_CTL_DEL:
		return iouring.Result{Err: ep.DeleteInterest(target, args.FD)}
	case linux.EPOLL_CTL_MOD:
		return iouring.Result{Err: ep.ModifyInterest(target, args.FD, ev)}
	default:
		return iouring.Result{Err: linuxerr.EINVAL}
	}
}

// prepIOUringEpollWait follows Linux v6.18 io_uring/epoll.c:io_epoll_wait_prep.
func prepIOUringEpollWait(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	addr := hostarch.Addr(sqe.AddrOrSpliceOff)
	req.SetArgs(&epollWaitArgs{
		EventsAddr: addr,
		MaxEvents:  sqe.Len,
		AccessOK:   pc.AccessOK(addr, uint64(sqe.Len)*uint64(sizeofEpollEvent)),
	})
	return nil
}

// epollWaitTarget checks the parameters of EPOLL_WAIT in the order of Linux
// v6.18 fs/eventpoll.c:ep_check_params.
func epollWaitTarget(file *vfs.FileDescription, args *epollWaitArgs) (*vfs.EpollInstance, error) {
	maxEvents := uint32(math.MaxInt32 / sizeofEpollEvent) // EP_MAX_EVENTS
	if args.MaxEvents == 0 || args.MaxEvents > maxEvents {
		return nil, linuxerr.EINVAL
	}
	if !args.AccessOK {
		return nil, linuxerr.EFAULT
	}
	ep, ok := file.Impl().(*vfs.EpollInstance)
	if !ok {
		return nil, linuxerr.EINVAL
	}
	return ep, nil
}

func issueIOUringEpollWait(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*epollWaitArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	ep, err := epollWaitTarget(file, args)
	if err != nil {
		return iouring.Result{Err: err}
	}
	uio := req.DataIO()
	if uio == nil {
		return iouring.Result{Err: linuxerr.EFAULT}
	}

	var stackEvents [16]linux.EpollEvent
	events := ep.ReadEvents(stackEvents[:0], int(args.MaxEvents))
	if len(events) == 0 {
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}
	buf := make([]byte, len(events)*sizeofEpollEvent)
	rem := buf
	for i := range events {
		rem = events[i].MarshalBytes(rem)
	}
	copied, err := uio.CopyOut(ic.Ctx, args.EventsAddr, buf, usermem.IOOpts{})
	if n := copied / sizeofEpollEvent; n != 0 {
		return iouring.Result{Res: int32(n)}
	}
	return iouring.Result{Err: err}
}
