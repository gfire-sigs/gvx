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
}

func (*epollWaitArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_EPOLL_CTL, iouring.OpDesc{
		Name:  "EPOLL_CTL",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedFile | iouring.OpCapNeedFDTable,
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

func prepIOUringEpollCtl(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	op := int32(sqe.Len)
	fd := int32(sqe.OffOrAddrOrCmdOp)

	var ev linux.EpollEvent
	if op != linux.EPOLL_CTL_DEL {
		var buf [16]byte
		n := ev.SizeBytes()
		if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), buf[:n]); err != nil {
			return err
		}
		ev.UnmarshalBytes(buf[:n])
	}

	req.SetArgs(&epollCtlArgs{
		Op:     op,
		FD:     fd,
		Events: ev.Events,
		Data:   ev.Data,
	})
	return nil
}

func issueIOUringEpollCtl(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	epfile := req.File()
	if epfile == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*epollCtlArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	var targetFile *vfs.FileDescription
	if fdt := req.FDTable(); fdt != nil {
		targetFile, _ = fdt.Get(args.FD)
	} else if ic.Task != nil {
		targetFile = ic.Task.GetFile(args.FD)
	}
	if targetFile == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	if ic.Task == nil {
		req.DeferFileDrop(targetFile)
	} else {
		defer targetFile.DecRef(ic.Ctx)
	}

	if !targetFile.Epollable() {
		return iouring.Result{Err: linuxerr.EPERM}
	}
	ep, ok := epfile.Impl().(*vfs.EpollInstance)
	if !ok || epfile == targetFile {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	ev := linux.EpollEvent{
		Events: args.Events,
		Data:   args.Data,
	}
	var err error
	switch args.Op {
	case linux.EPOLL_CTL_ADD:
		err = ep.AddInterest(targetFile, args.FD, ev)
	case linux.EPOLL_CTL_DEL:
		err = ep.DeleteInterest(targetFile, args.FD)
	case linux.EPOLL_CTL_MOD:
		err = ep.ModifyInterest(targetFile, args.FD, ev)
	default:
		err = linuxerr.EINVAL
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringEpollWait(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&epollWaitArgs{
		EventsAddr: hostarch.Addr(sqe.AddrOrSpliceOff),
		MaxEvents:  sqe.Len,
	})
	return nil
}

func issueIOUringEpollWait(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	epfile := req.File()
	if epfile == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*epollWaitArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	maxCap := uint32(math.MaxInt32 / sizeofEpollEvent)
	if args.MaxEvents == 0 || args.MaxEvents > maxCap {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	ep, ok := epfile.Impl().(*vfs.EpollInstance)
	if !ok {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	var stackEvents [16]linux.EpollEvent
	events := ep.ReadEvents(stackEvents[:0], int(args.MaxEvents))
	if len(events) == 0 {
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}

	uio := req.DataIO()
	if uio == nil {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	totalBytes := len(events) * sizeofEpollEvent
	var stackBuf [16 * 16]byte
	var buf []byte
	if totalBytes <= len(stackBuf) {
		buf = stackBuf[:totalBytes]
	} else {
		buf = make([]byte, totalBytes)
	}
	rem := buf
	for i := range events {
		rem = events[i].MarshalBytes(rem)
	}

	copiedBytes, err := uio.CopyOut(ic.Ctx, args.EventsAddr, buf, usermem.IOOpts{})
	copiedEvents := copiedBytes / sizeofEpollEvent
	if copiedEvents != 0 {
		return iouring.Result{Res: int32(copiedEvents)}
	}
	return iouring.Result{Err: err}
}
