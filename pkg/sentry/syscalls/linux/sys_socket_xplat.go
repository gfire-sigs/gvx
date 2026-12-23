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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/control"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
)

type unixPacketReceiver interface {
	socket.Socket
	IsPacketXplat() bool
	RecvPacketMsgXplat(t *kernel.Task, dst usermem.IOSequence, flags int, haveDeadline bool, deadline ktime.Time, senderRequested bool, controlDataLen uint64) (n int, msgFlags int, senderAddr linux.SockAddr, senderAddrLen uint32, controlMessages socket.ControlMessages, eof bool, passcred bool, err *syserr.Error)
}

// recvMsgXplat wraps upstream RecvMsg for packet AF_UNIX sockets. It omits
// SCM_CREDENTIALS and MSG_CTRUNC at EOF while leaving SOCK_STREAM unchanged.
func recvMsgXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if t.Arch().Width() != 8 {
		return 0, nil, linuxerr.EINVAL
	}

	fd := args[0].Int()
	msgPtr := args[1].Pointer()
	flags := args[2].Int()

	file := t.GetFile(fd)
	if file == nil {
		return 0, nil, linuxerr.EBADF
	}
	defer file.DecRef(t)

	s, ok := file.Impl().(socket.Socket)
	if !ok {
		return 0, nil, linuxerr.ENOTSOCK
	}

	if flags & ^(baseRecvFlags|linux.MSG_PEEK|linux.MSG_CMSG_CLOEXEC|linux.MSG_ERRQUEUE) != 0 {
		return 0, nil, linuxerr.EINVAL
	}
	if (file.StatusFlags() & linux.SOCK_NONBLOCK) != 0 {
		flags |= linux.MSG_DONTWAIT
	}

	var haveDeadline bool
	var deadline ktime.Time
	if dl := s.RecvTimeout(); dl > 0 {
		deadline = t.Kernel().MonotonicClock().Now().Add(time.Duration(dl) * time.Nanosecond)
		haveDeadline = true
	} else if dl < 0 {
		flags |= linux.MSG_DONTWAIT
	}

	if pr, isPacket := s.(unixPacketReceiver); isPacket && pr.IsPacketXplat() {
		n, err := recvSinglePacketMsgXplat(t, pr, msgPtr, flags, haveDeadline, deadline)
		return n, nil, err
	}
	n, err := recvSingleMsg(t, s, msgPtr, flags, haveDeadline, deadline)
	return n, nil, err
}

// recvMMsgXplat wraps upstream RecvMMsg with EOF semantics for packet AF_UNIX
// sockets. It omits SCM_CREDENTIALS and MSG_CTRUNC at EOF.
func recvMMsgXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if t.Arch().Width() != 8 {
		return 0, nil, linuxerr.EINVAL
	}

	fd := args[0].Int()
	msgPtr := args[1].Pointer()
	vlen := args[2].Uint()
	flags := args[3].Int()
	toPtr := args[4].Pointer()

	if vlen > linux.UIO_MAXIOV {
		vlen = linux.UIO_MAXIOV
	}
	if flags & ^(baseRecvFlags|linux.MSG_CMSG_CLOEXEC|linux.MSG_ERRQUEUE) != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	file := t.GetFile(fd)
	if file == nil {
		return 0, nil, linuxerr.EBADF
	}
	defer file.DecRef(t)

	s, ok := file.Impl().(socket.Socket)
	if !ok {
		return 0, nil, linuxerr.ENOTSOCK
	}

	if (file.StatusFlags() & linux.SOCK_NONBLOCK) != 0 {
		flags |= linux.MSG_DONTWAIT
	}

	var haveDeadline bool
	var deadline ktime.Time
	if toPtr != 0 {
		var ts linux.Timespec
		if _, err := ts.CopyIn(t, toPtr); err != nil {
			return 0, nil, err
		}
		if !ts.Valid() {
			return 0, nil, linuxerr.EINVAL
		}
		deadline = t.Kernel().MonotonicClock().Now().Add(ts.ToDuration())
		haveDeadline = true
	}
	if !haveDeadline {
		if dl := s.RecvTimeout(); dl > 0 {
			deadline = t.Kernel().MonotonicClock().Now().Add(time.Duration(dl) * time.Nanosecond)
			haveDeadline = true
		} else if dl < 0 {
			flags |= linux.MSG_DONTWAIT
		}
	}

	pr, isPacket := s.(unixPacketReceiver)
	usePacket := isPacket && pr.IsPacketXplat()

	var count uint32
	var err error
	for i := uint64(0); i < uint64(vlen); i++ {
		mp, ok := msgPtr.AddLength(i * multipleMessageHeader64Len)
		if !ok {
			return 0, nil, linuxerr.EFAULT
		}
		var n uintptr
		if usePacket {
			n, err = recvSinglePacketMsgXplat(t, pr, mp, flags, haveDeadline, deadline)
		} else {
			n, err = recvSingleMsg(t, s, mp, flags, haveDeadline, deadline)
		}
		if err != nil {
			break
		}
		lp, ok := mp.AddLength(messageHeader64Len)
		if !ok {
			return 0, nil, linuxerr.EFAULT
		}
		if _, err = primitive.CopyUint32Out(t, lp, uint32(n)); err != nil {
			break
		}
		count++
	}
	if count == 0 {
		return 0, nil, err
	}
	return uintptr(count), nil, nil
}

func recvSinglePacketMsgXplat(t *kernel.Task, s unixPacketReceiver, msgPtr hostarch.Addr, flags int32, haveDeadline bool, deadline ktime.Time) (uintptr, error) {
	var msg MessageHeader64
	if _, err := msg.CopyIn(t, msgPtr); err != nil {
		return 0, err
	}
	// Linux ignores msg_controllen if msg_control is NULL (and reports
	// msg_controllen as 0 on return).
	origControlLen := msg.ControlLen
	if msg.Control == 0 {
		msg.ControlLen = 0
	}
	if msg.IovLen > linux.UIO_MAXIOV {
		return 0, linuxerr.EMSGSIZE
	}
	dst, err := t.IovecsIOSequence(hostarch.Addr(msg.Iov), int(msg.IovLen), usermem.IOOpts{})
	if err != nil {
		return 0, err
	}

	if msg.ControlLen == 0 && msg.NameLen == 0 {
		n, mflags, _, _, cms, eof, passcred, e := s.RecvPacketMsgXplat(t, dst, int(flags), haveDeadline, deadline, false, 0)
		if !eof && (passcred || cms.Unix.Rights != nil) {
			mflags |= linux.MSG_CTRUNC
		}
		cms.Release(t)
		if e != nil {
			return 0, linuxerr.ConvertIntr(e.ToError(), linuxerr.ERESTARTSYS)
		}
		if origControlLen != 0 && msg.ControlLen == 0 {
			if _, err := primitive.CopyUint64Out(t, msgPtr+controlLenOffset, 0); err != nil {
				return 0, err
			}
		}
		if int(msg.Flags) != mflags {
			if _, err := primitive.CopyInt32Out(t, msgPtr+flagsOffset, int32(mflags)); err != nil {
				return 0, err
			}
		}
		return uintptr(n), nil
	}

	if msg.ControlLen > maxControlLen {
		return 0, linuxerr.ENOBUFS
	}
	n, mflags, sender, senderLen, cms, eof, passcred, e := s.RecvPacketMsgXplat(t, dst, int(flags), haveDeadline, deadline, msg.NameLen != 0, msg.ControlLen)
	defer cms.Release(t)
	if e != nil {
		return 0, linuxerr.ConvertIntr(e.ToError(), linuxerr.ERESTARTSYS)
	}

	var controlData []byte
	if !eof {
		controlData = make([]byte, 0, msg.ControlLen)
		controlData = control.PackControlMessages(t, cms, controlData)

		if passcred {
			creds, _ := cms.Unix.Credentials.(control.SCMCredentials)
			controlData, mflags = control.PackCredentials(t, creds, controlData, mflags)
		}
		if cms.Unix.Rights != nil {
			var trunc bool
			cms.Unix.Rights, trunc = getSCMRights(t, cms.Unix.Rights)
			if trunc {
				mflags |= linux.MSG_CTRUNC
			}
			controlData, mflags = control.PackRights(t, cms.Unix.Rights.(control.SCMRights), flags&linux.MSG_CMSG_CLOEXEC != 0, controlData, mflags)
		}
	}

	if msg.NameLen != 0 {
		if err := writeAddress(t, sender, senderLen, hostarch.Addr(msg.Name), hostarch.Addr(msgPtr+nameLenOffset)); err != nil {
			return 0, err
		}
	}
	if _, err := primitive.CopyUint64Out(t, msgPtr+controlLenOffset, uint64(len(controlData))); err != nil {
		return 0, err
	}
	if len(controlData) > 0 {
		if _, err := t.CopyOutBytes(hostarch.Addr(msg.Control), controlData); err != nil {
			return 0, err
		}
	}
	if _, err := primitive.CopyInt32Out(t, msgPtr+flagsOffset, int32(mflags)); err != nil {
		return 0, err
	}
	return uintptr(n), nil
}
