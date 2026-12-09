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

package unix

import (
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// packetEndpointReader mirrors EndpointReader while recording whether the
// endpoint returned syserr.ErrClosedForReceive (peer EOF) rather than a real
// zero-length packet.
type packetEndpointReader struct {
	Ctx          context.Context
	Endpoint     transport.Endpoint
	Creds        bool
	NumRights    int
	Peek         bool
	From         transport.Address
	MsgSize      int64
	Control      transport.ControlMessages
	ControlTrunc bool
	UnusedRights []transport.RightsControlMessage
	Notify       func()
	EOF          bool
}

func (r *packetEndpointReader) resetAttempt() {
	for _, rm := range r.UnusedRights {
		rm.Release(r.Ctx)
	}
	r.UnusedRights = nil
	r.Control.Release(r.Ctx)
	r.Control = transport.ControlMessages{}
	r.ControlTrunc = false
	r.From = transport.Address{}
	r.MsgSize = 0
	r.Notify = nil
	r.EOF = false
}

func (r *packetEndpointReader) Truncate() error {
	r.resetAttempt()
	args := transport.RecvArgs{
		Creds:     r.Creds,
		NumRights: r.NumRights,
		Peek:      r.Peek,
	}
	out, notify, err := r.Endpoint.RecvMsg(r.Ctx, [][]byte{}, args)
	r.MsgSize = out.MsgLen
	r.Control = out.Control
	r.ControlTrunc = out.ControlTrunc
	r.UnusedRights = out.UnusedRights
	r.From = out.Source
	if notify != nil {
		notify()
	}
	if err == syserr.ErrClosedForReceive {
		r.EOF = true
		return nil
	}
	if err != nil {
		return err.ToError()
	}
	return nil
}

func (r *packetEndpointReader) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	return safemem.FromVecReaderFunc{func(bufs [][]byte) (int64, error) {
		r.resetAttempt()
		args := transport.RecvArgs{
			Creds:     r.Creds,
			NumRights: r.NumRights,
			Peek:      r.Peek,
		}
		out, notify, err := r.Endpoint.RecvMsg(r.Ctx, bufs, args)
		r.MsgSize = out.MsgLen
		r.Control = out.Control
		r.ControlTrunc = out.ControlTrunc
		r.UnusedRights = out.UnusedRights
		r.From = out.Source
		r.Notify = notify
		if err == syserr.ErrClosedForReceive {
			r.EOF = true
			return int64(out.RecvLen), nil
		}
		if err != nil {
			return int64(out.RecvLen), err.ToError()
		}
		return int64(out.RecvLen), nil
	}}.ReadToBlocks(dsts)
}

func alignUpInt(v, align int) int {
	if align <= 1 {
		return v
	}
	return (v + align - 1) &^ (align - 1)
}

func packetControlCaps(controlDataLen uint64, align int, passcred bool) (wantCreds bool, numRights int) {
	ctrlLen := int(min(controlDataLen, uint64(math.MaxInt)))
	rightsLen := ctrlLen - linux.SizeOfControlMessageHeader
	if passcred {
		wantCreds = rightsLen > 0
		credSpace := alignUpInt(linux.SizeOfControlMessageHeader, align) + alignUpInt(linux.SizeOfControlMessageCredentials, align)
		rightsLen -= credSpace
	}
	return wantCreds, max(rightsLen/linux.SizeOfControlMessageRight, 0)
}

type hostBackedEndpoint interface {
	IsHostBackedXplat() bool
}

// IsPacketXplat reports whether s preserves message boundaries (SOCK_DGRAM or
// SOCK_SEQPACKET).
func (s *Socket) IsPacketXplat() bool {
	return s.isPacket()
}

// RecvPacketMsgXplat receives one message from a packet Unix socket and
// returns EOF and SO_PASSCRED state. Callers omit SCM_CREDENTIALS and
// MSG_CTRUNC at EOF while preserving them for explicit zero-byte packets.
func (s *Socket) RecvPacketMsgXplat(t *kernel.Task, dst usermem.IOSequence, flags int, haveDeadline bool, deadline ktime.Time, senderRequested bool, controlDataLen uint64) (n int, msgFlags int, senderAddr linux.SockAddr, senderAddrLen uint32, controlMessages socket.ControlMessages, eof bool, passcred bool, err *syserr.Error) {
	if !s.isPacket() {
		n, msgFlags, senderAddr, senderAddrLen, controlMessages, err = s.RecvMsg(t, dst, flags, haveDeadline, deadline, senderRequested, controlDataLen)
		return n, msgFlags, senderAddr, senderAddrLen, controlMessages, false, s.Passcred(), err
	}

	trunc := flags&linux.MSG_TRUNC != 0
	peek := flags&linux.MSG_PEEK != 0
	dontWait := flags&linux.MSG_DONTWAIT != 0

	align := 8
	if t != nil && t.Arch() != nil && t.Arch().Width() > 0 {
		align = int(t.Arch().Width())
	}

	r := packetEndpointReader{
		Ctx:      t,
		Endpoint: s.ep,
		Peek:     peek,
	}

	doRead := func() (int64, error) {
		r.Creds, r.NumRights = packetControlCaps(controlDataLen, align, s.Passcred())
		if dst.Addrs.NumBytes() == 0 {
			return 0, r.Truncate()
		}
		readN, readErr := dst.CopyOutFrom(t, &r)
		if notify := r.Notify; notify != nil {
			r.Notify = nil
			notify()
		}
		return readN, readErr
	}

	defer func() {
		for _, rm := range r.UnusedRights {
			rm.Release(t)
		}
	}()

	finish := func(readN int64, readErr error) (int, int, linux.SockAddr, uint32, socket.ControlMessages, bool, bool, *syserr.Error) {
		if readErr != nil {
			r.Control.Release(t)
			return 0, 0, nil, 0, socket.ControlMessages{}, false, false, syserr.FromError(readErr)
		}
		isEOF := r.EOF
		if !isEOF && r.MsgSize == 0 && r.Control.Empty() && !r.ControlTrunc {
			if hb, ok := s.ep.(hostBackedEndpoint); ok && hb.IsHostBackedXplat() {
				// Host-backed sockets return 0 bytes without ErrClosedForReceive
				// on peer close or local SHUT_RD; Readiness detects the hangup.
				const eofEvents = waiter.EventHUp | waiter.EventRdHUp
				if s.ep.Readiness(eofEvents)&eofEvents != 0 {
					isEOF = true
				}
			}
		}
		if isEOF {
			r.Control.Release(t)
			return 0, 0, nil, 0, socket.ControlMessages{}, true, false, nil
		}

		var from linux.SockAddr
		var fromLen uint32
		if senderRequested && len([]byte(r.From.Addr)) != 0 {
			from, fromLen = convertAddress(r.From)
		}

		var outFlags int
		if r.ControlTrunc {
			outFlags |= linux.MSG_CTRUNC
		}
		if readN < int64(r.MsgSize) {
			outFlags |= linux.MSG_TRUNC
		}
		if trunc {
			readN = int64(r.MsgSize)
		}
		return int(readN), outFlags, from, fromLen, socket.ControlMessages{Unix: r.Control}, false, s.Passcred(), nil
	}

	if readN, readErr := doRead(); readErr != linuxerr.ErrWouldBlock || dontWait {
		return finish(readN, readErr)
	}

	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	s.EventRegister(&e)
	defer s.EventUnregister(&e)

	for {
		if readN, readErr := doRead(); readErr != linuxerr.ErrWouldBlock {
			return finish(readN, readErr)
		}
		if blockErr := t.BlockWithDeadline(ch, haveDeadline, deadline); blockErr != nil {
			if linuxerr.Equals(linuxerr.ETIMEDOUT, blockErr) {
				return 0, 0, nil, 0, socket.ControlMessages{}, false, false, syserr.ErrTryAgain
			}
			return 0, 0, nil, 0, socket.ControlMessages{}, false, false, syserr.FromError(blockErr)
		}
	}
}
