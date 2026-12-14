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
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

type stubCreds struct{}

func (stubCreds) Equals(other transport.CredentialsControlMessage) bool { return other != nil }

type stubUniqueID struct{ n atomic.Uint64 }

func (p *stubUniqueID) UniqueID() uint64 { return p.n.Add(1) }

type stubHostBackedEndpoint struct {
	transport.Endpoint
	ready    waiter.EventMask
	passcred bool
	srcAddr  transport.Address
}

func (e *stubHostBackedEndpoint) IsHostBackedXplat() bool { return true }
func (e *stubHostBackedEndpoint) Passcred() bool          { return e.passcred }
func (e *stubHostBackedEndpoint) Readiness(mask waiter.EventMask) waiter.EventMask {
	// Mirror fdnotifier.NonBlockingPoll: EventErr is reported unmasked.
	return (e.ready & mask) | (e.ready & waiter.EventErr)
}
func (e *stubHostBackedEndpoint) RecvMsg(context.Context, [][]byte, transport.RecvArgs) (transport.RecvOutput, func(), *syserr.Error) {
	return transport.RecvOutput{Source: e.srcAddr}, nil, nil
}

func newTestUnixSocketPair(t *testing.T, stype linux.SockType) (*Socket, *Socket) {
	t.Helper()
	ctx := context.Background()
	ep1, ep2 := transport.NewPair(ctx, stype, &stubUniqueID{})
	s1 := &Socket{ep: ep1, stype: stype}
	s2 := &Socket{ep: ep2, stype: stype}
	t.Cleanup(func() {
		ep1.Close(ctx)
		ep2.Close(ctx)
	})
	return s1, s2
}

func TestIsPacketXplat(t *testing.T) {
	seq1, _ := newTestUnixSocketPair(t, linux.SOCK_SEQPACKET)
	dgram1, _ := newTestUnixSocketPair(t, linux.SOCK_DGRAM)
	stream1, _ := newTestUnixSocketPair(t, linux.SOCK_STREAM)

	if !seq1.IsPacketXplat() {
		t.Error("SOCK_SEQPACKET IsPacketXplat() = false, want true")
	}
	if !dgram1.IsPacketXplat() {
		t.Error("SOCK_DGRAM IsPacketXplat() = false, want true")
	}
	if stream1.IsPacketXplat() {
		t.Error("SOCK_STREAM IsPacketXplat() = true, want false")
	}
}

func TestRecvPacketMsgXplatEOFVsZeroBytePacket(t *testing.T) {
	ctx := context.Background()
	s1, s2 := newTestUnixSocketPair(t, linux.SOCK_SEQPACKET)
	s1.ep.SocketOptions().SetPassCred(true)

	// Send an explicit 0-byte packet, then a 4-byte packet, then close the peer.
	if _, notify, err := s2.ep.SendMsg(ctx, [][]byte{{}}, transport.ControlMessages{Credentials: stubCreds{}}, nil); err != nil {
		t.Fatalf("SendMsg(0 bytes): %v", err)
	} else if notify != nil {
		notify()
	}
	if _, notify, err := s2.ep.SendMsg(ctx, [][]byte{[]byte("ping")}, transport.ControlMessages{Credentials: stubCreds{}}, nil); err != nil {
		t.Fatalf("SendMsg(ping): %v", err)
	} else if notify != nil {
		notify()
	}
	if err := s2.Shutdown(nil, linux.SHUT_WR); err != nil {
		t.Fatalf("Shutdown(SHUT_WR): %v", err)
	}

	// Explicit 0-byte packet must report eof=false and keep creds.
	buf := make([]byte, 16)
	n, flags, _, _, cms, eof, passcred, serr := s1.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 64)
	if serr != nil {
		t.Fatalf("RecvPacketMsgXplat(0-byte): %v", serr)
	}
	if n != 0 || eof || !passcred || flags != 0 || cms.Unix.Credentials == nil {
		t.Fatalf("0-byte packet = (n=%d, flags=%#x, eof=%v, passcred=%v, creds=%v), want (0, 0, false, true, non-nil)", n, flags, eof, passcred, cms.Unix.Credentials)
	}

	// Non-empty truncated packet returns MSG_TRUNC, eof=false, and live passcred=true.
	n, flags, _, _, cms, eof, passcred, serr = s1.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf[:2]), linux.MSG_DONTWAIT|linux.MSG_TRUNC, false, ktime.Time{}, false, 0)
	if serr != nil {
		t.Fatalf("RecvPacketMsgXplat(ping): %v", serr)
	}
	if n != 4 || eof || !passcred || flags != linux.MSG_TRUNC {
		t.Fatalf("truncated ping = (n=%d, flags=%#x, eof=%v, passcred=%v), want (4, MSG_TRUNC, false, true)", n, flags, eof, passcred)
	}
	if string(buf[:2]) != "pi" {
		t.Fatalf("payload prefix = %q, want %q", buf[:2], "pi")
	}

	// Peer EOF reports eof=true, passcred=false, flags=0, and no sender/creds.
	var sender linux.SockAddr
	var senderLen uint32
	n, flags, sender, senderLen, cms, eof, passcred, serr = s1.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 0)
	if serr != nil {
		t.Fatalf("RecvPacketMsgXplat(EOF): %v", serr)
	}
	if n != 0 || flags != 0 || sender != nil || senderLen != 0 || !eof || passcred || !cms.Unix.Empty() {
		t.Fatalf("EOF = (n=%d, flags=%#x, sender=%v/%d, eof=%v, passcred=%v, empty=%v), want (0, 0, nil/0, true, false, true)",
			n, flags, sender, senderLen, eof, passcred, cms.Unix.Empty())
	}

	// Zero-byte destination (Truncate path) at EOF also reports eof=true, flags=0.
	n, flags, sender, senderLen, cms, eof, passcred, serr = s1.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(nil), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 0)
	if serr != nil {
		t.Fatalf("RecvPacketMsgXplat(EOF zero-iov): %v", serr)
	}
	if n != 0 || flags != 0 || sender != nil || senderLen != 0 || !eof || passcred || !cms.Unix.Empty() {
		t.Fatalf("EOF zero-iov = (n=%d, flags=%#x, sender=%v/%d, eof=%v, passcred=%v, empty=%v), want (0, 0, nil/0, true, false, true)",
			n, flags, sender, senderLen, eof, passcred, cms.Unix.Empty())
	}
}

func TestRecvPacketMsgXplatHostBackedEOFDetection(t *testing.T) {
	ep := &stubHostBackedEndpoint{
		passcred: true,
		srcAddr:  transport.Address{Addr: "/host/peer.sock"},
	}
	s := &Socket{ep: ep, stype: linux.SOCK_SEQPACKET}
	buf := make([]byte, 16)

	// Live host-backed socket with 0-byte packet and no hangup reports eof=false.
	n, flags, sender, senderLen, _, eof, passcred, serr := s.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 64)
	if serr != nil {
		t.Fatalf("live host-backed 0-byte recv: %v", serr)
	}
	if n != 0 || flags != 0 || eof || !passcred || sender == nil || senderLen == 0 {
		t.Fatalf("live host-backed 0-byte = (n=%d, flags=%#x, eof=%v, passcred=%v, sender=%v/%d), want eof=false passcred=true sender!=nil",
			n, flags, eof, passcred, sender, senderLen)
	}

	// Unsolicited EventErr alone must not classify a live 0-byte packet as EOF.
	ep.ready = waiter.EventErr
	n, flags, sender, senderLen, _, eof, passcred, serr = s.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 64)
	if serr != nil {
		t.Fatalf("host-backed EventErr 0-byte recv: %v", serr)
	}
	if n != 0 || flags != 0 || eof || !passcred || sender == nil || senderLen == 0 {
		t.Fatalf("host-backed EventErr 0-byte = (n=%d, flags=%#x, eof=%v, passcred=%v, sender=%v/%d), want eof=false passcred=true sender!=nil",
			n, flags, eof, passcred, sender, senderLen)
	}

	// Host-backed socket with EventRdHUp/EventHUp reports clean EOF and omits sender.
	ep.ready = waiter.EventRdHUp | waiter.EventHUp
	n, flags, sender, senderLen, cms, eof, passcred, serr := s.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 0)
	if serr != nil {
		t.Fatalf("host-backed EOF recv: %v", serr)
	}
	if n != 0 || flags != 0 || sender != nil || senderLen != 0 || !eof || passcred || !cms.Unix.Empty() {
		t.Fatalf("host-backed EOF = (n=%d, flags=%#x, sender=%v/%d, eof=%v, passcred=%v, empty=%v), want clean EOF",
			n, flags, sender, senderLen, eof, passcred, cms.Unix.Empty())
	}
}

func TestRecvPacketMsgXplatECONNRESETNotEOF(t *testing.T) {
	ctx := context.Background()
	s1, s2 := newTestUnixSocketPair(t, linux.SOCK_SEQPACKET)
	// Queue unread data on s2 so closing s2 signals ECONNRESET on s1.
	if _, notify, err := s1.ep.SendMsg(ctx, [][]byte{[]byte("unread")}, transport.ControlMessages{}, nil); err != nil {
		t.Fatalf("SendMsg: %v", err)
	} else if notify != nil {
		notify()
	}
	s2.ep.Close(ctx)

	buf := make([]byte, 16)
	_, _, _, _, _, eof, _, serr := s1.RecvPacketMsgXplat(nil, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, false, 64)
	if serr != syserr.ErrConnectionReset || eof {
		t.Fatalf("RecvPacketMsgXplat after peer close with unread data = (eof=%v, err=%v), want (false, ECONNRESET)", eof, serr)
	}
}
