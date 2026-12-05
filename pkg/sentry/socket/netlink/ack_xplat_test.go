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

package netlink

import (
	"bytes"
	stdcontext "context"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/syserr"
)

type ackTestProtocol struct {
	fn func(ctx context.Context, s *Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error
}

func (p *ackTestProtocol) Protocol() int { return linux.NETLINK_NETFILTER }
func (p *ackTestProtocol) CanSend() bool { return true }
func (p *ackTestProtocol) Receive(ctx context.Context, s *Socket, buf []byte) *syserr.Error {
	return s.ProcessMessages(ctx, buf)
}
func (p *ackTestProtocol) ProcessMessage(ctx context.Context, s *Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	return p.fn(ctx, s, msg, ms)
}

func newAckTestSocket(t *testing.T, fn func(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error) (*Socket, context.Context) {
	t.Helper()
	ctx := context.Background()
	ep := transport.NewConnectionless(ctx)
	if err := ep.Bind(transport.Address{Addr: "dummy"}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	connection, err := ep.(transport.BoundEndpoint).UnidirectionalConnect(ctx)
	if err != nil {
		t.Fatalf("UnidirectionalConnect: %v", err)
	}
	s := &Socket{
		protocol:   &ackTestProtocol{fn: fn},
		ep:         ep,
		connection: connection,
		bound:      true,
		portID:     testPortID,
	}
	t.Cleanup(func() {
		connection.Release(ctx)
		ep.Close(ctx)
	})
	return s, ctx
}

func buildRawRequest(typ, flags uint16, seq uint32, payloadLen int) []byte {
	reqLen := linux.NetlinkMessageHeaderSize + payloadLen
	buf := make([]byte, reqLen)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.NativeEndian.PutUint16(buf[4:6], typ)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)
	for i := 0; i < payloadLen; i++ {
		buf[16+i] = byte(0x30 + i)
	}
	return buf
}

func nlAlign4(n int) int {
	return (n + linux.NLMSG_ALIGNTO - 1) &^ (linux.NLMSG_ALIGNTO - 1)
}

// assertVishvanandaV132Parsable executes the exact NLMSG_ERROR skip rule of
// github.com/vishvananda/netlink v1.3.2+ (nl/nl_linux.go:executeIter) derived
// from the Linux netlink_ack contract: capped replies carry the 16-byte header,
// uncapped replies carry NLMSG_ALIGN(echoReqH.Len) bytes inside m.Data[4:].
func assertVishvanandaV132Parsable(t *testing.T, reply *nlmsg.Message) (errCode int32, hdr linux.NetlinkMessageHeader, unreadData []byte) {
	t.Helper()
	raw := reply.Buffer()
	hdr = reply.Header()
	if hdr.Type != linux.NLMSG_ERROR {
		t.Fatalf("reply type = %d, want NLMSG_ERROR (%d)", hdr.Type, linux.NLMSG_ERROR)
	}
	if int(hdr.Length) > len(raw) || int(hdr.Length) < linux.NetlinkMessageHeaderSize+4 {
		t.Fatalf("reply length %d out of bounds for buffer len %d", hdr.Length, len(raw))
	}
	// Mirrors syscall.ParseNetlinkMessage: m.Data = dbuf[:int(h.Len)-16].
	data := raw[linux.NetlinkMessageHeaderSize:hdr.Length]
	errCode = int32(binary.NativeEndian.Uint32(data[0:4]))
	unread := data[4:]
	if hdr.Flags&linux.NLM_F_CAPPED != 0 {
		if len(unread) < linux.NetlinkMessageHeaderSize {
			t.Fatalf("capped NLMSG_ERROR has %d unread bytes, want >= %d", len(unread), linux.NetlinkMessageHeaderSize)
		}
		return errCode, hdr, unread[linux.NetlinkMessageHeaderSize:]
	}
	if len(unread) < linux.NetlinkMessageHeaderSize {
		t.Fatalf("uncapped NLMSG_ERROR has %d unread bytes, want >= %d", len(unread), linux.NetlinkMessageHeaderSize)
	}
	echoLen := int(binary.NativeEndian.Uint32(unread[0:4]))
	alignedEcho := nlAlign4(echoLen)
	if alignedEcho > len(unread) {
		t.Fatalf("uncapped NLMSG_ERROR slice out of range [%d:%d] (echoReqH.Len=%d, reply.Length=%d, flags=%#x)", alignedEcho, len(unread), echoLen, hdr.Length, hdr.Flags)
	}
	return errCode, hdr, unread[alignedEcho:]
}

// Property: For every failed request of length 16..64 (aligned and unaligned),
// when NETLINK_CAP_ACK is off (default), Socket.ProcessMessages emits an
// uncapped NLMSG_ERROR echoing the entire request padded to 4-byte alignment
// inside reply.Length, matching Linux netlink_ack().
// Distinct fault: header-only echo without NLM_F_CAPPED (issue #327) or
// unpadded unaligned echo causing slice bounds panics in vishvananda/netlink.
func TestErrorReplyEchoesFullAlignedRequestByDefault(t *testing.T) {
	s, ctx := newAckTestSocket(t, func(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
		return syserr.ErrInvalidArgument
	})

	for payloadLen := 0; payloadLen <= 48; payloadLen++ {
		seq := uint32(100 + payloadLen)
		req := buildRawRequest(uint16(linux.NFNL_SUBSYS_ACCT)<<8|1, linux.NLM_F_REQUEST|linux.NLM_F_ACK, seq, payloadLen)
		if err := s.ProcessMessages(ctx, req); err != nil {
			t.Fatalf("payloadLen=%d: ProcessMessages: %v", payloadLen, err)
		}
		msgs := recvDatagram(t, ctx, s, 4096)
		if len(msgs) != 1 {
			t.Fatalf("payloadLen=%d: got %d replies, want 1", payloadLen, len(msgs))
		}
		errCode, hdr, tail := assertVishvanandaV132Parsable(t, msgs[0])
		if errCode != -int32(errno.EINVAL) {
			t.Fatalf("payloadLen=%d: errno = %d, want %d", payloadLen, errCode, -int32(errno.EINVAL))
		}
		if hdr.Flags&linux.NLM_F_CAPPED != 0 {
			t.Fatalf("payloadLen=%d: default error set NLM_F_CAPPED (flags=%#x)", payloadLen, hdr.Flags)
		}
		if hdr.Seq != seq {
			t.Fatalf("payloadLen=%d: reply seq = %d, want %d", payloadLen, hdr.Seq, seq)
		}
		if hdr.PortID != uint32(testPortID) {
			t.Fatalf("payloadLen=%d: reply portID = %d, want %d", payloadLen, hdr.PortID, testPortID)
		}
		wantLen := uint32(linux.NetlinkMessageHeaderSize + 4 + nlAlign4(len(req)))
		if hdr.Length != wantLen {
			t.Fatalf("payloadLen=%d: reply length = %d, want %d", payloadLen, hdr.Length, wantLen)
		}
		if len(tail) != 0 {
			t.Fatalf("payloadLen=%d: unexpected trailing bytes: %d", payloadLen, len(tail))
		}
		echoed := msgs[0].Buffer()[20 : 20+len(req)]
		if !bytes.Equal(echoed, req) {
			t.Fatalf("payloadLen=%d: echoed request bytes differ from sent request", payloadLen)
		}
		for i, b := range msgs[0].Buffer()[20+len(req) : hdr.Length] {
			if b != 0 {
				t.Fatalf("payloadLen=%d: non-zero alignment pad byte at +%d: %#x", payloadLen, i, b)
			}
		}
	}
}

// Property: When NETLINK_CAP_ACK is enabled via SetSockOpt, failed requests
// receive an NLMSG_ERROR with NLM_F_CAPPED set and only the 16-byte request
// header echoed (total length 36), matching Linux netlink_ack().
// Distinct fault: ignoring NETLINK_CAP_ACK or omitting NLM_F_CAPPED.
func TestErrorReplyHonorsNetlinkCapAckSockOpt(t *testing.T) {
	s, ctx := newAckTestSocket(t, func(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
		return syserr.ErrInvalidArgument
	})

	one := binary.NativeEndian.AppendUint32(nil, 1)
	if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_CAP_ACK, one); err != nil {
		t.Fatalf("SetSockOpt(NETLINK_CAP_ACK=1): %v", err)
	}

	req := buildRawRequest(uint16(linux.NFNL_SUBSYS_ACCT)<<8|1, linux.NLM_F_REQUEST|linux.NLM_F_ACK, 55, 20)
	if err := s.ProcessMessages(ctx, req); err != nil {
		t.Fatalf("ProcessMessages: %v", err)
	}
	msgs := recvDatagram(t, ctx, s, 4096)
	if len(msgs) != 1 {
		t.Fatalf("got %d replies, want 1", len(msgs))
	}
	errCode, hdr, tail := assertVishvanandaV132Parsable(t, msgs[0])
	if errCode != -int32(errno.EINVAL) {
		t.Fatalf("errno = %d, want %d", errCode, -int32(errno.EINVAL))
	}
	if hdr.Flags&linux.NLM_F_CAPPED == 0 {
		t.Fatalf("capped error missing NLM_F_CAPPED (flags=%#x)", hdr.Flags)
	}
	if hdr.Length != 36 {
		t.Fatalf("capped error length = %d, want 36", hdr.Length)
	}
	if len(tail) != 0 {
		t.Fatalf("unexpected tail bytes: %d", len(tail))
	}
	if !bytes.Equal(msgs[0].Buffer()[20:36], req[:16]) {
		t.Fatalf("capped error header bytes differ from request header")
	}

	// Disabling NETLINK_CAP_ACK restores full request echoing.
	zero := binary.NativeEndian.AppendUint32(nil, 0)
	if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_CAP_ACK, zero); err != nil {
		t.Fatalf("SetSockOpt(NETLINK_CAP_ACK=0): %v", err)
	}
	if err := s.ProcessMessages(ctx, req); err != nil {
		t.Fatalf("ProcessMessages after disable: %v", err)
	}
	msgs = recvDatagram(t, ctx, s, 4096)
	if len(msgs) != 1 {
		t.Fatalf("got %d replies after disable, want 1", len(msgs))
	}
	_, hdr, _ = assertVishvanandaV132Parsable(t, msgs[0])
	if hdr.Flags&linux.NLM_F_CAPPED != 0 || hdr.Length != uint32(20+len(req)) {
		t.Fatalf("after disabling NETLINK_CAP_ACK: flags=%#x len=%d, want uncapped len %d", hdr.Flags, hdr.Length, 20+len(req))
	}
}

// Property: Plain ACKs (err == 0) always set NLM_F_CAPPED and echo only the
// 16-byte header regardless of NETLINK_CAP_ACK, matching Linux netlink_ack().
// Distinct fault: DumpAckMessage omitting NLM_F_CAPPED.
func TestPlainAckAlwaysSetsCappedFlag(t *testing.T) {
	s, ctx := newAckTestSocket(t, func(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
		return nil
	})
	for _, capAck := range []uint32{0, 1} {
		opt := binary.NativeEndian.AppendUint32(nil, capAck)
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_CAP_ACK, opt); err != nil {
			t.Fatalf("SetSockOpt(NETLINK_CAP_ACK=%d): %v", capAck, err)
		}
		req := buildRawRequest(testItemType, linux.NLM_F_REQUEST|linux.NLM_F_ACK, 80+capAck, 20)
		if err := s.ProcessMessages(ctx, req); err != nil {
			t.Fatalf("ProcessMessages(capAck=%d): %v", capAck, err)
		}
		msgs := recvDatagram(t, ctx, s, 4096)
		if len(msgs) != 1 {
			t.Fatalf("capAck=%d: got %d replies, want 1", capAck, len(msgs))
		}
		errCode, hdr, tail := assertVishvanandaV132Parsable(t, msgs[0])
		if errCode != 0 {
			t.Fatalf("capAck=%d: ack errno = %d, want 0", capAck, errCode)
		}
		if hdr.Flags&linux.NLM_F_CAPPED == 0 {
			t.Fatalf("capAck=%d: plain ACK missing NLM_F_CAPPED (flags=%#x)", capAck, hdr.Flags)
		}
		if hdr.Length != 36 || len(tail) != 0 {
			t.Fatalf("capAck=%d: plain ACK len=%d tail=%d, want 36 and 0", capAck, hdr.Length, len(tail))
		}
	}
}

// Property: SOL_NETLINK options NETLINK_CAP_ACK, NETLINK_EXT_ACK, and
// NETLINK_NO_ENOBUFS obey Linux setsockopt/getsockopt semantics (optlen < 4
// sets 0, optlen >= 4 reads first 4 bytes, getsockopt outLen < 4 returns
// EINVAL), survive pkg/state save/restore, and NETLINK_DUMP_STRICT_CHK stays
// ENOPROTOOPT.
// Distinct fault: ENOPROTOOPT on supported options, state loss across C/R, or
// falsely accepting NETLINK_DUMP_STRICT_CHK.
func TestNetlinkSockOptsAndSaveRestore(t *testing.T) {
	s, _ := newAckTestSocket(t, func(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
		return nil
	})
	opts := []int{linux.NETLINK_CAP_ACK, linux.NETLINK_EXT_ACK, linux.NETLINK_NO_ENOBUFS}

	getInt32 := func(sock *Socket, opt int) int32 {
		t.Helper()
		m, err := sock.GetSockOpt(nil, linux.SOL_NETLINK, opt, 0, sizeOfInt32)
		if err != nil {
			t.Fatalf("GetSockOpt(%d): %v", opt, err)
		}
		return int32(*m.(*primitive.Int32))
	}

	for _, opt := range opts {
		if got := getInt32(s, opt); got != 0 {
			t.Fatalf("default opt %d = %d, want 0", opt, got)
		}
		if _, err := s.GetSockOpt(nil, linux.SOL_NETLINK, opt, 0, sizeOfInt32-1); err != syserr.ErrInvalidArgument {
			t.Fatalf("GetSockOpt(%d, outLen=3) = %v, want EINVAL", opt, err)
		}
		// Oversized option buffer (> 4 bytes): Linux reads first 4 bytes.
		val := append(binary.NativeEndian.AppendUint32(nil, 42), 0xde, 0xad)
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, opt, val); err != nil {
			t.Fatalf("SetSockOpt(%d, 6 bytes): %v", opt, err)
		}
		if got := getInt32(s, opt); got != 1 {
			t.Fatalf("opt %d after set(42) = %d, want 1", opt, got)
		}
		// Short option buffer (< 4 bytes): Linux treats value as 0.
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, opt, []byte{1}); err != nil {
			t.Fatalf("SetSockOpt(%d, 1 byte): %v", opt, err)
		}
		if got := getInt32(s, opt); got != 0 {
			t.Fatalf("opt %d after short opt = %d, want 0", opt, got)
		}
		// Re-enable for save/restore verification.
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, opt, binary.NativeEndian.AppendUint32(nil, 1)); err != nil {
			t.Fatalf("SetSockOpt(%d, 1): %v", opt, err)
		}
	}

	// NETLINK_DUMP_STRICT_CHK must stay ENOPROTOOPT so userspace keeps fallback.
	if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_DUMP_STRICT_CHK, binary.NativeEndian.AppendUint32(nil, 1)); err != syserr.ErrProtocolNotAvailable {
		t.Fatalf("SetSockOpt(NETLINK_DUMP_STRICT_CHK) = %v, want ENOPROTOOPT", err)
	}
	if _, err := s.GetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_DUMP_STRICT_CHK, 0, sizeOfInt32); err != syserr.ErrProtocolNotAvailable {
		t.Fatalf("GetSockOpt(NETLINK_DUMP_STRICT_CHK) = %v, want ENOPROTOOPT", err)
	}

	// Save and restore Socket via pkg/state to verify nlFlags survives C/R.
	orig := &Socket{bound: true, portID: testPortID}
	for _, opt := range opts {
		if err := orig.SetSockOpt(nil, linux.SOL_NETLINK, opt, binary.NativeEndian.AppendUint32(nil, 1)); err != nil {
			t.Fatalf("orig.SetSockOpt(%d): %v", opt, err)
		}
	}
	var buf bytes.Buffer
	if _, err := state.Save(stdcontext.Background(), &buf, &orig); err != nil {
		t.Fatalf("state.Save(Socket): %v", err)
	}
	var loaded *Socket
	if _, err := state.Load(stdcontext.Background(), bytes.NewReader(buf.Bytes()), &loaded); err != nil {
		t.Fatalf("state.Load(Socket): %v", err)
	}
	for _, opt := range opts {
		if got := getInt32(loaded, opt); got != 1 {
			t.Fatalf("restored opt %d = %d, want 1", opt, got)
		}
	}
}

// Property: Control messages (< NLMSG_MIN_TYPE, such as NLMSG_NOOP) with
// NLM_F_ACK return a capped ACK without invoking the protocol handler, matching
// Linux netlink_rcv_skb.
// Distinct fault: silently dropping NLMSG_NOOP | NLM_F_ACK.
func TestControlMessageNoopWithAckReturnsCappedAck(t *testing.T) {
	called := false
	s, ctx := newAckTestSocket(t, func(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
		called = true
		return nil
	})
	req := buildRawRequest(linux.NLMSG_NOOP, linux.NLM_F_REQUEST|linux.NLM_F_ACK, 303, 0)
	if err := s.ProcessMessages(ctx, req); err != nil {
		t.Fatalf("ProcessMessages(NLMSG_NOOP): %v", err)
	}
	if called {
		t.Fatal("protocol handler was called for NLMSG_NOOP")
	}
	msgs := recvDatagram(t, ctx, s, 4096)
	if len(msgs) != 1 {
		t.Fatalf("got %d replies for NLMSG_NOOP|NLM_F_ACK, want 1", len(msgs))
	}
	errCode, hdr, _ := assertVishvanandaV132Parsable(t, msgs[0])
	if errCode != 0 || hdr.Flags&linux.NLM_F_CAPPED == 0 || hdr.Seq != 303 {
		t.Fatalf("NLMSG_NOOP ack: err=%d flags=%#x seq=%d, want 0, NLM_F_CAPPED, 303", errCode, hdr.Flags, hdr.Seq)
	}
}

// Property: A protocol handler that sets ms.Multi = true (and/or adds partial
// messages) before failing emits a single non-multi NLMSG_ERROR without
// NLM_F_MULTI and without a trailing NLMSG_DONE datagram.
// Distinct fault: NLMSG_ERROR stamped with NLM_F_MULTI + bogus NLMSG_DONE(0).
func TestErrorAfterMultiDumpSetupHasNoMultiFlagOrTrailingDone(t *testing.T) {
	s, ctx := newAckTestSocket(t, func(_ context.Context, _ *Socket, _ *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
		ms.Multi = true
		ms.AddMessage(linux.NetlinkMessageHeader{Type: testItemType})
		return syserr.ErrNoFileOrDir
	})
	req := buildRawRequest(testItemType, linux.NLM_F_REQUEST|linux.NLM_F_DUMP, 404, 12)
	if err := s.ProcessMessages(ctx, req); err != nil {
		t.Fatalf("ProcessMessages: %v", err)
	}
	msgs := recvDatagram(t, ctx, s, 4096)
	if len(msgs) != 1 {
		t.Fatalf("got %d messages in first datagram, want 1 NLMSG_ERROR", len(msgs))
	}
	errCode, hdr, _ := assertVishvanandaV132Parsable(t, msgs[0])
	if errCode != -int32(errno.ENOENT) {
		t.Fatalf("errno = %d, want %d", errCode, -int32(errno.ENOENT))
	}
	if hdr.Flags&linux.NLM_F_MULTI != 0 {
		t.Fatalf("NLMSG_ERROR erroneously carries NLM_F_MULTI (flags=%#x)", hdr.Flags)
	}
	if extra := recvDatagram(t, ctx, s, 4096); extra != nil {
		t.Fatalf("unexpected trailing datagram after NLMSG_ERROR (%d messages)", len(extra))
	}
}

// Property: Header-only exported DumpErrorMessage and DumpAckMessage set
// NLM_F_CAPPED, preserve hdr.Seq, and never inherit ms.Multi.
// Distinct fault: uncapped 16-byte echo or NLM_F_MULTI inheritance.
func TestHeaderOnlyDumpHelpersSetCappedAndIgnoreMulti(t *testing.T) {
	ms := nlmsg.NewMessageSet(testPortID, 1)
	ms.Multi = true
	DumpAckMessage(linux.NetlinkMessageHeader{Length: 36, Type: testItemType, Seq: 91}, ms)
	if len(ms.Messages) != 1 {
		t.Fatalf("DumpAckMessage added %d messages, want 1", len(ms.Messages))
	}
	ackMsg, _, ok := nlmsg.ParseMessage(ms.Messages[0].Finalize())
	if !ok {
		t.Fatal("ParseMessage(ack) failed")
	}
	errCode, hdr, _ := assertVishvanandaV132Parsable(t, ackMsg)
	if errCode != 0 || hdr.Flags != linux.NLM_F_CAPPED || hdr.Seq != 91 {
		t.Fatalf("DumpAckMessage: err=%d flags=%#x seq=%d, want 0, NLM_F_CAPPED, 91", errCode, hdr.Flags, hdr.Seq)
	}

	ms = nlmsg.NewMessageSet(testPortID, 1)
	ms.Multi = true
	DumpErrorMessage(linux.NetlinkMessageHeader{Length: 36, Type: testItemType, Seq: 92}, ms, syserr.ErrInvalidArgument)
	if ms.Multi {
		t.Fatal("DumpErrorMessage left ms.Multi = true")
	}
	if !ms.ContainsError {
		t.Fatal("DumpErrorMessage left ms.ContainsError = false")
	}
	errMsg, _, ok := nlmsg.ParseMessage(ms.Messages[0].Finalize())
	if !ok {
		t.Fatal("ParseMessage(err) failed")
	}
	errCode, hdr, _ = assertVishvanandaV132Parsable(t, errMsg)
	if errCode != -int32(errno.EINVAL) || hdr.Flags != linux.NLM_F_CAPPED || hdr.Seq != 92 {
		t.Fatalf("DumpErrorMessage: err=%d flags=%#x seq=%d, want -EINVAL, NLM_F_CAPPED, 92", errCode, hdr.Flags, hdr.Seq)
	}
}
