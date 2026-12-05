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
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// Bitmask flags stored in Socket.nlFlags for SOL_NETLINK boolean options.
const (
	nlFlagCapAck    uint32 = 1 << 0
	nlFlagExtAck    uint32 = 1 << 1
	nlFlagNoEnobufs uint32 = 1 << 2
)

var zeroNLMsgPad [linux.NLMSG_ALIGNTO]byte

func netlinkOptBit(name int) (uint32, bool) {
	switch name {
	case linux.NETLINK_CAP_ACK:
		return nlFlagCapAck, true
	case linux.NETLINK_EXT_ACK:
		return nlFlagExtAck, true
	case linux.NETLINK_NO_ENOBUFS:
		return nlFlagNoEnobufs, true
	default:
		return 0, false
	}
}

// getNetlinkSockOpt implements SOL_NETLINK getsockopt for boolean netlink flags
// matching Linux net/netlink/af_netlink.c:netlink_getsockopt.
func (s *Socket) getNetlinkSockOpt(name, outLen int) (*primitive.Int32, bool, *syserr.Error) {
	bit, ok := netlinkOptBit(name)
	if !ok {
		return nil, false, nil
	}
	if outLen < sizeOfInt32 {
		return nil, true, syserr.ErrInvalidArgument
	}
	s.mu.Lock()
	set := s.nlFlags&bit != 0
	s.mu.Unlock()
	var v primitive.Int32
	if set {
		v = 1
	}
	return &v, true, nil
}

// setNetlinkSockOpt implements SOL_NETLINK setsockopt for boolean netlink flags
// matching Linux net/netlink/af_netlink.c:netlink_setsockopt (optlen < 4 sets
// value 0; optlen >= 4 reads the first 4 bytes).
func (s *Socket) setNetlinkSockOpt(name int, opt []byte) (bool, *syserr.Error) {
	bit, ok := netlinkOptBit(name)
	if !ok {
		return false, nil
	}
	var val uint32
	if len(opt) >= sizeOfInt32 {
		val = binary.NativeEndian.Uint32(opt[:sizeOfInt32])
	}
	s.mu.Lock()
	if val != 0 {
		s.nlFlags |= bit
	} else {
		s.nlFlags &^= bit
	}
	s.mu.Unlock()
	return true, nil
}

// CapAck reports whether NETLINK_CAP_ACK is enabled on s.
func (s *Socket) CapAck() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nlFlags&nlFlagCapAck != 0
}

// appendAckMessage constructs an NLMSG_ERROR message directly without passing
// through ms.AddMessage so it never inherits NLM_F_MULTI or mutates ms.Seq.
func appendAckMessage(ms *nlmsg.MessageSet, flags uint16, seq uint32) *nlmsg.Message {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:   linux.NLMSG_ERROR,
		Flags:  flags,
		Seq:    seq,
		PortID: uint32(ms.PortID),
	})
	ms.Messages = append(ms.Messages, m)
	return m
}

func decodeNetlinkHeader(req []byte) (linux.NetlinkMessageHeader, bool) {
	if len(req) < linux.NetlinkMessageHeaderSize {
		return linux.NetlinkMessageHeader{}, false
	}
	return linux.NetlinkMessageHeader{
		Length: binary.NativeEndian.Uint32(req[0:4]),
		Type:   binary.NativeEndian.Uint16(req[4:6]),
		Flags:  binary.NativeEndian.Uint16(req[6:8]),
		Seq:    binary.NativeEndian.Uint32(req[8:12]),
		PortID: binary.NativeEndian.Uint32(req[12:16]),
	}, true
}

// appendErrorRaw writes an NLMSG_ERROR message obeying Linux
// net/netlink/af_netlink.c:netlink_ack. Uncapped error replies echo the full
// request padded to NLMSG_ALIGNTO inside reply.Length so parsers slicing by
// NLMSG_ALIGN(echoReqH.Len) never read past the message boundary.
func appendErrorRaw(req []byte, ms *nlmsg.MessageSet, linuxErrno int32, capAck bool) {
	reqHdr, ok := decodeNetlinkHeader(req)
	if !ok {
		return
	}
	validFull := uint64(reqHdr.Length) >= linux.NetlinkMessageHeaderSize && uint64(reqHdr.Length) <= uint64(len(req))
	if capAck || !validFull {
		m := appendAckMessage(ms, linux.NLM_F_CAPPED, reqHdr.Seq)
		m.Put(&linux.NetlinkErrorMessage{
			Error:  -linuxErrno,
			Header: reqHdr,
		})
	} else {
		echo := req[:reqHdr.Length]
		m := appendAckMessage(ms, 0, reqHdr.Seq)
		m.Put(primitive.AllocateInt32(-linuxErrno))
		m.Put(primitive.AsByteSlice(echo))
		if pad := (linux.NLMSG_ALIGNTO - len(echo)%linux.NLMSG_ALIGNTO) % linux.NLMSG_ALIGNTO; pad > 0 {
			m.Put(primitive.AsByteSlice(zeroNLMsgPad[:pad]))
		}
	}
	ms.ContainsError = true
	ms.Multi = false
}

// DumpErrorRaw adds an NLMSG_ERROR reply for raw request bytes req, honoring
// NETLINK_CAP_ACK on s.
func (s *Socket) DumpErrorRaw(req []byte, ms *nlmsg.MessageSet, linuxErrno int32) {
	appendErrorRaw(req, ms, linuxErrno, s.CapAck())
}

// DumpErrorUncappedRaw adds an uncapped NLMSG_ERROR reply echoing the full
// aligned request regardless of NETLINK_CAP_ACK. Used by ipset batch errors
// carrying IPSET_ATTR_LINENO (matching Linux ip_set_core.c:call_ad).
func (s *Socket) DumpErrorUncappedRaw(req []byte, ms *nlmsg.MessageSet, linuxErrno int32) {
	appendErrorRaw(req, ms, linuxErrno, false)
}

// DumpError adds an NLMSG_ERROR reply for parsed request msg, honoring
// NETLINK_CAP_ACK on s.
func (s *Socket) DumpError(msg *nlmsg.Message, ms *nlmsg.MessageSet, err *syserr.Error) {
	s.DumpErrorRaw(msg.Buffer(), ms, int32(err.ToLinux()))
}

// DumpAck adds a capped NLMSG_ERROR ACK (error 0, NLM_F_CAPPED) for hdr.
func (s *Socket) DumpAck(hdr linux.NetlinkMessageHeader, ms *nlmsg.MessageSet) {
	m := appendAckMessage(ms, linux.NLM_F_CAPPED, hdr.Seq)
	m.Put(&linux.NetlinkErrorMessage{
		Error:  0,
		Header: hdr,
	})
}
