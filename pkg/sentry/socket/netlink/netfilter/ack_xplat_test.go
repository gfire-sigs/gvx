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

package netfilter

import (
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/ipset"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

func setCapAck(t *testing.T, s *netlink.Socket, on bool) {
	t.Helper()
	var v uint32
	if on {
		v = 1
	}
	if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_CAP_ACK, binary.NativeEndian.AppendUint32(nil, v)); err != nil {
		t.Fatalf("SetSockOpt(NETLINK_CAP_ACK=%t): %v", on, err)
	}
}

// Property: Normal ipset errors honor NETLINK_CAP_ACK on the owning
// netlink.Socket, while ipset batch errors carrying IPSET_ATTR_LINENO always
// echo the full 4-byte-padded patched request with Flags == 0 (bypassing
// NETLINK_CAP_ACK, matching Linux net/netfilter/ipset/ip_set_core.c:call_ad).
// Distinct fault: capping IPSET_ATTR_LINENO batch errors or ignoring
// NETLINK_CAP_ACK on normal ipset errors.
func TestIPSetErrorHonorsCapAckExceptLinenoBatchErrors(t *testing.T) {
	c := newIPSetClient(t)
	c.createSet("s", "hash:ip", linux.AF_INET, nil)
	c.ok(c.elemReq(ipsetCmdAdd, addFlags(), "s", func(a *attrBuilder) {
		putIP(a, ipsetAttrIP, addrV4(10, 0, 0, 1))
	}))

	sock := &netlink.Socket{}
	setCapAck(t, sock, true)

	// 1. Normal command error (missing set) MUST be capped when NETLINK_CAP_ACK=1.
	missing := c.request(ipsetCmdGetByName, linux.NLM_F_REQUEST, func(a *attrBuilder) {
		protocolAttr(a)
		a.str(ipsetAttrSetname, "missing")
	})
	msg, _, ok := nlmsg.ParseMessage(missing)
	if !ok {
		t.Fatal("ParseMessage(missing) failed")
	}
	ms := nlmsg.NewMessageSet(1, msg.Header().Seq)
	if err := serveIPSet(c.reg, sock, msg, ms); err != nil {
		t.Fatalf("serveIPSet(missing): %v", err)
	}
	if len(ms.Messages) != 1 {
		t.Fatalf("missing set produced %d messages, want 1", len(ms.Messages))
	}
	raw := ms.Messages[0].Finalize()
	var repHdr linux.NetlinkMessageHeader
	repHdr.UnmarshalUnsafe(raw[:linux.NetlinkMessageHeaderSize])
	if repHdr.Type != linux.NLMSG_ERROR || repHdr.Flags&linux.NLM_F_CAPPED == 0 || repHdr.Length != 36 {
		t.Fatalf("capped ipset error: type=%d flags=%#x len=%d, want NLMSG_ERROR, NLM_F_CAPPED, 36", repHdr.Type, repHdr.Flags, repHdr.Length)
	}
	if repHdr.Seq != msg.Header().Seq || repHdr.PortID != 1 {
		t.Fatalf("capped ipset error: seq=%d portID=%d, want (%d, 1)", repHdr.Seq, repHdr.PortID, msg.Header().Seq)
	}
	if gotErrno := int32(binary.NativeEndian.Uint32(raw[16:20])); gotErrno != -int32(syserr.ErrNoFileOrDir.ToLinux()) {
		t.Fatalf("capped ipset error errno = %d, want %d", gotErrno, -int32(syserr.ErrNoFileOrDir.ToLinux()))
	}
	if !bytes.Equal(raw[20:36], missing[:linux.NetlinkMessageHeaderSize]) {
		t.Fatalf("capped ipset error echoed header does not match request header")
	}

	// 2. Batch ADD error with IPSET_ATTR_LINENO MUST remain uncapped and carry
	// the patched failing line number even when NETLINK_CAP_ACK=1.
	batch := c.request(ipsetCmdAdd, addFlags(), func(a *attrBuilder) {
		protocolAttr(a)
		a.str(ipsetAttrSetname, "s")
		a.net32(ipsetAttrLineno, 0)
		a.nest(ipsetAttrADT, func() {
			a.nest(ipsetAttrData, func() {
				putIP(a, ipsetAttrIP, addrV4(10, 0, 0, 2))
				a.net32(ipsetAttrLineno, 11)
			})
			// Duplicate of 10.0.0.1 fails with ErrExist on line 22.
			a.nest(ipsetAttrData, func() {
				putIP(a, ipsetAttrIP, addrV4(10, 0, 0, 1))
				a.net32(ipsetAttrLineno, 22)
			})
		})
	})
	batchMsg, _, ok := nlmsg.ParseMessage(batch)
	if !ok {
		t.Fatal("ParseMessage(batch) failed")
	}
	ms = nlmsg.NewMessageSet(1, batchMsg.Header().Seq)
	if err := serveIPSet(c.reg, sock, batchMsg, ms); err != nil {
		t.Fatalf("serveIPSet(batch): %v", err)
	}
	if len(ms.Messages) != 1 {
		t.Fatalf("batch lineno error produced %d messages, want 1", len(ms.Messages))
	}
	raw = ms.Messages[0].Finalize()
	repHdr.UnmarshalUnsafe(raw[:linux.NetlinkMessageHeaderSize])
	if repHdr.Type != linux.NLMSG_ERROR {
		t.Fatalf("batch reply type = %d, want NLMSG_ERROR", repHdr.Type)
	}
	if repHdr.Flags&linux.NLM_F_CAPPED != 0 {
		t.Fatalf("IPSET_ATTR_LINENO batch error was capped under NETLINK_CAP_ACK=1 (flags=%#x)", repHdr.Flags)
	}
	if gotErrno := int32(binary.NativeEndian.Uint32(raw[16:20])); gotErrno != -int32(ipset.ErrExist) {
		t.Fatalf("batch errno = %d, want %d", gotErrno, -int32(ipset.ErrExist))
	}
	if int(repHdr.Length) != 20+len(batch) {
		t.Fatalf("batch reply length = %d, want %d", repHdr.Length, 20+len(batch))
	}
	echoAttrs, ok := parseIPSetAttrs(raw[40:repHdr.Length], 20, ipsetAttrCmdMax, nil)
	if !ok {
		t.Fatal("failed to parse echoed batch request attributes")
	}
	if gotLine := echoAttrs[ipsetAttrLineno].be32(); gotLine != 22 {
		t.Fatalf("echoed IPSET_ATTR_LINENO = %d, want 22", gotLine)
	}
}

// Property: Netfilter batch replies echo the exact failing batch message (not
// the advanced remaining buffer) with the failing message's own Seq and honor
// NETLINK_CAP_ACK.
// Distinct fault: slicing advanced buf in receiveBatchMessage (panic or wrong
// echo) or overwriting sub-message Seq with BATCH_BEGIN's Seq.
func TestNetfilterBatchErrorEchoesBeginMessageAndHonorsCapAck(t *testing.T) {
	p := &Protocol{}
	// NFNL_MSG_BATCH_BEGIN with unsupported subsystem resource ID (NFNL_SUBSYS_ACCT).
	begin := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  linux.NFNL_MSG_BATCH_BEGIN,
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_ACK,
		Seq:   777,
	})
	begin.Put(&linux.NetFilterGenMsg{
		Family:     linux.AF_UNSPEC,
		Version:    linux.NFNETLINK_V0,
		ResourceID: nlmsg.HostToNetU16(linux.NFNL_SUBSYS_ACCT),
	})
	beginBytes := begin.Finalize()
	end := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  linux.NFNL_MSG_BATCH_END,
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_ACK,
		Seq:   778,
	})
	end.Put(&linux.NetFilterGenMsg{
		Family:     linux.AF_UNSPEC,
		Version:    linux.NFNETLINK_V0,
		ResourceID: nlmsg.HostToNetU16(linux.NFNL_SUBSYS_ACCT),
	})
	batch := append(append([]byte(nil), beginBytes...), end.Finalize()...)

	for _, capAck := range []bool{false, true} {
		sock := &netlink.Socket{}
		setCapAck(t, sock, capAck)
		// Deliberately give MessageSet a different Seq (1) to prove the reply
		// carries begin's own Seq (777).
		ms := nlmsg.NewMessageSet(42, 1)
		if err := p.receiveBatchMessage(context.Background(), sock, ms, batch); err != nil {
			t.Fatalf("capAck=%t: receiveBatchMessage returned %v", capAck, err)
		}
		if len(ms.Messages) != 1 {
			t.Fatalf("capAck=%t: got %d messages, want 1", capAck, len(ms.Messages))
		}
		raw := ms.Messages[0].Finalize()
		var hdr linux.NetlinkMessageHeader
		hdr.UnmarshalUnsafe(raw[:linux.NetlinkMessageHeaderSize])
		if hdr.Type != linux.NLMSG_ERROR || hdr.Seq != 777 || hdr.PortID != 42 {
			t.Fatalf("capAck=%t: hdr type=%d seq=%d portID=%d, want NLMSG_ERROR seq 777 portID 42", capAck, hdr.Type, hdr.Seq, hdr.PortID)
		}
		if gotErrno := int32(binary.NativeEndian.Uint32(raw[16:20])); gotErrno != -int32(syserr.ErrNotSupported.ToLinux()) {
			t.Fatalf("capAck=%t: errno = %d, want %d", capAck, gotErrno, -int32(syserr.ErrNotSupported.ToLinux()))
		}
		if capAck {
			if hdr.Flags&linux.NLM_F_CAPPED == 0 || hdr.Length != 36 {
				t.Fatalf("capAck=true: flags=%#x len=%d, want NLM_F_CAPPED and 36", hdr.Flags, hdr.Length)
			}
			if !bytes.Equal(raw[20:36], beginBytes[:linux.NetlinkMessageHeaderSize]) {
				t.Fatalf("capAck=true: echoed header does not match BATCH_BEGIN header")
			}
		} else {
			if hdr.Flags&linux.NLM_F_CAPPED != 0 || int(hdr.Length) != 20+len(beginBytes) {
				t.Fatalf("capAck=false: flags=%#x len=%d, want uncapped len %d", hdr.Flags, hdr.Length, 20+len(beginBytes))
			}
			if !bytes.Equal(raw[20:20+len(beginBytes)], beginBytes) {
				t.Fatalf("capAck=false: echoed bytes do not match BATCH_BEGIN message")
			}
		}
	}
}
