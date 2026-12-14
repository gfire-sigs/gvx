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

//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const (
	// fibRuleInvert is FIB_RULE_INVERT from uapi/linux/fib_rules.h.
	fibRuleInvert = 0x2
	// frActToTbl is FR_ACT_TO_TBL from uapi/linux/fib_rules.h.
	frActToTbl = 1
)

type parsedNLMsg struct {
	typ     uint16
	flags   uint16
	seq     uint32
	pid     uint32
	payload []byte
}

type wantRuleEvent struct {
	typ    uint16
	pid    uint32
	seq    uint32
	family uint8
	action uint8
	flags  uint32
	table  uint32
	prio   uint32
	mark   uint32
	mask   uint32
}

func fibRuleBody(family, table, action uint8, ruleFlags uint32, attrs ...[]byte) []byte {
	b := make([]byte, 12)
	b[0] = family
	b[4] = table
	b[7] = action
	binary.NativeEndian.PutUint32(b[8:12], ruleFlags)
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func nlUint32(typ uint16, v uint32) []byte {
	return nlAttr(typ, binary.NativeEndian.AppendUint32(nil, v))
}

func openRuleSock(groups uint32, nonblock bool) (int, uint32, error) {
	sockType := unix.SOCK_RAW | unix.SOCK_CLOEXEC
	if nonblock {
		sockType |= unix.SOCK_NONBLOCK
	}
	fd, err := unix.Socket(unix.AF_NETLINK, sockType, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, 0, err
	}
	if !nonblock {
		tv := unix.Timeval{Sec: 5}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			unix.Close(fd)
			return -1, 0, fmt.Errorf("SO_RCVTIMEO: %w", err)
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return -1, 0, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		unix.Close(fd)
		return -1, 0, err
	}
	return fd, sa.(*unix.SockaddrNetlink).Pid, nil
}

func sendNLRuleRaw(fd int, typ, flags uint16, seq uint32, body []byte) error {
	msg := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	msg = binary.NativeEndian.AppendUint16(msg, typ)
	msg = binary.NativeEndian.AppendUint16(msg, flags)
	msg = binary.NativeEndian.AppendUint32(msg, seq)
	msg = binary.NativeEndian.AppendUint32(msg, 0)
	msg = append(msg, body...)
	return unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func readOneNLMsg(fd int) (parsedNLMsg, error) {
	buf := make([]byte, 1<<16)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return parsedNLMsg{}, err
	}
	if n < 16 {
		return parsedNLMsg{}, fmt.Errorf("short netlink message: %d bytes", n)
	}
	length := int(binary.NativeEndian.Uint32(buf[0:4]))
	if length < 16 || length > n {
		return parsedNLMsg{}, fmt.Errorf("netlink message length %d out of bounds (read %d)", length, n)
	}
	if nlAlign(length) < n {
		return parsedNLMsg{}, fmt.Errorf("unexpected trailing bytes in datagram: msg=%d read=%d", length, n)
	}
	return parsedNLMsg{
		typ:     binary.NativeEndian.Uint16(buf[4:6]),
		flags:   binary.NativeEndian.Uint16(buf[6:8]),
		seq:     binary.NativeEndian.Uint32(buf[8:12]),
		pid:     binary.NativeEndian.Uint32(buf[12:16]),
		payload: buf[16:length],
	}, nil
}

func readAck(fd int, wantSeq uint32) error {
	m, err := readOneNLMsg(fd)
	if err != nil {
		return err
	}
	if m.typ != unix.NLMSG_ERROR || m.seq != wantSeq || len(m.payload) < 4 {
		return fmt.Errorf("expected NLMSG_ERROR seq=%d, got type=%d seq=%d len=%d", wantSeq, m.typ, m.seq, len(m.payload))
	}
	if code := int32(binary.NativeEndian.Uint32(m.payload[0:4])); code != 0 {
		return unix.Errno(-code)
	}
	return nil
}

func expectNoNLMsg(fd int, label string) error {
	m, err := readOneNLMsg(fd)
	if errors.Is(err, unix.EAGAIN) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: unexpected recv error: %w", label, err)
	}
	return fmt.Errorf("%s: unexpected message type=%d flags=%#x seq=%d", label, m.typ, m.flags, m.seq)
}

func expectRuleEvent(fd int, label string, want wantRuleEvent) error {
	m, err := readOneNLMsg(fd)
	if err != nil {
		return fmt.Errorf("%s: recv: %w", label, err)
	}
	if m.typ != want.typ {
		return fmt.Errorf("%s: type = %d, want %d", label, m.typ, want.typ)
	}
	if m.flags&unix.NLM_F_MULTI != 0 {
		return fmt.Errorf("%s: flags = %#x, want NLM_F_MULTI cleared", label, m.flags)
	}
	if m.pid != want.pid || m.seq != want.seq {
		return fmt.Errorf("%s: (pid, seq) = (%d, %d), want (%d, %d)", label, m.pid, m.seq, want.pid, want.seq)
	}
	if len(m.payload) < 12 {
		return fmt.Errorf("%s: short fib_rule_hdr: %d bytes", label, len(m.payload))
	}
	gotFam := m.payload[0]
	gotAct := m.payload[7]
	gotFlags := binary.NativeEndian.Uint32(m.payload[8:12])
	if gotFam != want.family || gotAct != want.action || gotFlags != want.flags {
		return fmt.Errorf("%s: hdr = (fam=%d act=%d flags=%#x), want (%d %d %#x)",
			label, gotFam, gotAct, gotFlags, want.family, want.action, want.flags)
	}
	var gotTable, gotPrio, gotMark, gotMask uint32
	for rest := m.payload[12:]; len(rest) >= 4; {
		aLen := int(binary.NativeEndian.Uint16(rest[0:2]))
		aType := binary.NativeEndian.Uint16(rest[2:4])
		if aLen < 4 || aLen > len(rest) {
			return fmt.Errorf("%s: invalid nlattr len %d in %d", label, aLen, len(rest))
		}
		val := rest[4:aLen]
		if len(val) == 4 {
			u := binary.NativeEndian.Uint32(val)
			switch aType {
			case unix.FRA_TABLE:
				gotTable = u
			case unix.FRA_PRIORITY:
				gotPrio = u
			case unix.FRA_FWMARK:
				gotMark = u
			case unix.FRA_FWMASK:
				gotMask = u
			}
		}
		rest = rest[min(nlAlign(aLen), len(rest)):]
	}
	if gotTable != want.table || gotPrio != want.prio || gotMark != want.mark || gotMask != want.mask {
		return fmt.Errorf("%s: attrs = (table=%d prio=%d mark=%#x mask=%#x), want (%d %d %#x %#x)",
			label, gotTable, gotPrio, gotMark, gotMask, want.table, want.prio, want.mark, want.mask)
	}
	return nil
}

// checkNetlinkRuleGroups tests RTNLGRP_IPV4_RULE and RTNLGRP_IPV6_RULE
// membership, multicast fan-out, NLM_F_ECHO, and netns isolation.
func checkNetlinkRuleGroups() error {
	// Keep an observer in the root netns to verify child-netns IPv4 and IPv6
	// rule events stay isolated.
	const bothRuleGroups = 1<<(unix.RTNLGRP_IPV4_RULE-1) | 1<<(unix.RTNLGRP_IPV6_RULE-1)
	rootObsFD, _, err := openRuleSock(bothRuleGroups, true)
	if err != nil {
		return fmt.Errorf("bind root observer rule groups: %w", err)
	}
	defer unix.Close(rootObsFD)

	if err := inNewThreadNamespace(unix.CLONE_NEWNET, runNetlinkRuleGroupsInNetns); err != nil {
		return err
	}
	return expectNoNLMsg(rootObsFD, "root-netns observer after child-netns rule changes")
}

func runNetlinkRuleGroupsInNetns() error {
	// 1. Bind tailscaled's combined group mask (IPv4/IPv6 ifaddr and route, plus IPv4 rule).
	const tailscaledGroups = 1<<(unix.RTNLGRP_IPV4_IFADDR-1) |
		1<<(unix.RTNLGRP_IPV6_IFADDR-1) |
		1<<(unix.RTNLGRP_IPV4_ROUTE-1) |
		1<<(unix.RTNLGRP_IPV6_ROUTE-1) |
		1<<(unix.RTNLGRP_IPV4_RULE-1)
	combinedFD, _, err := openRuleSock(tailscaledGroups, true)
	if err != nil {
		return fmt.Errorf("bind(tailscaledGroups=%#x): %w", tailscaledGroups, err)
	}
	defer unix.Close(combinedFD)

	// 2. Bind IPv4 and IPv6 subscribers (testing both bind and NETLINK_ADD_MEMBERSHIP).
	v4FD, _, err := openRuleSock(1<<(unix.RTNLGRP_IPV4_RULE-1), true)
	if err != nil {
		return fmt.Errorf("bind(RTNLGRP_IPV4_RULE): %w", err)
	}
	defer unix.Close(v4FD)

	v6BindFD, _, err := openRuleSock(1<<(unix.RTNLGRP_IPV6_RULE-1), true)
	if err != nil {
		return fmt.Errorf("bind(RTNLGRP_IPV6_RULE): %w", err)
	}
	defer unix.Close(v6BindFD)

	v6FD, _, err := openRuleSock(0, true)
	if err != nil {
		return fmt.Errorf("bind(v6 base): %w", err)
	}
	defer unix.Close(v6FD)
	if err := unix.SetsockoptInt(v6FD, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.RTNLGRP_IPV6_RULE); err != nil {
		return fmt.Errorf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_IPV6_RULE): %w", err)
	}

	// Unsupported groups must still fail with EOPNOTSUPP.
	if err := unix.SetsockoptInt(v6FD, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.RTNLGRP_TC); !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_TC) = %v, want EOPNOTSUPP", err)
	}

	writerFD, writerPID, err := openRuleSock(0, false)
	if err != nil {
		return fmt.Errorf("open writer: %w", err)
	}
	defer unix.Close(writerFD)

	sendAndAck := func(typ, flags uint16, seq uint32, body []byte) error {
		if err := sendNLRuleRaw(writerFD, typ, flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK, seq, body); err != nil {
			return err
		}
		return readAck(writerFD, seq)
	}

	const (
		v4Table = 200
		v4Prio  = 12345
		v4Mark  = 0x42
		v4Mask  = 0xff
		v6Table = 201
		v6Prio  = 12346
	)
	v4AddBody := fibRuleBody(unix.AF_INET, v4Table, frActToTbl, 0,
		nlUint32(unix.FRA_PRIORITY, v4Prio),
		nlUint32(unix.FRA_FWMARK, v4Mark),
		nlUint32(unix.FRA_FWMASK, v4Mask),
	)
	v4DelBody := fibRuleBody(unix.AF_INET, 0, 0, 0, nlUint32(unix.FRA_PRIORITY, v4Prio))

	// 3. Non-request RTM_NEWRULE (missing NLM_F_REQUEST) fails without mutating or notifying.
	if err := sendNLRuleRaw(writerFD, unix.RTM_NEWRULE, unix.NLM_F_ACK, 100, v4AddBody); err != nil {
		return fmt.Errorf("send non-request RTM_NEWRULE: %w", err)
	}
	if err := readAck(writerFD, 100); !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("non-request RTM_NEWRULE = %v, want EOPNOTSUPP", err)
	}
	if err := expectNoNLMsg(v4FD, "v4FD after non-request RTM_NEWRULE"); err != nil {
		return err
	}

	// 4. Add IPv4 rule and verify fan-out to both v4FD and combinedFD (not v6FD).
	if err := sendAndAck(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, 101, v4AddBody); err != nil {
		return fmt.Errorf("IPv4 RTM_NEWRULE: %w", err)
	}
	wantV4Add := wantRuleEvent{
		typ: unix.RTM_NEWRULE, pid: writerPID, seq: 101,
		family: unix.AF_INET, action: frActToTbl,
		table: v4Table, prio: v4Prio, mark: v4Mark, mask: v4Mask,
	}
	if err := expectRuleEvent(v4FD, "v4FD RTM_NEWRULE", wantV4Add); err != nil {
		return err
	}
	if err := expectRuleEvent(combinedFD, "combinedFD RTM_NEWRULE", wantV4Add); err != nil {
		return err
	}
	if err := expectNoNLMsg(v6FD, "v6FD after IPv4 RTM_NEWRULE"); err != nil {
		return err
	}

	// 5. Duplicate NLM_F_EXCL fails with EEXIST and emits no notification.
	if err := sendAndAck(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, 102, v4AddBody); !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("duplicate IPv4 RTM_NEWRULE = %v, want EEXIST", err)
	}
	if err := expectNoNLMsg(v4FD, "v4FD after failed duplicate RTM_NEWRULE"); err != nil {
		return err
	}

	// 6. Inverted delete does not match the non-inverted rule (returns ENOENT).
	v4InvDel := fibRuleBody(unix.AF_INET, 0, 0, fibRuleInvert, nlUint32(unix.FRA_PRIORITY, v4Prio))
	if err := sendAndAck(unix.RTM_DELRULE, 0, 103, v4InvDel); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inverted RTM_DELRULE on non-inverted rule = %v, want ENOENT", err)
	}
	if err := expectNoNLMsg(v4FD, "v4FD after ENOENT inverted RTM_DELRULE"); err != nil {
		return err
	}

	// 7. Delete IPv4 rule by priority only; notification must carry full rule fields.
	if err := sendAndAck(unix.RTM_DELRULE, 0, 104, v4DelBody); err != nil {
		return fmt.Errorf("IPv4 RTM_DELRULE: %w", err)
	}
	wantV4Del := wantV4Add
	wantV4Del.typ = unix.RTM_DELRULE
	wantV4Del.seq = 104
	if err := expectRuleEvent(v4FD, "v4FD RTM_DELRULE", wantV4Del); err != nil {
		return err
	}
	if err := expectRuleEvent(combinedFD, "combinedFD RTM_DELRULE", wantV4Del); err != nil {
		return err
	}

	// 8. Verify IPv6 add fans out to v6BindFD and v6FD, drop v6FD, then verify delete reaches only v6BindFD.
	v6AddBody := fibRuleBody(unix.AF_INET6, v6Table, frActToTbl, 0, nlUint32(unix.FRA_PRIORITY, v6Prio))
	v6DelBody := fibRuleBody(unix.AF_INET6, 0, 0, 0, nlUint32(unix.FRA_PRIORITY, v6Prio))
	if err := sendAndAck(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, 201, v6AddBody); err != nil {
		return fmt.Errorf("IPv6 RTM_NEWRULE: %w", err)
	}
	wantV6Add := wantRuleEvent{
		typ: unix.RTM_NEWRULE, pid: writerPID, seq: 201,
		family: unix.AF_INET6, action: frActToTbl, table: v6Table, prio: v6Prio,
	}
	if err := expectRuleEvent(v6FD, "v6FD RTM_NEWRULE", wantV6Add); err != nil {
		return err
	}
	if err := expectRuleEvent(v6BindFD, "v6BindFD RTM_NEWRULE", wantV6Add); err != nil {
		return err
	}
	if err := expectNoNLMsg(v4FD, "v4FD after IPv6 RTM_NEWRULE"); err != nil {
		return err
	}

	if err := unix.SetsockoptInt(v6FD, unix.SOL_NETLINK, unix.NETLINK_DROP_MEMBERSHIP, unix.RTNLGRP_IPV6_RULE); err != nil {
		return fmt.Errorf("NETLINK_DROP_MEMBERSHIP(RTNLGRP_IPV6_RULE): %w", err)
	}
	if err := sendAndAck(unix.RTM_DELRULE, 0, 202, v6DelBody); err != nil {
		return fmt.Errorf("IPv6 RTM_DELRULE: %w", err)
	}
	wantV6Del := wantV6Add
	wantV6Del.typ = unix.RTM_DELRULE
	wantV6Del.seq = 202
	if err := expectRuleEvent(v6BindFD, "v6BindFD RTM_DELRULE", wantV6Del); err != nil {
		return err
	}
	if err := expectNoNLMsg(v6FD, "v6FD after NETLINK_DROP_MEMBERSHIP"); err != nil {
		return err
	}

	// 9. NLM_F_ECHO delivers to an unsubscribed writer before ACK.
	if err := sendNLRuleRaw(writerFD, unix.RTM_NEWRULE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ECHO, 301, v4AddBody); err != nil {
		return fmt.Errorf("send echo RTM_NEWRULE: %w", err)
	}
	wantEchoAdd := wantV4Add
	wantEchoAdd.seq = 301
	if err := expectRuleEvent(writerFD, "writerFD echoed RTM_NEWRULE", wantEchoAdd); err != nil {
		return err
	}
	if err := readAck(writerFD, 301); err != nil {
		return fmt.Errorf("ack echo RTM_NEWRULE: %w", err)
	}
	if err := expectRuleEvent(v4FD, "v4FD echoed RTM_NEWRULE", wantEchoAdd); err != nil {
		return err
	}

	// 10. A subscribed writer receives once with NLM_F_ECHO and once without NLM_F_ECHO.
	if err := unix.SetsockoptInt(writerFD, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.RTNLGRP_IPV4_RULE); err != nil {
		return fmt.Errorf("NETLINK_ADD_MEMBERSHIP(writer): %w", err)
	}
	if err := sendNLRuleRaw(writerFD, unix.RTM_DELRULE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_ECHO, 302, v4DelBody); err != nil {
		return fmt.Errorf("send subscribed echo RTM_DELRULE: %w", err)
	}
	wantEchoDel := wantV4Del
	wantEchoDel.seq = 302
	if err := expectRuleEvent(writerFD, "subscribed writerFD echoed RTM_DELRULE", wantEchoDel); err != nil {
		return err
	}
	if err := readAck(writerFD, 302); err != nil {
		return fmt.Errorf("ack subscribed echo RTM_DELRULE: %w", err)
	}
	if err := expectRuleEvent(v4FD, "v4FD subscribed echo RTM_DELRULE", wantEchoDel); err != nil {
		return err
	}

	// Verify self-multicast delivery when subscribed without NLM_F_ECHO.
	if err := sendNLRuleRaw(writerFD, unix.RTM_NEWRULE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, 303, v4AddBody); err != nil {
		return fmt.Errorf("send subscribed non-echo RTM_NEWRULE: %w", err)
	}
	wantSelfAdd := wantV4Add
	wantSelfAdd.seq = 303
	if err := expectRuleEvent(writerFD, "subscribed writerFD self-mcast RTM_NEWRULE", wantSelfAdd); err != nil {
		return err
	}
	if err := readAck(writerFD, 303); err != nil {
		return fmt.Errorf("ack subscribed non-echo RTM_NEWRULE: %w", err)
	}
	if err := expectRuleEvent(v4FD, "v4FD non-echo RTM_NEWRULE", wantSelfAdd); err != nil {
		return err
	}

	// Drop membership on writerFD and v4FD, then confirm no duplicate on writerFD
	// and no post-drop delivery on v4FD.
	if err := unix.SetsockoptInt(writerFD, unix.SOL_NETLINK, unix.NETLINK_DROP_MEMBERSHIP, unix.RTNLGRP_IPV4_RULE); err != nil {
		return fmt.Errorf("NETLINK_DROP_MEMBERSHIP(writer): %w", err)
	}
	if err := unix.SetNonblock(writerFD, true); err != nil {
		return fmt.Errorf("set nonblock writerFD: %w", err)
	}
	if err := expectNoNLMsg(writerFD, "writerFD extra message after echo/self-mcast"); err != nil {
		return err
	}
	if err := unix.SetNonblock(writerFD, false); err != nil {
		return fmt.Errorf("clear nonblock writerFD: %w", err)
	}
	if err := unix.SetsockoptInt(v4FD, unix.SOL_NETLINK, unix.NETLINK_DROP_MEMBERSHIP, unix.RTNLGRP_IPV4_RULE); err != nil {
		return fmt.Errorf("NETLINK_DROP_MEMBERSHIP(v4FD): %w", err)
	}
	if err := sendAndAck(unix.RTM_DELRULE, 0, 304, v4DelBody); err != nil {
		return fmt.Errorf("post-drop RTM_DELRULE: %w", err)
	}
	return expectNoNLMsg(v4FD, "v4FD after NETLINK_DROP_MEMBERSHIP")
}
