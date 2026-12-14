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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	// chromiumRouteGroups is the nl_groups mask that Chromium binds in
	// net/base/address_tracker_linux.cc.
	chromiumRouteGroups uint32 = unix.RTMGRP_LINK |
		unix.RTMGRP_NOTIFY |
		unix.RTMGRP_IPV4_IFADDR |
		unix.RTMGRP_IPV6_IFADDR

	// groupEventWait bounds the wait for an address event on a group member.
	groupEventWait = 5 * time.Second
)

// checkNetlinkRouteGroups verifies the groups of Chromium's address tracker.
// A NETLINK_ROUTE socket joins them as on Linux, and a member of the silent
// group RTNLGRP_NOTIFY still receives events from the active groups.
func checkNetlinkRouteGroups() error {
	if err := checkRouteGroupJoins(); err != nil {
		return err
	}

	return checkRouteGroupDelivery()
}

// checkRouteGroupJoins joins and leaves groups, and verifies the memberships
// that the socket reports. It changes no network namespace, so it runs on a
// host kernel as well as in a guest.
func checkRouteGroupJoins() error {
	bound, err := newRouteSocket()
	if err != nil {
		return err
	}
	defer unix.Close(bound)

	if err := unix.Bind(bound, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: chromiumRouteGroups}); err != nil {
		return fmt.Errorf("bind(nl_groups=%#x): %w", chromiumRouteGroups, err)
	}

	if err := wantMemberships(bound, "bind", chromiumRouteGroups); err != nil {
		return err
	}

	member, err := newRouteSocket()
	if err != nil {
		return err
	}
	defer unix.Close(member)

	if err := unix.SetsockoptInt(member, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.RTNLGRP_NOTIFY); err != nil {
		return fmt.Errorf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_NOTIFY): %w", err)
	}

	if err := wantMemberships(member, "NETLINK_ADD_MEMBERSHIP", 1<<(unix.RTNLGRP_NOTIFY-1)); err != nil {
		return err
	}

	if err := unix.SetsockoptInt(member, unix.SOL_NETLINK, unix.NETLINK_DROP_MEMBERSHIP, unix.RTNLGRP_NOTIFY); err != nil {
		return fmt.Errorf("NETLINK_DROP_MEMBERSHIP(RTNLGRP_NOTIFY): %w", err)
	}

	return wantMemberships(member, "NETLINK_DROP_MEMBERSHIP", 0)
}

// wantMemberships verifies the membership bitmask words returned by
// NETLINK_LIST_MEMBERSHIPS on fd.
func wantMemberships(fd int, after string, want uint32) error {
	words := [2]uint32{^uint32(0), ^uint32(0)}
	optlen := uint32(unsafe.Sizeof(words))
	_, _, errno := unix.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd),
		unix.SOL_NETLINK,
		unix.NETLINK_LIST_MEMBERSHIPS,
		uintptr(unsafe.Pointer(&words[0])),
		uintptr(unsafe.Pointer(&optlen)),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("NETLINK_LIST_MEMBERSHIPS after %s: %w", after, errno)
	}
	if optlen < 4 || optlen%4 != 0 {
		return fmt.Errorf("NETLINK_LIST_MEMBERSHIPS after %s returned optlen=%d, want non-zero multiple of 4", after, optlen)
	}
	if words[0] != want {
		return fmt.Errorf("NETLINK_LIST_MEMBERSHIPS after %s = %#x, want %#x", after, words[0], want)
	}
	returnedWords := min(int(optlen)/4, len(words))
	for i := 1; i < returnedWords; i++ {
		if words[i] != 0 {
			return fmt.Errorf("NETLINK_LIST_MEMBERSHIPS after %s word[%d] = %#x, want 0", after, i, words[i])
		}
	}
	return nil
}

// checkRouteGroupDelivery adds an address to a bridge in an isolated network
// namespace. That sends RTM_NEWADDR to RTNLGRP_IPV4_IFADDR. The check verifies
// delivery on a socket bound as Chromium binds it, with RTNLGRP_NOTIFY set.
func checkRouteGroupDelivery() error {
	return inNewThreadNamespace(unix.CLONE_NEWNET, runRouteGroupDeliveryInNetns)
}

func runRouteGroupDeliveryInNetns() error {
	fd, err := newRouteSocket()
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: chromiumRouteGroups}); err != nil {
		return fmt.Errorf("bind(nl_groups=%#x): %w", chromiumRouteGroups, err)
	}

	if err := checkNotifyGroupBroadcast(fd); err != nil {
		return err
	}

	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "grpbr0"}}
	if err := netlink.LinkAdd(bridge); err != nil {
		return fmt.Errorf("LinkAdd(grpbr0): %w", err)
	}
	defer func() { _ = netlink.LinkDel(bridge) }()

	link, err := netlink.LinkByName("grpbr0")
	if err != nil {
		return fmt.Errorf("LinkByName(grpbr0): %w", err)
	}
	wantIndex := uint32(link.Attrs().Index)

	addr, err := netlink.ParseAddr("10.201.0.1/24")
	if err != nil {
		return err
	}
	wantIP := addr.IP.To4()

	if err := netlink.AddrAdd(link, addr); err != nil {
		return fmt.Errorf("AddrAdd(grpbr0): %w", err)
	}

	var seen []uint16
	buf := make([]byte, 1<<14)
	deadline := time.Now().Add(groupEventWait)

	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("no matching RTM_NEWADDR within %v on a socket bound with nl_groups=%#x, saw message types %v", groupEventWait, chromiumRouteGroups, seen)
		}
		timeout := unix.NsecToTimeval(remaining.Nanoseconds())
		if timeout.Sec == 0 && timeout.Usec == 0 {
			timeout.Usec = 1
		}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
			return fmt.Errorf("SO_RCVTIMEO: %w", err)
		}

		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return fmt.Errorf("no matching RTM_NEWADDR within %v on a socket bound with nl_groups=%#x, saw message types %v", groupEventWait, chromiumRouteGroups, seen)
		}
		if err != nil {
			return fmt.Errorf("recvfrom: %w", err)
		}

		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("parse the netlink message: %w", err)
		}

		for _, m := range msgs {
			if matchesNewAddr(m, wantIndex, wantIP) {
				return nil
			}
			seen = append(seen, m.Header.Type)
		}
	}
}

// checkNotifyGroupBroadcast verifies that a CAP_NET_ADMIN sender can broadcast
// to RTNLGRP_NOTIFY and reach a socket subscribed to that group.
func checkNotifyGroupBroadcast(receiver int) error {
	sender, err := newRouteSocket()
	if err != nil {
		return err
	}
	defer unix.Close(sender)

	const notifySeq uint32 = 77
	msg := make([]byte, unix.SizeofNlMsghdr)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], unix.NLMSG_NOOP)
	binary.NativeEndian.PutUint32(msg[8:12], notifySeq)

	if err := unix.Sendto(sender, msg, 0, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_NOTIFY,
	}); err != nil {
		return fmt.Errorf("sendto(nl_groups=RTMGRP_NOTIFY): %w", err)
	}

	buf := make([]byte, 1<<12)
	deadline := time.Now().Add(groupEventWait)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("no NLMSG_NOOP broadcast on RTNLGRP_NOTIFY within %v", groupEventWait)
		}
		timeout := unix.NsecToTimeval(remaining.Nanoseconds())
		if timeout.Sec == 0 && timeout.Usec == 0 {
			timeout.Usec = 1
		}
		if err := unix.SetsockoptTimeval(receiver, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
			return fmt.Errorf("SO_RCVTIMEO: %w", err)
		}

		n, _, err := unix.Recvfrom(receiver, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return fmt.Errorf("no NLMSG_NOOP broadcast on RTNLGRP_NOTIFY within %v", groupEventWait)
		}
		if err != nil {
			return fmt.Errorf("recvfrom(RTNLGRP_NOTIFY): %w", err)
		}

		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("parse RTNLGRP_NOTIFY broadcast: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Type == unix.NLMSG_NOOP && m.Header.Seq == notifySeq {
				return nil
			}
		}
	}
}

// matchesNewAddr reports whether m is an IPv4 RTM_NEWADDR for wantIndex and
// wantIP.
func matchesNewAddr(m syscall.NetlinkMessage, wantIndex uint32, wantIP []byte) bool {
	if m.Header.Type != unix.RTM_NEWADDR || len(m.Data) < unix.SizeofIfAddrmsg {
		return false
	}
	ifa := nl.DeserializeIfAddrmsg(m.Data)
	if ifa.Family != unix.AF_INET || ifa.Index != wantIndex {
		return false
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&m)
	if err != nil {
		return false
	}
	for _, a := range attrs {
		if (a.Attr.Type == unix.IFA_LOCAL || a.Attr.Type == unix.IFA_ADDRESS) && bytes.Equal(a.Value, wantIP) {
			return true
		}
	}
	return false
}

func newRouteSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, fmt.Errorf("socket(NETLINK_ROUTE): %w", err)
	}

	return fd, nil
}
