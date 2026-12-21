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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/syserr"
)

// androidRouteGroupMax is the highest multicast group of NETLINK_ROUTE in
// Linux 6.12, the kernel of Android 16 (RTNLGRP_STATS).
const androidRouteGroupMax = 36

// bindGroupsForGuest returns the multicast groups that a bind joins.
// An Android route socket joins only the supported groups. The bind accepts
// and ignores a group without events. Other guests keep every group.
func bindGroupsForGuest(android bool, protocol int, groups uint64) uint64 {
	if !android || protocol != linux.NETLINK_ROUTE {
		return groups
	}
	return groups & supportedGroups
}

// membershipForGuest decides a membership request for group. If done is true,
// the caller returns err and changes nothing. If done is false, the caller runs
// the present code.
func membershipForGuest(android bool, protocol int, group uint32) (done bool, err *syserr.Error) {
	if !android || protocol != linux.NETLINK_ROUTE {
		return false, nil
	}
	if group == 0 || group > androidRouteGroupMax {
		return true, syserr.ErrInvalidArgument
	}
	// An Android guest accepts an unsupported group and sends no events for it.
	if (uint64(1)<<(group-1))&supportedGroups == 0 {
		return true, nil
	}
	return false, nil
}

// soTimestampForGuest returns the result of setsockopt SO_TIMESTAMP for an
// option of optLen bytes. An Android guest accepts the option. The flag is
// stored, and it has no other effect. Linux also adds no timestamp control
// message to a netlink message, so a receiver sees the same result. Other
// guests keep the present result, ENOPROTOOPT.
func soTimestampForGuest(android bool, optLen int) *syserr.Error {
	if !android {
		return syserr.ErrProtocolNotAvailable
	}
	if optLen < sizeOfInt32 {
		return syserr.ErrInvalidArgument
	}
	return nil
}

// androidGuest reports whether t runs in an Android guest. A caller without a
// task, such as a unit test of the upstream socket, passes nil and gets false.
func androidGuest(t *kernel.Task) bool {
	return t != nil && t.Kernel().AndroidGuest()
}

// bindGroupsXplat returns the groups that a bind of s joins on the guest of t.
func (s *Socket) bindGroupsXplat(t *kernel.Task, groups uint64) uint64 {
	return bindGroupsForGuest(androidGuest(t), s.Protocol(), groups)
}

// membershipXplat decides a membership request of s on the guest of t.
// See membershipForGuest.
func (s *Socket) membershipXplat(t *kernel.Task, group uint32) (bool, *syserr.Error) {
	return membershipForGuest(androidGuest(t), s.Protocol(), group)
}

// setTimestampXplat sets SO_TIMESTAMP on the guest of t. See
// soTimestampForGuest. An accepted option stores its first int, as Linux
// stores it: any nonzero value sets the flag.
func (s *Socket) setTimestampXplat(t *kernel.Task, opt []byte) *syserr.Error {
	android := androidGuest(t)
	if err := soTimestampForGuest(android, len(opt)); err != nil || !android {
		return err
	}
	var flag primitive.Int32
	flag.UnmarshalBytes(opt[:sizeOfInt32])
	s.soTimestamp.Store(flag != 0)
	return nil
}

// getTimestampXplat returns the SO_TIMESTAMP flag as an int on the guest of t.
// An Android guest returns the stored flag, 0 or 1. Other guests keep the
// present result, ENOPROTOOPT.
func (s *Socket) getTimestampXplat(t *kernel.Task) (marshal.Marshallable, *syserr.Error) {
	if !androidGuest(t) {
		return nil, syserr.ErrProtocolNotAvailable
	}
	var flag primitive.Int32
	if s.soTimestamp.Load() {
		flag = 1
	}
	return &flag, nil
}

// joinGroupsXplat joins the multicast groups of a bind on the guest of t.
// An Android guest lets a uevent socket join any group mask. The socket stores
// the mask and joins the table, so Broadcast reaches it. Other sockets and
// other guests call joinGroups with the groups of bindGroupsXplat.
//
// preconditions: the netlink multicast table is locked.
func (s *Socket) joinGroupsXplat(t *kernel.Task, groups uint64) *syserr.Error {
	if !androidGuest(t) || s.Protocol() != linux.NETLINK_KOBJECT_UEVENT {
		return s.joinGroups(s.bindGroupsXplat(t, groups))
	}
	oldGroups := s.groups.Load()
	s.groups.Store(groups)
	if oldGroups == 0 && groups != 0 {
		s.netns.NetlinkMcastTable().AddSocket(s)
	} else if oldGroups != 0 && groups == 0 {
		s.netns.NetlinkMcastTable().RemoveSocket(s)
	}
	return nil
}
