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

import "z.gfire.dev/gvx/pkg/abi/linux"

// silentGroups holds the rtnetlink groups that a socket may join although the
// sentry sends them no message. No Linux kernel code sends to them either. A
// process with CAP_NET_ADMIN can still send to them, as on Linux, so a member
// keeps its bit. A group that the Linux kernel does send to stays out of this
// set, so a join does not hide a gap.
const silentGroups = 1 << (linux.RTNLGRP_NOTIFY - 1)

// joinableGroups holds every group that bind(2), NETLINK_ADD_MEMBERSHIP, and
// NETLINK_DROP_MEMBERSHIP accept: the groups that carry events and the silent
// ones.
const joinableGroups = supportedGroups | silentGroups
