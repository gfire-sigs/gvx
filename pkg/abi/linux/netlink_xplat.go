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

// Netlink ACK flags from uapi/linux/netlink.h that gvx adds alongside
// netlink.go without modifying the upstream file.
const (
	// NLM_F_CAPPED indicates that an NLMSG_ERROR reply echoes only the
	// 16-byte request header and omits the request payload.
	NLM_F_CAPPED = 0x100

	// NLM_F_ACK_TLVS indicates that extended ACK attributes follow the echoed
	// request in an NLMSG_ERROR reply.
	NLM_F_ACK_TLVS = 0x200
)

// Bridge port netlink attributes and states from uapi/linux/if_link.h and
// uapi/linux/if_bridge.h.
const (
	IFLA_BRPORT_STATE    = 1
	IFLA_BRPORT_MODE     = 4
	IFLA_BRPORT_ISOLATED = 33

	BR_STATE_FORWARDING = 3
)

// RTNetlink multicast groups from uapi/linux/rtnetlink.h.
const (
	RTNLGRP_NOTIFY    = 2
	RTNLGRP_IPV4_RULE = 8
	RTNLGRP_IPV6_RULE = 19
)
