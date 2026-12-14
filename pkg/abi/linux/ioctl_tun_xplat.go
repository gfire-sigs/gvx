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

// Additional /dev/net/tun ioctl numbers, flags, and offload bits from
// uapi/linux/if_tun.h.

// /dev/net/tun ioctl request numbers from uapi/linux/if_tun.h.
var (
	TUNGETFEATURES  = IOR('T', 207, 4)
	TUNSETOFFLOAD   = IOW('T', 208, 4)
	TUNGETVNETHDRSZ = IOR('T', 215, 4)
	TUNSETVNETHDRSZ = IOW('T', 216, 4)
	TUNSETQUEUE     = IOW('T', 217, 4)
)

// TUN flags and offload bits from uapi/linux/if_tun.h.
const (
	IFF_MULTI_QUEUE  = 0x0100
	IFF_ATTACH_QUEUE = 0x0200
	IFF_DETACH_QUEUE = 0x0400
	IFF_VNET_HDR     = 0x4000

	TUN_F_CSUM    = 0x01
	TUN_F_TSO4    = 0x02
	TUN_F_TSO6    = 0x04
	TUN_F_TSO_ECN = 0x08
	TUN_F_UFO     = 0x10
	TUN_F_USO4    = 0x20
	TUN_F_USO6    = 0x40
)
