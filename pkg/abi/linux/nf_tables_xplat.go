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

// Netlink attributes of the redir expression, from
// include/uapi/linux/netfilter/nf_tables.h.
const (
	NFTA_REDIR_UNSPEC uint16 = iota
	NFTA_REDIR_REG_PROTO_MIN
	NFTA_REDIR_REG_PROTO_MAX
	NFTA_REDIR_FLAGS
)

// Netlink attributes of the reject expression, from
// include/uapi/linux/netfilter/nf_tables.h.
const (
	NFTA_REJECT_UNSPEC uint16 = iota
	NFTA_REJECT_TYPE
	NFTA_REJECT_ICMP_CODE
)

// Values of NFTA_REJECT_TYPE.
const (
	NFT_REJECT_ICMP_UNREACH = iota
	NFT_REJECT_TCP_RST
	NFT_REJECT_ICMPX_UNREACH
)

// Values of NFTA_REJECT_ICMP_CODE for NFT_REJECT_ICMPX_UNREACH.
const (
	NFT_REJECT_ICMPX_NO_ROUTE = iota
	NFT_REJECT_ICMPX_PORT_UNREACH
	NFT_REJECT_ICMPX_HOST_UNREACH
	NFT_REJECT_ICMPX_ADMIN_PROHIBITED
)
