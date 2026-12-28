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

package nftables

import (
	"net/netip"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// OriginalDst returns the destination that a connection had before a rule
// changed it, for SO_ORIGINAL_DST.
func (nf *NFTables) OriginalDst(id stack.TransportEndpointID, netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber) (netip.Addr, uint16, tcpip.Error) {
	if nf.connTrack == nil {
		return netip.Addr{}, 0, &tcpip.ErrNoSuchFile{}
	}
	return nf.connTrack.OriginalDst(id, netProto, transProto)
}
