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

package tcp

import (
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// findReplyRouteFor is upstream findReplyRoute plus the listener's SO_MARK
// and SO_BINDTODEVICE, so SYN-ACKs follow policy routing like other replies.
func (l *listenContext) findReplyRouteFor(s *segment, listener *Endpoint) (*stack.Route, tcpip.Error) {
	flow := stack.RouteFlow{Mark: listener.ops.GetMark()}
	nicID := s.pkt.NICID
	if btd := tcpip.NICID(listener.ops.GetBindToDevice()); btd != 0 {
		flow.BoundToDevice = true
		nicID = btd
	}
	net := s.pkt.Network()
	return l.stack.FindRouteFlow(flow, nicID, net.DestinationAddress(), net.SourceAddress(), s.pkt.NetworkProtocolNumber, false /* multicastLoop */)
}
