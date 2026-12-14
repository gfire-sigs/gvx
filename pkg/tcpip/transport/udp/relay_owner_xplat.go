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

package udp

import "z.gfire.dev/gvx/pkg/tcpip/stack"

// NATRelayOwner identifies an endpoint created by the private NAT relay.
func (e *endpoint) NATRelayOwner() *stack.NATRelayOwner {
	owner, _ := e.net.PacketOwner().(*stack.NATRelayOwner)
	return owner
}

// Release drops the retained datagram if CreateEndpoint has not consumed it.
// It does not change the handler's ICMP disposition.
func (r *ForwarderRequest) Release() {
	if r.pkt != nil {
		r.pkt.DecRef()
		r.pkt = nil
	}
}

// LocalPortRejections counts writes that found no UDP receiver during inline
// local IPv4 delivery (PacketLoop or OUTPUT DNAT; excludes loopback-NIC link
// delivery). With one writer, a change identifies that write.
func (e *endpoint) LocalPortRejections() uint64 {
	return e.net.LocalPortRejections()
}
