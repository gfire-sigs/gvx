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

package network

import "z.gfire.dev/gvx/pkg/tcpip"

// PacketOwner returns the current owner of transmitted packets.
func (e *Endpoint) PacketOwner() tcpip.PacketOwner {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.owner
}

// LocalPortRejections counts UDP writes that found no receiver during inline
// local IPv4 delivery (PacketLoop or OUTPUT DNAT; excludes loopback-NIC link
// delivery).
func (e *Endpoint) LocalPortRejections() uint64 {
	return e.localPortRejections.Value()
}
