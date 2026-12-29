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

package netstack

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/syserr"
)

// packetOptioner is a packet endpoint with PACKET_VNET_HDR and PACKET_FANOUT.
type packetOptioner interface {
	SetVnetHdr(on bool) error
	VnetHdr() bool
	JoinFanout(v uint32) error
	Fanout() uint32
}

// setPacketOption sets PACKET_VNET_HDR or PACKET_FANOUT.
func setPacketOption(ep commonEndpoint, name int, optVal []byte) *syserr.Error {
	o, ok := ep.(packetOptioner)
	if !ok {
		return syserr.ErrNotSupported
	}
	if len(optVal) < sizeOfInt32 {
		return syserr.ErrInvalidArgument
	}
	v := hostarch.ByteOrder.Uint32(optVal)
	if name == linux.PACKET_VNET_HDR {
		return syserr.FromError(o.SetVnetHdr(v != 0))
	}
	return syserr.FromError(o.JoinFanout(v))
}

// getPacketOption returns PACKET_VNET_HDR or PACKET_FANOUT.
func getPacketOption(ep commonEndpoint, name int) (marshal.Marshallable, *syserr.Error) {
	o, ok := ep.(packetOptioner)
	if !ok {
		return nil, syserr.ErrProtocolNotAvailable
	}
	v := o.Fanout()
	if name == linux.PACKET_VNET_HDR {
		v = 0
		if o.VnetHdr() {
			v = 1
		}
	}
	p := primitive.Uint32(v)
	return &p, nil
}
