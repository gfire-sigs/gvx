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

package packet

import (
	"weak"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/tun"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// This file has PACKET_VNET_HDR and PACKET_FANOUT. A nested runsc needs both
// for the packet socket of its link.

const (
	// fanoutTypeMax is PACKET_FANOUT_QM, the last type that needs no program.
	fanoutTypeMax = 5
	// fanoutUniqueID is PACKET_FANOUT_FLAG_UNIQUEID in the upper half of the
	// option value.
	fanoutUniqueID = 0x2000
	// fanoutFlags are the flags ROLLOVER, UNIQUEID, IGNORE_OUTGOING, and DEFRAG.
	fanoutFlags = 0xf000
	// fanoutJoined marks a stored option value, because the value 0 is valid.
	fanoutJoined = 1 << 32
)

// packetOptions has the options of a packet socket that this file serves.
//
// +stateify savable
type packetOptions struct {
	vnetHdr atomicbitops.Uint32
	// fanout is the option value with fanoutJoined, or 0 outside a group.
	fanout atomicbitops.Uint64
}

// SetVnetHdr turns PACKET_VNET_HDR on or off. Then each frame of the socket
// starts with a virtio_net_hdr.
func (ep *endpoint) SetVnetHdr(on bool) error {
	if ep.cooked {
		return linuxerr.EINVAL
	}
	if ep.GetPacketMMapEndpoint() != nil {
		return linuxerr.EBUSY
	}
	v := uint32(0)
	if on {
		v = 1
	}
	ep.vnetHdr.Store(v)
	return nil
}

// VnetHdr reports whether PACKET_VNET_HDR is on.
func (ep *endpoint) VnetHdr() bool {
	return ep.vnetHdr.Load() != 0
}

// prependVnetHdr puts a zero virtio_net_hdr before a received frame. It says
// that the frame is complete.
func (ep *endpoint) prependVnetHdr(b *buffer.Buffer) {
	if ep.VnetHdr() {
		_ = b.Prepend(buffer.NewViewWithData(make([]byte, header.VirtioNetHeaderSize)))
	}
}

func (ep *endpoint) maxWriteSize() int {
	if ep.VnetHdr() {
		return tun.MaxVnetFrameSize
	}
	return header.DatagramMaximumSize
}

// writeVnet sends the frames that payload stands for.
func (ep *endpoint) writeVnet(nicID tcpip.NICID, proto tcpip.NetworkProtocolNumber, payload buffer.Buffer, mark uint32) tcpip.Error {
	defer payload.Release()
	var writeErr tcpip.Error
	if err := tun.SplitVnetFrame(payload.Flatten(), func(frame []byte) {
		if writeErr == nil {
			writeErr = ep.stack.WriteRawPacketWithMark(nicID, proto, buffer.MakeWithData(frame), mark)
		}
	}); err != nil {
		return &tcpip.ErrInvalidOptionValue{}
	}
	return writeErr
}

// fanoutTable has the fanout groups of a stack with their member. The pointers
// are weak, because an endpoint refers to its stack. A restored socket keeps
// its option value but does not reserve its identifier.
type fanoutTable struct {
	mu sync.Mutex
	// +checklocks:mu
	members map[uint16]weak.Pointer[endpoint]
	// +checklocks:mu
	next uint16
}

// fanoutTables has a table for each stack, so that sandboxes in one process
// share neither groups nor identifiers.
var fanoutTables weakmap.Map[stack.Stack, *fanoutTable]

// JoinFanout runs PACKET_FANOUT with the option value v. A group has one
// member, which receives every packet. A second member gets ENOSPC, the error
// of Linux for a full group.
func (ep *endpoint) JoinFanout(v uint32) error {
	kind, flags := v>>16&0xff, v>>16&0xff00
	if kind > fanoutTypeMax || flags&^fanoutFlags != 0 {
		return linuxerr.EINVAL
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.closed {
		return linuxerr.EINVAL
	}
	if ep.fanout.Load() != 0 {
		return linuxerr.EALREADY
	}
	table, _ := fanoutTables.LoadOrStore(ep.stack, func() *fanoutTable {
		return &fanoutTable{members: make(map[uint16]weak.Pointer[endpoint])}
	})
	table.mu.Lock()
	defer table.mu.Unlock()
	id := uint16(v)
	if flags&fanoutUniqueID != 0 {
		if id != 0 {
			return linuxerr.EINVAL
		}
		for range 1 << 16 {
			id = table.next
			table.next++
			if table.members[id].Value() == nil {
				break
			}
		}
	}
	if table.members[id].Value() != nil {
		return linuxerr.ENOSPC
	}
	table.members[id] = weak.Make(ep)
	v = uint32(id) | (kind|flags&^fanoutUniqueID)<<16
	ep.fanout.Store(fanoutJoined | uint64(v))
	return nil
}

// Fanout returns the value of PACKET_FANOUT, or 0 outside a group.
func (ep *endpoint) Fanout() uint32 {
	return uint32(ep.fanout.Load())
}

func (ep *endpoint) leaveFanout() {
	v := ep.fanout.Swap(0)
	if v == 0 {
		return
	}
	table, ok := fanoutTables.Load(ep.stack)
	if !ok {
		return
	}
	table.mu.Lock()
	defer table.mu.Unlock()
	if table.members[uint16(v)] == weak.Make(ep) {
		delete(table.members, uint16(v))
	}
}
