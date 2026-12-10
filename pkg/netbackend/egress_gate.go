// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package netbackend

import (
	"context"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/outputgate"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// egressGateLimit is the largest amount of packet data, in bytes, that the
// gate of one eth0 link holds. The link drops a packet that does not fit, as a
// full transmit queue does. TCP sends such a packet again.
const egressGateLimit = 4 << 20

// gatedLink is the eth0 link of a guest stack behind an output gate. Every
// packet that the guest stack sends to the outside passes WritePackets of this
// type. While a promise of a volume waits, the link holds the packet, and the
// sender continues. The gate sends the packet when the promise is durable.
//
// The link holds its own reference to a packet. The stack does not change a
// packet after it gave the packet to a link, as its own transmit queue
// (the fifo queueing discipline) also relies on.
type gatedLink struct {
	stack.LinkEndpoint
	q *outputgate.Queue[*stack.PacketBuffer]

	// dropped counts the packets that the link did not send: the queue was
	// full, or the gate failed or closed.
	dropped atomic.Uint64
}

// gateEgress puts ep behind g. Without a gate it returns ep.
func gateEgress(ep stack.LinkEndpoint, g *outputgate.Gate) stack.LinkEndpoint {
	if g == nil {
		return ep
	}
	l := &gatedLink{LinkEndpoint: ep}
	l.q = outputgate.NewQueue(g, egressGateLimit, l.release, l.drop)
	return l
}

// FlushEgress blocks until the gate of eth0 in s sent or dropped every packet
// that it holds. The owner of the stack calls it before it reports the end of
// the guest, so the last packets of the guest leave first. It returns nil for
// a stack without a gated eth0 link.
func FlushEgress(ctx context.Context, s *stack.Stack) error {
	if s == nil {
		return nil
	}
	l, ok := s.GetLinkEndpointByName(Eth0NICName).(*gatedLink)
	if !ok {
		return nil
	}
	return l.q.Flush(ctx)
}

// release sends a held packet and gives up the reference of the queue.
func (l *gatedLink) release(pkt *stack.PacketBuffer) {
	l.writeOne(pkt)
	pkt.DecRef()
}

// drop gives up the reference of the queue to a packet that never leaves.
func (l *gatedLink) drop(pkt *stack.PacketBuffer) {
	l.dropped.Add(1)
	pkt.DecRef()
}

func (l *gatedLink) writeOne(pkt *stack.PacketBuffer) {
	var one stack.PacketBufferList
	one.PushBack(pkt)
	// The sender of a held packet returned long ago, so an error of the link
	// has no receiver. A link that cannot send drops the packet.
	_, _ = l.LinkEndpoint.WritePackets(one)
}

// WritePackets implements stack.LinkEndpoint.WritePackets. It reports a held
// packet and a dropped packet as sent, as a link with a transmit queue does.
func (l *gatedLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if l.q.Idle() {
		return l.LinkEndpoint.WritePackets(pkts)
	}
	for _, pkt := range pkts.AsSlice() {
		// The queue can send the packet before Send returns, so the reference
		// of the queue exists first.
		pkt.IncRef()
		switch l.q.Send(pkt, pkt.Size()) {
		case outputgate.Held:
		case outputgate.Pass:
			// The queue is empty and no promise waits now, so this packet
			// follows every packet that the queue held.
			l.writeOne(pkt)
			pkt.DecRef()
		default:
			l.drop(pkt)
		}
	}
	return pkts.Len(), nil
}
