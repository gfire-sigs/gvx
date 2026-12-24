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
	"context"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

// NATRelayOwner identifies a private NAT endpoint. The forwarder sets its owner
// before it registers the endpoint or sends the first SYN-ACK.
func (e *Endpoint) NATRelayOwner() *stack.NATRelayOwner {
	owner, _ := e.owner.(*stack.NATRelayOwner)
	return owner
}

// ReopenTimeWaitForForwarder closes a TIME_WAIT endpoint so a transport
// forwarder without a listening socket can accept a new SYN on the same
// 4-tuple. It returns true when the endpoint transitioned out of StateTimeWait.
//
// +checklocksexclude:e.segmentQueue.mu
func (e *Endpoint) ReopenTimeWaitForForwarder() bool {
	if e.EndpointState() != StateTimeWait {
		return false
	}
	e.mu.Lock()
	if e.EndpointState() != StateTimeWait {
		e.mu.Unlock()
		return false
	}
	e.segmentQueue.freeze()
	for {
		s := e.segmentQueue.dequeue()
		if s == nil {
			break
		}
		s.DecRef()
	}
	e.transitionToStateCloseLocked()
	e.mu.Unlock()
	e.waiterQueue.Notify(waiter.EventHUp | waiter.EventErr | waiter.ReadableEvents | waiter.WritableEvents)
	return true
}

// CreateNATRelayEndpoint starts a handshake for an admitted private NAT flow.
// Cancellation aborts the handshake. The caller must still complete the request.
func (r *ForwarderRequest) CreateNATRelayEndpoint(ctx context.Context, queue *waiter.Queue) (tcpip.Endpoint, tcpip.Error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.segment == nil {
		return nil, &tcpip.ErrInvalidEndpointState{}
	}
	if ctx.Err() != nil {
		return nil, &tcpip.ErrAborted{}
	}

	owner := r.segment.pkt.NATInput().RelayOwner()
	ep, err := r.forwarder.performHandshakeCancelable(r.segment, r.synOptions, queue, owner, ctx.Done())
	if err != nil {
		return nil, err
	}
	return ep, nil
}

// performHandshakeCancelable copies upstream (*Forwarder).performHandshake
// as of 06fa0e486e, with owner assignment and cancellation.
func (f *Forwarder) performHandshakeCancelable(s *segment, opts header.TCPSynOptions, queue *waiter.Queue, owner tcpip.PacketOwner, cancel <-chan struct{}) (*Endpoint, tcpip.Error) {
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	queue.EventRegister(&waitEntry)
	defer queue.EventUnregister(&waitEntry)

	isn := generateSecureISN(s.id, f.listen.stack.Clock(), f.listen.protocol.seqnumSecret)
	route, err := f.listen.findReplyRoute(s)
	if err != nil {
		return nil, err
	}
	child := f.listen.createConnectingEndpoint(s, route, opts, nil /* listener */, queue)
	child.owner = owner
	if _, err := child.startPassiveHandshake(isn, s.sequenceNumber, opts, nil /* listener */, 0 /* deferAccept */); err != nil {
		return nil, err
	}

	select {
	case <-notifyCh:
	case <-cancel:
	}
	// If both are ready, cancellation wins even if the child just connected.
	select {
	case <-cancel:
		child.Abort()
		return nil, &tcpip.ErrAborted{}
	default:
	}

	child.mu.Lock()
	if !child.EndpointState().connected() {
		child.stack.Stats().TCP.FailedConnectionAttempts.Increment()
		child.stats.FailedConnectionAttempts.Increment()
		child.h = nil
		child.mu.Unlock()
		child.Close()
		child.notifyAborted()
		child.drainClosingSegmentQueue()
		err := child.LastError()
		if err == nil {
			err = &tcpip.ErrConnectionAborted{}
		}
		return nil, err
	}

	child.isConnectNotified = true
	child.rcv.RcvWndScale = child.h.effectiveRcvWndScale()
	child.h = nil
	child.mu.Unlock()
	return child, nil
}

// CompleteNATRejection admits the retained SYN as packet-only traffic before
// sending a rejection. A nil reply sends a TCP reset. The caller gives up
// ownership of the request, even when the meter drops the SYN.
func (r *ForwarderRequest) CompleteNATRejection(reply func(stack.TransportEndpointID)) {
	syn := r.segment.pkt
	input := syn.NATInput()
	complete := func() {
		if reply != nil {
			reply(r.ID())
		}
		r.Complete(reply == nil)
	}
	if input == nil {
		complete()
		return
	}
	var completed bool
	input.AdmitWithRelease(syn, func(*stack.PacketBuffer) {
		completed = true
		complete()
	}, func() {
		if !completed {
			r.Complete(false)
		}
	})
}
