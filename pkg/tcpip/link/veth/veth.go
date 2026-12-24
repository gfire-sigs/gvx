// Copyright 2024 The gVisor Authors.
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

// Package veth provides the implementation of virtual ethernet device pair.
package veth

import (
	"context"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// DefaultBacklogSize is the default size of a veth device's buffer.
const DefaultBacklogSize = 1000

var _ stack.LinkEndpoint = (*Endpoint)(nil)
var _ stack.PausableLinkEndpoint = (*Endpoint)(nil)
var _ stack.GSOEndpoint = (*Endpoint)(nil)

// +stateify savable
type veth struct {
	mu vethRWMutex `state:"nosave"`

	// +checklocks:mu
	closed bool

	// paused is true after pause or load, until resume starts a new worker.
	// While paused and closed are both false, a worker runs and stop is
	// open.
	//
	// +checklocks:mu
	paused bool `state:"nosave"`

	// backlogQueue holds the packets for the worker to deliver. It is never
	// closed.
	backlogQueue chan vethPacket `state:"nosave"`

	// stop is closed to tell the current worker to exit.
	//
	// +checklocks:mu
	stop chan struct{} `state:"nosave"`

	// done is closed when no worker runs.
	//
	// +checklocks:mu
	done chan struct{} `state:"nosave"`

	// +checklocks:mu
	mtu uint32

	endpoints [2]Endpoint
}

// worker delivers the packets in q until stop is closed. It closes done when
// it exits.
func worker(q <-chan vethPacket, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		default:
		}
		// Receive from q alone while it has packets, because a select on
		// two channels costs more for each packet.
		var t vethPacket
		select {
		case t = <-q:
		default:
			select {
			case <-stop:
				return
			case t = <-q:
			}
		}
		t.e.InjectInbound(t.protocol, t.pkt)
		t.pkt.DecRef()
	}
}

// startWorkerLocked starts a new worker.
//
// +checklocks:v.mu
func (v *veth) startWorkerLocked() {
	v.stop = make(chan struct{})
	v.done = make(chan struct{})
	go worker(v.backlogQueue, v.stop, v.done)
}

// pause stops the worker and waits for it to exit. The packets that stay in
// backlogQueue are delivered after resume.
//
// The caller must not hold a lock that the inbound delivery path can acquire
// (such as Stack.mu or BridgeEndpoint.mu).
//
// +checklocksexclude:v.mu
func (v *veth) pause() {
	v.mu.Lock()
	// stop is open only while a worker runs, that is, while closed and
	// paused are both false. Otherwise an earlier pause or close already
	// closed stop, or stop is nil after load.
	if !v.closed && !v.paused {
		close(v.stop)
	}
	v.paused = true
	done := v.done
	v.mu.Unlock()
	<-done
}

// resume starts a new worker if pause stopped the worker. It does not start a
// worker on a loaded veth, which has no backlog queue.
//
// +checklocksexclude:v.mu
func (v *veth) resume() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || !v.paused || v.backlogQueue == nil {
		return
	}
	v.paused = false
	v.startWorkerLocked()
}

// close shuts down both endpoints. It tells the worker to exit, discards the
// queued packets, and then calls the close callbacks. It does not wait for the
// worker to exit.
//
// The caller must not hold the mutex of either endpoint. checklocks cannot
// name those mutexes through the endpoints array.
//
// +checklocksexclude:v.mu
func (v *veth) close() {
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return
	}
	v.closed = true
	if !v.paused {
		close(v.stop)
	}
	v.mu.Unlock()

	v.discardQueue()

	for i := range v.endpoints {
		e := &v.endpoints[i]
		e.mu.Lock()
		action := e.onCloseAction
		e.onCloseAction = nil
		e.mu.Unlock()
		if action != nil {
			action()
		}
	}
}

// discardQueue releases the queued packets. It stops when the queue is empty
// and does not wait for the worker, which can take packets until it sees
// stop. The caller must set closed first, so that WritePackets does not add
// packets.
func (v *veth) discardQueue() {
	for {
		select {
		case t := <-v.backlogQueue:
			t.pkt.DecRef()
		default:
			return
		}
	}
}

// afterLoad is invoked by stateify. A loaded veth has no backlog queue, so
// WritePackets fails with ErrNoBufferSpace and resume does not start a worker.
//
// +checklocksexclude:v.mu
func (v *veth) afterLoad(context.Context) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.paused = true
	v.done = make(chan struct{})
	close(v.done)
}

// +stateify savable
type vethPacket struct {
	e        *Endpoint
	protocol tcpip.NetworkProtocolNumber
	pkt      *stack.PacketBuffer
}

// Endpoint is link layer endpoint that redirects packets to a pair veth endpoint.
//
// +stateify savable
type Endpoint struct {
	peer *Endpoint

	veth *veth

	mu endpointRWMutex `state:"nosave"`
	// +checklocks:mu
	dispatcher stack.NetworkDispatcher
	// linkAddr is the local address of this endpoint.
	//
	// +checklocks:mu
	linkAddr tcpip.LinkAddress
	// +checklocks:mu
	onCloseAction func() `state:"nosave"`
}

// NewPair creates a new veth pair.
func NewPair(mtu, backlogQueueSize uint32) (*Endpoint, *Endpoint) {
	v := &veth{
		backlogQueue: make(chan vethPacket, backlogQueueSize),
		mtu:          mtu,
		endpoints: [2]Endpoint{
			{
				linkAddr: tcpip.GetRandMacAddr(),
			},
			{
				linkAddr: tcpip.GetRandMacAddr(),
			},
		},
	}
	a := &v.endpoints[0]
	b := &v.endpoints[1]
	a.peer = b
	b.peer = a
	a.veth = v
	b.veth = v
	v.mu.Lock()
	v.startWorkerLocked()
	v.mu.Unlock()
	return a, b
}

// Close closes e. Later writes drop their packets. The pending packets are
// discarded, except for at most one that the worker already took. Close may be
// called concurrently with WritePackets.
//
// +checklocksexclude:e.veth.mu
// +checklocksexclude:e.mu
// +checklocksexclude:e.peer.mu
func (e *Endpoint) Close() {
	e.veth.close()
}

// InjectInbound injects an inbound packet. If the endpoint is not attached, the
// packet is not delivered.
//
// +checklocksexclude:e.mu
func (e *Endpoint) InjectInbound(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	e.mu.RLock()
	d := e.dispatcher
	e.mu.RUnlock()
	if d != nil {
		d.DeliverNetworkPacket(protocol, pkt)
	}
}

// Attach saves the stack network-layer dispatcher for use later when packets
// are injected.
//
// +checklocksexclude:e.mu
func (e *Endpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dispatcher = dispatcher
}

// IsAttached implements stack.LinkEndpoint.IsAttached.
//
// +checklocksexclude:e.mu
func (e *Endpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatcher != nil
}

// MTU implements stack.LinkEndpoint.MTU.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) MTU() uint32 {
	e.veth.mu.RLock()
	defer e.veth.mu.RUnlock()
	return e.veth.mtu
}

// SetMTU implements stack.LinkEndpoint.SetMTU.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) SetMTU(mtu uint32) {
	e.veth.mu.Lock()
	defer e.veth.mu.Unlock()
	e.veth.mtu = mtu
}

// Capabilities implements stack.LinkEndpoint.Capabilities.
func (e *Endpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload | stack.CapabilitySaveRestore | stack.CapabilityTXChecksumOffload
}

// GSOMaxSize implements stack.GSOEndpoint.
func (*Endpoint) GSOMaxSize() uint32 {
	return tcpip.GVisorGSOMaxSize
}

// SupportedGSO implements stack.GSOEndpoint.
func (e *Endpoint) SupportedGSO() stack.SupportedGSO {
	return stack.GVisorGSOSupported
}

// MaxHeaderLength returns the maximum size of the link layer header. Given it
// doesn't have a header, it just returns 0.
func (*Endpoint) MaxHeaderLength() uint16 {
	return 0
}

// LinkAddress returns the link address of this endpoint.
//
// +checklocksexclude:e.mu
func (e *Endpoint) LinkAddress() tcpip.LinkAddress {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.linkAddr
}

// SetLinkAddress implements stack.LinkEndpoint.SetLinkAddress.
//
// +checklocksexclude:e.mu
func (e *Endpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.linkAddr = addr
}

// WritePackets stores outbound packets into the channel.
// Multiple concurrent calls are permitted.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.veth.mu.RLock()
	defer e.veth.mu.RUnlock()

	if e.veth.closed {
		return 0, nil
	}

	n := 0
	for _, pkt := range pkts.AsSlice() {
		// In order to properly loop back to the inbound side we must create a
		// fresh packet that only contains the underlying payload with no headers
		// or struct fields set. We must deep clone the payload to avoid
		// two goroutines writing to the same buffer.
		//
		// TODO(b/240580913): Remove this once IP headers use reference counted
		// views instead of raw byte slices.
		payload := pkt.ToBuffer()
		newPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: payload.DeepClone(),
		})
		payload.Release()
		select {
		case (e.veth.backlogQueue) <- vethPacket{
			e:        e.peer,
			protocol: pkt.NetworkProtocolNumber,
			pkt:      newPkt,
		}:
			n++
		default:
			newPkt.DecRef()
			return n, &tcpip.ErrNoBufferSpace{}
		}
	}
	return n, nil
}

// Wait implements stack.LinkEndpoint.Wait. It blocks until Close or Pause
// stops the worker.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) Wait() {
	e.veth.mu.RLock()
	done := e.veth.done
	e.veth.mu.RUnlock()
	<-done
}

// Pause implements stack.PausableLinkEndpoint.Pause.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) Pause() {
	e.veth.pause()
}

// Resume implements stack.PausableLinkEndpoint.Resume.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) Resume() {
	e.veth.resume()
}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (*Endpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.AddHeader.
func (e *Endpoint) AddHeader(pkt *stack.PacketBuffer) {}

// ParseHeader implements stack.LinkEndpoint.ParseHeader.
func (e *Endpoint) ParseHeader(pkt *stack.PacketBuffer) bool { return true }

// SetOnCloseAction implements stack.LinkEndpoint.
//
// +checklocksexclude:e.mu
func (e *Endpoint) SetOnCloseAction(action func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCloseAction = action
}
