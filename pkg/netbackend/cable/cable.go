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

// Package cable simulates the cable between eth0 of the guest and the NAT. It
// limits the speed of both directions, delays the packets for the guest, and
// records the packets of both directions.
package cable

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const (
	// MaxDelay is the longest delay. A guest gives up most connections before it.
	MaxDelay = 10 * time.Second

	// MaxBPS is the highest speed in bits per second.
	MaxBPS = 1_000_000_000_000

	// maxWaiting is the memory of the packets that wait in one direction. The
	// cable drops a packet above it, as a full router does.
	maxWaiting = 16 << 20

	// maxQueue is the longest time that a packet waits for the packets before it,
	// but minQueue packets can always wait. On a slow cable, a stream needs some
	// packets in a row to find a lost one.
	maxQueue = 500 * time.Millisecond
	minQueue = 8

	// maxRecord is the size of the longest record, so that a guest cannot fill
	// the disk of the host.
	maxRecord = 1 << 30

	recordHeaderSize = 24
	packetHeaderSize = 16
	// rawIP is LINKTYPE_RAW: each packet starts with its IP header.
	rawIP = 101
	// maxPacket is the longest part of one packet in a record.
	maxPacket = 256 << 10
)

// Link holds the properties of a cable. The zero value has no limits.
type Link struct {
	// TXBPS and RXBPS are the speeds from and to the guest in bits per second.
	// Zero is no limit.
	TXBPS, RXBPS uint64
	// Delay is the time that each round trip takes longer. The packets for the
	// guest wait for it, and the packets from the guest do not.
	Delay time.Duration
}

// Validate reports whether a cable can have the properties.
func (l Link) Validate() error {
	if l.TXBPS > MaxBPS {
		return fmt.Errorf("the TX speed of eth0 %d exceeds %d bits per second", l.TXBPS, uint64(MaxBPS))
	}
	if l.RXBPS > MaxBPS {
		return fmt.Errorf("the RX speed of eth0 %d exceeds %d bits per second", l.RXBPS, uint64(MaxBPS))
	}
	if l.Delay < 0 || l.Delay > MaxDelay {
		return fmt.Errorf("the delay of eth0 %v is not between 0 and %v", l.Delay, MaxDelay)
	}
	return nil
}

// Cable holds the settings of one cable. They stay when a restore connects the
// guest again. The methods accept a nil cable, which changes nothing.
type Cable struct {
	record *record // nil without a record

	mu     sync.Mutex
	link   Link
	end    *end
	closed bool
}

// New returns a cable. A record in the pcap format goes to w, if w is not nil.
// Each packet is one call of Write. The record ends at a failure of Write and at
// its size limit, and the network goes on. Then ended gets the reason, if ended
// is not nil. Write must not block, because the network waits for it.
func New(link Link, w io.Writer, ended func(error)) (*Cable, error) {
	if err := link.Validate(); err != nil {
		return nil, err
	}
	c := &Cable{link: link}
	if w == nil {
		return c, nil
	}
	head := make([]byte, 0, recordHeaderSize)
	head = binary.LittleEndian.AppendUint32(head, 0xa1b2c3d4) // times have microseconds
	head = binary.LittleEndian.AppendUint16(head, 2)
	head = binary.LittleEndian.AppendUint16(head, 4)
	head = binary.LittleEndian.AppendUint64(head, 0) // times are in UTC
	head = binary.LittleEndian.AppendUint32(head, maxPacket)
	head = binary.LittleEndian.AppendUint32(head, rawIP)
	if _, err := w.Write(head); err != nil {
		return nil, fmt.Errorf("write the packet record: %w", err)
	}
	c.record = &record{w: w, ended: ended, left: maxRecord - recordHeaderSize}
	return c, nil
}

// SetLink changes the properties of the cable. They also apply to the packets
// that wait now. The caller validates link.
func (c *Cable) SetLink(link Link) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.link = link
	if c.end != nil {
		c.end.set(link)
	}
}

// Close drops the packets that wait, and all later ones. When it returns, the
// record does not write again.
func (c *Cable) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.end != nil {
		c.end.close()
	}
	c.record.close()
}

// Link returns the present properties.
func (c *Cable) Link() Link {
	if c == nil {
		return Link{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.link
}

// Connect puts the cable between the NAT and link, the host end of the link to
// the guest. It replaces the link of an earlier call. The function gate adds the
// pause gate of the NAT. The packets that wait are in front of this gate in both
// directions, so none of them passes it during a pause.
func (c *Cable) Connect(link stack.LinkEndpoint, gate func(stack.LinkEndpoint) stack.LinkEndpoint) stack.LinkEndpoint {
	if c == nil {
		return gate(link)
	}
	e := &end{record: c.record}
	e.LinkEndpoint = gate(&plug{link, e})
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.end != nil {
		c.end.clear()
	}
	c.end = e
	e.set(c.link)
	if c.closed {
		e.close()
	}
	return e
}

// end is the end of the cable at the NAT. It embeds the gate.
type end struct {
	stack.LinkEndpoint
	record *record
	tx, rx line
}

func (e *end) set(link Link) {
	e.tx.set(link.TXBPS, 0)
	e.rx.set(link.RXBPS, link.Delay)
}

func (e *end) clear() {
	e.tx.clear()
	e.rx.clear()
}

func (e *end) close() {
	e.tx.close()
	e.rx.close()
}

// WritePackets implements stack.LinkEndpoint.WritePackets for packets to the
// guest.
func (e *end) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if !e.rx.slow.Load() {
		return e.LinkEndpoint.WritePackets(pkts)
	}
	for _, pkt := range pkts.AsSlice() {
		e.rx.add(pkt, func(pkt *stack.PacketBuffer) {
			var one stack.PacketBufferList
			one.PushBack(pkt)
			_, _ = e.LinkEndpoint.WritePackets(one) // the in-memory link has no write error
		})
	}
	return pkts.Len(), nil
}

// Attach implements stack.LinkEndpoint.Attach. The end of the stack drops the
// packets that wait.
func (e *end) Attach(d stack.NetworkDispatcher) {
	e.LinkEndpoint.Attach(d)
	if d == nil {
		e.clear()
	}
}

// plug is the end of the cable at the guest, on the other side of the gate.
type plug struct {
	stack.LinkEndpoint
	end *end
}

// WritePackets implements stack.LinkEndpoint.WritePackets. The guest gets the
// packets now, so the record has no packet that the gate dropped.
func (p *plug) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range pkts.AsSlice() {
		p.end.record.add(pkt)
	}
	return p.LinkEndpoint.WritePackets(pkts)
}

// Attach implements stack.LinkEndpoint.Attach.
func (p *plug) Attach(d stack.NetworkDispatcher) {
	if d != nil {
		d = fromGuest{d, p.end}
	}
	p.LinkEndpoint.Attach(d)
}

// fromGuest gets the packets from the guest.
type fromGuest struct {
	stack.NetworkDispatcher
	end *end
}

// DeliverNetworkPacket implements stack.NetworkDispatcher.DeliverNetworkPacket.
func (d fromGuest) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.end.record.add(pkt)
	if !d.end.tx.slow.Load() {
		d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
		return
	}
	d.end.tx.add(pkt, func(pkt *stack.PacketBuffer) { d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt) })
}

// line is one direction of a cable.
type line struct {
	// slow is true while the line has a limit, a packet waits, or a delivery runs,
	// and after its end. Then each packet goes to add, so that the packets stay in
	// order.
	slow atomic.Bool

	mu      sync.Mutex
	bps     uint64
	delay   time.Duration
	waiting []waiting // in the order of their arrival
	memory  int
	busy    time.Time   // the line sends the waiting packets until then
	timer   *time.Timer // runs deliver
	running bool        // deliver runs
	closed  bool        // the line drops all packets
}

type waiting struct {
	pkt     *stack.PacketBuffer
	memory  int
	deliver func(*stack.PacketBuffer)
	sent    time.Time // the time at which the last bit leaves
}

// onWay returns a packet with a copy of the bytes of pkt. So a packet on the way
// does not use the send buffer of its socket, and a fragment does not keep the
// memory of its datagram. Besides the bytes, the gate of the NAT and the in-memory
// link read only the protocol and the owner. The owner marks a packet that the gate
// already admitted, so the gate must not count it again or deny it as new traffic.
func onWay(pkt *stack.PacketBuffer) *stack.PacketBuffer {
	b := pkt.ToBuffer()
	defer b.Release()
	c := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: b.DeepClone()})
	c.NetworkProtocolNumber, c.Owner = pkt.NetworkProtocolNumber, pkt.Owner
	return c
}

// set changes the speed and the delay. The new speed applies to all bits that
// the line did not send yet. When they need too much time at a lower speed, set drops
// the last packets, so that a new packet has room.
func (l *line) set(bps uint64, delay time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.busy = l.change(l.busy, now, bps)
	for i := range l.waiting {
		w := &l.waiting[i]
		w.sent = l.change(w.sent, now, bps)
	}
	slower := bps < l.bps // without a limit, no queue is too long
	l.bps, l.delay = bps, delay
	for slower && l.full(now) {
		last := len(l.waiting) - 1
		w := l.waiting[last]
		l.waiting[last] = waiting{}
		l.waiting, l.memory, l.busy = l.waiting[:last], l.memory-w.memory, l.waiting[last-1].sent
		w.pkt.DecRef()
	}
	l.schedule()
}

// change returns the time that replaces sent when the speed changes to bps now.
// It requires l.mu.
func (l *line) change(sent, now time.Time, bps uint64) time.Time {
	left := sent.Sub(now)
	switch {
	case left <= 0:
		return sent
	case bps == 0:
		return now
	}
	return now.Add(time.Duration(float64(left) * float64(l.bps) / float64(bps)))
}

// send returns the time at which the last bit of pkt leaves. It requires l.mu.
func (l *line) send(pkt *stack.PacketBuffer, now time.Time) time.Time {
	if l.busy.Before(now) {
		l.busy = now
	}
	if l.bps != 0 {
		l.busy = l.busy.Add(time.Duration(uint64(pkt.Size()) * 8 * uint64(time.Second) / l.bps))
	}
	return l.busy
}

// full reports whether the line drops a new packet. It requires l.mu.
func (l *line) full(now time.Time) bool {
	n := len(l.waiting)
	return l.busy.Sub(now) > maxQueue && n >= minQueue && l.waiting[n-minQueue].sent.After(now)
}

// add puts a copy of a packet into the line. The function deliver gives the copy
// to the other end.
func (l *line) add(pkt *stack.PacketBuffer, deliver func(*stack.PacketBuffer)) {
	now, memory := time.Now(), pkt.MemSize()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.memory+memory > maxWaiting || l.full(now) {
		return
	}
	l.memory += memory
	l.waiting = append(l.waiting, waiting{onWay(pkt), memory, deliver, l.send(pkt, now)})
	l.schedule()
}

// schedule sets the timer for the first packet that waits. It requires l.mu.
func (l *line) schedule() {
	l.slow.Store(l.bps != 0 || l.delay != 0 || l.running || len(l.waiting) > 0 || l.closed)
	if l.running || len(l.waiting) == 0 {
		return
	}
	wait := time.Until(l.waiting[0].sent.Add(l.delay))
	if l.timer == nil {
		l.timer = time.AfterFunc(wait, l.deliver)
		return
	}
	l.timer.Reset(wait)
}

// deliver gives the packets that waited long enough to the other end.
func (l *line) deliver() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running {
		return
	}
	l.running = true
	for len(l.waiting) > 0 && time.Until(l.waiting[0].sent.Add(l.delay)) <= 0 {
		w := l.waiting[0]
		l.waiting[0] = waiting{}
		l.waiting = l.waiting[1:]
		l.memory -= w.memory
		l.mu.Unlock()
		w.deliver(w.pkt)
		w.pkt.DecRef()
		l.mu.Lock()
	}
	l.running = false
	l.schedule()
}

// close drops the packets that wait, and all later ones.
func (l *line) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.clear()
}

// clear drops the packets that wait.
func (l *line) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.timer != nil {
		l.timer.Stop()
	}
	for _, w := range l.waiting {
		w.pkt.DecRef()
	}
	l.waiting, l.memory, l.busy = nil, 0, time.Time{}
	l.schedule()
}

// record writes packets in the pcap format.
type record struct {
	mu    sync.Mutex
	w     io.Writer // nil after the end of the record
	ended func(error)
	left  int
	buf   []byte
}

// add writes one packet. A failure ends the record, and the network goes on.
func (r *record) add(pkt *stack.PacketBuffer) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.w == nil {
		return
	}
	size := pkt.Size()
	part := min(size, maxPacket)
	if packetHeaderSize+part > r.left {
		r.end(fmt.Errorf("the record has its largest size, %d bytes", maxRecord-r.left))
		return
	}
	now := time.Now()
	r.buf = binary.LittleEndian.AppendUint32(r.buf[:0], uint32(now.Unix()))
	r.buf = binary.LittleEndian.AppendUint32(r.buf, uint32(now.Nanosecond()/1000))
	r.buf = binary.LittleEndian.AppendUint32(r.buf, uint32(part))
	r.buf = binary.LittleEndian.AppendUint32(r.buf, uint32(size))
	for _, s := range pkt.AsSlices() {
		s = s[:min(len(s), packetHeaderSize+part-len(r.buf))]
		r.buf = append(r.buf, s...)
	}
	r.left -= len(r.buf)
	if _, err := r.w.Write(r.buf); err != nil {
		r.end(err)
	}
}

// close stops the record without a reason.
func (r *record) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.w = nil
}

// end stops the record. The caller holds mu.
func (r *record) end(reason error) {
	r.w = nil
	if r.ended != nil {
		r.ended(reason)
	}
}
