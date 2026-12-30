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

package cable

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	nicID = 1
	port  = 7
)

var (
	guestAddr = netip.AddrFrom4([4]byte{10, 0, 2, 15})
	natAddr   = netip.AddrFrom4([4]byte{10, 0, 2, 2})
)

// side is a network stack at one end of a link with one UDP socket.
type side struct {
	t  *testing.T
	s  *stack.Stack
	ep tcpip.Endpoint
}

func newSide(t *testing.T, link stack.LinkEndpoint, addr netip.Addr) *side {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(addr, 32)}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	var wq waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ep.Close)
	if err := ep.Bind(tcpip.FullAddress{Port: port}); err != nil {
		t.Fatal(err)
	}
	return &side{t, s, ep}
}

// send sends one datagram for each text.
func (s *side) send(to netip.Addr, texts ...string) {
	s.t.Helper()
	for _, text := range texts {
		if _, err := s.ep.Write(bytes.NewReader([]byte(text)), tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: to, Port: port}}); err != nil {
			s.t.Fatal(err)
		}
	}
}

// got returns the datagrams that arrived since the last call.
func (s *side) got() (texts []string) {
	s.t.Helper()
	for {
		var b bytes.Buffer
		if _, err := s.ep.Read(&b, tcpip.ReadOptions{}); err != nil {
			return texts
		}
		texts = append(texts, b.String())
	}
}

// connect returns the guest and the NAT at the ends of c.
func connect(t *testing.T, c *Cable) (guest, nat *side) {
	t.Helper()
	g, h := pipe.New("", "", 1500)
	return newSide(t, g, guestAddr), newSide(t, c.Connect(h, open), natAddr)
}

// open is a gate that nobody closes.
func open(link stack.LinkEndpoint) stack.LinkEndpoint { return link }

func want(t *testing.T, when string, got []string, texts ...string) {
	t.Helper()
	if !slices.Equal(got, texts) {
		t.Errorf("%s, the datagrams are %q, want %q", when, got, texts)
	}
}

// A packet for the guest waits for the delay, and a packet from the guest does not. So a round trip takes the
// delay one time.
func TestDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{Delay: 100 * time.Millisecond}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		guest.send(natAddr, "up")
		want(t, "at once", nat.got(), "up")
		nat.send(guestAddr, "a", "b")
		time.Sleep(60 * time.Millisecond)
		nat.send(guestAddr, "c")
		time.Sleep(39 * time.Millisecond)
		synctest.Wait()
		want(t, "after 99 ms", guest.got())
		time.Sleep(time.Millisecond)
		synctest.Wait()
		want(t, "after 100 ms", guest.got(), "a", "b")
		time.Sleep(59 * time.Millisecond)
		synctest.Wait()
		want(t, "after 159 ms", guest.got())
		time.Sleep(time.Millisecond)
		synctest.Wait()
		want(t, "after 160 ms", guest.got(), "c")
	})
}

// A new delay applies to the packets that wait, and the packets stay in order.
func TestSetDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		nat.send(guestAddr, "a")
		want(t, "without a delay", guest.got(), "a")

		set := func(d time.Duration) {
			t.Helper()
			if c.SetLink(Link{Delay: d}); c.Link() != (Link{Delay: d}) {
				t.Fatalf("after the delay %v, the link is %+v", d, c.Link())
			}
		}
		set(time.Second)
		nat.send(guestAddr, "b")
		time.Sleep(300 * time.Millisecond)
		set(2 * time.Second)
		time.Sleep(1600 * time.Millisecond)
		synctest.Wait()
		want(t, "1.9 s after b with 2 s", guest.got())
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		want(t, "2 s after b with 2 s", guest.got(), "b")
		nat.send(guestAddr, "c")
		set(0)
		nat.send(guestAddr, "d")
		synctest.Wait()
		want(t, "after the end of the delay", guest.got(), "c", "d")
		nat.send(guestAddr, "e")
		want(t, "without a delay again", guest.got(), "e")
	})
}

// Each direction has its own speed. The packets leave one after the other, and the delay then adds to the time
// of each packet for the guest.
func TestSpeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{TXBPS: 8000, RXBPS: 16000, Delay: 30 * time.Millisecond}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		// A datagram has 100 bytes with its headers. So it needs 100 ms from the guest and 50 ms to the guest.
		long := func(name string) string { return name + strings.Repeat(".", 71) }
		a, b := long("a"), long("b")
		start := time.Now()
		at := func(ms int, up, down []string) {
			t.Helper()
			time.Sleep(time.Duration(ms)*time.Millisecond - time.Since(start))
			synctest.Wait()
			want(t, fmt.Sprintf("from the guest after %d ms", ms), nat.got(), up...)
			want(t, fmt.Sprintf("to the guest after %d ms", ms), guest.got(), down...)
		}
		guest.send(natAddr, a, b)
		nat.send(guestAddr, a, b)
		at(79, nil, nil)
		at(80, nil, []string{a})
		at(99, nil, nil)
		at(100, []string{a}, nil)
		at(129, nil, nil)
		at(130, nil, []string{b})
		at(199, nil, nil)
		at(200, []string{b}, nil)
		// The line was idle, and it does not save time for later packets.
		time.Sleep(time.Second)
		guest.send(natAddr, a)
		at(1299, nil, nil)
		at(1300, []string{a}, nil)
		// A new speed applies to the half of the packet that is left.
		guest.send(natAddr, b)
		at(1350, nil, nil)
		c.SetLink(Link{TXBPS: 80000})
		at(1354, nil, nil)
		at(1355, []string{b}, nil)
	})
}

// A slow line drops a packet when 8 packets wait and the last of them waits longer than 500 ms.
func TestFullLine(t *testing.T) {
	for _, tc := range []struct {
		bps  uint64
		wait time.Duration // the time of all packets
		fit  int
	}{{8000, 800 * time.Millisecond, 8}, {80000, 510 * time.Millisecond, 51}} {
		synctest.Test(t, func(t *testing.T) {
			c, err := New(Link{TXBPS: tc.bps}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			guest, nat := connect(t, c)
			for range 100 {
				guest.send(natAddr, strings.Repeat(".", 72))
			}
			time.Sleep(tc.wait - time.Millisecond)
			synctest.Wait()
			got := len(nat.got())
			time.Sleep(time.Millisecond)
			synctest.Wait()
			last := len(nat.got())
			time.Sleep(time.Minute)
			synctest.Wait()
			if more := len(nat.got()); got != tc.fit-1 || last != 1 || more != 0 {
				t.Errorf("with %d bits per second, %d, %d, and %d packets arrive, want %d, 1, and 0", tc.bps, got, last, more, tc.fit-1)
			}
		})
	}
}

// A lower speed leaves less room for the packets that wait, so the last ones go. Else no new packet would have
// room until the complete old queue left at the new speed.
func TestSlowDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{TXBPS: 8_000_000}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		for i := range 400 {
			guest.send(natAddr, fmt.Sprintf("%0972d", i)) // 1000 bytes with the headers need 1 ms
		}
		c.SetLink(Link{TXBPS: 80_000}) // now they need 100 ms
		guest.send(natAddr, "new")
		time.Sleep(time.Second)
		synctest.Wait()
		got := nat.got()
		if n := len(got); n != 8 || got[n-1] != "new" {
			t.Fatalf("%d packets arrive in the next second, want 7 old ones and the new one", n)
		}
		for i, text := range got[:7] {
			if want := fmt.Sprintf("%0972d", i); text != want {
				t.Errorf("the packet %d is %q, want the oldest ones", i, text)
			}
		}
		if n := c.end.tx.memory; n != 0 {
			t.Errorf("the line counts %d bytes without a packet", n)
		}
	})
}

// The last packet that a line accepts can make its queue longer than the limit. An update that does not lower the
// speed keeps this packet.
func TestUpdateKeepsPackets(t *testing.T) {
	for name, link := range map[string]Link{
		"same":   {TXBPS: 8000},
		"delay":  {TXBPS: 8000, Delay: time.Millisecond},
		"rx":     {TXBPS: 8000, RXBPS: 1_000_000},
		"faster": {TXBPS: 9000},
		"free":   {},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, err := New(Link{TXBPS: 8000}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				guest, nat := connect(t, c)
				for range minQueue {
					guest.send(natAddr, string(make([]byte, 72))) // 100 bytes with the headers need 100 ms
				}
				c.SetLink(link)
				time.Sleep(time.Second)
				synctest.Wait()
				if n := len(nat.got()); n != minQueue {
					t.Errorf("%d packets arrive, want %d", n, minQueue)
				}
			})
		})
	}
}

// A packet on the way does not use the send buffer of its socket, as on a real cable. So a delay alone does not
// limit the speed.
func TestDelayNeedsNoSendBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{Delay: time.Second}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		guest.ep.SocketOptions().SetReceiveBufferSize(4<<20, false)
		text := strings.Repeat(".", 1400)
		const count = 1000 // 1.4 MB, and the send buffer of the socket has 212 KiB
		for range count {
			nat.send(guestAddr, text)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if n := len(guest.got()); n != count {
			t.Errorf("%d packets arrive, want %d", n, count)
		}
	})
}

// A packet that waits holds only its own bytes. A fragment of a large datagram would else keep the complete
// datagram in memory, and the limit for a direction would not count it.
func TestWaitingMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{TXBPS: 8000, RXBPS: 8000}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		large := strings.Repeat(".", 60000)
		guest.send(natAddr, large)
		nat.send(guestAddr, large)
		for name, l := range map[string]*line{"from the guest": &c.end.tx, "to the guest": &c.end.rx} {
			if len(l.waiting) != minQueue {
				t.Errorf("%s, %d packets wait, want %d", name, len(l.waiting), minQueue)
			}
			for _, w := range l.waiting {
				for _, part := range w.pkt.AsSlices() {
					if cap(part) > 4096 {
						t.Fatalf("%s, a packet of %d bytes holds %d bytes", name, w.pkt.Size(), cap(part))
					}
				}
			}
		}
	})
}

// The line releases each packet after its delivery, after its drop, and after a close.
func TestReferences(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{RXBPS: 8000}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, nat := connect(t, c)
		for range 8 { // 100 bytes with the headers need 100 ms
			nat.send(guestAddr, strings.Repeat(".", 72))
		}
		var all []*stack.PacketBuffer
		c.end.rx.mu.Lock()
		for _, w := range c.end.rx.waiting {
			all = append(all, w.pkt.IncRef())
		}
		c.end.rx.mu.Unlock()
		released := func(when string, from, to int) {
			t.Helper()
			for i, p := range all[from:to] {
				if n := p.ReadRefs(); n != 1 {
					t.Errorf("%s, the packet %d has %d references, want only the one of the test", when, from+i, n)
				}
			}
		}
		time.Sleep(210 * time.Millisecond)
		synctest.Wait()
		released("after the delivery", 0, 2)
		c.SetLink(Link{RXBPS: 800})
		c.Close()
		released("after the close", 2, 8)
		for _, p := range all {
			p.DecRef()
		}
	})
}

// gate drops the packets of both directions while it is closed.
type gate struct {
	stack.LinkEndpoint
	closed atomic.Bool
}

func (g *gate) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if g.closed.Load() {
		return pkts.Len(), nil
	}
	return g.LinkEndpoint.WritePackets(pkts)
}

func (g *gate) Attach(d stack.NetworkDispatcher) { g.LinkEndpoint.Attach(gated{d, g}) }

type gated struct {
	stack.NetworkDispatcher
	g *gate
}

func (d gated) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if !d.g.closed.Load() {
		d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
	}
}

// No packet that waits passes the gate while it is closed. The record has the packets that the guest sends and
// the packets that it gets.
func TestGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b bytes.Buffer
		c, err := New(Link{TXBPS: 8000, RXBPS: 8000}, &b, nil)
		if err != nil {
			t.Fatal(err)
		}
		g, h := pipe.New("", "", 1500)
		var stop *gate
		guest := newSide(t, g, guestAddr)
		nat := newSide(t, c.Connect(h, func(link stack.LinkEndpoint) stack.LinkEndpoint {
			stop = &gate{LinkEndpoint: link}
			return stop
		}), natAddr)
		guest.send(natAddr, "a")
		nat.send(guestAddr, "a")
		stop.closed.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		stop.closed.Store(false)
		guest.send(natAddr, "b")
		nat.send(guestAddr, "b")
		time.Sleep(time.Second)
		synctest.Wait()
		want(t, "from the guest", nat.got(), "b")
		want(t, "to the guest", guest.got(), "b")
		packets, _ := parse(t, b.Bytes())
		want(t, "in the record", packets, "10.0.2.15 a", "10.0.2.15 b", "10.0.2.2 b")
	})
}

// owners is a gate that keeps the owners of the packets for the guest.
type owners struct {
	stack.LinkEndpoint
	got []tcpip.PacketOwner
}

func (o *owners) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range pkts.AsSlice() {
		o.got = append(o.got, pkt.Owner)
	}
	return pkts.Len(), nil
}

// The gate gets the owner of a packet that waited. The NAT uses it to admit its replies one time.
func TestOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{Delay: time.Millisecond}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, h := pipe.New("", "", 1500)
		var g owners
		e := c.Connect(h, func(link stack.LinkEndpoint) stack.LinkEndpoint { g.LinkEndpoint = link; return &g })
		relay, pkt := new(stack.NATRelayOwner), packet(100)
		pkt.Owner = relay
		var list stack.PacketBufferList
		list.PushBack(pkt)
		defer list.DecRef()
		if _, err := e.WritePackets(list); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		if len(g.got) != 1 || g.got[0] != relay {
			t.Errorf("the gate gets the owners %v, want %p", g.got, relay)
		}
	})
}

// slowGate needs 100 ms for each packet to the guest.
type slowGate struct{ stack.LinkEndpoint }

func (g slowGate) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	time.Sleep(100 * time.Millisecond)
	return g.LinkEndpoint.WritePackets(pkts)
}

// The packets stay in order while the delivery of one takes time, also without a limit from then on.
func TestOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{Delay: time.Second}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		g, h := pipe.New("", "", 1500)
		guest := newSide(t, g, guestAddr)
		nat := newSide(t, c.Connect(h, func(link stack.LinkEndpoint) stack.LinkEndpoint { return slowGate{link} }), natAddr)
		nat.send(guestAddr, "a", "b")
		time.Sleep(1050 * time.Millisecond) // the delivery of a runs
		c.SetLink(Link{})
		nat.send(guestAddr, "c")
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		want(t, "after the first delivery", guest.got(), "a")
		time.Sleep(time.Second)
		synctest.Wait()
		want(t, "at the end", guest.got(), "b", "c")
	})
}

// A packet that comes without a limit still waits for the one whose delivery runs.
func TestOrderWithoutQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{Delay: time.Second}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		g, h := pipe.New("", "", 1500)
		guest := newSide(t, g, guestAddr)
		nat := newSide(t, c.Connect(h, func(link stack.LinkEndpoint) stack.LinkEndpoint { return slowGate{link} }), natAddr)
		nat.send(guestAddr, "a")
		time.Sleep(1050 * time.Millisecond) // the delivery of a runs, and no packet waits
		c.SetLink(Link{})
		if !c.end.rx.slow.Load() {
			t.Error("a new packet passes the one whose delivery runs")
		}
		nat.send(guestAddr, "b")
		time.Sleep(time.Second)
		synctest.Wait()
		want(t, "at the end", guest.got(), "a", "b")
	})
}

// A change of the speed applies to the part of a packet that is not sent yet. An update without a change of the
// speed has no effect on the time.
func TestSetSpeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{TXBPS: 8000}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		text := string(make([]byte, 972)) // 1000 bytes with the headers need 1 s
		guest.send(natAddr, text, text)
		arrives := func(when string, after time.Duration) {
			t.Helper()
			time.Sleep(after - time.Millisecond)
			synctest.Wait()
			want(t, "before "+when, nat.got())
			time.Sleep(2 * time.Millisecond)
			synctest.Wait()
			want(t, "after "+when, nat.got(), text)
		}
		for i := range 5 {
			time.Sleep(100 * time.Millisecond)
			c.SetLink(Link{TXBPS: 8000, Delay: time.Duration(i) * time.Millisecond})
		}
		c.SetLink(Link{TXBPS: 4000}) // a half of the first packet is left
		arrives("the first packet", time.Second)
		guest.send(natAddr, text)
		c.SetLink(Link{TXBPS: 16000}) // 999.5 of 1000 bytes and a new packet are left
		arrives("the second packet", 500*time.Millisecond)
		arrives("the third packet", 499*time.Millisecond)

		// The speed has no effect on a packet that only waits for the delay.
		c.SetLink(Link{Delay: time.Second})
		nat.send(guestAddr, "a")
		time.Sleep(600 * time.Millisecond)
		c.SetLink(Link{RXBPS: 8000, Delay: time.Second})
		time.Sleep(399 * time.Millisecond)
		synctest.Wait()
		want(t, "after 999 ms", guest.got())
		time.Sleep(time.Millisecond)
		synctest.Wait()
		want(t, "after 1 s", guest.got(), "a")
	})
}

func TestWrongLink(t *testing.T) {
	for _, link := range []Link{{Delay: -1}, {Delay: MaxDelay + 1}, {TXBPS: MaxBPS + 1}, {RXBPS: MaxBPS + 1}} {
		if _, err := New(link, nil, nil); err == nil {
			t.Errorf("New accepts the link %+v", link)
		}
	}
	link := Link{MaxBPS, MaxBPS, MaxDelay}
	if c, err := New(link, nil, nil); err != nil || c.Link() != link {
		t.Errorf("New(%+v) gives the link %+v, %v", link, c.Link(), err)
	}
}

// packet returns an IP packet for the guest with n bytes after its header.
func packet(n int) *stack.PacketBuffer {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize,
		Payload:            buffer.MakeWithData(make([]byte, n)),
	})
	header.IPv4(p.NetworkHeader().Push(header.IPv4MinimumSize)).Encode(&header.IPv4Fields{TotalLength: uint16(header.IPv4MinimumSize + n), TTL: 64})
	p.NetworkProtocolNumber = header.IPv4ProtocolNumber
	return p
}

// counter counts the packets that a link delivers.
type counter struct {
	stack.NetworkDispatcher
	n int
}

func (c *counter) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) { c.n++ }

// The packets that wait have a limit, and the end of the stack drops them.
func TestLimitOfWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Link{Delay: time.Second}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		g, h := pipe.New("", "", 1500)
		var guest counter
		g.Attach(&guest)
		link := c.Connect(h, open)
		link.Attach(&counter{})
		write := func(count int) (size int) {
			for range count {
				var pkts stack.PacketBufferList
				pkts.PushBack(packet(60_000))
				size = pkts.AsSlice()[0].MemSize()
				if n, err := link.WritePackets(pkts); n != 1 || err != nil {
					t.Fatalf("WritePackets gives %d, %v", n, err)
				}
				pkts.DecRef()
			}
			return size
		}
		for range 2 {
			size := write(1000)
			time.Sleep(time.Second)
			synctest.Wait()
			if fit := maxWaiting / size; guest.n != fit || fit >= 1000 {
				t.Errorf("the guest gets %d of 1000 packets, want %d", guest.n, fit)
			}
			guest.n = 0
		}
		write(1000)
		link.Attach(nil)
		if link.IsAttached() {
			t.Error("the link has a stack after the end of the stack")
		}
		link.Attach(&counter{})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if guest.n != 0 {
			t.Errorf("after the end of the stack, the guest gets %d packets", guest.n)
		}
		write(1)
		time.Sleep(time.Second)
		synctest.Wait()
		if guest.n != 1 {
			t.Errorf("a new stack delivers %d packets, want 1", guest.n)
		}
	})
}

// parse returns the source address, the text, and the time of each packet in a record.
func parse(t *testing.T, b []byte) (packets []string, times []time.Time) {
	t.Helper()
	le := binary.LittleEndian
	if len(b) < 24 || le.Uint32(b) != 0xa1b2c3d4 || le.Uint16(b[4:]) != 2 || le.Uint16(b[6:]) != 4 || le.Uint32(b[16:]) < 65535 || le.Uint32(b[20:]) != 101 {
		t.Fatalf("the record starts with % x", b[:min(len(b), 24)])
	}
	for b = b[24:]; len(b) > 0; {
		n := le.Uint32(b[8:])
		if le.Uint32(b[12:]) != n || int(n) > len(b)-16 {
			t.Fatalf("a packet has the header % x, and %d bytes follow", b[:16], len(b)-16)
		}
		ip := header.IPv4(b[16 : 16+n])
		if !ip.IsValid(int(n)) || ip.TransportProtocol() != header.UDPProtocolNumber {
			t.Fatalf("the packet is % x", []byte(ip))
		}
		times = append(times, time.Unix(int64(le.Uint32(b)), 1000*int64(le.Uint32(b[4:]))))
		packets = append(packets, ip.SourceAddress().String()+" "+string(header.UDP(ip.Payload()).Payload()))
		b = b[16+n:]
	}
	return packets, times
}

// A record has the packets of both directions, each at the time when the guest sees it. It goes on after a
// restore connects the guest again.
func TestRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b bytes.Buffer
		c, err := New(Link{Delay: 50 * time.Millisecond}, &b, nil)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		guest, nat := connect(t, c)
		guest.send(natAddr, "question")
		nat.send(guestAddr, "answer")
		time.Sleep(time.Second)
		guest, _ = connect(t, c)
		guest.send(natAddr, "again")
		packets, times := parse(t, b.Bytes())
		want(t, "in the record", packets, "10.0.2.15 question", "10.0.2.2 answer", "10.0.2.15 again")
		for i, d := range []time.Duration{0, 50 * time.Millisecond, time.Second} {
			if at := start.Add(d); !times[i].Equal(at) {
				t.Errorf("packet %d has the time %v, want %v", i, times[i], at)
			}
		}
	})
}

// full is a writer that fails after some calls.
type full struct {
	bytes.Buffer
	calls int
}

func (f *full) Write(b []byte) (int, error) {
	if f.calls--; f.calls < 0 {
		return 0, errors.New("the disk is full")
	}
	return f.Buffer.Write(b)
}

// The network goes on when the record ends.
func TestRecordEnds(t *testing.T) {
	if _, err := New(Link{}, &full{}, nil); err == nil {
		t.Error("New accepts a writer that fails")
	}
	var ends []string
	ended := func(reason error) { ends = append(ends, reason.Error()) }
	f := &full{calls: 2}
	c, err := New(Link{}, f, ended)
	if err != nil {
		t.Fatal(err)
	}
	guest, nat := connect(t, c)
	guest.send(natAddr, "a", "b")
	f.calls = 9 // the record does not start again, because a packet is missing
	guest.send(natAddr, "c")
	want(t, "after a failed record", nat.got(), "a", "b", "c")
	packets, _ := parse(t, f.Bytes())
	want(t, "in the failed record", packets, "10.0.2.15 a")

	var b bytes.Buffer
	if c, err = New(Link{}, &b, ended); err != nil {
		t.Fatal(err)
	}
	c.record.left = 100 // 2 of the packets with 16 + 20 + 8 + 1 bytes
	guest, nat = connect(t, c)
	guest.send(natAddr, "a", "b", "c")
	want(t, "after a full record", nat.got(), "a", "b", "c")
	packets, _ = parse(t, b.Bytes())
	want(t, "in the full record", packets, "10.0.2.15 a", "10.0.2.15 b")
	want(t, "as reasons", ends, "the disk is full", "the record has its largest size, 1073741814 bytes")
}

// Close drops the packets that wait and ends the record. The cable takes no packet from then on.
func TestClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b bytes.Buffer
		c, err := New(Link{TXBPS: 8000, Delay: time.Second}, &b, func(reason error) { t.Error(reason) })
		if err != nil {
			t.Fatal(err)
		}
		guest, nat := connect(t, c)
		guest.send(natAddr, "a")
		nat.send(guestAddr, "a")
		c.Close()
		size := b.Len()
		guest.send(natAddr, "b")
		nat.send(guestAddr, "b")
		c.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		want(t, "after Close", append(guest.got(), nat.got()...))
		if b.Len() != size {
			t.Errorf("after Close, the record gets %d bytes", b.Len()-size)
		}
		guest, nat = connect(t, c)
		guest.send(natAddr, "c")
		nat.send(guestAddr, "c")
		time.Sleep(time.Minute)
		synctest.Wait()
		want(t, "after a new connection of a closed cable", append(guest.got(), nat.got()...))
		c.SetLink(Link{})
		guest.send(natAddr, "d")
		nat.send(guestAddr, "d")
		synctest.Wait()
		want(t, "without limits after Close", append(guest.got(), nat.got()...))
	})
}

func TestNoCable(t *testing.T) {
	var c *Cable
	guest, nat := connect(t, c)
	nat.send(guestAddr, "a")
	guest.send(natAddr, "b")
	want(t, "without a cable", append(guest.got(), nat.got()...), "a", "b")
	c.SetLink(Link{Delay: time.Second})
	if c.Link() != (Link{}) {
		t.Errorf("no cable has the link %+v", c.Link())
	}
	c.Close()
}
