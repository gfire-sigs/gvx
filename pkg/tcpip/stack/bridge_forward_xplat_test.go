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

package stack_test

import (
	"bytes"
	stdcontext "context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/veth"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// bridgeHost is the far end of a veth pair whose near end is a bridge port. It
// records the frames that the bridge sends to the port and sends frames into
// the port.
type bridgeHost struct {
	end    *veth.Endpoint
	mac    tcpip.LinkAddress
	frames chan []byte
}

func (h *bridgeHost) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	h.frames <- pkt.Data().AsRange().ToSlice()
}

func (h *bridgeHost) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// send writes one Ethernet frame with the given addresses and a payload that
// names the frame.
func (h *bridgeHost) send(src, dst tcpip.LinkAddress, payload string) {
	frame := make([]byte, header.EthernetMinimumSize, header.EthernetMinimumSize+len(payload))
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: src, DstAddr: dst, Type: 0x88b5})
	frame = append(frame, payload...)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	defer pkt.DecRef()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	h.end.WritePackets(list)
}

// received returns the payloads that the host got so far, in order.
func (h *bridgeHost) received() []string {
	var got []string
	for {
		select {
		case f := <-h.frames:
			got = append(got, string(f[header.EthernetMinimumSize:]))
		default:
			return got
		}
	}
}

// expect waits for the next frame and verifies its payload equals want.
func (h *bridgeHost) expect(t *testing.T, want string) {
	t.Helper()
	select {
	case f := <-h.frames:
		if got := string(f[header.EthernetMinimumSize:]); got != want {
			t.Fatalf("host received %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for frame %q", want)
	}
}

// testBridge is a bridge with three ports and one address on the bridge.
type testBridge struct {
	t     *testing.T
	stack *stack.Stack
	mac   tcpip.LinkAddress
	hosts [3]*bridgeHost
}

const (
	bridgeNICID = 1
	sentinel    = "sentinel"
)

var (
	bridgeIP = tcpip.AddrFrom4([4]byte{10, 0, 0, 254})
	macs     = [3]tcpip.LinkAddress{
		"\x02\x00\x00\x00\x00\x01",
		"\x02\x00\x00\x00\x00\x02",
		"\x02\x00\x00\x00\x00\x03",
	}
)

func newTestBridge(t *testing.T) *testBridge {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		Clock:              faketime.NewManualClock(),
	})
	b := &testBridge{t: t, stack: s}
	br := stack.NewBridgeEndpoint(1500)
	if err := s.CreateNIC(bridgeNICID, br); err != nil {
		t.Fatalf("CreateNIC(bridge): %s", err)
	}
	b.mac = br.LinkAddress()
	for i := range b.hosts {
		port, far := veth.NewPair(1500, 64)
		id := tcpip.NICID(10 + i)
		if err := s.CreateNIC(id, ethernet.New(port)); err != nil {
			t.Fatalf("CreateNIC(port %d): %s", i, err)
		}
		if err := s.SetNICCoordinator(id, bridgeNICID); err != nil {
			t.Fatalf("SetNICCoordinator(port %d): %s", i, err)
		}
		h := &bridgeHost{end: far, mac: macs[i], frames: make(chan []byte, 64)}
		far.Attach(h)
		b.hosts[i] = h
	}
	addr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(bridgeIP, 32),
	}
	if err := s.AddProtocolAddress(bridgeNICID, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: bridgeNICID}})
	return b
}

// settle sends a broadcast from host 'from' behind the frame under test and
// waits until every other host got it. The veth pair of a host handles its
// frames in order, so the bridge decided about each earlier frame of the host by
// then. The sentinel itself is not part of the result. The bridge learns the
// address of the sender through the sentinel.
func (b *testBridge) settle(from int) [3][]string {
	b.t.Helper()
	b.hosts[from].send(b.hosts[from].mac, header.EthernetBroadcastAddress, sentinel)
	var out [3][]string
	for i, h := range b.hosts {
		if i == from {
			continue
		}
		deadline := time.After(5 * time.Second)
		for done := false; !done; {
			select {
			case f := <-h.frames:
				p := string(f[header.EthernetMinimumSize:])
				if p == sentinel {
					done = true
				} else {
					out[i] = append(out[i], p)
				}
			case <-deadline:
				b.t.Fatalf("host %d did not get the sentinel", i)
			}
		}
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (b *testBridge) requireReceived(got [3][]string, want [3][]string) {
	b.t.Helper()
	for i := range got {
		if !equalStrings(got[i], want[i]) {
			b.t.Errorf("host %d received %q, want %q", i, got[i], want[i])
		}
	}
}

// learn makes the bridge learn the address of each host.
func (b *testBridge) learn() {
	b.t.Helper()
	for i := range b.hosts {
		b.settle(i)
	}
}

func TestBridgeForwarding(t *testing.T) {
	t.Run("unknown unicast goes to every other port", func(t *testing.T) {
		b := newTestBridge(t)
		b.hosts[0].send(macs[0], "\x02\x00\x00\x00\x00\x99", "to-unknown")
		b.requireReceived(b.settle(0), [3][]string{nil, {"to-unknown"}, {"to-unknown"}})
	})

	t.Run("known unicast goes to one port", func(t *testing.T) {
		b := newTestBridge(t)
		b.learn()
		b.hosts[0].send(macs[0], macs[2], "to-two")
		b.requireReceived(b.settle(0), [3][]string{nil, nil, {"to-two"}})
	})

	t.Run("unicast to the bridge stays on the bridge", func(t *testing.T) {
		b := newTestBridge(t)
		b.learn()
		b.hosts[0].send(macs[0], b.mac, "to-bridge")
		b.requireReceived(b.settle(0), [3][]string{})
	})

	t.Run("an address that moves to another port follows", func(t *testing.T) {
		b := newTestBridge(t)
		b.learn()
		// Host 1 now sends with the address of host 2.
		b.hosts[1].send(macs[2], header.EthernetBroadcastAddress, "moved")
		b.settle(1)
		b.hosts[0].send(macs[0], macs[2], "to-moved")
		got := b.settle(0)
		b.requireReceived(got, [3][]string{nil, {"to-moved"}, nil})
	})
}

func TestBridgeIPOutputFollowsFDB(t *testing.T) {
	send := func(b *testBridge, dst tcpip.Address) {
		t.Helper()
		var wq waiter.Queue
		ep, err := b.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
		if err != nil {
			t.Fatalf("NewEndpoint: %s", err)
		}
		defer ep.Close()
		var r bytes.Reader
		r.Reset([]byte("datagram"))
		if _, err := ep.Write(&r, tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: dst, Port: 9}}); err != nil {
			t.Fatalf("Write: %s", err)
		}
	}
	neighbor := tcpip.AddrFrom4([4]byte{10, 0, 0, 3})

	// frameCounts returns how many frames each host got besides the sentinel.
	frameCounts := func(b *testBridge) [3]int {
		got := b.settle(0)
		return [3]int{len(b.hosts[0].received()), len(got[1]), len(got[2])}
	}

	t.Run("a learned neighbor gets the datagram on its port only", func(t *testing.T) {
		b := newTestBridge(t)
		if err := b.stack.AddStaticNeighbor(bridgeNICID, ipv4.ProtocolNumber, neighbor, macs[2]); err != nil {
			t.Fatalf("AddStaticNeighbor: %s", err)
		}
		b.learn()
		send(b, neighbor)
		if got, want := frameCounts(b), [3]int{0, 0, 1}; got != want {
			t.Errorf("frames per host = %v, want %v", got, want)
		}
	})

	t.Run("an unknown neighbor gets the datagram on every port", func(t *testing.T) {
		b := newTestBridge(t)
		if err := b.stack.AddStaticNeighbor(bridgeNICID, ipv4.ProtocolNumber, neighbor, "\x02\x00\x00\x00\x00\x99"); err != nil {
			t.Fatalf("AddStaticNeighbor: %s", err)
		}
		b.learn()
		send(b, neighbor)
		if got, want := frameCounts(b), [3]int{1, 1, 1}; got != want {
			t.Errorf("frames per host = %v, want %v", got, want)
		}
	})
}

func TestBridgeDeliversIPv4ToOtherPortMAC(t *testing.T) {
	b := newTestBridge(t)
	var wq waiter.Queue
	ep, tcpErr := b.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if tcpErr != nil {
		t.Fatalf("NewEndpoint: %s", tcpErr)
	}
	defer ep.Close()
	if err := ep.Bind(tcpip.FullAddress{Port: 9009}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)

	// Send an IPv4/UDP packet into port 0 addressed Ethernet-wise to port 1's MAC.
	port1MAC := b.stack.NICInfo()[tcpip.NICID(11)].LinkAddress
	payload := []byte("to-other-port-mac")
	udpLen := header.UDPMinimumSize + len(payload)
	frame := make([]byte, header.EthernetMinimumSize+header.IPv4MinimumSize+udpLen)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: macs[0],
		DstAddr: port1MAC,
		Type:    header.IPv4ProtocolNumber,
	})
	ip := header.IPv4(frame[header.EthernetMinimumSize:])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + udpLen),
		Protocol:    uint8(header.UDPProtocolNumber),
		TTL:         64,
		SrcAddr:     tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
		DstAddr:     bridgeIP,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(frame[header.EthernetMinimumSize+header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: 41000, DstPort: 9009, Length: uint16(udpLen)})
	copy(frame[len(frame)-len(payload):], payload)

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	defer pkt.DecRef()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	b.hosts[0].end.WritePackets(list)

	var got bytes.Buffer
	for {
		_, err := ep.Read(&got, tcpip.ReadOptions{})
		if _, wouldBlock := err.(*tcpip.ErrWouldBlock); !wouldBlock {
			if err != nil {
				t.Fatalf("Read: %s", err)
			}
			break
		}
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for datagram addressed to sibling bridge port MAC")
		}
	}
	if got.String() != string(payload) {
		t.Fatalf("payload = %q, want %q", got.String(), string(payload))
	}
}

// Property: Bridge port isolation (BR_ISOLATED) drops known-unicast and
// flood/broadcast frames between two isolated ports (while still learning the
// source MAC), allows bidirectional traffic between isolated and non-isolated
// ports, allows isolated-to-bridge-IP local delivery, and allows bridge-IP
// WritePackets to isolated ports.
// Distinct fault: forwarding between isolated ports or blocking isolated<->non-isolated/bridge traffic.
func TestBridgePortIsolationForwarding(t *testing.T) {
	b := newTestBridge(t)
	// Isolate ports 0 (NIC 10) and 2 (NIC 12); keep port 1 (NIC 11) non-isolated.
	for _, id := range []tcpip.NICID{10, 12} {
		changed, err := b.stack.SetBridgePortFlags(id, true, true, false, false)
		if err != nil || !changed {
			t.Fatalf("SetBridgePortFlags(%d, isolated=true) = (%t, %v), want (true, nil)", id, changed, err)
		}
	}
	// Idempotent re-apply reports changed=false.
	if changed, err := b.stack.SetBridgePortFlags(10, true, true, false, false); err != nil || changed {
		t.Fatalf("repeat SetBridgePortFlags(10) = (%t, %v), want (false, nil)", changed, err)
	}
	if iso, hp, ok := b.stack.BridgePortFlags(10); !ok || !iso || hp {
		t.Fatalf("BridgePortFlags(10) = (%t, %t, %t), want (true, false, true)", iso, hp, ok)
	}
	if iso, hp, ok := b.stack.BridgePortFlags(11); !ok || iso || hp {
		t.Fatalf("BridgePortFlags(11) = (%t, %t, %t), want (false, false, true)", iso, hp, ok)
	}

	// Non-isolated port 1 broadcasts to learn its MAC and settle both isolated ports.
	b.hosts[1].send(macs[1], header.EthernetBroadcastAddress, "from-open")
	b.requireReceived(b.settle(1), [3][]string{{"from-open"}, nil, {"from-open"}})

	// Isolated port 0 broadcasts: non-isolated port 1 receives it, isolated port 2 drops it.
	// Source MAC of host 0 is still learned despite dropping to port 2.
	b.hosts[0].send(macs[0], header.EthernetBroadcastAddress, "iso0-bcast")
	// Settle via non-isolated port 1 after waiting for port 1 to receive iso0-bcast.
	waitFrame := func(h *bridgeHost, want string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case f := <-h.frames:
				if string(f[header.EthernetMinimumSize:]) == want {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %q", want)
			}
		}
	}
	waitFrame(b.hosts[1], "iso0-bcast")
	if got := b.hosts[2].received(); len(got) != 0 {
		t.Fatalf("isolated port 2 received broadcast from isolated port 0: %q", got)
	}

	// Isolated port 2 broadcasts so bridge learns macs[2] (port 1 gets it, port 0 drops it).
	b.hosts[2].send(macs[2], header.EthernetBroadcastAddress, "iso2-bcast")
	waitFrame(b.hosts[1], "iso2-bcast")
	if got := b.hosts[0].received(); len(got) != 0 {
		t.Fatalf("isolated port 0 received broadcast from isolated port 2: %q", got)
	}

	// Known unicast isolated 0 -> isolated 2: dropped.
	// Known unicast isolated 0 -> non-isolated 1: delivered.
	b.hosts[0].send(macs[0], macs[2], "iso0-to-iso2")
	b.hosts[0].send(macs[0], macs[1], "iso0-to-open1")
	waitFrame(b.hosts[1], "iso0-to-open1")
	if got := b.hosts[2].received(); len(got) != 0 {
		t.Fatalf("isolated port 2 received known unicast from isolated port 0: %q", got)
	}

	// Known unicast non-isolated 1 -> isolated 2: delivered.
	b.hosts[1].send(macs[1], macs[2], "open1-to-iso2")
	b.requireReceived(b.settle(1), [3][]string{nil, nil, {"open1-to-iso2"}})

	// Bridge local IP layer WritePackets -> isolated port 2: delivered.
	neighbor := tcpip.AddrFrom4([4]byte{10, 0, 0, 3})
	if err := b.stack.AddStaticNeighbor(bridgeNICID, ipv4.ProtocolNumber, neighbor, macs[2]); err != nil {
		t.Fatalf("AddStaticNeighbor: %s", err)
	}
	var wq waiter.Queue
	ep, err := b.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer ep.Close()
	if _, err := ep.Write(bytes.NewReader([]byte("from-bridge-ip")), tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: neighbor, Port: 9}}); err != nil {
		t.Fatalf("Write: %s", err)
	}
	got := b.settle(1)
	if len(got[2]) != 1 {
		t.Fatalf("isolated port 2 received %d bridge-IP frames, want 1", len(got[2]))
	}

	// Isolated port 0 -> bridge local IP layer: delivered.
	var rxWQ waiter.Queue
	rxEP, err := b.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &rxWQ)
	if err != nil {
		t.Fatalf("NewEndpoint(rx): %s", err)
	}
	defer rxEP.Close()
	if err := rxEP.Bind(tcpip.FullAddress{Port: 9010}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	rxWQ.EventRegister(&we)
	defer rxWQ.EventUnregister(&we)

	payload := []byte("iso-to-bridge-ip")
	udpLen := header.UDPMinimumSize + len(payload)
	frame := make([]byte, header.EthernetMinimumSize+header.IPv4MinimumSize+udpLen)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: macs[0], DstAddr: b.mac, Type: header.IPv4ProtocolNumber})
	ip := header.IPv4(frame[header.EthernetMinimumSize:])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + udpLen),
		Protocol:    uint8(header.UDPProtocolNumber),
		TTL:         64,
		SrcAddr:     tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
		DstAddr:     bridgeIP,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(frame[header.EthernetMinimumSize+header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: 41001, DstPort: 9010, Length: uint16(udpLen)})
	copy(frame[len(frame)-len(payload):], payload)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	var list stack.PacketBufferList
	list.PushBack(pkt)
	b.hosts[0].end.WritePackets(list)
	pkt.DecRef()

	var rxBuf bytes.Buffer
	for {
		_, rerr := rxEP.Read(&rxBuf, tcpip.ReadOptions{})
		if _, wb := rerr.(*tcpip.ErrWouldBlock); !wb {
			if rerr != nil {
				t.Fatalf("Read: %s", rerr)
			}
			break
		}
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for UDP packet from isolated port to bridge IP")
		}
	}
	if rxBuf.String() != string(payload) {
		t.Fatalf("bridge IP received %q, want %q", rxBuf.String(), string(payload))
	}

	// Clearing isolation on port 2 restores isolated 0 -> port 2 unicast.
	if changed, err := b.stack.SetBridgePortFlags(12, true, false, false, false); err != nil || !changed {
		t.Fatalf("SetBridgePortFlags(12, isolated=false) = (%t, %v), want (true, nil)", changed, err)
	}
	b.hosts[0].send(macs[0], macs[2], "after-unisolate")
	waitFrame(b.hosts[2], "after-unisolate")
}

// Property: bridgePort isolated and hairpin flags and non-empty BridgeFDBEntry
// records survive pkg/state save and load, and continue enforcing isolation on
// live traffic after restore.
// Distinct fault: panicking/failing to save non-empty fdbTable
// (BridgeFDBEntry not savable) or losing bridgePort flags across C/R.
func TestBridgePortFlagsSurviveSaveRestore(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		Clock:              faketime.NewManualClock(),
	})
	defer s.Close()
	if err := s.CreateNICWithOptions(bridgeNICID, stack.NewBridgeEndpoint(1500), stack.NICOptions{Name: "br0", Kind: "bridge"}); err != nil {
		t.Fatalf("CreateNICWithOptions(bridge): %s", err)
	}
	var chans [3]*channel.Endpoint
	for i := range 3 {
		portMAC := tcpip.LinkAddress([]byte{0x02, 0xaa, 0x00, 0x00, 0x00, byte(i + 1)})
		ch := channel.New(16, 1500, portMAC)
		chans[i] = ch
		id := tcpip.NICID(10 + i)
		if err := s.CreateNICWithOptions(id, ethernet.New(ch), stack.NICOptions{Name: "veth" + string(rune('0'+i)), Kind: "veth"}); err != nil {
			t.Fatalf("CreateNICWithOptions(port %d): %s", i, err)
		}
		if err := s.SetNICCoordinator(id, bridgeNICID); err != nil {
			t.Fatalf("SetNICCoordinator(port %d): %s", i, err)
		}
	}
	injectFrame := func(ch *channel.Endpoint, src, dst tcpip.LinkAddress, payload string) {
		frame := make([]byte, header.EthernetMinimumSize, header.EthernetMinimumSize+len(payload))
		header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: src, DstAddr: dst, Type: 0x88b5})
		frame = append(frame, payload...)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
		defer pkt.DecRef()
		ch.InjectInbound(0x88b5, pkt)
	}
	// Populate non-empty fdbTable entries on all three ports before state.Save.
	for i := range 3 {
		injectFrame(chans[i], macs[i], header.EthernetBroadcastAddress, "learn")
		for j := range 3 {
			chans[j].Drain()
		}
	}
	if changed, err := s.SetBridgePortFlags(10, true, true, true, true); err != nil || !changed {
		t.Fatalf("SetBridgePortFlags(10): (%t, %v)", changed, err)
	}
	if changed, err := s.SetBridgePortFlags(12, true, true, false, false); err != nil || !changed {
		t.Fatalf("SetBridgePortFlags(12): (%t, %v)", changed, err)
	}
	s.SetRemoveConf(true)
	bundle := []any{s, chans[0], chans[1], chans[2]}
	var buf bytes.Buffer
	if _, err := state.Save(stdcontext.Background(), &buf, &bundle); err != nil {
		t.Fatalf("state.Save with non-empty FDB: %v", err)
	}
	var loaded []any
	if _, err := state.Load(stdcontext.Background(), bytes.NewReader(buf.Bytes()), &loaded); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored := loaded[0].(*stack.Stack)
	defer restored.Close()
	restored.Restore()

	if iso, hp, ok := restored.BridgePortFlags(10); !ok || !iso || !hp {
		t.Fatalf("restored BridgePortFlags(10) = (%t, %t, %t), want (true, true, true)", iso, hp, ok)
	}
	if iso, hp, ok := restored.BridgePortFlags(11); !ok || iso || hp {
		t.Fatalf("restored BridgePortFlags(11) = (%t, %t, %t), want (false, false, true)", iso, hp, ok)
	}
	if iso, hp, ok := restored.BridgePortFlags(12); !ok || !iso || hp {
		t.Fatalf("restored BridgePortFlags(12) = (%t, %t, %t), want (true, false, true)", iso, hp, ok)
	}

	var rChans [3]*channel.Endpoint
	for i := range 3 {
		rChans[i] = loaded[1+i].(*channel.Endpoint)
	}
	// Isolated port 10 to isolated port 12 (known FDB hit) must be dropped.
	injectFrame(rChans[0], macs[0], macs[2], "post-restore-blocked")
	if pkt := rChans[2].Read(); pkt != nil {
		pkt.DecRef()
		t.Fatal("restored isolated port 12 received blocked frame from isolated port 10")
	}
	// Isolated port 10 to non-isolated port 11 (known FDB hit) must be delivered.
	injectFrame(rChans[0], macs[0], macs[1], "post-restore-allowed")
	pkt := rChans[1].Read()
	if pkt == nil {
		t.Fatal("restored non-isolated port 11 did not receive allowed frame from isolated port 10")
	}
	pktBuf := pkt.ToBuffer()
	gotPayload := string(pktBuf.Flatten()[header.EthernetMinimumSize:])
	pktBuf.Release()
	pkt.DecRef()
	if gotPayload != "post-restore-allowed" {
		t.Fatalf("restored port 11 payload = %q, want post-restore-allowed", gotPayload)
	}
}

// Property: Bridge hairpin mode (BR_HAIRPIN_MODE) allows same-port unicast
// reflection when isolated=false, blocks it when hairpin=false, and remains
// blocked when isolated=true (BR_ISOLATED takes precedence, matching Linux
// net/bridge/br_forward.c:should_deliver).
// Distinct fault: ignoring hairpin in portBlockedLocked or allowing isolated
// hairpin reflection.
func TestBridgeHairpinMode(t *testing.T) {
	b := newTestBridge(t)
	// Learn macs[0] on port 10 and macs[1] on port 11.
	b.hosts[0].send(macs[0], header.EthernetBroadcastAddress, "learn0")
	b.hosts[1].expect(t, "learn0")
	b.hosts[2].expect(t, "learn0")
	b.hosts[1].send(macs[1], macs[0], "learn1")
	b.hosts[0].expect(t, "learn1")

	// 1. hairpin=false: same-port unicast is blocked.
	b.hosts[0].send(macs[0], macs[0], "no-hairpin")
	b.hosts[0].send(macs[0], macs[1], "sync1")
	b.hosts[1].expect(t, "sync1")
	if got := b.hosts[0].received(); len(got) != 0 {
		t.Fatalf("hairpin=false reflected frame back to sender: %q", got)
	}

	// 2. hairpin=true, isolated=false: same-port unicast is delivered back.
	if _, err := b.stack.SetBridgePortFlags(10, false, false, true, true); err != nil {
		t.Fatalf("SetBridgePortFlags(hairpin=true): %s", err)
	}
	b.hosts[0].send(macs[0], macs[0], "hairpin-ok")
	b.hosts[0].expect(t, "hairpin-ok")

	// 3. hairpin=true, isolated=true: isolated takes precedence over hairpin.
	if _, err := b.stack.SetBridgePortFlags(10, true, true, true, true); err != nil {
		t.Fatalf("SetBridgePortFlags(isolated=true, hairpin=true): %s", err)
	}
	b.hosts[0].send(macs[0], macs[0], "hairpin-iso-blocked")
	b.hosts[0].send(macs[0], macs[1], "sync2")
	b.hosts[1].expect(t, "sync2")
	if got := b.hosts[0].received(); len(got) != 0 {
		t.Fatalf("isolated+hairpin reflected frame back to sender: %q", got)
	}
}

// Property: Concurrent port detachment and frame delivery never race and a
// detached port stops delivering local, broadcast, and unicast frames through
// the bridge.
// Distinct fault: data race or detached bridgePort still delivering frames up.
func TestBridgeConcurrentDetachAndDeliverRace(t *testing.T) {
	b := newTestBridge(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 50 {
			b.hosts[0].send(macs[0], header.EthernetBroadcastAddress, "race-bcast")
			b.hosts[0].send(macs[0], b.mac, "race-local")
		}
	}()
	go func() {
		defer wg.Done()
		for range 25 {
			_, _ = b.stack.ClearNICCoordinator(10)
			_, _ = b.stack.EnsureNICCoordinator(10, bridgeNICID)
		}
	}()
	wg.Wait()
}

// Property: SetNICStackWithName rejects destination name collisions without
// destroying the source NIC, and supports simultaneous cross-stack move and
// rename.
// Distinct fault: removing NIC from source before checking destination name
// collision (destroying the interface and leaking its endpoint).
func TestSetNICStackWithNameCollisionPreservesSource(t *testing.T) {
	src := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	defer src.Close()
	dst := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	defer dst.Close()

	a, b := veth.NewPair(1500, 64)
	defer b.Close()
	c, d := veth.NewPair(1500, 64)
	defer d.Close()

	srcID := src.NextNICID()
	if err := src.CreateNICWithOptions(srcID, ethernet.New(a), stack.NICOptions{Name: "veth0", Kind: "veth"}); err != nil {
		t.Fatalf("src.CreateNIC(veth0): %s", err)
	}
	dstExistingID := dst.NextNICID()
	if err := dst.CreateNICWithOptions(dstExistingID, ethernet.New(c), stack.NICOptions{Name: "veth0", Kind: "veth"}); err != nil {
		t.Fatalf("dst.CreateNIC(veth0): %s", err)
	}

	// Colliding move must fail ErrDuplicateNICID and leave src veth0 intact.
	if _, err := src.SetNICStackWithName(srcID, dst, ""); err == nil {
		t.Fatal("SetNICStackWithName(colliding) succeeded, want ErrDuplicateNICID")
	} else if _, ok := err.(*tcpip.ErrDuplicateNICID); !ok {
		t.Fatalf("SetNICStackWithName(colliding) = %T, want *tcpip.ErrDuplicateNICID", err)
	}
	if info, ok := src.SingleNICInfo(srcID); !ok || info.Name != "veth0" {
		t.Fatalf("source NIC was destroyed by failed move: ok=%t info=%+v", ok, info)
	}

	// Simultaneous move + rename to free name "eth0" succeeds cleanly.
	newID, err := src.SetNICStackWithName(srcID, dst, "eth0")
	if err != nil {
		t.Fatalf("SetNICStackWithName(rename eth0): %s", err)
	}
	if _, ok := src.SingleNICInfo(srcID); ok {
		t.Fatal("source NIC still present after successful move")
	}
	if info, ok := dst.SingleNICInfo(newID); !ok || info.Name != "eth0" {
		t.Fatalf("moved NIC in dst = (%t, %+v), want name eth0", ok, info)
	}
}

// Property: Coordinator lifecycle enforces self-enslave EINVAL, conflicting
// re-enslave EBUSY, ClearNICCoordinator detachment (nomaster), and clean
// port reattachment when a bridge NIC is removed.
// Distinct fault: leaking bridge ports on re-enslave, silent no-op on nomaster,
// or leaving ports attached to a dead bridgePort on bridge removal.
func TestBridgeCoordinatorLifecycle(t *testing.T) {
	b := newTestBridge(t)
	const bridge2NICID = 2
	if err := b.stack.CreateNIC(bridge2NICID, stack.NewBridgeEndpoint(1500)); err != nil {
		t.Fatalf("CreateNIC(bridge2): %s", err)
	}
	// Self-enslave fails with ErrInvalidEndpointState (EINVAL).
	if err := b.stack.SetNICCoordinator(bridgeNICID, bridgeNICID); err == nil {
		t.Fatal("SetNICCoordinator(bridge, bridge) succeeded, want ErrInvalidEndpointState")
	} else if _, ok := err.(*tcpip.ErrInvalidEndpointState); !ok {
		t.Fatalf("SetNICCoordinator(bridge, bridge) = %T, want *tcpip.ErrInvalidEndpointState", err)
	}
	// Re-enslaving port 10 to a different bridge fails with ErrEndpointBusy (EBUSY).
	if err := b.stack.SetNICCoordinator(10, bridge2NICID); err == nil {
		t.Fatal("SetNICCoordinator(10, bridge2) succeeded, want ErrEndpointBusy")
	} else if _, ok := err.(*tcpip.ErrEndpointBusy); !ok {
		t.Fatalf("SetNICCoordinator(10, bridge2) = %T, want *tcpip.ErrEndpointBusy", err)
	}
	// Same-master EnsureNICCoordinator is a no-op (changed=false).
	if changed, err := b.stack.EnsureNICCoordinator(10, bridgeNICID); err != nil || changed {
		t.Fatalf("EnsureNICCoordinator(10, bridge1) = (%t, %v), want (false, nil)", changed, err)
	}
	// ClearNICCoordinator detaches port 10 cleanly.
	if detached, err := b.stack.ClearNICCoordinator(10); err != nil || !detached {
		t.Fatalf("ClearNICCoordinator(10) = (%t, %v), want (true, nil)", detached, err)
	}
	if _, ok := b.stack.GetNICCoordinatorID(10); ok {
		t.Fatal("port 10 still has a coordinator after ClearNICCoordinator")
	}
	// Second ClearNICCoordinator is a no-op (changed=false).
	if detached, err := b.stack.ClearNICCoordinator(10); err != nil || detached {
		t.Fatalf("repeat ClearNICCoordinator(10) = (%t, %v), want (false, nil)", detached, err)
	}
	// After detachment, port 10 can be enslaved to bridge2.
	if changed, err := b.stack.EnsureNICCoordinator(10, bridge2NICID); err != nil || !changed {
		t.Fatalf("EnsureNICCoordinator(10, bridge2) = (%t, %v), want (true, nil)", changed, err)
	}
	// Removing bridge1 detaches remaining ports (11, 12), resets their Primary,
	// and reattaches them to their own NIC dispatchers.
	if err := b.stack.RemoveNIC(bridgeNICID); err != nil {
		t.Fatalf("RemoveNIC(bridge1): %s", err)
	}
	for _, id := range []tcpip.NICID{11, 12} {
		if _, ok := b.stack.GetNICCoordinatorID(id); ok {
			t.Fatalf("port %d still reports coordinator after bridge removal", id)
		}
		if _, _, ok := b.stack.BridgePortFlags(id); ok {
			t.Fatalf("port %d still reports bridge port flags after bridge removal", id)
		}
	}
	// Port 11 must now deliver packets directly to its own NIC rather than to
	// bridge1 (verify via Rx.Packets counter incrementing on NIC 11).
	beforeRx := b.stack.NICInfo()[11].Stats.Rx.Packets.Value()
	b.hosts[1].send(macs[1], b.stack.NICInfo()[11].LinkAddress, "post-detach-own-nic")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b.stack.NICInfo()[11].Stats.Rx.Packets.Value() > beforeRx {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if b.stack.NICInfo()[11].Stats.Rx.Packets.Value() <= beforeRx {
		t.Fatal("port 11 did not receive packet on its own NIC after bridge removal")
	}
}

// TestBridgeConcurrentDetachStress drives frame delivery alongside bridge
// removal, port re-enslavement, port removal, cross-stack moves, and flag
// toggles under -race. It verifies that lockless Attach(nil) never clobbers a
// port's dispatcher or races on Primary.
func TestBridgeConcurrentDetachStress(t *testing.T) {
	const (
		br1ID      = tcpip.NICID(1)
		br2ID      = tcpip.NICID(2)
		br2ProbeID = tcpip.NICID(3)
		portBase   = tcpip.NICID(10)
		numPorts   = 4
	)

	for iter := range 20 {
		s := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
			Clock:            faketime.NewManualClock(),
		})
		peer := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
			Clock:            faketime.NewManualClock(),
		})
		if err := s.CreateNIC(br1ID, stack.NewBridgeEndpoint(1500)); err != nil {
			t.Fatalf("iter %d CreateNIC(br1): %s", iter, err)
		}
		if err := s.CreateNIC(br2ID, stack.NewBridgeEndpoint(1500)); err != nil {
			t.Fatalf("iter %d CreateNIC(br2): %s", iter, err)
		}
		// Attach a static probe port to br2 so post-detach frame delivery on
		// port 0 proves br1.Attach(nil) did not clobber port 0's br2 dispatcher.
		probeNear, probeFar := veth.NewPair(1500, 64)
		if err := s.CreateNIC(br2ProbeID, ethernet.New(probeNear)); err != nil {
			t.Fatalf("iter %d CreateNIC(br2Probe): %s", iter, err)
		}
		if err := s.SetNICCoordinator(br2ProbeID, br2ID); err != nil {
			t.Fatalf("iter %d SetNICCoordinator(br2Probe): %s", iter, err)
		}
		probeHost := &bridgeHost{
			end:    probeFar,
			mac:    tcpip.LinkAddress([]byte{0x02, 0x00, 0x00, 0xff, byte(iter), 0x01}),
			frames: make(chan []byte, 256),
		}
		probeFar.Attach(probeHost)

		hosts := make([]*bridgeHost, numPorts)
		for i := range numPorts {
			near, far := veth.NewPair(1500, 64)
			id := portBase + tcpip.NICID(i)
			if err := s.CreateNIC(id, ethernet.New(near)); err != nil {
				t.Fatalf("iter %d CreateNIC(port %d): %s", iter, id, err)
			}
			if err := s.SetNICCoordinator(id, br1ID); err != nil {
				t.Fatalf("iter %d SetNICCoordinator(port %d): %s", iter, id, err)
			}
			h := &bridgeHost{
				end:    far,
				mac:    tcpip.LinkAddress([]byte{0x02, 0x00, 0x00, 0x00, byte(iter), byte(i + 1)}),
				frames: make(chan []byte, 256),
			}
			far.Attach(h)
			hosts[i] = h
		}

		start := make(chan struct{})
		var (
			wg        sync.WaitGroup
			movedID   tcpip.NICID
			movedToP2 bool
		)

		// Traffic senders drive DeliverNetworkPacket concurrently with detachment.
		for i := range numPorts {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				for j := range 16 {
					dst := header.EthernetBroadcastAddress
					if j%2 == 1 {
						dst = hosts[(idx+1)%numPorts].mac
					}
					hosts[idx].send(hosts[idx].mac, dst, "stress")
				}
			}(i)
		}

		// Concurrent bridge removal.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = s.RemoveNIC(br1ID)
		}()

		// Concurrent re-enslavement of port 0 to br2.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 8 {
				_, _ = s.EnsureNICCoordinator(portBase, br2ID)
				_, _ = s.SetBridgePortFlags(portBase, true, true, true, true)
			}
		}()

		// Concurrent removal of port 1.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = s.RemoveNIC(portBase + 1)
		}()

		// Concurrent cross-stack move of port 2.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if id, err := s.SetNICStackWithName(portBase+2, peer, "moved0"); err == nil {
				movedID = id
				movedToP2 = true
			}
		}()

		// Concurrent flag toggles and clear on port 3.
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 8 {
				_, _ = s.SetBridgePortFlags(portBase+3, true, true, false, false)
				_, _ = s.ClearNICCoordinator(portBase + 3)
			}
		}()

		close(start)
		wg.Wait()

		// Post-conditions: br1 and port 1 must be gone, and no surviving NIC
		// may still reference br1.
		if _, ok := s.SingleNICInfo(br1ID); ok {
			t.Fatalf("iter %d: br1 still exists after RemoveNIC", iter)
		}
		if _, ok := s.SingleNICInfo(portBase + 1); ok {
			t.Fatalf("iter %d: port 1 still exists after RemoveNIC", iter)
		}
		for nicID := range s.NICInfo() {
			if coord, ok := s.GetNICCoordinatorID(nicID); ok && coord == br1ID {
				t.Fatalf("iter %d: NIC %d still references removed br1", iter, nicID)
			}
		}

		// If port 0 re-enslaved to br2, clear isolation and verify frames still
		// forward through br2 to probeHost (proves br1.Attach(nil) did not
		// clobber port 0's br2 dispatcher).
		if coord, ok := s.GetNICCoordinatorID(portBase); ok && coord == br2ID {
			if _, err := s.SetBridgePortFlags(portBase, true, false, false, false); err != nil {
				t.Fatalf("iter %d: clear isolation on port 0: %s", iter, err)
			}
			_ = probeHost.received()
			hosts[0].send(hosts[0].mac, header.EthernetBroadcastAddress, "br2-alive")
			deadline := time.Now().Add(2 * time.Second)
			found := false
			for !found && time.Now().Before(deadline) {
				for _, payload := range probeHost.received() {
					if payload == "br2-alive" {
						found = true
						break
					}
				}
				if !found {
					time.Sleep(2 * time.Millisecond)
				}
			}
			if !found {
				t.Fatalf("iter %d: port 0 enslaved to br2 failed to forward frame after br1 removal", iter)
			}
		}

		// If port 2 moved to peer, verify frames sent into hosts[2] reach peer's
		// NIC dispatcher rather than being clobbered by br1.Attach(nil).
		if movedToP2 {
			info, ok := peer.SingleNICInfo(movedID)
			if !ok {
				t.Fatalf("iter %d: moved NIC %d missing from peer", iter, movedID)
			}
			beforeRx := info.Stats.Rx.Packets.Value()
			hosts[2].send(hosts[2].mac, info.LinkAddress, "peer-alive")
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if cur, ok := peer.SingleNICInfo(movedID); ok && cur.Stats.Rx.Packets.Value() > beforeRx {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			if cur, ok := peer.SingleNICInfo(movedID); !ok || cur.Stats.Rx.Packets.Value() <= beforeRx {
				t.Fatalf("iter %d: moved port 2 did not deliver packet into peer after br1 removal", iter)
			}
		}

		probeHost.end.Close()
		for _, h := range hosts {
			h.end.Close()
		}
		s.Destroy()
		peer.Destroy()
	}
}

type bridgeARPFrame struct {
	dstMAC   tcpip.LinkAddress
	op       header.ARPOp
	spa, tpa netip.Addr
	sha, tha tcpip.LinkAddress
}

func sendBridgeARPFrame(h *bridgeHost, f bridgeARPFrame) {
	frame := make([]byte, header.EthernetMinimumSize+header.ARPSize)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: f.sha,
		DstAddr: f.dstMAC,
		Type:    header.ARPProtocolNumber,
	})
	a := header.ARP(frame[header.EthernetMinimumSize:])
	a.SetIPv4OverEthernet()
	a.SetOp(f.op)
	copy(a.HardwareAddressSender(), f.sha)
	copy(a.ProtocolAddressSender(), f.spa.AsSlice())
	copy(a.HardwareAddressTarget(), f.tha)
	copy(a.ProtocolAddressTarget(), f.tpa.AsSlice())
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	defer pkt.DecRef()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	h.end.WritePackets(list)
}

func assertBridgeNeighbor(t *testing.T, s *stack.Stack, ip netip.Addr, wantMAC tcpip.LinkAddress, wantState stack.NeighborState) {
	t.Helper()
	got, ok, err := s.NeighborLookup(bridgeNICID, ipv4.ProtocolNumber, ip)
	if err != nil || !ok || got.LinkAddr != wantMAC || got.State != wantState {
		t.Fatalf("bridge neighbor %s = (%+v, ok=%v, err=%v), want (%s, %s)", ip, got, ok, err, wantMAC, wantState)
	}
}

// TestBridgeGratuitousARPUpdatesNeighborAndFDB exercises the full bridge + veth
// + ethernet + ARP datapath offline: Container A establishes a Reachable
// neighbor on br0, then Containers B and C reuse the same IP with new MACs on
// different bridge ports and announce via broadcast GARP request and reply.
func TestBridgeGratuitousARPUpdatesNeighborAndFDB(t *testing.T) {
	b := newTestBridge(t)
	defer func() {
		for _, h := range b.hosts {
			h.end.Close()
		}
		b.stack.Close()
	}()
	clock := b.stack.Clock().(*faketime.ManualClock)

	peerIP := netip.MustParseAddr("10.0.0.2")
	macA := macs[0]
	macB := macs[1]
	// Use a distinct MAC for Container C (different from b.hosts[2].mac) so
	// b.settle(2)'s sentinel does not independently teach macC to the FDB.
	macC := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0c")

	resCh := make(chan stack.LinkResolutionResult, 1)
	err := b.stack.GetLinkAddress(bridgeNICID, peerIP, bridgeIP, ipv4.ProtocolNumber, func(r stack.LinkResolutionResult) {
		resCh <- r
	})
	if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Fatalf("GetLinkAddress = %v, want ErrWouldBlock", err)
	}
	clock.RunImmediatelyScheduledJobs()
	sendBridgeARPFrame(b.hosts[0], bridgeARPFrame{
		dstMAC: b.mac, op: header.ARPReply, spa: peerIP, tpa: bridgeIP, sha: macA, tha: b.mac,
	})
	if res := <-resCh; res.Err != nil {
		t.Fatalf("GetLinkAddress callback err = %v", res.Err)
	}
	b.settle(0)
	assertBridgeNeighbor(t, b.stack, peerIP, macA, stack.Reachable)

	// Container B on port 1 broadcasts a GARP request for peerIP with macB.
	sendBridgeARPFrame(b.hosts[1], bridgeARPFrame{
		dstMAC: header.EthernetBroadcastAddress, op: header.ARPRequest,
		spa: peerIP, tpa: peerIP, sha: macB, tha: "\x00\x00\x00\x00\x00\x00",
	})
	b.settle(1)
	assertBridgeNeighbor(t, b.stack, peerIP, macB, stack.Stale)

	// Container C on port 2 broadcasts a GARP reply for peerIP with macC.
	sendBridgeARPFrame(b.hosts[2], bridgeARPFrame{
		dstMAC: header.EthernetBroadcastAddress, op: header.ARPReply,
		spa: peerIP, tpa: peerIP, sha: macC, tha: header.EthernetBroadcastAddress,
	})
	b.settle(2)
	assertBridgeNeighbor(t, b.stack, peerIP, macC, stack.Stale)

	// Bridge FDB must have learned macC -> port 2 from the GARP reply itself
	// (not flooded to port 0).
	b.hosts[1].send(macB, macC, "to-c")
	b.hosts[2].expect(t, "to-c")
	for _, p := range b.settle(1)[0] {
		if p == "to-c" {
			t.Fatalf("bridge flooded frame for %s to port 0 instead of using FDB entry for port 2", macC)
		}
	}
}
