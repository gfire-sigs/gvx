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
	"net/netip"
	"reflect"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	passiveIngressNIC = 1
	passivePolicyNIC  = 2
	passivePeerISN    = 1000
)

type passiveHandshakeWire struct {
	stack   *stack.Stack
	ingress *channel.Endpoint
	id      stack.TransportEndpointID
}

func newPassiveHandshakeWire(t *testing.T) *passiveHandshakeWire {
	t.Helper()
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(s.Destroy)
	w := &passiveHandshakeWire{
		stack: s,
		id: stack.TransportEndpointID{
			Local:  netip.MustParseAddrPort("192.0.2.1:8080"),
			Remote: netip.MustParseAddrPort("192.0.2.2:40000"),
		},
	}
	w.ingress = w.addLink(t, passiveIngressNIC)
	addr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(w.id.Local.Addr(), 32),
	}
	if err := s.AddProtocolAddress(passiveIngressNIC, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: passiveIngressNIC}})
	return w
}

func (w *passiveHandshakeWire) addLink(t *testing.T, nic tcpip.NICID) *channel.Endpoint {
	t.Helper()
	link := channel.New(8, 1500, "")
	t.Cleanup(link.Close)
	if err := w.stack.CreateNIC(nic, link); err != nil {
		t.Fatalf("CreateNIC(%d): %v", nic, err)
	}
	return link
}

func (w *passiveHandshakeWire) packet(flags header.TCPFlags, ack uint32) *stack.PacketBuffer {
	const packetSize = header.IPv4MinimumSize + header.TCPMinimumSize
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: packetSize})
	pkt.NICID = passiveIngressNIC
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.TransportProtocolNumber = ProtocolNumber
	src, dst := w.id.Remote, w.id.Local
	seq := uint32(passivePeerISN)
	if flags != header.TCPFlagSyn {
		seq++
	}
	tcpHeader := header.TCP(pkt.TransportHeader().Push(header.TCPMinimumSize))
	tcpHeader.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(ProtocolNumber, src.Addr(), dst.Addr(), header.TCPMinimumSize)
	tcpHeader.SetChecksum(^tcpHeader.CalculateChecksum(xsum))
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: packetSize,
		TTL:         64,
		Protocol:    uint8(ProtocolNumber),
		SrcAddr:     src.Addr(),
		DstAddr:     dst.Addr(),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	return pkt
}

func (w *passiveHandshakeWire) inject(flags header.TCPFlags, ack uint32) {
	pkt := w.packet(flags, ack)
	in := pkt.CloneToInbound()
	pkt.DecRef()
	defer in.DecRef()
	w.ingress.InjectInbound(ipv4.ProtocolNumber, in)
}

func (w *passiveHandshakeWire) lookup() stack.TransportEndpoint {
	return w.stack.FindTransportEndpoint(ipv4.ProtocolNumber, ProtocolNumber, w.id, passiveIngressNIC)
}

func readPassiveSynACK(t *testing.T, ctx context.Context, link *channel.Endpoint) (uint32, tcpip.PacketOwner) {
	t.Helper()
	pkt := link.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("did not receive SYN-ACK on expected NIC")
	}
	defer pkt.DecRef()
	h := header.TCP(pkt.TransportHeader().Slice())
	if want := header.TCPFlagSyn | header.TCPFlagAck; h.Flags() != want || h.AckNumber() != passivePeerISN+1 {
		t.Fatalf("response flags and ACK = (%v, %d), want (%v, %d)", h.Flags(), h.AckNumber(), want, passivePeerISN+1)
	}
	return h.SequenceNumber() + 1, pkt.Owner
}

type relayHandshakeResult struct {
	ep    tcpip.Endpoint
	err   tcpip.Error
	queue *waiter.Queue
}

func (w *passiveHandshakeWire) startRelay(t *testing.T, ctx context.Context, owner *stack.NATRelayOwner) <-chan relayHandshakeResult {
	t.Helper()
	done := make(chan relayHandshakeResult, 1)
	fwd := NewForwarder(w.stack, 0, 1, func(r *ForwarderRequest) {
		queue := new(waiter.Queue)
		ep, err := r.CreateNATRelayEndpoint(ctx, queue)
		r.Complete(false)
		done <- relayHandshakeResult{ep: ep, err: err, queue: queue}
	})
	pkt := w.packet(header.TCPFlagSyn, 0)
	defer pkt.DecRef()
	pkt.Owner = stack.NewNATPacketInput(nil, owner)
	// Bypass demux so a second forwarder can receive the same SYN. This
	// models two requests retained before either child was registered.
	if !fwd.HandlePacket(w.id, pkt) {
		t.Fatal("forwarder did not consume SYN")
	}
	return done
}

func awaitRelayHandshake(t *testing.T, ctx context.Context, done <-chan relayHandshakeResult) relayHandshakeResult {
	t.Helper()
	select {
	case result := <-done:
		if !result.queue.IsEmpty() {
			t.Error("forwarder left its handshake waiter registered")
		}
		return result
	case <-ctx.Done():
		t.Fatal("relay handshake did not return")
		return relayHandshakeResult{}
	}
}

func (w *passiveHandshakeWire) racePeerWithCancel(flags header.TCPFlags, ack uint32, cancel context.CancelFunc) {
	start, finished := make(chan struct{}), make(chan struct{})
	go func() {
		<-start
		cancel()
		close(finished)
	}()
	close(start)
	w.inject(flags, ack)
	<-finished
}

type relayHandshakeCase struct {
	name      string
	peerFlags header.TCPFlags
	race      bool
	want      tcpip.Error
	alternate tcpip.Error
}

func TestNATRelayHandshake(t *testing.T) {
	for _, tc := range []relayHandshakeCase{
		{name: "established", peerFlags: header.TCPFlagAck},
		{name: "cancel-pending", want: &tcpip.ErrAborted{}},
		{name: "peer-reset", peerFlags: header.TCPFlagRst, want: &tcpip.ErrConnectionRefused{}},
		{name: "cancel-races-ack", peerFlags: header.TCPFlagAck, race: true, want: &tcpip.ErrAborted{}},
		{name: "cancel-races-reset", peerFlags: header.TCPFlagRst, race: true, want: &tcpip.ErrAborted{}, alternate: &tcpip.ErrConnectionRefused{}},
	} {
		t.Run(tc.name, func(t *testing.T) { testNATRelayHandshake(t, tc) })
	}
}

func testNATRelayHandshake(t *testing.T, tc relayHandshakeCase) {
	t.Helper()
	w := newPassiveHandshakeWire(t)
	deadline, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(deadline)
	defer cancel()
	owner := new(stack.NATRelayOwner)
	done := w.startRelay(t, ctx, owner)
	ack, packetOwner := readPassiveSynACK(t, deadline, w.ingress)
	child, ok := w.lookup().(*Endpoint)
	if !ok || child.EndpointState() != StateSynRecv {
		t.Fatalf("SYN-ACK sent without a child in SYN-RECV: %v", child)
	}
	if child.NATRelayOwner() != owner || packetOwner != owner {
		t.Fatal("relay owner missing from the SYN-RECV child or its SYN-ACK")
	}

	switch {
	case tc.race:
		w.racePeerWithCancel(tc.peerFlags, ack, cancel)
	case tc.peerFlags == 0:
		cancel()
	default:
		w.inject(tc.peerFlags, ack)
	}

	got := awaitRelayHandshake(t, deadline, done)
	if reflect.TypeOf(got.err) != reflect.TypeOf(tc.want) && (!tc.race || reflect.TypeOf(got.err) != reflect.TypeOf(tc.alternate)) {
		t.Fatalf("CreateNATRelayEndpoint error = %T (%v), want %T (race: %t, alternate: %T)", got.err, got.err, tc.want, tc.race, tc.alternate)
	}
	if got.err == nil {
		if got.ep != child || child.EndpointState() != StateEstablished {
			t.Fatalf("successful handshake returned %v in place of the established child", got.ep)
		}
		got.ep.Abort()
	} else if got.ep != nil {
		t.Fatalf("failed handshake returned an endpoint: %v", got.ep)
	}
	if w.lookup() != nil {
		t.Fatal("aborted or failed endpoint remains registered")
	}
}

func TestNATRelayHandshakeDuplicateTuple(t *testing.T) {
	w := newPassiveHandshakeWire(t)
	deadline, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(deadline)
	defer cancel()
	owner := new(stack.NATRelayOwner)
	first := w.startRelay(t, ctx, owner)
	readPassiveSynACK(t, deadline, w.ingress)
	child := w.lookup()

	got := awaitRelayHandshake(t, deadline, w.startRelay(t, ctx, owner))
	if _, ok := got.err.(*tcpip.ErrPortInUse); !ok || got.ep != nil {
		t.Fatalf("duplicate handshake returned (%v, %v), want (nil, ErrPortInUse)", got.ep, got.err)
	}
	if w.lookup() != child || w.ingress.NumQueued() != 0 {
		t.Fatal("duplicate handshake displaced the original child or sent a reply")
	}

	cancel()
	awaitRelayHandshake(t, deadline, first)
	if len(w.stack.RegisteredEndpoints()) != 0 || len(w.stack.CleanupEndpoints()) != 0 {
		t.Fatal("relay left a transport endpoint after cancellation and failed registration")
	}

	// The local address is held by its assigned reference and any live routes.
	// Removing it after both requests finish exposes a leaked route reference.
	netEP, err := w.stack.GetNetworkEndpoint(passiveIngressNIC, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("GetNetworkEndpoint: %v", err)
	}
	local := w.id.Local.Addr()
	addr := netEP.(stack.AddressableEndpoint).AcquireAssignedAddress(local, false, stack.NeverPrimaryEndpoint, true /* readOnly */)
	if err := w.stack.RemoveAddress(passiveIngressNIC, local); err != nil {
		t.Fatalf("RemoveAddress: %v", err)
	}
	if addr.TryIncRef() {
		addr.DecRef()
		t.Fatal("relay leaked a route reference to its source address")
	}
}

func TestListenerReplyPolicyRouting(t *testing.T) {
	for _, mode := range []struct {
		name    string
		cookies bool
	}{{"SYN", false}, {"SYN-cookie", true}} {
		t.Run(mode.name, func(t *testing.T) {
			t.Run("SO_MARK", func(t *testing.T) { testListenerReplyPolicyRouting(t, mode.cookies, false) })
			t.Run("SO_BINDTODEVICE", func(t *testing.T) { testListenerReplyPolicyRouting(t, mode.cookies, true) })
		})
	}
}

func testListenerReplyPolicyRouting(t *testing.T, cookies, bindToDevice bool) {
	t.Helper()
	const mark, table = 7, 100
	w := newPassiveHandshakeWire(t)
	policyLink := w.addLink(t, passivePolicyNIC)
	// Marked replies can use the policy NIC even though the source address
	// is on the ingress NIC. Binding the socket to ingress must prevent that.
	if err := w.stack.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("enable forwarding: %v", err)
	}
	w.stack.AddRoute(tcpip.Route{
		Destination: header.IPv4EmptySubnet,
		NIC:         passivePolicyNIC,
		RouteAttrs:  tcpip.RouteAttrs{Table: table},
	})
	rule := stack.PolicyRule{Priority: 100, Mark: mark, MarkMask: ^uint32(0), Action: stack.RuleActionToTable, Table: table, SuppressPrefixLen: -1}
	if err := w.stack.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	alwaysCookies := tcpip.TCPAlwaysUseSynCookies(cookies)
	if err := w.stack.SetTransportProtocolOption(ProtocolNumber, &alwaysCookies); err != nil {
		t.Fatalf("set TCPAlwaysUseSynCookies: %v", err)
	}

	var queue waiter.Queue
	listener, err := w.stack.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &queue)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer listener.Close()
	listener.SocketOptions().SetMark(mark)
	wantNIC, out := tcpip.NICID(passivePolicyNIC), policyLink
	if bindToDevice {
		if err := listener.SocketOptions().SetBindToDevice(passiveIngressNIC); err != nil {
			t.Fatalf("SetBindToDevice: %v", err)
		}
		wantNIC, out = passiveIngressNIC, w.ingress
	}
	if err := listener.Bind(tcpip.FullAddress{Addr: w.id.Local.Addr(), Port: w.id.Local.Port()}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := listener.Listen(4); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)

	deadline, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	w.inject(header.TCPFlagSyn, 0)
	ack, _ := readPassiveSynACK(t, deadline, out)
	w.inject(header.TCPFlagAck, ack)
	select {
	case <-ready:
	case <-deadline.Done():
		t.Fatal("listener did not accept the final ACK")
	}
	accepted, _, err := listener.Accept(nil)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer accepted.Abort()
	child := accepted.(*Endpoint)
	child.mu.Lock()
	gotNIC := child.route.NICID()
	child.mu.Unlock()
	if gotNIC != wantNIC {
		t.Errorf("accepted child's route uses NIC %d, want %d", gotNIC, wantNIC)
	}
	if got := w.stack.Stats().TCP.ListenOverflowSynCookieRcvd.Value() != 0; got != cookies {
		t.Errorf("completed with SYN cookie = %t, want %t", got, cookies)
	}
}
