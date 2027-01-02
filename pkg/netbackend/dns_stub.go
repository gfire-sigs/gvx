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

package netbackend

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

const (
	// maxDNSStubAddrs bounds the extra in-guest DNS stub listeners per sandbox.
	maxDNSStubAddrs = 32

	// maxDNSStubFrags bounds concurrent fragmented IPv4 flows tracked on lo.
	maxDNSStubFrags = 64
	dnsStubFragTTL  = 5 * time.Second
)

var (
	// ErrInvalidDNSStub marks an invalid DNS stub address list.
	ErrInvalidDNSStub = errors.New("netbackend: invalid DNS stub address")

	natSubnetBase      = netip.MustParseAddr("10.0.2.0")
	natSubnetBroadcast = netip.MustParseAddr("10.0.2.255")
	ipv4LoopbackBase   = netip.MustParseAddr("127.0.0.0")
	ipv4LoopbackBcast  = netip.MustParseAddr("127.255.255.255")
)

// ParseDNSStubAddrs strictly parses bare IPv4 literals (defaulting to port 53)
// or IPv4:PORT entries for NATConfig.DNSStubAddrs. It skips empty entries and
// never calls net.LookupPort or silently defaults invalid ports to 53.
func ParseDNSStubAddrs(raw []string) ([]netip.AddrPort, error) {
	var parsed []netip.AddrPort
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(s); err == nil {
			parsed = append(parsed, ap)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			parsed = append(parsed, netip.AddrPortFrom(addr, DefaultDNSPort))
			continue
		}
		return nil, fmt.Errorf("%w: invalid address %q", ErrInvalidDNSStub, s)
	}
	return ValidateDNSStubAddrs(parsed)
}

func validateDNSStubAddr(ap netip.AddrPort) (netip.AddrPort, error) {
	if !ap.IsValid() || ap.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("%w: invalid address %q", ErrInvalidDNSStub, ap)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%w: port 0 is invalid in %q", ErrInvalidDNSStub, ap)
	}
	addr := ap.Addr().Unmap()
	if !addr.Is4() {
		return netip.AddrPort{}, fmt.Errorf("%w: IPv6 address %s is not supported", ErrInvalidDNSStub, addr)
	}
	if err := rejectDisallowedDNSStubIP(addr); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr, ap.Port()), nil
}

func rejectDisallowedDNSStubIP(addr netip.Addr) error {
	switch {
	case addr.IsUnspecified():
		return fmt.Errorf("%w: unspecified address %s is not allowed", ErrInvalidDNSStub, addr)
	case addr.IsMulticast():
		return fmt.Errorf("%w: multicast address %s is not allowed", ErrInvalidDNSStub, addr)
	case addr.IsLinkLocalUnicast():
		return fmt.Errorf("%w: link-local address %s is not allowed", ErrInvalidDNSStub, addr)
	case isIPv4LimitedBroadcast(addr):
		return fmt.Errorf("%w: broadcast address %s is not allowed", ErrInvalidDNSStub, addr)
	case isIPv4ThisNetwork(addr):
		return fmt.Errorf("%w: network address %s is not allowed", ErrInvalidDNSStub, addr)
	case addr == ipv4LoopbackBase || addr == ipv4LoopbackBcast:
		return fmt.Errorf("%w: loopback boundary address %s is not allowed", ErrInvalidDNSStub, addr)
	case addr == natSubnetBase || addr == natSubnetBroadcast:
		return fmt.Errorf("%w: subnet boundary address %s is not allowed", ErrInvalidDNSStub, addr)
	case addr == dnsGuestAddr:
		return fmt.Errorf("%w: guest address %s is not allowed", ErrInvalidDNSStub, addr)
	case addr == dnsGatewayAddr:
		return fmt.Errorf("%w: host gateway address %s is not allowed", ErrInvalidDNSStub, addr)
	default:
		return nil
	}
}

// ValidateDNSStubAddrs validates, unmaps, and deduplicates stub DNS endpoints
// while preserving order. It skips redundant 10.0.2.3:53 entries and enforces
// maxDNSStubAddrs after deduplication.
func ValidateDNSStubAddrs(addrs []netip.AddrPort) ([]netip.AddrPort, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	capHint := min(len(addrs), maxDNSStubAddrs)
	seen := make(map[netip.AddrPort]struct{}, capHint)
	out := make([]netip.AddrPort, 0, capHint)
	for _, ap := range addrs {
		norm, err := validateDNSStubAddr(ap)
		if err != nil {
			return nil, err
		}
		if norm.Addr() == natVirtualDNSIP && norm.Port() == DefaultDNSPort {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		if len(out) >= maxDNSStubAddrs {
			return nil, fmt.Errorf("%w: exceeds limit %d", ErrInvalidDNSStub, maxDNSStubAddrs)
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func buildDNSStubMaps(addrs []netip.AddrPort) (all, loop map[netip.AddrPort]struct{}) {
	if len(addrs) == 0 {
		return nil, nil
	}
	all = make(map[netip.AddrPort]struct{}, len(addrs))
	for _, ap := range addrs {
		norm := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		all[norm] = struct{}{}
		if norm.Addr().IsLoopback() {
			if loop == nil {
				loop = make(map[netip.AddrPort]struct{})
			}
			loop[norm] = struct{}{}
		}
	}
	return all, loop
}

func matchesDNSStub(stubs map[netip.AddrPort]struct{}, addr netip.Addr, port uint16) bool {
	if len(stubs) == 0 || !addr.IsValid() || port == 0 {
		return false
	}
	_, ok := stubs[netip.AddrPortFrom(addr.Unmap(), port)]
	return ok
}

// gatedPausableLink drains in-flight deliveries to a guest stack during
// QuiesceForSave even when no BandwidthShaper or NATPolicy is active.
// Re-entrant writes drop rather than deadlocking under writer preference.
type gatedPausableLink struct {
	stack.LinkEndpoint
	paused     *atomic.Bool
	closed     atomic.Bool
	gate       sync.RWMutex
	drainCount uint64
}

func (l *gatedPausableLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if !l.gate.TryRLock() {
		return pkts.Len(), nil
	}
	defer l.gate.RUnlock() // +checklocksforce: TryRLock succeeds on this path.
	if l.closed.Load() || (l.paused != nil && l.paused.Load()) {
		return pkts.Len(), nil
	}
	return l.LinkEndpoint.WritePackets(pkts)
}

// inputGate is a gate that also stops the packets from the guest. They need it
// when they wait in a cable, because natLinkEndpoint stops only new packets.
type inputGate struct{ *gatedPausableLink }

func (l inputGate) Attach(d stack.NetworkDispatcher) {
	if d != nil {
		d = gatedDispatcher{d, l.gatedPausableLink}
	}
	l.gatedPausableLink.Attach(d)
}

type gatedDispatcher struct {
	stack.NetworkDispatcher
	link *gatedPausableLink
}

func (d gatedDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if !d.link.gate.TryRLock() {
		return
	}
	defer d.link.gate.RUnlock() // +checklocksforce: TryRLock succeeds on this path.
	if !d.link.closed.Load() && !d.link.paused.Load() {
		d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
	}
}

func (l *gatedPausableLink) drain() {
	l.gate.Lock()
	l.drainCount++
	l.gate.Unlock()
}

func (l *gatedPausableLink) close() {
	l.closed.Store(true)
	l.drain()
}

type ipv4FragKey struct {
	src   [4]byte
	dst   [4]byte
	id    uint16
	proto uint8
}

// dnsStubLoopbackEndpoint wraps loopback.New() and diverts only UDP/TCP
// packets for DNS stub endpoints on loopback into stub. It clears
// CapabilitySaveRestore so state.Save skips this wrapper and restore rebuilds
// it.
type dnsStubLoopbackEndpoint struct {
	stack.LinkEndpoint
	stub   stack.LinkEndpoint
	peer   stack.LinkEndpoint
	stubs  map[netip.AddrPort]struct{}
	paused *atomic.Bool

	fragMu sync.Mutex
	frags  map[ipv4FragKey]time.Time
}

var _ stack.LinkEndpoint = (*dnsStubLoopbackEndpoint)(nil)

func (e *dnsStubLoopbackEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.LinkEndpoint.Attach(dispatcher)
	e.stub.Attach(dispatcher)
}

func (e *dnsStubLoopbackEndpoint) SetMTU(mtu uint32) {
	e.LinkEndpoint.SetMTU(mtu)
	e.stub.SetMTU(mtu)
	if e.peer != nil {
		e.peer.SetMTU(mtu)
	}
}

func (e *dnsStubLoopbackEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return e.LinkEndpoint.Capabilities() &^ stack.CapabilitySaveRestore
}

func (e *dnsStubLoopbackEndpoint) Wait() {
	e.LinkEndpoint.Wait()
	e.stub.Wait()
}

func (e *dnsStubLoopbackEndpoint) Close() {
	e.stub.Close()
	e.LinkEndpoint.Close()
}

func (e *dnsStubLoopbackEndpoint) recordFrag(key ipv4FragKey, now time.Time) bool {
	e.fragMu.Lock()
	defer e.fragMu.Unlock()
	if e.frags == nil {
		e.frags = make(map[ipv4FragKey]time.Time)
	}
	if _, exists := e.frags[key]; !exists && len(e.frags) >= maxDNSStubFrags {
		for k, exp := range e.frags {
			if !exp.After(now) {
				delete(e.frags, k)
			}
		}
		if len(e.frags) >= maxDNSStubFrags {
			return false
		}
	}
	e.frags[key] = now.Add(dnsStubFragTTL)
	return true
}

func (e *dnsStubLoopbackEndpoint) matchFrag(key ipv4FragKey, now time.Time, last bool) bool {
	e.fragMu.Lock()
	defer e.fragMu.Unlock()
	exp, ok := e.frags[key]
	if !ok {
		return false
	}
	if !exp.After(now) {
		delete(e.frags, key)
		return false
	}
	if last {
		delete(e.frags, key)
	}
	return true
}

// isStubPacket inspects one packet on lo with zero payload copy using
// natPacketCursor. For fragmented IPv4 TCP/UDP packets it assumes in-order
// fragment delivery from lo and avoids splitting fragment 0 from trailing
// fragments when the tracking table is full or paused.
func (e *dnsStubLoopbackEndpoint) isStubPacket(pkt *stack.PacketBuffer, paused bool) bool {
	if pkt.NetworkProtocolNumber != header.IPv4ProtocolNumber {
		return false
	}
	views, start := pkt.AsViewList()
	c := natPacketCursor{view: views.Front(), remaining: pkt.Size() + start}
	c.skip(start + len(pkt.LinkHeader().Slice()))
	size := c.remaining
	var scratch [header.IPv4MinimumSize]byte
	h := header.IPv4(c.take(header.IPv4MinimumSize, scratch[:]))
	if !h.IsValid(size) {
		return false
	}
	dst := h.DestinationAddress().As4()
	proto := tcpip.TransportProtocolNumber(h.Protocol())
	if proto != header.TCPProtocolNumber && proto != header.UDPProtocolNumber {
		return false
	}
	fragOff := h.FragmentOffset()
	moreFrags := h.Flags()&header.IPv4FlagMoreFragments != 0
	isFrag := fragOff != 0 || moreFrags
	var key ipv4FragKey
	if isFrag {
		key = ipv4FragKey{
			src:   h.SourceAddress().As4(),
			dst:   dst,
			id:    h.ID(),
			proto: uint8(proto),
		}
		if fragOff > 0 {
			return e.matchFrag(key, time.Now(), !moreFrags)
		}
	}
	c.remaining = int(h.TotalLength()) - header.IPv4MinimumSize
	c.skip(int(h.HeaderLength()) - header.IPv4MinimumSize)
	flow := NATPolicyFlow{Protocol: uint8(proto)}
	if proto == header.TCPProtocolNumber {
		natPacketServicePort(&flow, c.take(header.TCPMinimumSize, scratch[:]))
	} else {
		natPacketServicePort(&flow, c.take(header.UDPMinimumSize, scratch[:]))
	}
	if !flow.PortKnown || !matchesDNSStub(e.stubs, netip.AddrFrom4(dst), flow.Port) {
		return false
	}
	if isFrag && !paused {
		return e.recordFrag(key, time.Now())
	}
	return true
}

func (e *dnsStubLoopbackEndpoint) partitionPackets(pkts stack.PacketBufferList, paused bool) (basePkts, stubPkts stack.PacketBufferList, dropped int, split bool) {
	slice := pkts.AsSlice()
	for i, pkt := range slice {
		if e.isStubPacket(pkt, paused) {
			if !split {
				split = true
				for _, prior := range slice[:i] {
					basePkts.PushBack(prior)
				}
			}
			if paused {
				dropped++
			} else {
				stubPkts.PushBack(pkt)
			}
			continue
		}
		if split {
			basePkts.PushBack(pkt)
		}
	}
	return basePkts, stubPkts, dropped, split
}

func (e *dnsStubLoopbackEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	paused := e.paused != nil && e.paused.Load()
	basePkts, stubPkts, dropped, split := e.partitionPackets(pkts, paused)
	if !split {
		return e.LinkEndpoint.WritePackets(pkts)
	}
	written := dropped
	var lastErr tcpip.Error
	if basePkts.Len() != 0 {
		n, err := e.LinkEndpoint.WritePackets(basePkts)
		written += n
		lastErr = err
	}
	if stubPkts.Len() != 0 {
		n, err := e.stub.WritePackets(stubPkts)
		written += n
		if err != nil {
			lastErr = err
		}
	}
	return written, lastErr
}

func (nf *NATForwarder) isDNSAddr(dstIP netip.Addr, port uint16) bool {
	if !dstIP.IsValid() || port == 0 {
		return false
	}
	ip := dstIP.Unmap()
	if ip == natVirtualDNSIP && port == DefaultDNSPort {
		return true
	}
	return matchesDNSStub(nf.dnsStubs, ip, port)
}

func (nf *NATForwarder) isLoopbackDNSStub(dstIP netip.Addr, port uint16) bool {
	return matchesDNSStub(nf.loopbackDNSStubs, dstIP, port)
}

// dnsPolicyFlows returns the actual stub flow and the virtual 10.0.2.3:53 flow.
// Loopback sources normalize Guest to dnsGuestAddr so guest_cidr rules apply
// consistently across eth0 and unbound loopback sockets.
func dnsPolicyFlows(guest, dst netip.Addr, port uint16, proto uint8) (actual, virtual NATPolicyFlow) {
	normGuest := guest.Unmap()
	if normGuest.IsLoopback() {
		normGuest = dnsGuestAddr
	}
	actual = NATPolicyFlow{
		Direction: NATPolicyEgress,
		Protocol:  proto,
		Guest:     normGuest,
		Remote:    dst.Unmap(),
		Port:      port,
		PortKnown: true,
	}
	virtual = NATPolicyFlow{
		Direction: NATPolicyEgress,
		Protocol:  proto,
		Guest:     normGuest,
		Remote:    natVirtualDNSIP,
		Port:      DefaultDNSPort,
		PortKnown: true,
	}
	return actual, virtual
}

func newDNSStubStack(ep stack.LinkEndpoint, nf *NATForwarder) (*stack.Stack, error) {
	s, err := newNATHostStack(ep)
	if err != nil {
		return nil, fmt.Errorf("netbackend: create DNS stub stack: %w", err)
	}
	allowLoop := tcpip.AllowExternalLoopbackTrafficOption(true)
	if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &allowLoop); err != nil {
		s.Close()
		return nil, fmt.Errorf("netbackend: enable loopback traffic on DNS stub stack: %s", err)
	}
	tcpFwd := tcp.NewForwarder(s, defaultTCPReceiveWindow, nf.cfg.Tuning.Int(tuning.NATSynBacklog), func(r *tcp.ForwarderRequest) {
		id := r.ID()
		if !nf.isLoopbackDNSStub(id.Local.Addr(), id.Local.Port()) {
			r.CompleteNATRejection(nil)
			return
		}
		actual, virtual := dnsPolicyFlows(id.Remote.Addr(), id.Local.Addr(), id.Local.Port(), uint8(header.TCPProtocolNumber))
		nf.handleDNSTCP(r, actual, virtual)
	})
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		defer r.Release()
		id := r.ID()
		if !nf.isLoopbackDNSStub(id.Local.Addr(), id.Local.Port()) {
			return false
		}
		actual, virtual := dnsPolicyFlows(id.Remote.Addr(), id.Local.Addr(), id.Local.Port(), uint8(header.UDPProtocolNumber))
		return nf.handleDNSUDP(r, actual, virtual)
	})
	if nf.cfg.Bandwidth != nil || nf.cfg.Policy != nil {
		s.SetNATRelayTransportHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
		s.SetNATRelayTransportHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	} else {
		s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
		s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	}
	return s, nil
}

func configureNATLoopbackNIC(s *stack.Stack, nicID tcpip.NICID, nf *NATForwarder) error {
	if nf == nil || len(nf.loopbackDNSStubs) == 0 {
		return configureLoopbackNIC(s, nicID)
	}
	base := loopback.New()
	guestEP, hostEP := pipe.New("", "", base.MTU())
	peer := checksumOffloadEndpoint{hostEP}
	var gate *gatedPausableLink
	var wrappedHost stack.LinkEndpoint
	var newBWLink *natBandwidthLink
	if nf.cfg.Bandwidth != nil || nf.cfg.Policy != nil {
		newBWLink = nf.newNATBandwidthLink(peer)
		wrappedHost = newBWLink
	} else {
		gate = &gatedPausableLink{LinkEndpoint: peer, paused: nf.paused}
		wrappedHost = gate
	}
	stubStack, err := newDNSStubStack(wrappedHost, nf)
	if err != nil {
		if newBWLink != nil {
			newBWLink.stop(true)
		}
		guestEP.Close()
		hostEP.Close()
		return err
	}
	loEP := &dnsStubLoopbackEndpoint{
		LinkEndpoint: base,
		stub:         checksumOffloadEndpoint{guestEP},
		peer:         peer,
		stubs:        nf.loopbackDNSStubs,
		paused:       nf.paused,
	}
	cleanup := func() {
		stubStack.Destroy()
		if newBWLink != nil {
			newBWLink.stop(true)
		}
		guestEP.Close()
		hostEP.Close()
	}
	if err := createNamedNIC(s, nicID, LoopbackNICName, loEP); err != nil {
		cleanup()
		return err
	}
	for _, loAddr := range loopbackAddrs(s) {
		if err := s.AddProtocolAddress(nicID, loAddr, stack.AddressProperties{}); err != nil {
			_ = s.RemoveNIC(nicID)
			cleanup()
			return fmt.Errorf("netbackend: add %s to lo: %s", loAddr.AddressWithPrefix, err)
		}
	}
	nf.mu.Lock()
	if nf.closed {
		nf.mu.Unlock()
		_ = s.RemoveNIC(nicID)
		cleanup()
		return errors.New("netbackend: NATForwarder is closed")
	}
	oldStack := nf.stubStack
	nf.stubStack = stubStack
	oldGate := nf.stubGate.Swap(gate)
	oldLink := nf.stubPacketLink.Swap(newBWLink)
	nf.mu.Unlock()
	if oldLink != nil {
		oldLink.stop(true)
	}
	if oldGate != nil {
		oldGate.close()
	}
	if oldStack != nil {
		oldStack.Destroy()
	}
	return nil
}
