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

// Package netbackend connects gVisor's pure-Go Netstack (pkg/tcpip) to either
// an L4 Go net NAT and port forwarder (-net=nat) or an L3 in-memory WireGuard
// endpoint (-net=wg).
package netbackend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// ModeNAT selects Track A: L4 Go net NAT and port forwarding.
	ModeNAT = "nat"
	// ModeWireGuard selects Track B: L3 in-memory WireGuard tunnel.
	ModeWireGuard = "wg"

	// LoopbackNICID is the Netstack NIC ID for lo (127.0.0.1/8).
	LoopbackNICID tcpip.NICID = 1
	// Eth0NICID is the Netstack NIC ID for eth0 (10.0.2.15/24).
	Eth0NICID tcpip.NICID = 2

	// DefaultGuestIPv4 is the default guest IPv4 address assigned to eth0.
	DefaultGuestIPv4 = "10.0.2.15"
	// HostGatewayIPv4 is the virtual gateway IPv4 address (host.docker.internal)
	// that maps to host 127.0.0.1 in NAT mode.
	HostGatewayIPv4 = "10.0.2.2"
	// HostDNSIPv4 is the virtual DNS resolver IPv4 address that relays guest
	// DNS queries (UDP/53 and TCP/53) through the host OS resolver.
	HostDNSIPv4 = "10.0.2.3"

	defaultTCPReceiveWindow = 0

	// maxUDPDatagram is the largest UDP payload that a relay reads.
	maxUDPDatagram = 65535

	// maxTransientUDPErrors is the count of consecutive read errors that ends a
	// UDP session. A connected host socket reports an ICMP error once per
	// refused datagram, and that error does not end the session.
	maxTransientUDPErrors = 8

	// maxNATTCPRelays bounds the guest TCP connections that the NAT relays at
	// once, including the ones that still dial. Each relay holds one host
	// socket and two goroutines. The forwarder resets a connection beyond the
	// limit.
	maxNATTCPRelays = 4096

	// maxNATDNSFlows bounds the guest flows that the virtual resolver serves at
	// once: one for each UDP source port and one for each TCP connection. Each
	// flow holds a guest endpoint, a goroutine, and a read buffer until it
	// idles out. The forwarder drops a flow beyond the limit.
	maxNATDNSFlows = 256
)

// StreamInterceptor inspects or transforms an outbound L4 stream between the
// guest endpoint and the host connection (for example, to inject host-held API
// credentials).
type StreamInterceptor func(ctx context.Context, dstAddr string, guestConn, hostConn net.Conn) error

// TCPEgressFilter reports whether the forwarder may dial a guest TCP
// connection to the host address dst, the address it would dial. The forwarder
// calls it before dialing a new connection and before invoking
// StreamInterceptor. A denied connection triggers no host dial. The forwarder
// drops its SYN silently, matching a policy denial, unless
// NATConfig.TCPEgressReset is set. The filter runs on the packet path of the
// guest stack, so it must return quickly and be safe for concurrent use.
// Connections to the virtual resolver at 10.0.2.3:53 and configured
// DNSStubAddrs bypass it.
type TCPEgressFilter func(dst netip.AddrPort) bool

// UDPEgressFilter reports whether the forwarder may relay a guest UDP flow to
// the host address dst, the address it would dial. The forwarder calls it
// before it dials a new flow. It drops the datagrams of a denied flow and
// calls the filter again for each later datagram of that flow. It runs on the
// packet path of the guest stack, so it must return quickly and be safe for
// concurrent use. Queries to the virtual resolver at 10.0.2.3:53 and
// configured DNSStubAddrs bypass it.
type UDPEgressFilter func(dst netip.AddrPort) bool

// UDPEgressFlowFilter is a UDPEgressFilter that also learns src, the address
// that the flow has when it leaves the guest. Behind a source NAT of the guest,
// such as that of its containers, src is the translated address.
type UDPEgressFlowFilter func(src, dst netip.AddrPort) bool

// NATConfig configures the Track A L4 NAT forwarder.
type NATConfig struct {
	// IsolateLAN blocks outbound connections to RFC1918 private networks,
	// link-local ranges, and host loopback addresses (including 10.0.2.2).
	// IsolateLANAllow exempts listed private prefixes.
	IsolateLAN bool

	// IsolateLANAllow lists the private prefixes that IsolateLAN leaves
	// reachable, such as the network of a NAS. ValidateIsolateLANAllow states
	// the rules for a prefix, and NewNATStack rejects a list that breaks them.
	// NewNATStack copies the list. The list has no effect while IsolateLAN is
	// off.
	//
	// The list lifts the IsolateLAN refusal of private addresses only. The
	// host gateway and the loopback, link-local, and multicast addresses stay
	// refused. A listed address still passes through Policy, ControlTCPAddr,
	// the egress filters, and StreamInterceptor. A prefix grants every address
	// in it, so list the narrowest range that the guest needs.
	IsolateLANAllow []netip.Prefix

	// DialContext dials outbound host connections. When nil, a default
	// net.Dialer is used.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// LookupHost resolves A and AAAA queries for the virtual DNS relay at
	// 10.0.2.3:53. Returning ErrDNSRefused answers REFUSED without contacting
	// upstream host DNS servers (for any query type); returning a *net.DNSError
	// with IsNotFound answers NXDOMAIN without contacting upstream servers; a
	// timeout or cancellation answers SERVFAIL without contacting upstream
	// servers. Any other error falls back to upstream host DNS servers, so
	// policy hooks that must fail closed should return ErrDNSRefused. When nil,
	// the relay forwards the raw query to the host DNS servers that were
	// discovered before lockdown.
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)

	// DNSServers lists upstream host DNS servers ("ip:port") for the
	// virtual DNS relay. When empty, the host resolver configuration is
	// discovered: /etc/resolv.conf on macOS and the adapter DNS servers on
	// Windows. When the host has none, the relay answers SERVFAIL.
	DNSServers []string

	// DNSStubAddrs lists extra in-guest IPv4 UDP and TCP endpoints (such as
	// 127.0.0.11:53) served by the same virtual DNS relay as 10.0.2.3:53.
	// Configured endpoints bypass IsolateLAN and egress filters and take
	// precedence over matching guest loopback binds. Checkpoints do not record
	// this list; pass it again on restore.
	DNSStubAddrs []netip.AddrPort

	// Tuning sets the MTU of eth0, the UDP session limit and idle time, the
	// dial time, the SYN backlog, and the DNS time limits. The zero value
	// selects the defaults of the registry.
	Tuning tuning.Values

	// Logger receives forwarder diagnostics. When nil, the forwarder discards them.
	Logger *slog.Logger

	// StreamInterceptor optionally relays traffic between guestConn and hostConn.
	StreamInterceptor StreamInterceptor

	// TCPEgressFilter optionally admits or drops each outbound TCP connection
	// before the host dial. A nil filter admits every connection.
	TCPEgressFilter TCPEgressFilter

	// TCPEgressReset makes a connection that TCPEgressFilter denies fail at
	// once with a reset, as a refusal by IsolateLAN does. The guest sees
	// ECONNREFUSED. By default the SYN is dropped, and the guest waits for its
	// own timeout. It has no effect without TCPEgressFilter.
	TCPEgressReset bool

	// UDPEgressFilter optionally admits or drops each outbound UDP flow. A nil
	// filter admits every flow.
	UDPEgressFilter UDPEgressFilter

	// UDPEgressFlowFilter does the same with the source of the flow. If both are
	// set, a flow needs the consent of both.
	UDPEgressFlowFilter UDPEgressFlowFilter

	// ControlTCPAddr blocks outbound TCP dials to the management listener
	// independently of Policy. An invalid address adds no restriction.
	ControlTCPAddr netip.AddrPort

	// Bandwidth is the sandbox-owned shaper for this NAT forwarder. A nil
	// value disables shaping. A shaper cannot observe custom interception
	// or resolver traffic, so StreamInterceptor and LookupHost must be nil.
	Bandwidth *BandwidthShaper

	// Policy authorizes NAT traffic. A non-nil controller can activate a policy
	// later, so custom stream interception and host lookup are not supported.
	Policy *NATPolicy

	// Stack selects the optional features of the guest network stack.
	Stack StackOptions
}

// NATForwarder implements Track A (-net=nat) L4 TCP, UDP, DNS, and ICMP egress
// forwarding for a pure-Go Netstack instance.
type NATForwarder struct {
	// stack stands for the host network. Its forwarders relay the guest
	// connections. Close closes it.
	stack            *stack.Stack
	stubStack        *stack.Stack
	dnsStubs         map[netip.AddrPort]struct{}
	loopbackDNSStubs map[netip.AddrPort]struct{}
	cfg              NATConfig
	log              *slog.Logger
	upstreamDNS      []string
	dnsSearch        []string
	dnsOptions       []string
	dnsSem           chan struct{}
	// paused is true between QuiesceForSave and ResumeAfterSave. While it is
	// true, both ends of the eth0 link drop every packet.
	paused         *atomic.Bool
	relayOwner     stack.NATRelayOwner
	packetLink     atomic.Pointer[natBandwidthLink]
	stubPacketLink atomic.Pointer[natBandwidthLink]
	hostGate       atomic.Pointer[gatedPausableLink]
	stubGate       atomic.Pointer[gatedPausableLink]
	// tcpRelaySem and dnsFlowSem count the running TCP relays and DNS flows.
	// A nil channel means no limit.
	tcpRelaySem          chan struct{}
	dnsFlowSem           chan struct{}
	isolateOverride      atomic.Int32 // 0 = use cfg.IsolateLAN, 1 = false, 2 = true
	dialTimeoutNS        atomic.Int64
	udpIdleNS            atomic.Int64
	dnsTimeoutNS         atomic.Int64
	dnsUpstreamTimeoutNS atomic.Int64
	udpSessions          *udpSessionTable
	ctx                  context.Context
	cancel               context.CancelFunc

	// mu guards closed and guestStack, stopping spawn from calling wg.Add during wg.Wait.
	mu         sync.Mutex
	guestStack *stack.Stack
	closed     bool
	wg         sync.WaitGroup
}

// discardLogger drops every record. Forwarders use it when the caller sets no Logger.
var discardLogger = slog.New(slog.DiscardHandler)

// hostGatewayAddr is the IPv4 address of the virtual NAT gateway (10.0.2.2).
var hostGatewayAddr = tcpip.AddrFrom4([4]byte{10, 0, 2, 2})

var natVirtualDNSIP = netip.MustParseAddr(HostDNSIPv4)

type natLinkEndpoint struct {
	stack.LinkEndpoint
	nf *NATForwarder

	// peer is the host end of the link. SetMTU gives it the MTU of eth0, as
	// the two ends of one cable share one MTU. Without that, the host stack
	// would announce the MSS of its own MTU, and every TCP stream would keep
	// to it.
	peer stack.LinkEndpoint
}

// SetMTU implements stack.LinkEndpoint.SetMTU. It sets the MTU of both ends of
// the link.
func (e *natLinkEndpoint) SetMTU(mtu uint32) {
	e.LinkEndpoint.SetMTU(mtu)
	if e.peer != nil {
		e.peer.SetMTU(mtu)
	}
}

func (e *natLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.nf == nil {
		return e.LinkEndpoint.WritePackets(pkts)
	}
	if e.nf.paused != nil && e.nf.paused.Load() {
		return pkts.Len(), nil
	}
	if e.nf.cfg.Policy != nil {
		return e.LinkEndpoint.WritePackets(pkts)
	}
	var filtered stack.PacketBufferList
	dropped := 0
	for _, pkt := range pkts.AsSlice() {
		if flow, ok := natPacketPolicyFlow(pkt, NATPolicyEgress); ok {
			switch tcpip.TransportProtocolNumber(flow.Protocol) {
			case header.ICMPv4ProtocolNumber, header.ICMPv6ProtocolNumber:
				if flow.Remote.Unmap() != natVirtualDNSIP {
					if _, err := e.nf.resolveOutboundTarget(0, flow.Remote, 0); err != nil {
						dropped++
						continue
					}
				}
			}
		}
		filtered.PushBack(pkt)
	}
	if filtered.Len() == 0 {
		return dropped, nil
	}
	n, err := e.LinkEndpoint.WritePackets(filtered)
	return n + dropped, err
}

// pausableLink drops every packet that the stack writes to it while paused is
// true, as if an unplugged cable carried them. TCP retransmits after the
// link comes back, so a pause shows to the guest as packet loss only.
type pausableLink struct {
	stack.LinkEndpoint
	paused *atomic.Bool
}

// WritePackets implements stack.LinkEndpoint.WritePackets.
func (e pausableLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.paused.Load() {
		return pkts.Len(), nil
	}
	return e.LinkEndpoint.WritePackets(pkts)
}

// QuiesceForSave stops the packet flow between the guest and the host relays.
// The guest Netstack then holds no new packet from a relay while the kernel
// saves its state. ResumeAfterSave restores the flow.
func (nf *NATForwarder) QuiesceForSave() {
	if nf.paused != nil {
		nf.paused.Store(true)
	}
	if link := nf.packetLink.Load(); link != nil {
		link.stop(false)
	}
	if link := nf.stubPacketLink.Load(); link != nil {
		link.stop(false)
	}
	if gate := nf.hostGate.Load(); gate != nil {
		gate.drain()
	}
	if gate := nf.stubGate.Load(); gate != nil {
		gate.drain()
	}
}

// ResumeAfterSave restores the packet flow that QuiesceForSave stopped.
func (nf *NATForwarder) ResumeAfterSave() error {
	if link := nf.packetLink.Load(); link != nil {
		link.start()
	}
	if link := nf.stubPacketLink.Load(); link != nil {
		link.start()
	}
	if nf.paused != nil {
		nf.paused.Store(false)
	}
	return nil
}

func newConfiguredLoopbackStack(opts StackOptions, configure func(*stack.Stack, tcpip.NICID) error) (*stack.Stack, error) {
	s, err := newStack(opts)
	if err != nil {
		return nil, err
	}
	if err := configure(s, LoopbackNICID); err != nil {
		s.Close()
		return nil, err
	}
	s.SetRouteTable(withLoopbackRoutes(s))
	return s, nil
}

// NewLoopbackStack creates a pure-Go Netstack configured with lo (127.0.0.1/8)
// and a loopback route table. A new network namespace of the guest also gets
// this stack, as a new namespace on Linux has only lo.
func NewLoopbackStack(opts StackOptions) (*stack.Stack, error) {
	return newConfiguredLoopbackStack(opts, configureLoopbackNIC)
}

// AttachRestoredLoopbackStack reconfigures lo (127.0.0.1/8) and the loopback
// route table on a restored guest Netstack and restores saved guest transport
// endpoints.
func AttachRestoredLoopbackStack(restored *stack.Stack) error {
	if restored == nil {
		return errors.New("netbackend: restored stack is nil")
	}
	restored.ResetConfig()
	if err := configureLoopbackNIC(restored, LoopbackNICID); err != nil {
		return err
	}
	restored.SetRouteTable(withLoopbackRoutes(restored))
	restored.Restore()
	return nil
}

// NewNATStack creates a pure-Go Netstack configured with lo (127.0.0.1/8) and
// eth0 (10.0.2.15/24) and attaches a Track A L4 NATForwarder.
//
// eth0 is one end of an in-memory link. The other end belongs to a second
// stack that stands for the host network. That stack accepts every packet,
// and its L4 forwarders relay the connections to the host. The guest stack
// therefore routes as a Linux host does: it can forward the packets of a
// bridge or a network namespace to eth0 and translate them with iptables.
func NewNATStack(cfg NATConfig) (*stack.Stack, *NATForwarder, error) {
	if cfg.Bandwidth != nil && cfg.StreamInterceptor != nil {
		return nil, nil, errors.New("netbackend: NAT bandwidth and stream interception are mutually exclusive")
	}
	if cfg.Bandwidth != nil && cfg.LookupHost != nil {
		return nil, nil, errors.New("netbackend: NAT bandwidth and custom host lookup are mutually exclusive")
	}
	if cfg.Policy != nil && (cfg.StreamInterceptor != nil || cfg.LookupHost != nil) {
		return nil, nil, errors.New("netbackend: NAT policy requires built-in stream and DNS relays")
	}
	// Validate the copy that the forwarder keeps, so a later write by the
	// caller cannot add a prefix that skipped validation.
	cfg.IsolateLANAllow = slices.Clone(cfg.IsolateLANAllow)
	if err := ValidateIsolateLANAllow(cfg.IsolateLANAllow); err != nil {
		return nil, nil, err
	}
	stubAddrs, err := ValidateDNSStubAddrs(cfg.DNSStubAddrs)
	if err != nil {
		return nil, nil, err
	}
	cfg.DNSStubAddrs = stubAddrs
	fwd := newNATForwarder(cfg)
	s, err := newConfiguredLoopbackStack(cfg.Stack, func(st *stack.Stack, nicID tcpip.NICID) error {
		return configureNATLoopbackNIC(st, nicID, fwd)
	})
	if err != nil {
		_ = fwd.Close()
		return nil, nil, err
	}
	// eth0 has the MTU of an Ethernet link by default, as on a Linux node and
	// in a Docker container. Software in the guest derives the MTU of its
	// tunnels from it: flannel uses the MTU of eth0 minus 50 for vxlan and
	// minus 80 for WireGuard. The loopback device keeps the MTU of 65536.
	guestEP, hostEP := pipe.New("", "", uint32(cfg.Tuning.Int(tuning.NATMTU)))
	hostStack, err := newNATHostStack(fwd.hostLink(checksumOffloadEndpoint{hostEP}))
	if err != nil {
		_ = fwd.Close()
		s.Close()
		return nil, nil, err
	}
	fwd.stack = hostStack
	fwd.guestStack = s
	if err := configureNATNIC(s, Eth0NICID, checksumOffloadEndpoint{guestEP}, checksumOffloadEndpoint{hostEP}, fwd, nil); err != nil {
		_ = fwd.Close()
		s.Close()
		return nil, nil, err
	}
	registerNATTransportHandlers(hostStack, fwd)
	return s, fwd, nil
}

// hostNICID is the NIC of the host stack that connects to the guest eth0.
const hostNICID tcpip.NICID = 1

// checksumOffloadEndpoint reports checksum offload for an in-memory link. A
// packet on that link cannot be corrupted, so neither stack computes or
// checks transport checksums for it, as on the loopback device.
type checksumOffloadEndpoint struct {
	stack.LinkEndpoint
}

// Capabilities implements stack.LinkEndpoint.Capabilities.
func (e checksumOffloadEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return e.LinkEndpoint.Capabilities() | stack.CapabilityRXChecksumOffload | stack.CapabilityTXChecksumOffload
}

// newNATHostStack creates the stack that stands for the host network. Its only
// NIC accepts packets to every address and sends packets from every address,
// so its forwarders can answer for any destination of the guest.
func newNATHostStack(ep stack.LinkEndpoint) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})
	s.SetSkipDanglingEndpoints(true)
	fail := func(what string, err tcpip.Error) (*stack.Stack, error) {
		s.Close()
		return nil, fmt.Errorf("netbackend: %s on the host stack: %s", what, err)
	}
	if err := s.CreateNIC(hostNICID, ep); err != nil {
		return fail("create the NIC", err)
	}
	if err := s.SetPromiscuousMode(hostNICID, true); err != nil {
		return fail("set promiscuous mode", err)
	}
	if err := s.SetSpoofing(hostNICID, true); err != nil {
		return fail("set spoofing", err)
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fail("enable TCP SACK", err)
	}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate); err != nil {
		return fail("enable TCP receive buffer tuning", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: hostNICID},
		{Destination: header.IPv6EmptySubnet, NIC: hostNICID},
	})
	return s, nil
}

func configureLoopbackNIC(s *stack.Stack, nicID tcpip.NICID) error {
	if err := createNamedNIC(s, nicID, LoopbackNICName, loopback.New()); err != nil {
		return err
	}
	for _, loAddr := range loopbackAddrs(s) {
		if err := s.AddProtocolAddress(nicID, loAddr, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("netbackend: add %s to lo: %s", loAddr.AddressWithPrefix, err)
		}
	}
	return nil
}

// loopbackAddrs returns the addresses of lo: 127.0.0.1/8 and, in a stack with
// IPv6, ::1/128, as Linux assigns them when lo comes up
// (addrconf_init_auto_addrs). Programs bind "localhost" on both: the admin
// server of Istio's ztunnel fails to start without ::1.
func loopbackAddrs(s *stack.Stack) []tcpip.ProtocolAddress {
	addrs := []tcpip.ProtocolAddress{{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(header.IPv4Loopback, 8),
	}}
	if s.CheckNetworkProtocol(ipv6.ProtocolNumber) {
		addrs = append(addrs, tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(header.IPv6Loopback, header.IPv6AddressSize*8),
		})
	}
	return addrs
}

// withLoopbackRoutes returns the routes of the loopback addresses of
// loopbackAddrs through lo, followed by routes.
func withLoopbackRoutes(s *stack.Stack, routes ...tcpip.Route) []tcpip.Route {
	lo := make([]tcpip.Route, 0, 2+len(routes))
	for _, a := range loopbackAddrs(s) {
		lo = append(lo, tcpip.Route{Destination: a.AddressWithPrefix.Masked(), NIC: LoopbackNICID})
	}
	return append(lo, routes...)
}

var defaultNATGuestIPv4 = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 2, 15}), 24)

func configureNATNIC(s *stack.Stack, nicID tcpip.NICID, ep, peer stack.LinkEndpoint, nf *NATForwarder, eth0 *Eth0Config) error {
	linkEP := &natLinkEndpoint{
		LinkEndpoint: ep,
		nf:           nf,
		peer:         peer,
	}
	if err := createNamedNICWithMTURange(s, nicID, Eth0NICName, linkEP, header.IPv4MinimumMTU, MaxLinkMTU); err != nil {
		return err
	}
	if !eth0.useSavedAddresses() {
		ethAddr := tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: defaultNATGuestIPv4,
		}
		if err := s.AddProtocolAddress(nicID, ethAddr, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("netbackend: add 10.0.2.15/24 to eth0: %s", err)
		}
	}
	s.SetRouteTable(withLoopbackRoutes(s, tcpip.Route{
		Destination: header.IPv4EmptySubnet,
		Gateway:     hostGatewayAddr,
		NIC:         nicID,
	}))
	return nil
}

func newNATForwarder(cfg NATConfig) *NATForwarder {
	if cfg.DialContext == nil {
		dialer := &net.Dialer{}
		cfg.DialContext = dialer.DialContext
	}
	upstream := dedupeStrings(cfg.DNSServers)
	var dnsSearch, dnsOptions []string
	if len(upstream) == 0 {
		hostCfg := discoverHostDNSConfig()
		upstream = hostCfg.servers
		dnsSearch = hostCfg.search
		dnsOptions = hostCfg.options
	}
	log := cfg.Logger
	if log == nil {
		log = discardLogger
	}
	ctx, cancel := context.WithCancel(context.Background())
	allStubs, loopStubs := buildDNSStubMaps(cfg.DNSStubAddrs)
	nf := &NATForwarder{
		dnsStubs:         allStubs,
		loopbackDNSStubs: loopStubs,
		cfg:              cfg,
		log:              log,
		upstreamDNS:      upstream,
		dnsSearch:        dnsSearch,
		dnsOptions:       dnsOptions,
		dnsSem:           make(chan struct{}, maxConcurrentDNS),
		paused:           new(atomic.Bool),
		tcpRelaySem:      make(chan struct{}, maxNATTCPRelays),
		dnsFlowSem:       make(chan struct{}, maxNATDNSFlows),
		udpSessions:      newUDPSessionTable(cfg.Tuning.Int(tuning.NATUDPSessions)),
		ctx:              ctx,
		cancel:           cancel,
	}
	nf.SetIsolateLAN(cfg.IsolateLAN)
	nf.dialTimeoutNS.Store(int64(cfg.Tuning.Duration(tuning.NATDialTimeout)))
	nf.udpIdleNS.Store(int64(cfg.Tuning.Duration(tuning.UDPIdleTimeout)))
	nf.dnsTimeoutNS.Store(int64(cfg.Tuning.Duration(tuning.DNSTimeout)))
	nf.dnsUpstreamTimeoutNS.Store(int64(cfg.Tuning.Duration(tuning.DNSUpstreamTimeout)))
	return nf
}

// IsolateLAN reports whether private/loopback outbound NAT blocking is active.
func (nf *NATForwarder) IsolateLAN() bool {
	switch nf.isolateOverride.Load() {
	case 1:
		return false
	case 2:
		return true
	default:
		return nf.cfg.IsolateLAN
	}
}

// SetIsolateLAN updates private/loopback outbound NAT blocking live for new
// connections, DNS lookups, and ICMP packets.
func (nf *NATForwarder) SetIsolateLAN(v bool) {
	if v {
		nf.isolateOverride.Store(2)
	} else {
		nf.isolateOverride.Store(1)
	}
}

// SetDialTimeout updates the outbound NAT dial timeout for new connections.
func (nf *NATForwarder) SetDialTimeout(d time.Duration) {
	if d > 0 {
		nf.dialTimeoutNS.Store(int64(d))
	}
}

// SetUDPIdleTimeout updates the UDP NAT session idle timeout for new sessions.
func (nf *NATForwarder) SetUDPIdleTimeout(d time.Duration) {
	if d > 0 {
		nf.udpIdleNS.Store(int64(d))
	}
}

// SetDNSTimeouts updates the DNS relay timeout and upstream DNS timeout live.
func (nf *NATForwarder) SetDNSTimeouts(timeout, upstream time.Duration) {
	if timeout > 0 {
		nf.dnsTimeoutNS.Store(int64(timeout))
	}
	if upstream > 0 {
		nf.dnsUpstreamTimeoutNS.Store(int64(upstream))
	}
}

func (nf *NATForwarder) dialTimeout() time.Duration {
	if d := time.Duration(nf.dialTimeoutNS.Load()); d > 0 {
		return d
	}
	return nf.cfg.Tuning.Duration(tuning.NATDialTimeout)
}

func (nf *NATForwarder) udpIdleTimeout() time.Duration {
	if d := time.Duration(nf.udpIdleNS.Load()); d > 0 {
		return d
	}
	return nf.cfg.Tuning.Duration(tuning.UDPIdleTimeout)
}

func (nf *NATForwarder) dnsTimeout() time.Duration {
	if d := time.Duration(nf.dnsTimeoutNS.Load()); d > 0 {
		return d
	}
	return nf.cfg.Tuning.Duration(tuning.DNSTimeout)
}

func (nf *NATForwarder) dnsUpstreamTimeout() time.Duration {
	if d := time.Duration(nf.dnsUpstreamTimeoutNS.Load()); d > 0 {
		return d
	}
	return nf.cfg.Tuning.Duration(tuning.DNSUpstreamTimeout)
}

func registerNATTransportHandlers(s *stack.Stack, nf *NATForwarder) {
	tcpFwd := tcp.NewForwarder(s, defaultTCPReceiveWindow, nf.cfg.Tuning.Int(tuning.NATSynBacklog), nf.handleTCP)
	udpFwd := udp.NewForwarder(s, nf.handleUDP)
	if nf.cfg.Bandwidth != nil || nf.cfg.Policy != nil {
		s.SetNATRelayTransportHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
		s.SetNATRelayTransportHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
		return
	}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
}

func (nf *NATForwarder) rebindHostNIC(ep stack.LinkEndpoint) error {
	_ = nf.stack.RemoveNIC(hostNICID)
	if err := nf.stack.CreateNIC(hostNICID, ep); err != nil {
		return fmt.Errorf("netbackend: create the NIC on the host stack: %s", err)
	}
	if err := nf.stack.SetPromiscuousMode(hostNICID, true); err != nil {
		return fmt.Errorf("netbackend: set promiscuous mode on the host stack: %s", err)
	}
	if err := nf.stack.SetSpoofing(hostNICID, true); err != nil {
		return fmt.Errorf("netbackend: set spoofing on the host stack: %s", err)
	}
	nf.stack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: hostNICID},
		{Destination: header.IPv6EmptySubnet, NIC: hostNICID},
	})
	return nil
}

// Limits for Eth0Config. A checkpoint of a normal guest holds a few entries.
// The limits stop a corrupt manifest from forcing thousands of Netstack calls.
const (
	maxEth0Addresses = 64
	maxEth0Routes    = 1024
)

// Eth0Config holds the settings of eth0 that a guest changes at run time:
// its addresses, its MTU, and its routes. NewNATStack gives eth0 fixed
// values, and the state of a saved guest Netstack does not hold NIC settings,
// so a checkpoint records them with SnapshotEth0Config and a restore applies
// them again with AttachRestoredStackWithConfig.
type Eth0Config struct {
	// NICID optionally records the Netstack NIC ID of an extra link so restore
	// preserves route and socket associations regardless of slice ordering.
	// Zero for eth0 and for older bundles.
	NICID uint32 `json:"nic_id,omitempty"`
	// Addresses lists the addresses of eth0 in CIDR form.
	Addresses []string `json:"addresses,omitempty"`
	// MTU is the MTU of eth0 in bytes.
	MTU uint32 `json:"mtu,omitempty"`
	// Routes lists the main-table unicast routes that leave through eth0.
	Routes []Eth0Route `json:"routes,omitempty"`
}

// Eth0Route is one route of eth0.
type Eth0Route struct {
	// Destination is the prefix of the route in CIDR form.
	Destination string `json:"destination"`
	// Gateway is the next hop, or empty for an on-link route.
	Gateway string `json:"gateway,omitempty"`
	// MTU is the MTU of the route, or zero for the MTU of eth0.
	MTU uint32 `json:"mtu,omitempty"`
}

func snapshotNIC(s *stack.Stack, nicID tcpip.NICID) (cfg Eth0Config, hasIPv4, ok bool) {
	if s == nil {
		return Eth0Config{}, false, false
	}
	info, exists := s.NICInfo()[nicID]
	if !exists {
		return Eth0Config{}, false, false
	}
	for _, pa := range info.ProtocolAddresses {
		addr := pa.AddressWithPrefix.Addr()
		if pa.Protocol == ipv4.ProtocolNumber {
			hasIPv4 = true
		} else if header.IsV6LinkLocalUnicastAddress(addr) {
			// Netstack derives the link-local address itself.
			continue
		}
		if !pa.AddressWithPrefix.IsValid() || len(cfg.Addresses) >= maxEth0Addresses {
			continue
		}
		cfg.Addresses = append(cfg.Addresses, pa.AddressWithPrefix.String())
	}
	cfg.MTU = info.MTU
	for _, r := range s.GetRouteTable() {
		if r.NIC != nicID || r.TableID() != tcpip.RouteTableMain || r.RouteType() != tcpip.RouteTypeUnicast || len(cfg.Routes) >= maxEth0Routes {
			continue
		}
		if !r.Destination.IsValid() {
			continue
		}
		er := Eth0Route{Destination: r.Destination.String(), MTU: r.MTU}
		if r.Gateway.IsValid() {
			er.Gateway = r.Gateway.String()
		}
		cfg.Routes = append(cfg.Routes, er)
	}
	return cfg, hasIPv4, true
}

// SnapshotNICConfig reads the NIC ID, addresses, MTU, and main-table unicast
// routes of nicID from s. It returns false when nicID is absent.
func SnapshotNICConfig(s *stack.Stack, nicID tcpip.NICID) (Eth0Config, bool) {
	cfg, _, ok := snapshotNIC(s, nicID)
	if !ok {
		return Eth0Config{}, false
	}
	cfg.NICID = uint32(nicID)
	return cfg, true
}

// SnapshotEth0Config reads the settings of eth0 from the guest stack s. It
// returns false when s has no eth0 with an IPv4 address.
func SnapshotEth0Config(s *stack.Stack) (Eth0Config, bool) {
	cfg, hasIPv4, ok := snapshotNIC(s, Eth0NICID)
	if !ok || !hasIPv4 {
		return Eth0Config{}, false
	}
	return cfg, true
}

func (cfg *Eth0Config) exceedsLimits() bool {
	return cfg != nil && (len(cfg.Addresses) > maxEth0Addresses || len(cfg.Routes) > maxEth0Routes)
}

// Netstack rejects two permanent addresses with the same IP, even if their prefixes differ.
func (cfg *Eth0Config) useSavedAddresses() bool {
	if cfg == nil || cfg.exceedsLimits() {
		return false
	}
	for _, text := range cfg.Addresses {
		prefix, err := netip.ParsePrefix(text)
		if err == nil && prefix.Addr().Is4() && !prefix.Addr().IsUnspecified() {
			return true
		}
	}
	return false
}

func (cfg *Eth0Config) apply(s *stack.Stack, fallbackIPv4 tcpip.AddressWithPrefix) error {
	return cfg.applyToNIC(s, Eth0NICID, Eth0NICName, fallbackIPv4)
}

func (cfg *Eth0Config) applyToNIC(s *stack.Stack, nicID tcpip.NICID, nicName string, fallbackIPv4 netip.Prefix) error {
	if cfg == nil {
		return nil
	}
	if cfg.exceedsLimits() {
		return fmt.Errorf("netbackend: %s config has %d addresses and %d routes, above the limits %d and %d", nicName, len(cfg.Addresses), len(cfg.Routes), maxEth0Addresses, maxEth0Routes)
	}
	var errs []error
	errs = append(errs, cfg.applyAddresses(s, nicID, nicName)...)
	if err := applyFallbackIPv4(s, nicID, nicName, fallbackIPv4); err != nil {
		errs = append(errs, err)
	}
	if cfg.MTU != 0 {
		if err := s.SetNICMTU(nicID, cfg.MTU); err != nil {
			errs = append(errs, fmt.Errorf("set the MTU of %s to %d: %s", nicName, cfg.MTU, err))
		}
	}
	errs = append(errs, cfg.applyRoutes(s, nicID, nicName)...)
	return errors.Join(errs...)
}

func (cfg *Eth0Config) applyAddresses(s *stack.Stack, nicID tcpip.NICID, nicName string) []error {
	var errs []error
	for _, text := range cfg.Addresses {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s address %q: %w", nicName, text, err))
			continue
		}
		pa := tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: prefix,
		}
		if prefix.Addr().Is6() {
			pa.Protocol = ipv6.ProtocolNumber
		}
		if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			errs = append(errs, fmt.Errorf("add %s to %s: %s", prefix, nicName, err))
		}
	}
	return errs
}

func applyFallbackIPv4(s *stack.Stack, nicID tcpip.NICID, nicName string, fallbackIPv4 netip.Prefix) error {
	if !fallbackIPv4.IsValid() {
		return nil
	}
	main, tErr := s.GetMainNICAddress(nicID, ipv4.ProtocolNumber)
	if tErr != nil || main.IsValid() {
		return nil
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: fallbackIPv4,
	}
	if tErr := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); tErr != nil {
		return fmt.Errorf("restore default %s IPv4 address %s: %s", nicName, fallbackIPv4, tErr)
	}
	return nil
}

func (cfg *Eth0Config) applyRoutes(s *stack.Stack, nicID tcpip.NICID, nicName string) []error {
	if len(cfg.Routes) == 0 {
		return nil
	}
	var errs []error
	table := slices.DeleteFunc(s.GetRouteTable(), func(r tcpip.Route) bool { return r.NIC == nicID })
	for _, er := range cfg.Routes {
		route, err := parseNICRoute(er, nicID, nicName)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		table = append(table, route)
	}
	s.SetRouteTable(table)
	return errs
}

func parseNICRoute(er Eth0Route, nicID tcpip.NICID, nicName string) (tcpip.Route, error) {
	prefix, err := netip.ParsePrefix(er.Destination)
	if err != nil {
		return tcpip.Route{}, fmt.Errorf("%s route %q: %w", nicName, er.Destination, err)
	}
	route := tcpip.Route{
		Destination: prefix.Masked(),
		NIC:         nicID,
		MTU:         er.MTU,
	}
	if er.Gateway == "" {
		return route, nil
	}
	gw, err := netip.ParseAddr(er.Gateway)
	if err != nil {
		return tcpip.Route{}, fmt.Errorf("%s route gateway %q: %w", nicName, er.Gateway, err)
	}
	route.Gateway = gw.WithZone("")
	return route, nil
}

// AttachRestoredStack rebinds a restored guest Netstack to nf without opening
// new host sockets. It resets and reconfigures lo and eth0 on restored, wires
// a fresh in-memory pipe to the host forwarder stack, and restores saved guest
// transport endpoints.
func (nf *NATForwarder) AttachRestoredStack(restored *stack.Stack) error {
	return nf.AttachRestoredStackWithConfig(restored, nil)
}

// AttachRestoredStackWithConfig rebinds the restored stack with the saved eth0
// settings. A nil config keeps the defaults. The method logs invalid or
// rejected settings and applies the rest; oversized configs keep the defaults.
func (nf *NATForwarder) AttachRestoredStackWithConfig(restored *stack.Stack, eth0 *Eth0Config) error {
	return nf.AttachRestoredStackWithHook(restored, eth0, nil)
}

// AttachRestoredStackWithHook rebinds the restored stack like
// AttachRestoredStackWithConfig and runs beforeRestore strictly after eth0 is
// configured and strictly before restored.Restore.
func (nf *NATForwarder) AttachRestoredStackWithHook(restored *stack.Stack, eth0 *Eth0Config, beforeRestore func(*stack.Stack, *slog.Logger) error) error {
	if restored == nil {
		return errors.New("netbackend: restored stack is nil")
	}
	nf.mu.Lock()
	if nf.closed {
		nf.mu.Unlock()
		return errors.New("netbackend: NATForwarder is closed")
	}
	nf.mu.Unlock()

	guestEP, hostEP := pipe.New("", "", uint32(nf.cfg.Tuning.Int(tuning.NATMTU)))
	if err := nf.rebindHostNIC(nf.hostLink(checksumOffloadEndpoint{hostEP})); err != nil {
		guestEP.Close()
		hostEP.Close()
		return err
	}
	restored.ResetConfig()
	if err := configureNATLoopbackNIC(restored, LoopbackNICID, nf); err != nil {
		guestEP.Close()
		hostEP.Close()
		return err
	}
	if err := configureNATNIC(restored, Eth0NICID, checksumOffloadEndpoint{guestEP}, checksumOffloadEndpoint{hostEP}, nf, eth0); err != nil {
		guestEP.Close()
		hostEP.Close()
		return err
	}
	if eth0 != nil {
		if err := eth0.apply(restored, defaultNATGuestIPv4); err != nil {
			nf.log.Warn("netbackend: reapply the saved eth0 settings", "error", err)
		}
	}
	if beforeRestore != nil {
		if err := beforeRestore(restored, nf.log); err != nil {
			guestEP.Close()
			hostEP.Close()
			return err
		}
	}
	nf.mu.Lock()
	if nf.closed {
		nf.mu.Unlock()
		guestEP.Close()
		hostEP.Close()
		return errors.New("netbackend: NATForwarder is closed")
	}
	nf.guestStack = restored
	nf.mu.Unlock()
	restored.Restore()
	return nil
}

// RebindRestore rebinds a restored guest Netstack to nf.
func (nf *NATForwarder) RebindRestore(restored *stack.Stack) error {
	return nf.AttachRestoredStack(restored)
}

// Close cancels active NAT relays and waits for goroutines to finish.
func (nf *NATForwarder) Close() error {
	nf.mu.Lock()
	wasClosed := nf.closed
	nf.closed = true
	stubStack := nf.stubStack
	nf.stubStack = nil
	stubLink := nf.stubPacketLink.Swap(nil)
	hostGate := nf.hostGate.Swap(nil)
	stubGate := nf.stubGate.Swap(nil)
	nf.mu.Unlock()
	if nf.paused != nil {
		nf.paused.Store(true)
	}
	nf.cancel()
	if link := nf.packetLink.Swap(nil); link != nil {
		link.stop(true)
	}
	if stubLink != nil {
		stubLink.stop(true)
	}
	if hostGate != nil {
		hostGate.close()
	}
	if stubGate != nil {
		stubGate.close()
	}
	nf.wg.Wait()
	if !wasClosed && nf.stack != nil {
		nf.stack.Close()
	}
	if stubStack != nil {
		stubStack.Destroy()
	}
	return nil
}

// tryAcquire takes one slot of sem without waiting. It reports false when sem
// is full. A nil sem has no limit.
func tryAcquire(sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// releaseSlot returns the slot that tryAcquire took from sem.
func releaseSlot(sem chan struct{}) {
	if sem != nil {
		<-sem
	}
}

// spawnTracked runs fn on a tracked goroutine unless *closed is true.
func spawnTracked(mu *sync.Mutex, closed *bool, wg *sync.WaitGroup, fn func()) bool {
	mu.Lock()
	if *closed {
		mu.Unlock()
		return false
	}
	wg.Add(1)
	mu.Unlock()
	go func() {
		defer wg.Done()
		fn()
	}()
	return true
}

// spawn runs fn on a tracked goroutine. It returns false after Close, so that
// no goroutine starts while Close waits.
func (nf *NATForwarder) spawn(fn func()) bool {
	return spawnTracked(&nf.mu, &nf.closed, &nf.wg, fn)
}

// ResolveOutboundTarget maps a guest TCP destination to a host address.
// It rejects port 0, guest-local, broadcast, and zoned addresses and enforces
// IsolateLAN and the control listener exclusion.
func (nf *NATForwarder) ResolveOutboundTarget(dstIP netip.Addr, dstPort uint16) (string, error) {
	target, err := nf.resolveOutboundTarget(header.TCPProtocolNumber, dstIP, dstPort)
	if err != nil {
		return "", err
	}
	return target.String(), nil
}

func isIPv4ThisNetwork(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && ip.As4()[0] == 0
}

func isIPv4LimitedBroadcast(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && ip.As4() == [4]byte{255, 255, 255, 255}
}

func (nf *NATForwarder) resolveOutboundTarget(proto tcpip.TransportProtocolNumber, dstIP netip.Addr, dstPort uint16) (netip.AddrPort, error) {
	if !dstIP.IsValid() || dstIP.Zone() != "" {
		return netip.AddrPort{}, errors.New("netbackend: invalid outbound address")
	}
	dstIP = dstIP.Unmap()
	if proto != 0 && dstPort == 0 {
		return netip.AddrPort{}, errors.New("netbackend: outbound target port 0 is invalid")
	}
	if dstIP == dnsGuestAddr || dstIP.IsLoopback() || dstIP.IsUnspecified() || isIPv4ThisNetwork(dstIP) {
		return netip.AddrPort{}, fmt.Errorf("netbackend: %s is an address of the guest itself, and no guest socket listens on it; use the host gateway %s to reach the host", dstIP, dnsGatewayAddr)
	}
	if isIPv4LimitedBroadcast(dstIP) {
		return netip.AddrPort{}, fmt.Errorf("netbackend: outbound access to broadcast address %s is not allowed", dstIP)
	}
	if nf.IsolateLAN() {
		// IsolateLANAllow relaxes the private arm only. The gateway, link-local,
		// and multicast arms never consult it.
		switch {
		case dstIP == dnsGatewayAddr:
			return netip.AddrPort{}, fmt.Errorf("netbackend: outbound access to host gateway %s blocked by -isolate-lan", dstIP)
		case dstIP.IsPrivate() && !isolateLANAllows(nf.cfg.IsolateLANAllow, dstIP), dstIP.IsLinkLocalUnicast(), dstIP.IsMulticast():
			return netip.AddrPort{}, fmt.Errorf("netbackend: outbound access to private/local address %s blocked by -isolate-lan", dstIP)
		}
	}
	if dstIP == dnsGatewayAddr {
		dstIP = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	target := netip.AddrPortFrom(dstIP, dstPort)
	if !allowsNATHostDial(proto, target, nf.cfg.Policy, nf.cfg.ControlTCPAddr) {
		return netip.AddrPort{}, errNATOutboundDenied
	}
	return target, nil
}

func allowsNATHostDial(proto tcpip.TransportProtocolNumber, target netip.AddrPort, policy *NATPolicy, controlTCPAddr netip.AddrPort) bool {
	if !target.IsValid() || (proto != 0 && target.Port() == 0) {
		return false
	}
	return proto != header.TCPProtocolNumber ||
		(policy.AllowsHostDial(proto, target) && allowsNATControlTCPDial(controlTCPAddr, target))
}

var errNATOutboundDenied = errors.New("netbackend: NAT denies outbound target")

func natEgressFlow(id stack.TransportEndpointID, protocol uint8, remote netip.Addr) NATPolicyFlow {
	return NATPolicyFlow{
		Direction: NATPolicyEgress,
		Protocol:  protocol,
		Guest:     id.Remote.Addr(),
		Remote:    remote,
		Port:      id.Local.Port(),
		PortKnown: true,
	}
}

func (nf *NATForwarder) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP := id.Local.Addr()
	if !dstIP.IsValid() {
		r.CompleteNATRejection(nil)
		return
	}

	// Intercept TCP DNS queries to 10.0.2.3:53 and configured DNS stub addresses.
	if nf.isDNSAddr(dstIP, id.Local.Port()) {
		actual, virtual := dnsPolicyFlows(id.Remote.Addr(), dstIP, id.Local.Port(), uint8(header.TCPProtocolNumber))
		nf.handleDNSTCP(r, actual, virtual)
		return
	}

	flow := natEgressFlow(id, uint8(header.TCPProtocolNumber), dstIP)

	target, err := nf.resolveOutboundTarget(header.TCPProtocolNumber, dstIP, id.Local.Port())
	if err != nil {
		nf.log.Debug("netbackend: reject guest TCP connection", "error", err)
		if errors.Is(err, errNATOutboundDenied) {
			r.Complete(false)
		} else {
			r.CompleteNATRejection(nil)
		}
		return
	}
	if nf.cfg.TCPEgressFilter != nil && !nf.cfg.TCPEgressFilter(target) {
		if nf.cfg.TCPEgressReset {
			nf.log.Debug("netbackend: reset guest TCP connection by egress filter", "target", target)
			r.CompleteNATRejection(nil)
		} else {
			nf.log.Debug("netbackend: drop guest TCP connection by egress filter", "target", target)
			r.Complete(false)
		}
		return
	}
	if target.Addr() != dstIP {
		flow.RemoteAlias = target.Addr()
	}
	targetAddr := target.String()

	if !tryAcquire(nf.tcpRelaySem) {
		nf.log.Debug("netbackend: reject guest TCP connection: too many relays", "target", targetAddr)
		r.CompleteNATRejection(nil)
		return
	}
	// Dial the outbound host target on a dedicated goroutine so that slow or
	// unreachable remote hosts never block the Netstack packet demuxer.
	if !nf.spawn(func() {
		defer releaseSlot(nf.tcpRelaySem)
		nf.relayTCP(r, targetAddr, flow)
	}) {
		releaseSlot(nf.tcpRelaySem)
		r.CompleteNATRejection(nil)
	}
}

// relayTCP dials targetAddr on the host and relays it to the guest connection
// that r requests. It completes r in every case.
func (nf *NATForwarder) relayTCP(r *tcp.ForwarderRequest, targetAddr string, flow NATPolicyFlow) {
	ctx, release, allowed := nf.cfg.Policy.Track(nf.ctx, flow)
	if !allowed {
		r.Complete(false)
		return
	}
	defer release()
	if ctx.Err() != nil {
		r.Complete(false)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, nf.dialTimeout())
	hostConn, err := nf.cfg.DialContext(dctx, "tcp", targetAddr)
	cancel()
	if ctx.Err() != nil {
		if hostConn != nil {
			_ = hostConn.Close()
		}
		r.Complete(false)
		return
	}
	if err != nil {
		nf.answerFailedDial(r, targetAddr, err)
		return
	}

	defer hostConn.Close()

	var wq waiter.Queue
	ep, tcpErr := r.CreateNATRelayEndpoint(ctx, &wq)
	if tcpErr != nil {
		if ctx.Err() != nil {
			r.Complete(false)
		} else {
			r.CompleteNATRejection(nil)
		}
		return
	}
	r.Complete(false)

	if ctx.Err() != nil {
		ep.Abort()
		return
	}
	guestConn := gonet.NewTCPConn(&wq, ep)
	defer guestConn.Close()
	if nf.cfg.StreamInterceptor != nil {
		if err := nf.cfg.StreamInterceptor(ctx, targetAddr, guestConn, hostConn); err != nil {
			nf.log.Warn("netbackend: stream interceptor failed", "target", targetAddr, "error", err)
		}
		return
	}
	relayBidirectional(ctx, guestConn, hostConn, nf.cfg.Bandwidth)
}

func (nf *NATForwarder) handleDNSTCP(r *tcp.ForwarderRequest, actual, virtual NATPolicyFlow) {
	ctx, release, allowed := nf.cfg.Policy.TrackDNSStub(nf.ctx, actual, virtual)
	if !allowed {
		r.Complete(false)
		return
	}
	if !tryAcquire(nf.dnsFlowSem) {
		release()
		nf.log.Debug("netbackend: reject guest DNS connection: too many DNS flows")
		r.CompleteNATRejection(nil)
		return
	}
	if !nf.spawn(func() {
		defer releaseSlot(nf.dnsFlowSem)
		defer release()
		var wq waiter.Queue
		ep, tcpErr := r.CreateNATRelayEndpoint(ctx, &wq)
		if tcpErr != nil {
			if ctx.Err() != nil {
				r.Complete(false)
			} else {
				r.CompleteNATRejection(nil)
			}
			return
		}
		r.Complete(false)
		if ctx.Err() != nil {
			ep.Abort()
			return
		}
		nf.serveTCPDNS(ctx, gonet.NewTCPConn(&wq, ep), actual, virtual)
	}) {
		releaseSlot(nf.dnsFlowSem)
		release()
		r.CompleteNATRejection(nil)
	}
}

func (nf *NATForwarder) handleDNSUDP(r *udp.ForwarderRequest, actual, virtual NATPolicyFlow) bool {
	ctx, release, allowed := nf.cfg.Policy.TrackDNSStub(nf.ctx, actual, virtual)
	if !allowed {
		// A policy denial is a drop, not an unknown-port ICMP error.
		return true
	}
	if !tryAcquire(nf.dnsFlowSem) {
		release()
		nf.log.Debug("netbackend: drop guest DNS flow: too many DNS flows")
		return false
	}
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		releaseSlot(nf.dnsFlowSem)
		release()
		return false
	}
	guestConn := gonet.NewUDPConn(&wq, ep)
	if !nf.spawn(func() {
		defer releaseSlot(nf.dnsFlowSem)
		defer release()
		nf.serveUDPDNS(ctx, guestConn, actual, virtual)
	}) {
		releaseSlot(nf.dnsFlowSem)
		release()
		_ = guestConn.Close()
		return false
	}
	return true
}

func (nf *NATForwarder) handleUDP(r *udp.ForwarderRequest) bool {
	defer r.Release()
	id := r.ID()
	dstIP := id.Local.Addr()
	if !dstIP.IsValid() {
		return false
	}

	// Intercept UDP DNS queries to 10.0.2.3:53 and configured DNS stub addresses.
	if nf.isDNSAddr(dstIP, id.Local.Port()) {
		actual, virtual := dnsPolicyFlows(id.Remote.Addr(), dstIP, id.Local.Port(), uint8(header.UDPProtocolNumber))
		return nf.handleDNSUDP(r, actual, virtual)
	}

	flow := natEgressFlow(id, uint8(header.UDPProtocolNumber), dstIP)

	target, err := nf.resolveOutboundTarget(header.UDPProtocolNumber, dstIP, id.Local.Port())
	if err != nil {
		nf.log.Debug("netbackend: reject guest UDP flow", "error", err)
		return false
	}
	if nf.cfg.UDPEgressFilter != nil && !nf.cfg.UDPEgressFilter(target) {
		return true
	}
	if nf.cfg.UDPEgressFlowFilter != nil && !nf.cfg.UDPEgressFlowFilter(id.Remote, target) {
		return true
	}
	if target.Addr() != dstIP {
		flow.RemoteAlias = target.Addr()
	}
	ctx, release, allowed := nf.cfg.Policy.Track(nf.ctx, flow)
	if !allowed {
		return true
	}
	if ctx.Err() != nil {
		release()
		return true
	}
	targetAddr := target.String()

	dctx, cancel := context.WithTimeout(ctx, nf.dialTimeout())
	hostConn, err := nf.cfg.DialContext(dctx, "udp", targetAddr)
	cancel()
	if ctx.Err() != nil {
		release()
		if hostConn != nil {
			_ = hostConn.Close()
		}
		return true
	}
	if err != nil {
		release()
		nf.log.Debug("netbackend: dial host UDP target", "target", targetAddr, "error", err)
		return false
	}
	widenUDPSend(hostConn)

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		release()
		_ = hostConn.Close()
		return false
	}

	guestConn := gonet.NewUDPConn(&wq, ep)
	sess := &udpSession{guest: guestConn, host: hostConn, clock: newActivityClock()}
	nf.udpSessions.add(sess)
	if !nf.spawn(func() {
		defer release()
		defer nf.udpSessions.remove(sess)
		relayDatagramsWithClock(ctx, guestConn, hostConn, nf.udpIdleTimeout(), sess.clock, nf.cfg.Bandwidth)
	}) {
		release()
		nf.udpSessions.remove(sess)
		sess.close()
		return false
	}
	return true
}

// relayBidirectional copies guest to host and host to guest until both pumps
// end or ctx ends. EOF half-closes the other connection. A copy error closes both.
func relayBidirectional(ctx context.Context, guest, host net.Conn, shaper *BandwidthShaper) {
	closeBoth := func() {
		_ = guest.Close()
		_ = host.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	abort := closeBoth
	if shaper != nil {
		// A peer can be waiting for bandwidth instead of in a socket operation.
		flowCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		ctx = flowCtx
		abort = func() {
			cancel()
			closeBoth()
		}
	}

	var wg sync.WaitGroup
	pump := func(dir BandwidthDirection, dst, src net.Conn) {
		defer wg.Done()
		var err error
		if shaper == nil {
			_, err = io.Copy(dst, src)
		} else {
			_, err = shaper.Copy(ctx, dir, dst, src)
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			if cw.CloseWrite() == nil {
				return
			}
		}
		// A copy error, or a connection without half-close, ends both directions.
		abort()
	}
	wg.Add(2)
	go pump(BandwidthRX, guest, host)
	go pump(BandwidthTX, host, guest)
	wg.Wait()
}

// isTimeout reports whether err is a deadline error. The gonet adapter returns
// its own timeout type, so the check uses net.Error instead of os.ErrDeadlineExceeded.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// datagramBuffers holds the read buffers of the UDP relays. A pump takes one
// when it starts and returns it when it ends, so a session that ends leaves its
// buffer to the next session, and the buffers of idle table slots cost nothing.
var datagramBuffers = sync.Pool{New: func() any {
	b := make([]byte, maxUDPDatagram)
	return &b
}}

// pumpDatagrams reads datagrams from src and passes each one to send until the
// session expires or src closes. A timeout ends the loop only when the shared
// clock shows no activity in the other direction either. A read error from a
// connected UDP socket, such as ECONNREFUSED after an ICMP port unreachable
// message, does not end the loop. A send error drops one datagram, except that
// net.ErrClosed ends the loop.
func pumpDatagrams(src net.Conn, send func([]byte) error, clock *activityClock, idle time.Duration) {
	bp := datagramBuffers.Get().(*[]byte)
	defer datagramBuffers.Put(bp)
	buf := *bp
	transient := 0
	for {
		if err := src.SetReadDeadline(clock.deadline(idle)); err != nil {
			return
		}
		n, err := src.Read(buf)
		if err != nil {
			switch {
			case errors.Is(err, net.ErrClosed), errors.Is(err, io.EOF):
				return
			case isTimeout(err):
				if clock.expire(idle) {
					return
				}
			default:
				transient++
				if transient >= maxTransientUDPErrors {
					return
				}
			}
			continue
		}
		transient = 0
		if !clock.beginSend() {
			return
		}
		err = send(buf[:n])
		clock.finishSend(!errors.Is(err, errBandwidthQueueFull) && !errors.Is(err, net.ErrClosed))
		if errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

// relayDatagrams relays datagrams between guestConn and hostConn until both
// directions stay idle for idle, either connection closes, or ctx ends. It
// closes both connections and returns after both pump goroutines return.
func relayDatagrams(ctx context.Context, guestConn, hostConn net.Conn, idle time.Duration) {
	relayDatagramsWithClock(ctx, guestConn, hostConn, idle, newActivityClock(), nil)
}

// relayDatagramsWithClock is relayDatagrams with the activity clock of the
// session, which the session table reads to find the oldest session.
func relayDatagramsWithClock(ctx context.Context, guestConn, hostConn net.Conn, idle time.Duration, clock *activityClock, shaper *BandwidthShaper) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			clock.stop()
			_ = guestConn.Close()
			_ = hostConn.Close()
		})
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	var wg sync.WaitGroup
	pump := func(dir BandwidthDirection, dst, src net.Conn) {
		defer wg.Done()
		defer closeBoth()
		pumpDatagrams(src, func(p []byte) error {
			return sendRelayDatagram(ctx, clock, shaper, dir, len(p), func() (int, error) {
				if ctx.Err() != nil {
					return 0, net.ErrClosed
				}
				return dst.Write(p)
			})
		}, clock, idle)
	}
	wg.Add(2)
	go pump(BandwidthTX, hostConn, guestConn)
	go pump(BandwidthRX, guestConn, hostConn)
	wg.Wait()
}
