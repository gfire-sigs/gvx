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
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// dialSameGuestPort binds localAddr and dials remoteAddr with a fixed timeout.
// It retries briefly while guestStack releases localAddr.Port from LAST_ACK.
func dialSameGuestPort(t *testing.T, s *stack.Stack, localAddr, remoteAddr tcpip.FullAddress, timeout time.Duration) (*gonet.TCPConn, error) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		conn, err := gonet.DialTCPWithBind(ctx, s, localAddr, remoteAddr, ipv4.ProtocolNumber)
		cancel()
		if err != nil && strings.Contains(err.Error(), "port is in use") && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
			continue
		}
		return conn, err
	}
}

// TestNATForwarderReopensTimeWaitOnSameSourcePort verifies immediate 4-tuple
// reuse when the host server closes first. That leaves hostStack in TIME_WAIT
// while guestStack releases its ephemeral port.
func TestNATForwarderReopensTimeWaitOnSameSourcePort(t *testing.T) {
	runCase := func(t *testing.T, cfg NATConfig, uploadBytes int, iterations int) {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		hostPort := uint16(ln.Addr().(*net.TCPAddr).Port)

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if uploadBytes > 0 {
						if _, err := io.CopyN(io.Discard, conn, int64(uploadBytes)); err != nil {
							return
						}
					}
					// Server writes response and closes first so hostStack enters StateTimeWait.
					_, _ = conn.Write([]byte("OK\n"))
				}(c)
			}
		}()

		s, nf, err := NewNATStack(cfg)
		if err != nil {
			t.Fatalf("NewNATStack: %v", err)
		}
		t.Cleanup(func() {
			_ = nf.Close()
			s.Close()
		})

		localAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
			Port: 40123,
		}
		remoteAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}),
			Port: hostPort,
		}
		payload := bytes.Repeat([]byte("a"), uploadBytes)

		for i := range iterations {
			conn, err := dialSameGuestPort(t, s, localAddr, remoteAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("iteration %d: dial reusing source port %d failed: %v", i, localAddr.Port, err)
			}
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				_ = conn.Close()
				t.Fatalf("iteration %d: SetDeadline: %v", i, err)
			}
			if len(payload) > 0 {
				if _, err := conn.Write(payload); err != nil {
					_ = conn.Close()
					t.Fatalf("iteration %d: Write(%d): %v", i, len(payload), err)
				}
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil || string(got) != "OK\n" {
				t.Fatalf("iteration %d: ReadAll = %q, %v; want %q", i, got, err, "OK\n")
			}
		}
	}

	t.Run("plain_small", func(t *testing.T) {
		runCase(t, NATConfig{}, 0, 10)
	})
	t.Run("plain_large_upload_isn_behind_rcvnxt", func(t *testing.T) {
		// 1 MiB upload advances hostStack RcvNxt past a fresh ISN for ~67ms.
		runCase(t, NATConfig{}, 1<<20, 4)
	})
	t.Run("shaped_bandwidth", func(t *testing.T) {
		shaper := NewBandwidthShaper(BandwidthRates{TXBPS: 100 << 20, RXBPS: 100 << 20})
		t.Cleanup(shaper.Close)
		runCase(t, NATConfig{Bandwidth: shaper}, 0, 6)
	})
	t.Run("policy_enforced_on_reopen", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		hostPort := uint16(ln.Addr().(*net.TCPAddr).Port)
		var accepted atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = conn.Write([]byte("OK\n"))
				}(c)
			}
		}()

		portStr := strconv.Itoa(int(hostPort))
		policy := NewNATPolicy(compileNATPolicyForTest(t, NATPolicyConfig{
			Egress: NATPolicyDirectionConfig{
				Default: "deny",
				Rules: []NATPolicyRule{
					{Action: "allow", CIDR: "10.0.2.2/32", Protocol: "tcp", Ports: portStr},
					{Action: "allow", CIDR: "127.0.0.1/32", Protocol: "tcp", Ports: portStr},
				},
			},
			Ingress: NATPolicyDirectionConfig{Default: "deny"},
		}), netip.AddrPort{})
		t.Cleanup(policy.Close)

		s, nf, err := NewNATStack(NATConfig{Policy: policy})
		if err != nil {
			t.Fatalf("NewNATStack: %v", err)
		}
		t.Cleanup(func() {
			_ = nf.Close()
			s.Close()
		})

		localAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
			Port: 40124,
		}
		remoteAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}),
			Port: hostPort,
		}

		// First two dials reuse the same 4-tuple under allow policy.
		for i := range 2 {
			conn, err := dialSameGuestPort(t, s, localAddr, remoteAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("allowed dial %d: %v", i, err)
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil || string(got) != "OK\n" {
				t.Fatalf("allowed dial %d ReadAll = %q, %v", i, got, err)
			}
		}

		hostID := stack.TransportEndpointID{
			LocalAddress:  remoteAddr.Addr,
			LocalPort:     remoteAddr.Port,
			RemoteAddress: localAddr.Addr,
			RemotePort:    localAddr.Port,
		}
		guestID := stack.TransportEndpointID{
			LocalAddress:  localAddr.Addr,
			LocalPort:     localAddr.Port,
			RemoteAddress: remoteAddr.Addr,
			RemotePort:    remoteAddr.Port,
		}
		waitUntil(t, 2*time.Second, "hostStack TIME_WAIT and guest port release", func() bool {
			hostEP, ok := nf.stack.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, hostID, hostNICID).(*tcp.Endpoint)
			if !ok || hostEP.EndpointState() != tcp.StateTimeWait {
				return false
			}
			return s.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, guestID, Eth0NICID) == nil
		})
		twBefore := nf.stack.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, hostID, hostNICID)
		if twBefore == nil {
			t.Fatal("hostStack TIME_WAIT endpoint missing before policy switch")
		}

		// Deny policy must drop the third SYN without reopening TIME_WAIT.
		if err := policy.Replace(compileNATPolicyForTest(t, NATPolicyConfig{
			Egress:  NATPolicyDirectionConfig{Default: "deny"},
			Ingress: NATPolicyDirectionConfig{Default: "deny"},
		})); err != nil {
			t.Fatalf("policy.Replace: %v", err)
		}
		conn, err := dialSameGuestPort(t, s, localAddr, remoteAddr, 400*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatal("dial reusing TIME_WAIT 4-tuple succeeded after policy switched to deny")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("denied dial error = %v; want context.DeadlineExceeded", err)
		}
		if got := accepted.Load(); got != 2 {
			t.Fatalf("host listener accepted %d connections; want 2", got)
		}
		if twAfter := nf.stack.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, hostID, hostNICID); twAfter != twBefore {
			t.Fatalf("denied SYN mutated hostStack TIME_WAIT endpoint: before=%v after=%v", twBefore, twAfter)
		}
	})
}

func injectTCPv4Packet(
	link *channel.Endpoint,
	id stack.TransportEndpointID,
	fields header.TCPFields,
	payload []byte,
	corruptChecksum bool,
) {
	hdrLen := header.TCPMinimumSize
	raw := make([]byte, header.IPv4MinimumSize+hdrLen+len(payload))
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(raw)),
		TTL:         64,
		Protocol:    uint8(tcp.ProtocolNumber),
		SrcAddr:     id.RemoteAddress,
		DstAddr:     id.LocalAddress,
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	seg := header.TCP(raw[header.IPv4MinimumSize : header.IPv4MinimumSize+hdrLen])
	if fields.DataOffset == 0 {
		fields.DataOffset = uint8(hdrLen)
	}
	fields.SrcPort = id.RemotePort
	fields.DstPort = id.LocalPort
	if fields.WindowSize == 0 {
		fields.WindowSize = 65535
	}
	seg.Encode(&fields)
	copy(raw[header.IPv4MinimumSize+hdrLen:], payload)

	xsum := header.PseudoHeaderChecksum(tcp.ProtocolNumber, id.RemoteAddress, id.LocalAddress, uint16(hdrLen+len(payload)))
	csum := ^checksum.Checksum(raw[header.IPv4MinimumSize:], xsum)
	if corruptChecksum {
		csum ^= 0xffff
	}
	seg.SetChecksum(csum)

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func readReplyTCP(t *testing.T, link *channel.Endpoint) (header.TCPFlags, uint32, uint32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	pkt := link.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("timed out waiting for outbound TCP segment")
	}
	defer pkt.DecRef()
	seg := header.TCP(pkt.TransportHeader().Slice())
	return seg.Flags(), seg.SequenceNumber(), seg.AckNumber()
}

// TestNATForwarderReopenTimeWaitGuards verifies that only a valid unicast bare
// TCP SYN can close a TIME_WAIT endpoint. Established connections and invalid
// SYNs must remain unaffected.
func TestNATForwarderReopenTimeWaitGuards(t *testing.T) {
	const nic = 1
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		LocalPort:     8080,
		RemoteAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		RemotePort:    40000,
	}

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(func() {
		s.Close()
		link.Close()
		s.Wait()
	})
	if err := s.CreateNIC(nic, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	addr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: id.LocalAddress.WithPrefix(),
	}
	if err := s.AddProtocolAddress(nic, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})

	var fwdCalls atomic.Int32
	epCh := make(chan tcpip.Endpoint, 2)
	fwd := tcp.NewForwarder(s, 0, 4, func(r *tcp.ForwarderRequest) {
		n := fwdCalls.Add(1)
		if n == 1 {
			ep, err := r.CreateEndpoint(new(waiter.Queue))
			r.Complete(false)
			if err == nil {
				epCh <- ep
			}
			return
		}
		r.Complete(false)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	// Complete a 3-way handshake through the forwarder.
	clientSeq := uint32(1000)
	injectTCPv4Packet(link, id, header.TCPFields{SeqNum: clientSeq, Flags: header.TCPFlagSyn}, nil, false)
	flags, srvSeq, srvAck := readReplyTCP(t, link)
	if want := header.TCPFlagSyn | header.TCPFlagAck; flags != want || srvAck != clientSeq+1 {
		t.Fatalf("SYN-ACK = flags %v ack %d; want %v ack %d", flags, srvAck, want, clientSeq+1)
	}
	clientSeq++
	injectTCPv4Packet(link, id, header.TCPFields{SeqNum: clientSeq, AckNum: srvSeq + 1, Flags: header.TCPFlagAck}, nil, false)

	var rawEP tcpip.Endpoint
	select {
	case rawEP = <-epCh:
	case <-time.After(3 * time.Second):
		t.Fatal("forwarder did not yield established endpoint")
	}
	srvEP := rawEP.(*tcp.Endpoint)
	if srvEP.EndpointState() != tcp.StateEstablished {
		t.Fatalf("initial endpoint state = %v; want StateEstablished", srvEP.EndpointState())
	}

	// Spoofed bare SYN must not tear down a live StateEstablished endpoint.
	injectTCPv4Packet(link, id, header.TCPFields{SeqNum: clientSeq + 5000, Flags: header.TCPFlagSyn}, nil, false)
	if got := s.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, id, nic); got != srvEP {
		t.Fatalf("spoofed SYN removed established endpoint: got=%v want=%v", got, srvEP)
	}
	if srvEP.EndpointState() != tcp.StateEstablished {
		t.Fatalf("state after spoofed SYN = %v; want StateEstablished", srvEP.EndpointState())
	}
	if fwdCalls.Load() != 1 {
		t.Fatalf("forwarder calls after spoofed SYN = %d; want 1", fwdCalls.Load())
	}
	// Drain any challenge ACK emitted for the out-of-window SYN.
	for link.Drain() > 0 {
	}

	// Confirm the established connection still receives application data.
	injectTCPv4Packet(link, id, header.TCPFields{
		SeqNum: clientSeq,
		AckNum: srvSeq + 1,
		Flags:  header.TCPFlagAck | header.TCPFlagPsh,
	}, []byte("ping"), false)
	clientSeq += 4
	var gotBuf bytes.Buffer
	waitUntil(t, 2*time.Second, "established endpoint receives data", func() bool {
		_, err := srvEP.Read(&gotBuf, tcpip.ReadOptions{})
		return err == nil && gotBuf.String() == "ping"
	})
	for link.Drain() > 0 {
	}

	// Server closes first so srvEP transitions into StateTimeWait.
	srvEP.Close()
	finFlags, finSeq, _ := readReplyTCP(t, link)
	if !finFlags.Contains(header.TCPFlagFin) {
		t.Fatalf("server close flags = %v; want FIN", finFlags)
	}
	injectTCPv4Packet(link, id, header.TCPFields{
		SeqNum: clientSeq,
		AckNum: finSeq + 1,
		Flags:  header.TCPFlagFin | header.TCPFlagAck,
	}, nil, false)
	ackFlags, _, _ := readReplyTCP(t, link)
	if !ackFlags.Contains(header.TCPFlagAck) {
		t.Fatalf("server TIME_WAIT ACK flags = %v; want ACK", ackFlags)
	}
	waitUntil(t, 2*time.Second, "endpoint enters StateTimeWait", func() bool {
		return srvEP.EndpointState() == tcp.StateTimeWait
	})

	// Non-SYN, invalid SYN flags, bad checksum, and bad DataOffset packets must
	// all leave StateTimeWait intact.
	invalidCases := []struct {
		name            string
		fields          header.TCPFields
		corruptChecksum bool
	}{
		{name: "ack", fields: header.TCPFields{SeqNum: 9000, AckNum: finSeq + 1, Flags: header.TCPFlagAck}},
		{name: "fin_ack", fields: header.TCPFields{SeqNum: 9001, AckNum: finSeq + 1, Flags: header.TCPFlagFin | header.TCPFlagAck}},
		{name: "rst", fields: header.TCPFields{SeqNum: 9002, Flags: header.TCPFlagRst}},
		{name: "syn_ack", fields: header.TCPFields{SeqNum: 9003, AckNum: finSeq + 1, Flags: header.TCPFlagSyn | header.TCPFlagAck}},
		{name: "syn_rst", fields: header.TCPFields{SeqNum: 9004, Flags: header.TCPFlagSyn | header.TCPFlagRst}},
		{name: "syn_fin", fields: header.TCPFields{SeqNum: 9005, Flags: header.TCPFlagSyn | header.TCPFlagFin}},
		{name: "bad_checksum", fields: header.TCPFields{SeqNum: 9006, Flags: header.TCPFlagSyn}, corruptChecksum: true},
		{name: "bad_data_offset_small", fields: header.TCPFields{SeqNum: 9007, DataOffset: header.TCPMinimumSize - 4, Flags: header.TCPFlagSyn}},
		{name: "bad_data_offset_large", fields: header.TCPFields{SeqNum: 9008, DataOffset: header.TCPMinimumSize + 4, Flags: header.TCPFlagSyn}},
	}
	for _, tc := range invalidCases {
		injectTCPv4Packet(link, id, tc.fields, nil, tc.corruptChecksum)
		if got := s.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, id, nic); got != srvEP {
			t.Fatalf("%s: TIME_WAIT endpoint removed: got=%v want=%v", tc.name, got, srvEP)
		}
		if srvEP.EndpointState() != tcp.StateTimeWait {
			t.Fatalf("%s: endpoint state = %v; want StateTimeWait", tc.name, srvEP.EndpointState())
		}
		if fwdCalls.Load() != 1 {
			t.Fatalf("%s: forwarder calls = %d; want 1", tc.name, fwdCalls.Load())
		}
	}

	// Valid unicast ECN SYN (SYN|ECE|CWR) must close TIME_WAIT and reach forwarder.
	injectTCPv4Packet(link, id, header.TCPFields{
		SeqNum: 12000,
		Flags:  header.TCPFlagSyn | header.TCPFlagEce | header.TCPFlagCwr,
	}, nil, false)
	waitUntil(t, 2*time.Second, "forwarder accepts reopened ECN SYN", func() bool {
		return fwdCalls.Load() == 2
	})
	if srvEP.EndpointState() != tcp.StateClose {
		t.Fatalf("old endpoint state after reopen = %v; want StateClose", srvEP.EndpointState())
	}
}
