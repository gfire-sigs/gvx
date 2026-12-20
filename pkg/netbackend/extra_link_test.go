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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func writeRawFrameErr(w io.Writer, pkt []byte) error {
	frame := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(pkt)))
	copy(frame[4:], pkt)
	return writeFull(w, frame)
}

func readRawFrameErr(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read frame header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > PacketLinkMaxMTU {
		return nil, fmt.Errorf("invalid frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}
	return buf, nil
}

func buildUDPv4Packet(src, dst [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + udpLen
	buf := make([]byte, totalLen)
	ip := header.IPv4(buf[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     netip.AddrFrom4(src),
		DstAddr:     netip.AddrFrom4(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	uh := header.UDP(buf[header.IPv4MinimumSize:])
	uh.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(buf[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(udpLen))
	xsum = checksum.Checksum(uh, xsum)
	uh.SetChecksum(^xsum)
	return buf
}

func buildUDPv6Packet(src, dst [16]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	buf := make([]byte, header.IPv6MinimumSize+udpLen)
	ip := header.IPv6(buf[:header.IPv6MinimumSize])
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(udpLen),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           netip.AddrFrom16(src),
		DstAddr:           netip.AddrFrom16(dst),
	})
	uh := header.UDP(buf[header.IPv6MinimumSize:])
	uh.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(buf[header.IPv6MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(udpLen))
	xsum = checksum.Checksum(uh, xsum)
	uh.SetChecksum(^xsum)
	return buf
}

func TestValidateExtraLinkName(t *testing.T) {
	for _, valid := range []string{"gvx0", "net-1", "a", strings.Repeat("a", 15)} {
		if err := ValidateExtraLinkName(valid); err != nil {
			t.Errorf("ValidateExtraLinkName(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{"", ".", "..", "lo", "eth0", "a/b", "a:b", "a%b", "bad name", "bad\tname", "bad\x00", "bad\x7f", "bad\x80", strings.Repeat("a", 16)} {
		if err := ValidateExtraLinkName(invalid); !errors.Is(err, ErrInvalidPacketLinkConfig) {
			t.Errorf("ValidateExtraLinkName(%q) = %v, want ErrInvalidPacketLinkConfig", invalid, err)
		}
	}
}

func mustAttachExtraLink(t *testing.T, st *stack.Stack, nf *NATForwarder, name string, mtu uint32) (*PacketLink, tcpip.NICID, net.Conn) {
	t.Helper()
	gc, hc := net.Pipe()
	pl, err := NewExtraPacketLink(ExtraPacketLinkConfig{Name: name, Conn: gc, MTU: mtu})
	if err != nil {
		_ = hc.Close()
		t.Fatalf("NewExtraPacketLink(%s): %v", name, err)
	}
	id, err := pl.AttachExtraNIC(st, nil, nf.log)
	if err != nil {
		_ = hc.Close()
		_ = pl.Close()
		t.Fatalf("AttachExtraNIC(%s): %v", name, err)
	}
	if err := pl.StartLoops(); err != nil {
		_ = hc.Close()
		_ = pl.Close()
		t.Fatalf("StartLoops(%s): %v", name, err)
	}
	return pl, id, hc
}

func TestExtraPacketLinkAlongsideNATAndPolicyAndDisconnect(t *testing.T) {
	denyAll, err := CompileNATPolicy(&NATPolicyConfig{
		Egress:  NATPolicyDirectionConfig{Default: "deny"},
		Ingress: NATPolicyDirectionConfig{Default: "deny"},
	})
	if err != nil {
		t.Fatalf("CompileNATPolicy: %v", err)
	}
	pol := NewNATPolicy(denyAll, netip.AddrPort{})
	defer pol.Close()

	guestStack, nf, err := NewNATStack(NATConfig{Policy: pol})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() {
		_ = nf.Close()
		guestStack.Destroy()
	}()

	pl, nicID, hostConn := mustAttachExtraLink(t, guestStack, nf, "gvx0", 60000)
	defer func() { _ = hostConn.Close() }()

	assertInitialExtraLinkState(t, guestStack, nicID, "gvx0", 60000)
	v4Prefix := netip.MustParsePrefix("10.88.0.2/24")
	v6Prefix := netip.MustParsePrefix("fd88::2/64")
	mustConfigureDualStackExtraNIC(t, guestStack, nicID, v4Prefix, v6Prefix)

	verifyExtraLinkUDPv4AndV6(t, guestStack, hostConn, v4Prefix.Addr(), v6Prefix.Addr())

	_ = hostConn.Close()
	if err := pl.Close(); err != nil {
		t.Fatalf("pl.Close: %v", err)
	}
	assertSharedStackAliveAfterExtraClose(t, guestStack)
}

func assertInitialExtraLinkState(t *testing.T, guestStack *stack.Stack, nicID tcpip.NICID, name string, mtu uint32) {
	t.Helper()
	info := guestStack.NICInfo()[nicID]
	if info.Name != name || info.MTU != mtu || len(info.ProtocolAddresses) != 0 {
		t.Fatalf("%s initial info = (name=%q, mtu=%d, addrs=%v)", name, info.Name, info.MTU, info.ProtocolAddresses)
	}
	sawDefaultEth0 := false
	for _, r := range guestStack.GetRouteTable() {
		if r.NIC == nicID {
			t.Fatalf("unexpected initial route on %s: %+v", name, r)
		}
		if r.NIC == Eth0NICID && r.Destination == header.IPv4EmptySubnet {
			sawDefaultEth0 = true
		}
	}
	if !sawDefaultEth0 {
		t.Fatal("default IPv4 route missing on eth0")
	}
}

func mustConfigureDualStackExtraNIC(t *testing.T, guestStack *stack.Stack, nicID tcpip.NICID, v4Prefix, v6Prefix netip.Prefix) {
	t.Helper()
	if err := guestStack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: v4Prefix}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add v4: %s", err)
	}
	if err := guestStack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: v6Prefix}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add v6: %s", err)
	}
	guestStack.AddRoute(tcpip.Route{Destination: v4Prefix.Masked(), NIC: nicID})
	guestStack.AddRoute(tcpip.Route{Destination: v6Prefix.Masked(), NIC: nicID})
}

func assertSharedStackAliveAfterExtraClose(t *testing.T, guestStack *stack.Stack) {
	t.Helper()
	if _, ok := guestStack.NICInfo()[Eth0NICID]; !ok {
		t.Fatal("eth0 disappeared after extra link Close")
	}
	if _, ok := guestStack.NICInfo()[LoopbackNICID]; !ok {
		t.Fatal("lo disappeared after extra link Close")
	}
	ln, err := gonet.ListenTCP(guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.1"), Port: 12345}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("loopback ListenTCP after extra link Close: %v", err)
	}
	_ = ln.Close()
}

func verifyExtraLinkUDPv4AndV6(t *testing.T, guestStack *stack.Stack, hostConn net.Conn, v4Addr, v6Addr netip.Addr) {
	t.Helper()
	var wg sync.WaitGroup
	bigPayload := bytes.Repeat([]byte("A"), 4096)
	v4Err := make(chan error, 1)
	wg.Go(func() {
		_ = hostConn.SetDeadline(time.Now().Add(3 * time.Second))
		frame, err := readRawFrameErr(hostConn)
		if err != nil {
			v4Err <- err
			return
		}
		if len(frame) != header.IPv4MinimumSize+header.UDPMinimumSize+len(bigPayload) {
			v4Err <- fmt.Errorf("unexpected IPv4 frame length %d", len(frame))
			return
		}
		reply := buildUDPv4Packet([4]byte{10, 88, 0, 3}, [4]byte{10, 88, 0, 2}, 6000, 5000, []byte("pong-v4"))
		v4Err <- writeRawFrameErr(hostConn, reply)
	})
	u4, err := gonet.DialUDP(guestStack, &tcpip.FullAddress{Addr: v4Addr, Port: 5000}, &tcpip.FullAddress{Addr: netip.MustParseAddr("10.88.0.3"), Port: 6000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP v4: %v", err)
	}
	defer func() { _ = u4.Close() }()
	if _, err := u4.Write(bigPayload); err != nil {
		t.Fatalf("Write v4 4096B: %v", err)
	}
	_ = u4.SetReadDeadline(time.Now().Add(3 * time.Second))
	var rbuf [128]byte
	n, err := u4.Read(rbuf[:])
	if err != nil || string(rbuf[:n]) != "pong-v4" {
		t.Fatalf("Read v4 = (%q, %v), want pong-v4", string(rbuf[:n]), err)
	}
	if hErr := <-v4Err; hErr != nil {
		t.Fatalf("host v4 error: %v", hErr)
	}
	wg.Wait()

	v6Err := make(chan error, 1)
	wg.Go(func() {
		_ = hostConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := readRawFrameErr(hostConn); err != nil {
			v6Err <- err
			return
		}
		reply := buildUDPv6Packet(netip.MustParseAddr("fd88::3").As16(), v6Addr.As16(), 6001, 5001, []byte("pong-v6"))
		v6Err <- writeRawFrameErr(hostConn, reply)
	})
	u6, err := gonet.DialUDP(guestStack, &tcpip.FullAddress{Addr: v6Addr, Port: 5001}, &tcpip.FullAddress{Addr: netip.MustParseAddr("fd88::3"), Port: 6001}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP v6: %v", err)
	}
	defer func() { _ = u6.Close() }()
	if _, err := u6.Write([]byte("ping-v6")); err != nil {
		t.Fatalf("Write v6: %v", err)
	}
	_ = u6.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = u6.Read(rbuf[:])
	if err != nil || string(rbuf[:n]) != "pong-v6" {
		t.Fatalf("Read v6 = (%q, %v), want pong-v6", string(rbuf[:n]), err)
	}
	if hErr := <-v6Err; hErr != nil {
		t.Fatalf("host v6 error: %v", hErr)
	}
	wg.Wait()
}

func TestExtraPacketLinkConcurrentSandboxes(t *testing.T) {
	st1, nf1, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack 1: %v", err)
	}
	st2, nf2, err := NewNATStack(NATConfig{})
	if err != nil {
		_ = nf1.Close()
		st1.Destroy()
		t.Fatalf("NewNATStack 2: %v", err)
	}
	pl1, id1, hc1 := mustAttachExtraLink(t, st1, nf1, "gvx0", 9000)
	pl2, id2, hc2 := mustAttachExtraLink(t, st2, nf2, "gvx0", 9000)
	defer func() {
		_ = hc1.Close()
		_ = hc2.Close()
		_ = pl1.Close()
		_ = pl2.Close()
		_ = nf1.Close()
		_ = nf2.Close()
		st1.Destroy()
		st2.Destroy()
	}()
	_ = st1.AddProtocolAddress(id1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("10.90.0.2/24")}, stack.AddressProperties{})
	st1.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("10.90.0.0/24"), NIC: id1})
	_ = st2.AddProtocolAddress(id2, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("10.91.0.2/24")}, stack.AddressProperties{})
	st2.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("10.91.0.0/24"), NIC: id2})

	var wg sync.WaitGroup
	for _, tc := range []struct {
		st  *stack.Stack
		hc  net.Conn
		src [4]byte
		dst [4]byte
		tag string
	}{
		{st1, hc1, [4]byte{10, 90, 0, 2}, [4]byte{10, 90, 0, 3}, "sb1"},
		{st2, hc2, [4]byte{10, 91, 0, 2}, [4]byte{10, 91, 0, 3}, "sb2"},
	} {
		wg.Go(func() {
			_ = tc.hc.SetDeadline(time.Now().Add(3 * time.Second))
			var peerWG sync.WaitGroup
			peerErr := make(chan error, 1)
			peerWG.Go(func() {
				if _, rErr := readRawFrameErr(tc.hc); rErr != nil {
					peerErr <- rErr
					return
				}
				peerErr <- writeRawFrameErr(tc.hc, buildUDPv4Packet(tc.dst, tc.src, 7000, 7000, []byte(tc.tag)))
			})
			c, dErr := gonet.DialUDP(tc.st, &tcpip.FullAddress{Addr: netip.AddrFrom4(tc.src), Port: 7000}, &tcpip.FullAddress{Addr: netip.AddrFrom4(tc.dst), Port: 7000}, ipv4.ProtocolNumber)
			if dErr != nil {
				t.Errorf("DialUDP %s: %v", tc.tag, dErr)
				_ = tc.hc.Close()
				peerWG.Wait()
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = c.Write([]byte("hi"))
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			var b [32]byte
			n, rErr := c.Read(b[:])
			if rErr != nil || string(b[:n]) != tc.tag {
				t.Errorf("%s read = (%q, %v), want %q", tc.tag, string(b[:n]), rErr, tc.tag)
			}
			if pErr := <-peerErr; pErr != nil {
				t.Errorf("%s peer error: %v", tc.tag, pErr)
			}
			peerWG.Wait()
		})
	}
	wg.Wait()
}

func TestExtraPacketLinkSaveRestoreReorderedNICIDs(t *testing.T) {
	st1, nf1, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	pl0, id0, hc0 := mustAttachExtraLink(t, st1, nf1, "gvx0", 9000)
	pl1, id1, hc1 := mustAttachExtraLink(t, st1, nf1, "gvx1", 4000)
	defer func() {
		_ = hc0.Close()
		_ = hc1.Close()
		_ = pl0.Close()
		_ = pl1.Close()
		_ = nf1.Close()
		st1.Destroy()
	}()
	_ = st1.AddProtocolAddress(id0, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("10.90.0.2/24")}, stack.AddressProperties{})
	st1.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("10.90.0.0/24"), NIC: id0})
	_ = st1.AddProtocolAddress(id1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("fd90::2/64")}, stack.AddressProperties{})
	st1.AddRoute(tcpip.Route{Destination: netip.MustParsePrefix("fd90::/64"), NIC: id1})

	pl0.QuiesceForSave()
	pl1.QuiesceForSave()
	nf1.QuiesceForSave()
	saved0, ok0 := SnapshotNICConfig(st1, id0)
	saved1, ok1 := SnapshotNICConfig(st1, id1)
	if !ok0 || !ok1 || saved0.NICID != uint32(id0) || saved1.NICID != uint32(id1) {
		t.Fatalf("SnapshotNICConfig = (%+v/%v, %+v/%v)", saved0, ok0, saved1, ok1)
	}
	saved := saveAndReloadStack(t, st1)
	_ = nf1.ResumeAfterSave()
	_ = pl0.ResumeAfterSave()
	_ = pl1.ResumeAfterSave()
	defer saved.Destroy()

	verifyReorderedExtraLinkRestore(t, saved, saved0, saved1, id0, id1)
}

func saveAndReloadStack(t *testing.T, st *stack.Stack) *stack.Stack {
	t.Helper()
	st.SetRemoveConf(true)
	st.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, st); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	st.Resume()
	restored := new(stack.Stack)
	if _, err := state.Load(context.Background(), &buf, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	return restored
}

func verifyReorderedExtraLinkRestore(t *testing.T, restored *stack.Stack, saved0, saved1 Eth0Config, id0, id1 tcpip.NICID) {
	t.Helper()
	tmpStack, nfR, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack restore: %v", err)
	}
	defer func() {
		_ = nfR.Close()
		tmpStack.Destroy()
	}()
	plR1, hcR1 := newTestExtraLink(t, "gvx1")
	plR0, hcR0 := newTestExtraLink(t, "gvx0")
	plR2, hcR2 := newTestExtraLink(t, "gvx2")
	defer closeLinksAndPeers(plR1, hcR1, plR0, hcR0, plR2, hcR2)

	var gotID1, gotID0, gotID2 tcpip.NICID
	err = nfR.AttachRestoredStackWithHook(restored, nil, func(s *stack.Stack, log *slog.Logger) error {
		AdvanceNICIDPast(s, max(saved0.NICID, saved1.NICID))
		var aErr error
		if gotID1, aErr = plR1.AttachExtraNIC(s, &saved1, log); aErr != nil {
			return aErr
		}
		if gotID0, aErr = plR0.AttachExtraNIC(s, &saved0, log); aErr != nil {
			return aErr
		}
		gotID2, aErr = plR2.AttachExtraNIC(s, nil, log)
		return aErr
	})
	if err != nil {
		t.Fatalf("AttachRestoredStackWithHook: %v", err)
	}
	mustStartLoops(t, plR1, plR0, plR2)
	if gotID0 != id0 || gotID1 != id1 || gotID2 <= max(id0, id1) {
		t.Fatalf("restored NIC IDs = (gvx0=%d want %d, gvx1=%d want %d, gvx2=%d want >%d)", gotID0, id0, gotID1, id1, gotID2, max(id0, id1))
	}
	if restored.NICInfo()[gotID0].MTU != 9000 || restored.NICInfo()[gotID1].MTU != 4000 {
		t.Fatalf("restored MTUs = (%d, %d), want (9000, 4000)", restored.NICInfo()[gotID0].MTU, restored.NICInfo()[gotID1].MTU)
	}
	assertRestoredExtraRoutes(t, restored, gotID0, gotID1)
}

func newTestExtraLink(t *testing.T, name string) (*PacketLink, net.Conn) {
	t.Helper()
	gc, hc := net.Pipe()
	pl, err := NewExtraPacketLink(ExtraPacketLinkConfig{Name: name, Conn: gc, MTU: 1500})
	if err != nil {
		_ = hc.Close()
		t.Fatalf("NewExtraPacketLink(%s): %v", name, err)
	}
	return pl, hc
}

func closeLinksAndPeers(pl1 *PacketLink, hc1 net.Conn, pl0 *PacketLink, hc0 net.Conn, pl2 *PacketLink, hc2 net.Conn) {
	_ = hc1.Close()
	_ = hc0.Close()
	_ = hc2.Close()
	_ = pl1.Close()
	_ = pl0.Close()
	_ = pl2.Close()
}

func mustStartLoops(t *testing.T, links ...*PacketLink) {
	t.Helper()
	for _, pl := range links {
		if err := pl.StartLoops(); err != nil {
			t.Fatalf("%s.StartLoops: %v", pl.NICName(), err)
		}
	}
}

func assertRestoredExtraRoutes(t *testing.T, restored *stack.Stack, id0, id1 tcpip.NICID) {
	t.Helper()
	var sawEth0, sawR0, sawR1 bool
	for _, r := range restored.GetRouteTable() {
		switch {
		case r.NIC == Eth0NICID && r.Destination == header.IPv4EmptySubnet:
			sawEth0 = true
		case r.NIC == id0 && r.Destination == netip.MustParsePrefix("10.90.0.0/24"):
			sawR0 = true
		case r.NIC == id1 && r.Destination == netip.MustParsePrefix("fd90::/64"):
			sawR1 = true
		}
	}
	if !sawEth0 || !sawR0 || !sawR1 {
		t.Fatalf("restored routes: eth0=%v gvx0=%v gvx1=%v", sawEth0, sawR0, sawR1)
	}
}
