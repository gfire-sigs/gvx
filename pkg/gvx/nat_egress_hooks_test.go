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

package gvx

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

const (
	dnsWireTypeA    uint16 = 1
	dnsWireTypeTXT  uint16 = 16
	dnsRCodeNoError uint8  = 0
	dnsRCodeRefused uint8  = 5
)

func buildRawDNSQuery(id uint16, name string, qtype uint16) []byte {
	var msg []byte
	msg = binary.BigEndian.AppendUint16(msg, id)
	msg = binary.BigEndian.AppendUint16(msg, 0x0100) // RD=1
	msg = binary.BigEndian.AppendUint16(msg, 1)      // QDCOUNT=1
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	return msg
}

func queryGuestDNS(t *testing.T, st *gonet.UDPConn, name string, qtype uint16) (rcode uint8, answerIPv4 []netip.Addr) {
	t.Helper()
	wire := buildRawDNSQuery(42, name, qtype)
	if _, err := st.Write(wire); err != nil {
		t.Fatalf("write DNS query: %v", err)
	}
	if err := st.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := st.Read(buf)
	if err != nil {
		t.Fatalf("read DNS reply: %v", err)
	}
	resp := buf[:n]
	if len(resp) < 12 {
		t.Fatalf("short DNS reply (%d bytes)", len(resp))
	}
	rcode = resp[3] & 0x0f
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	// Skip header + single question.
	off := 12
	for off < len(resp) && resp[off] != 0 {
		off += int(resp[off]) + 1
	}
	off += 5 // root zero + qtype + qclass
	for i := 0; i < ancount && off+12 <= len(resp); i++ {
		if resp[off]&0xc0 == 0xc0 {
			off += 2
		} else {
			for off < len(resp) && resp[off] != 0 {
				off += int(resp[off]) + 1
			}
			off++
		}
		if off+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdlen > len(resp) {
			break
		}
		if rtype == dnsWireTypeA && rdlen == 4 {
			answerIPv4 = append(answerIPv4, netip.AddrFrom4([4]byte(resp[off:off+4])))
		}
		off += rdlen
	}
	return rcode, answerIPv4
}

// TestNATTCPEgressFilterAndLookupHost verifies that Config.TCPEgressFilter and
// Config.LookupHost work alongside StreamInterceptor and a ControlListener,
// refuse disallowed TCP destinations before any host dial, refuse disallowed
// DNS queries (A and TXT) without touching upstream DNS, and take effect again
// when supplied on Restore.
func TestNATTCPEgressFilterAndLookupHost(t *testing.T) {
	// Dummy upstream DNS server that must never receive refused queries.
	upstreamDNS, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream DNS: %v", err)
	}
	defer func() { _ = upstreamDNS.Close() }()
	var upstreamQueries atomic.Int64
	go func() {
		buf := make([]byte, 512)
		for {
			_, _, rErr := upstreamDNS.ReadFrom(buf)
			if rErr != nil {
				return
			}
			upstreamQueries.Add(1)
		}
	}()

	startEcho := func() (uint16, *atomic.Int64) {
		t.Helper()
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("net.Listen: %v", lErr)
		}
		t.Cleanup(func() { _ = ln.Close() })
		var accepts atomic.Int64
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				accepts.Add(1)
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port), &accepts
	}
	allowedPort, allowedAccepts := startEcho()
	deniedPort, deniedAccepts := startEcho()

	var intercepted atomic.Int64
	interceptor := func(_ context.Context, _ string, guestConn, hostConn net.Conn) error {
		intercepted.Add(1)
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(hostConn, guestConn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(guestConn, hostConn); done <- struct{}{} }()
		<-done
		return nil
	}
	tcpFilter := func(dst netip.AddrPort) bool {
		return dst.Port() == allowedPort
	}
	lookupHost := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "allowed.dalbang.test" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
		}
		return nil, netbackend.ErrDNSRefused
	}

	cacheDir, regURL, imgRef := buildControlTestImage(t)
	ckptDir := t.TempDir()

	verifyHooks := func(t *testing.T, sb *Sandbox, wantIntercepts int64) {
		t.Helper()
		st := guestStack(sb)

		// 1. Denied TCP port drops silently before host dial or StreamInterceptor.
		denyCtx, denyCancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer denyCancel()
		if c, dErr := gonet.DialContextTCP(denyCtx, st, tcpip.FullAddress{
			Addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}),
			Port: deniedPort,
		}, ipv4.ProtocolNumber); dErr == nil {
			_ = c.Close()
			t.Fatalf("denied TCP connection unexpectedly succeeded")
		} else if !errors.Is(dErr, context.DeadlineExceeded) {
			t.Fatalf("denied TCP error = %v, want DeadlineExceeded", dErr)
		}
		if deniedAccepts.Load() != 0 {
			t.Fatalf("denied host accepted %d connections, want 0", deniedAccepts.Load())
		}

		// 2. Allowed TCP port relays through StreamInterceptor.
		allowCtx, allowCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer allowCancel()
		c, err := gonet.DialContextTCP(allowCtx, st, tcpip.FullAddress{
			Addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}),
			Port: allowedPort,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("allowed TCP dial: %v", err)
		}
		if _, err := c.Write([]byte("ok")); err != nil {
			_ = c.Close()
			t.Fatalf("allowed TCP write: %v", err)
		}
		var got [2]byte
		if _, err := io.ReadFull(c, got[:]); err != nil {
			_ = c.Close()
			t.Fatalf("allowed TCP read: %v", err)
		}
		_ = c.Close()
		if string(got[:]) != "ok" {
			t.Fatalf("allowed TCP echo = %q, want ok", got[:])
		}
		if intercepted.Load() != wantIntercepts {
			t.Fatalf("StreamInterceptor count = %d, want %d", intercepted.Load(), wantIntercepts)
		}
		if allowedAccepts.Load() < wantIntercepts {
			t.Fatalf("allowedAccepts = %d, want >= %d", allowedAccepts.Load(), wantIntercepts)
		}

		// 3. LookupHost answers allowed A locally and refuses blocked A & TXT
		// without sending anything to upstream DNS.
		dnsConn, err := gonet.DialUDP(st, nil, &tcpip.FullAddress{
			Addr: netip.AddrFrom4([4]byte{10, 0, 2, 3}),
			Port: netbackend.DefaultDNSPort,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP DNS: %v", err)
		}
		defer func() { _ = dnsConn.Close() }()

		allowedRCode, allowedIPs := queryGuestDNS(t, dnsConn, "allowed.dalbang.test", dnsWireTypeA)
		if allowedRCode != dnsRCodeNoError || len(allowedIPs) != 1 || allowedIPs[0] != netip.MustParseAddr("198.51.100.42") {
			t.Fatalf("allowed DNS reply = rcode %d ips %v, want NOERROR and [198.51.100.42]", allowedRCode, allowedIPs)
		}

		for _, qt := range []uint16{dnsWireTypeA, dnsWireTypeTXT} {
			refusedRCode, _ := queryGuestDNS(t, dnsConn, "secret.blocked.test", qt)
			if refusedRCode != dnsRCodeRefused {
				t.Fatalf("refused DNS (type %d) rcode = %d, want REFUSED (%d)", qt, refusedRCode, dnsRCodeRefused)
			}
		}
		if upstreamQueries.Load() != 0 {
			t.Fatalf("upstream DNS received %d queries, want 0", upstreamQueries.Load())
		}
	}

	rs := startControlTestSandbox(t, Config{
		Name:              "nat-egress-hooks",
		OCIImage:          imgRef,
		OCICacheDir:       cacheDir,
		RegistryBaseURL:   regURL,
		NetworkMode:       NetModeNAT,
		IsolateLAN:        false,
		HostDNSServers:    []string{upstreamDNS.LocalAddr().String()},
		CheckpointDir:     ckptDir,
		StreamInterceptor: interceptor,
		TCPEgressFilter:   tcpFilter,
		LookupHost:        lookupHost,
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)

	verifyHooks(t, rs.sb, 1)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	// Close the checkpointed sandbox before Restore so Windows WHPX releases
	// its hypervisor partition before the restored sandbox opens one.
	rs.cancel()
	if err := rs.sb.Close(); err != nil {
		t.Fatalf("close checkpointed sandbox: %v", err)
	}
	<-rs.runDone

	// Restore with fresh hooks supplied in Config and confirm they still enforce.
	restoreCfg := newCheckpointTestConfig(t, cacheDir)
	restoreCfg.Name = "nat-egress-hooks-restored"
	restoreCfg.NetworkMode = NetModeNAT
	restoreCfg.IsolateLAN = false
	restoreCfg.HostDNSServers = []string{upstreamDNS.LocalAddr().String()}
	restoreCfg.StreamInterceptor = interceptor
	restoreCfg.TCPEgressFilter = tcpFilter
	restoreCfg.LookupHost = lookupHost

	restored, err := Restore(ctx, restoreCfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_, _ = restored.Run(runCtx)
	}()
	t.Cleanup(func() {
		runCancel()
		_ = restored.Close()
		<-runDone
	})

	// Wait until restored sandbox kernel is running.
	select {
	case <-restored.kernelReady:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for restored sandbox kernelReady")
	}

	verifyHooks(t, restored, 2)
}

// TestTCPEgressResetNeedsTheFilter pins the reason that
// TCPEgressReset without TCPEgressFilter is refused, and the two valid
// settings of the pair.
func TestTCPEgressResetNeedsTheFilter(t *testing.T) {
	filter := func(netip.AddrPort) bool { return true }
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"reset without the filter", Config{NetworkMode: NetModeNAT, TCPEgressReset: true}, "TCPEgressReset requires TCPEgressFilter"},
		{"filter alone", Config{NetworkMode: NetModeNAT, TCPEgressFilter: filter}, ""},
		{"filter and reset", Config{NetworkMode: NetModeNAT, TCPEgressFilter: filter, TCPEgressReset: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			err := cfg.normalize()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("normalize() = %v, want nil", err)
			case tc.want != "" && (!errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("normalize() = %v, want ErrInvalidConfig with %q", err, tc.want)
			}
		})
	}
}
