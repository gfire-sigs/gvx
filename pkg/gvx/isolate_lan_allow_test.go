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
	"errors"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestConfigNormalizeIsolateLANAllow(t *testing.T) {
	listed := []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24")}
	valid := Config{NetworkMode: NetModeNAT, IsolateLAN: true, IsolateLANAllow: listed}
	if err := valid.normalize(); err != nil {
		t.Fatalf("normalize() with a listed private prefix = %v, want nil", err)
	}

	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"without IsolateLAN", Config{NetworkMode: NetModeNAT, IsolateLANAllow: listed}},
		{"the guest network", Config{NetworkMode: NetModeNAT, IsolateLAN: true, IsolateLANAllow: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")}}},
		{"a public range", Config{NetworkMode: NetModeNAT, IsolateLAN: true, IsolateLANAllow: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}}},
		{"link-local addresses", Config{NetworkMode: NetModeNAT, IsolateLAN: true, IsolateLANAllow: []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}}},
		{"host bits set", Config{NetworkMode: NetModeNAT, IsolateLAN: true, IsolateLANAllow: []netip.Prefix{netip.MustParsePrefix("192.168.77.5/24")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if err := cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

// TestNATIsolateLANAllowFollowsConfigAcrossCheckpointAndRestore boots a
// sandbox that lists 192.168.77.0/24, checkpoints it, and restores it with a
// list of 192.168.78.0/24. A checkpoint holds no isolation state, so the Config
// of each sandbox must decide. The egress filters stand in for a host peer at
// a private address. A flow that they see passed IsolateLAN. A flow that they
// never see did not.
func TestNATIsolateLANAllowFollowsConfigAcrossCheckpointAndRestore(t *testing.T) {
	tcpSeen, udpSeen := make(chan string, 8), make(chan string, 8)
	record := func(seen chan<- string) func(netip.AddrPort) bool {
		return func(dst netip.AddrPort) bool {
			select {
			case seen <- dst.String():
			default:
			}
			return false
		}
	}
	lookupHost := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "nas.test" {
			return nil, netbackend.ErrDNSRefused
		}
		return []netip.Addr{
			netip.MustParseAddr("192.168.77.5"),
			netip.MustParseAddr("192.168.78.5"),
			netip.MustParseAddr("10.0.2.2"),
			netip.MustParseAddr("198.51.100.88"),
		}, nil
	}
	hooks := func(cfg *Config, allow string) {
		cfg.NetworkMode = NetModeNAT
		cfg.IsolateLAN = true
		cfg.IsolateLANAllow = []netip.Prefix{netip.MustParsePrefix(allow)}
		cfg.HostDNSServers = []string{"192.0.2.53:53"}
		cfg.TCPEgressFilter = record(tcpSeen)
		cfg.UDPEgressFilter = record(udpSeen)
		cfg.LookupHost = lookupHost
	}

	// verify dials one unlisted and one listed private target. The unlisted
	// dial comes first and the link keeps order. The first record at a filter
	// must therefore name the listed target. No record may follow it.
	verify := func(t *testing.T, sb *Sandbox, listed, unlisted string) {
		t.Helper()
		st := guestStack(sb)
		wantFirst := func(seen <-chan string, want string) {
			t.Helper()
			select {
			case got := <-seen:
				if got != want {
					t.Fatalf("the egress filter saw %s first, want %s", got, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("the egress filter never saw %s", want)
			}
			if extra := len(seen); extra != 0 {
				t.Fatalf("the egress filter saw %d more flows after %s, want none", extra, want)
			}
		}

		for _, ip := range []string{unlisted, listed} {
			ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
			conn, err := gonet.DialContextTCP(ctx, st, tcpip.FullAddress{Addr: tcpip.AddrFrom4(netip.MustParseAddr(ip).As4()), Port: 8080}, ipv4.ProtocolNumber)
			cancel()
			if err == nil {
				_ = conn.Close()
				t.Fatalf("TCP dial to %s succeeded, want a refusal or a drop", ip)
			}
			if ip == listed && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("TCP dial to the listed %s = %v, want a silent drop by the egress filter", ip, err)
			}
		}
		wantFirst(tcpSeen, listed+":8080")

		for _, ip := range []string{unlisted, listed} {
			conn, err := gonet.DialUDP(st, nil, &tcpip.FullAddress{Addr: tcpip.AddrFrom4(netip.MustParseAddr(ip).As4()), Port: 9}, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("UDP dial to %s: %v", ip, err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			_, err = conn.Write([]byte("probe"))
			if err != nil {
				t.Fatalf("UDP write to %s: %v", ip, err)
			}
		}
		wantFirst(udpSeen, listed+":9")

		dnsConn, err := gonet.DialUDP(st, nil, &tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: netbackend.DefaultDNSPort}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP DNS: %v", err)
		}
		defer func() { _ = dnsConn.Close() }()
		rcode, answers := queryGuestDNS(t, dnsConn, "nas.test", dnsWireTypeA)
		want := []netip.Addr{netip.MustParseAddr(listed), netip.MustParseAddr("198.51.100.88")}
		if rcode != dnsRCodeNoError || len(answers) != len(want) || answers[0] != want[0] || answers[1] != want[1] {
			t.Fatalf("nas.test = rcode %d answers %v, want NOERROR and %v", rcode, answers, want)
		}
	}

	cacheDir, regURL, imgRef := buildControlTestImage(t)
	ckptDir := t.TempDir()
	cfg := Config{
		Name:            "isolate-lan-allow",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		CheckpointDir:   ckptDir,
	}
	hooks(&cfg, "192.168.77.0/24")
	rs := startControlTestSandbox(t, cfg)
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	verify(t, rs.sb, "192.168.77.5", "192.168.78.5")

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	rs.cancel()
	if err := rs.sb.Close(); err != nil {
		t.Fatalf("close checkpointed sandbox: %v", err)
	}
	<-rs.runDone

	invalid := newCheckpointTestConfig(t, cacheDir)
	hooks(&invalid, "10.0.2.0/24")
	if _, err := Restore(ctx, invalid, RestoreOptions{Dir: ckptDir}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Restore with the guest network listed = %v, want ErrInvalidConfig", err)
	}

	restoreCfg := newCheckpointTestConfig(t, cacheDir)
	restoreCfg.Name = "isolate-lan-allow-restored"
	hooks(&restoreCfg, "192.168.78.0/24")
	restored, err := Restore(ctx, restoreCfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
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
	select {
	case <-restored.kernelReady:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for restored sandbox kernelReady")
	}
	verify(t, restored, "192.168.78.5", "192.168.77.5")
}
