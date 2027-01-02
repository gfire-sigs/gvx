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

package cable_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/netbackend/cable"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

// nat starts a NAT with a cable. The function connect starts a TCP connection of the guest and closes its channel when
// the guest has the connection. The function dial replaces the network of the host.
func nat(t *testing.T, c *cable.Cable, policy *netbackend.NATPolicy, dial func() (net.Conn, error)) (nf *netbackend.NATForwarder, connect func() <-chan struct{}) {
	t.Helper()
	guest, nf, err := netbackend.NewNATStack(netbackend.NATConfig{
		Cable:       c,
		DNSServers:  []string{"192.0.2.1:53"},
		Policy:      policy,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return dial() },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		_ = nf.Close()
		guest.Destroy()
	})
	gateway := tcpip.FullAddress{Addr: netip.MustParseAddr(netbackend.HostGatewayIPv4), Port: 9}
	return nf, func() <-chan struct{} {
		connected := make(chan struct{})
		wg.Go(func() {
			if conn, err := gonet.DialContextTCP(ctx, guest, gateway, ipv4.ProtocolNumber); err == nil {
				close(connected)
				_ = conn.Close()
			}
		})
		return connected
	}
}

// A packet from the guest that waits in the cable does not reach the host while the NAT is paused.
func TestPauseStopsWaitingPackets(t *testing.T) {
	t.Parallel()
	for name, policy := range map[string]*netbackend.NATPolicy{"without a policy": nil, "with a policy": netbackend.NewNATPolicy(nil, netip.AddrPort{})} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var sent writer
			c, err := cable.New(cable.Link{TXBPS: 100}, &sent, nil) // a SYN needs some seconds
			if err != nil {
				t.Fatal(err)
			}
			var dials atomic.Int32
			nf, connect := nat(t, c, policy, func() (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("no host")
			})
			connect()
			for sent.before.Load() < 2 { // the header of the record and the SYN
				time.Sleep(time.Millisecond)
			}
			nf.QuiesceForSave()
			c.SetLink(cable.Link{}) // the SYN arrives now
			time.Sleep(300 * time.Millisecond)
			if n := dials.Load(); n != 0 {
				t.Fatalf("the host gets %d connections in the pause, want 0", n)
			}
			if err := nf.ResumeAfterSave(); err != nil {
				t.Fatal(err)
			}
			for start := time.Now(); dials.Load() == 0; time.Sleep(10 * time.Millisecond) {
				if time.Since(start) > 10*time.Second {
					t.Fatal("the host gets no connection after the pause")
				}
			}
		})
	}
}

// A policy without inbound connections admits the replies to the guest, also when they wait in the cable.
func TestPolicyAdmitsWaitingReplies(t *testing.T) {
	t.Parallel()
	for name, link := range map[string]cable.Link{
		"no limit":         {},
		"delay":            {Delay: 10 * time.Millisecond},
		"speed to a guest": {RXBPS: 1e9},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rules, err := netbackend.CompileNATPolicy(&netbackend.NATPolicyConfig{
				Egress:  netbackend.NATPolicyDirectionConfig{Default: "allow"},
				Ingress: netbackend.NATPolicyDirectionConfig{Default: "deny"},
			})
			if err != nil {
				t.Fatal(err)
			}
			c, err := cable.New(link, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, connect := nat(t, c, netbackend.NewNATPolicy(rules, netip.AddrPort{}), func() (net.Conn, error) {
				a, b := net.Pipe()
				t.Cleanup(func() { _ = b.Close() })
				return a, nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			select {
			case <-connect():
			case <-ctx.Done():
				t.Fatal("the guest gets no answer to its SYN")
			}
		})
	}
}

// A speed limit of the NAT counts the bytes to the guest one time, also when their packets wait in the cable.
func TestSpeedLimitCountsWaitingRepliesOnce(t *testing.T) {
	t.Parallel()
	const size = 500_000
	c, err := cable.New(cable.Link{Delay: 5 * time.Millisecond}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits := netbackend.NewBandwidthShaper(netbackend.BandwidthRates{})
	guest, nf, err := netbackend.NewNATStack(netbackend.NATConfig{
		Cable:      c,
		DNSServers: []string{"192.0.2.1:53"},
		Bandwidth:  limits,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				_, _ = b.Write(make([]byte, size))
				_ = b.Close()
			}()
			return a, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		guest.Destroy()
	})
	gateway := tcpip.FullAddress{Addr: netip.MustParseAddr(netbackend.HostGatewayIPv4), Port: 9}

	// The bytes need 0.5 s, and with a double count 1 s or more in each try. So a slow computer can need another try, but
	// it cannot hide a double count.
	var took time.Duration
	for range 5 {
		start := time.Now()
		limits.SetRates(netbackend.BandwidthRates{}) // no credit from the time before
		limits.SetRates(netbackend.BandwidthRates{RXBPS: 8_000_000})
		conn, err := gonet.DialContextTCP(t.Context(), guest, gateway, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, conn)
		took = time.Since(start)
		_ = conn.Close()
		if n != size || err != nil {
			t.Fatalf("the guest gets %d bytes and the error %v, want %d bytes", n, err, size)
		}
		if took < 900*time.Millisecond {
			return
		}
	}
	t.Errorf("%d bytes need %v, want about 0.5 s", size, took)
}

// writer counts the calls of Write before and after the end of the NAT.
type writer struct {
	closed       atomic.Bool
	before, late atomic.Int32
}

func (w *writer) Write(b []byte) (int, error) {
	if w.closed.Load() {
		w.late.Add(1)
	} else {
		w.before.Add(1)
	}
	return len(b), nil
}

// The end of the NAT ends the record, also with packets that wait.
func TestCloseOfNAT(t *testing.T) {
	var w writer
	c, err := cable.New(cable.Link{Delay: 400 * time.Millisecond}, &w, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialed := make(chan struct{}, 9)
	nf, connect := nat(t, c, nil, func() (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = b.Close() })
		dialed <- struct{}{}
		return a, nil
	})
	connect()
	<-dialed
	time.Sleep(100 * time.Millisecond) // the answer to the SYN waits
	if err := nf.Close(); err != nil {
		t.Fatal(err)
	}
	w.closed.Store(true)
	if !c.Closed() {
		t.Error("the cable is open after the end of the NAT")
	}
	time.Sleep(600 * time.Millisecond)
	if w.before.Load() < 2 || w.late.Load() != 0 { // the header and the SYN
		t.Errorf("the record gets %d writes, and %d after the end of the NAT; want 2 or more, and 0", w.before.Load(), w.late.Load())
	}
}
