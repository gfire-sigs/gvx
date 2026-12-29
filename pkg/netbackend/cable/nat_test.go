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

// nat starts a NAT with a cable. The function connect starts a TCP connection of the guest, and the function dial
// replaces the network of the host.
func nat(t *testing.T, c *cable.Cable, policy *netbackend.NATPolicy, dial func() (net.Conn, error)) (nf *netbackend.NATForwarder, connect func()) {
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
	return nf, func() {
		wg.Go(func() {
			if conn, err := gonet.DialContextTCP(ctx, guest, gateway, ipv4.ProtocolNumber); err == nil {
				_ = conn.Close()
			}
		})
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
	time.Sleep(600 * time.Millisecond)
	if w.before.Load() < 2 || w.late.Load() != 0 { // the header and the SYN
		t.Errorf("the record gets %d writes, and %d after the end of the NAT; want 2 or more, and 0", w.before.Load(), w.late.Load())
	}
}
