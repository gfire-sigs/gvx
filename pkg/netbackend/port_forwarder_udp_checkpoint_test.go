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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestPortForwarderUDPCheckpointWithActiveSession(t *testing.T) {
	const port = 12440
	s := newForwardStack(t)
	shaper := NewBandwidthShaper(BandwidthRates{RXBPS: 1, TXBPS: 1})
	t.Cleanup(shaper.Close)
	pf, hostAddr := preBoundUDPForward(t, port)
	pf.SetBandwidthShaper(shaper)
	pf.Start(s)
	client := newClientSocket(t)

	waitForQueuedDatagram := func(dir BandwidthDirection, desc string) {
		t.Helper()
		waitUntil(t, testTimeout, desc, func() bool {
			shaper.mu.Lock()
			defer shaper.mu.Unlock()
			return shaper.queues[dir].items != 0
		})
	}

	// Select the guest target before its listener binds, but delay delivery
	// until the listener is ready.
	const payload = "checkpoint through a published UDP socket"
	if _, err := client.WriteToUDP([]byte(payload), hostAddr); err != nil {
		t.Fatalf("send to published UDP port: %v", err)
	}
	waitForQueuedDatagram(BandwidthRX, "published UDP request to queue before guest bind")
	guestAddr := guestFullAddr(port)
	guest, err := gonet.DialUDP(s, &guestAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("bind guest UDP listener: %v", err)
	}
	t.Cleanup(func() { _ = guest.Close() })
	shaper.SetRates(BandwidthRates{TXBPS: 1})
	if err := guest.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, peer, err := guest.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("read published datagram in guest: %v", err)
	}
	if got := string(buf[:n]); got != payload {
		t.Fatalf("guest received %q, want %q", got, payload)
	}
	if _, err := guest.WriteTo(buf[:n], peer); err != nil {
		t.Fatalf("send guest UDP reply: %v", err)
	}
	// The relay's gonet read waiter is gone while the reply waits for TX credit.
	waitForQueuedDatagram(BandwidthTX, "guest UDP reply to queue for host delivery")

	pf.QuiesceForSave()
	s.Pause()
	var snapshot bytes.Buffer
	_, saveErr := state.Save(t.Context(), &snapshot, s)
	s.Resume()
	if err := pf.ResumeAfterSave(); err != nil {
		t.Fatalf("resume UDP forwarding: %v", err)
	}
	if saveErr != nil {
		t.Fatalf("save guest network stack with an active UDP publication: %v", saveErr)
	}
}
