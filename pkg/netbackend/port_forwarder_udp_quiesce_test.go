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
	"net"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestPortForwarderUDPQuiesceDropsDatagramForSelectedSession(t *testing.T) {
	const port = 12441
	s := newForwardStack(t)
	guestAddr := guestFullAddr(port)
	guest, err := gonet.DialUDP(s, &guestAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("bind guest UDP listener: %v", err)
	}
	t.Cleanup(func() { _ = guest.Close() })

	pf, _ := preBoundUDPForward(t, port)
	pf.Start(s)
	b := pf.udpList[0]
	client := newClientSocket(t).LocalAddr().(*net.UDPAddr).AddrPort()
	sess := pf.udpSession(b, client)
	if sess == nil {
		t.Fatal("select published UDP session")
	}

	pf.QuiesceForSave()
	// Use the selected session directly so the host receive loop cannot defer the send before selection.
	pf.forwardUDPToGuest(b, sess, []byte("sent during pause"))
	if err := pf.ResumeAfterSave(); err != nil {
		t.Fatalf("resume UDP forwarding: %v", err)
	}
	const resumed = "sent after resume"
	pf.forwardUDPToGuest(b, sess, []byte(resumed))

	if err := guest.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, _, err := guest.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("read first guest UDP datagram after resume: %v", err)
	}
	if got := string(buf[:n]); got != resumed {
		t.Fatalf("guest received %q first, want %q", got, resumed)
	}
}
