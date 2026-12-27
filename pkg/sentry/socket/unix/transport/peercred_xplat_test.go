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

package transport

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/syserr"
)

// peerCredsForTest is a CredentialsControlMessage. Two values are equal only
// when they are the same value.
type peerCredsForTest struct {
	name string
}

// Equals implements CredentialsControlMessage.Equals.
func (c *peerCredsForTest) Equals(other CredentialsControlMessage) bool {
	o, ok := other.(*peerCredsForTest)
	return ok && o == c
}

// idsForTest is a uniqueid.Provider that counts up from 1.
type idsForTest struct {
	last uint64
}

// UniqueID implements uniqueid.Provider.UniqueID.
func (p *idsForTest) UniqueID() uint64 {
	p.last++
	return p.last
}

// TestPeerCreds checks the peer credentials after connect(2). The accepted
// endpoint holds the credentials of the client. The client holds the
// credentials of the listener. Linux does this for both socket types.
func TestPeerCreds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stype linux.SockType
	}{
		{name: "stream", stype: linux.SOCK_STREAM},
		{name: "seqpacket", stype: linux.SOCK_SEQPACKET},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("connect", func(t *testing.T) {
				testPeerCredsConnect(t, tc.stype, tc.name)
			})
			t.Run("backlog", func(t *testing.T) {
				testPeerCredsBacklog(t, tc.stype, tc.name)
			})
		})
	}
}

// newEndpointForTest returns an unbound endpoint of stype, as the AF_UNIX
// socket providers create it. A SOCK_SEQPACKET endpoint is a
// seqpacketEndpoint. The test closes the endpoint.
func newEndpointForTest(t *testing.T, stype linux.SockType, ids *idsForTest) Endpoint {
	t.Helper()
	ctx := context.Background()
	var ep Endpoint
	if stype == linux.SOCK_SEQPACKET {
		ep = NewSeqpacketConnectioned(ctx, ids)
	} else {
		ep = NewConnectioned(ctx, stype, ids)
	}
	t.Cleanup(func() { ep.Close(ctx) })
	return ep
}

// newListenerForTest returns a listening endpoint with the given backlog and
// peer credentials. The test closes the endpoint.
func newListenerForTest(t *testing.T, stype linux.SockType, ids *idsForTest, addr string, backlog int, creds CredentialsControlMessage) BoundEndpoint {
	t.Helper()
	ctx := context.Background()
	listener := newEndpointForTest(t, stype, ids)
	if err := listener.Bind(Address{Addr: addr}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := listener.Listen(ctx, backlog); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	listener.SetPeerCreds(creds)
	bound, ok := listener.(BoundEndpoint)
	if !ok {
		t.Fatalf("listener %T is not a BoundEndpoint", listener)
	}
	return bound
}

// newClientForTest returns an unbound endpoint with the given peer
// credentials. The test closes the endpoint.
func newClientForTest(t *testing.T, stype linux.SockType, ids *idsForTest, creds CredentialsControlMessage) Endpoint {
	t.Helper()
	client := newEndpointForTest(t, stype, ids)
	client.SetPeerCreds(creds)
	return client
}

// acceptForTest accepts one connection from listener. The test closes the
// accepted endpoint.
func acceptForTest(t *testing.T, listener BoundEndpoint) Endpoint {
	t.Helper()
	ctx := context.Background()
	accepted, err := listener.(Endpoint).Accept(ctx, nil)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	t.Cleanup(func() { accepted.Close(ctx) })
	return accepted
}

// isConnectedForTest reports whether ep is connected. It holds the lock of ep.
func isConnectedForTest(t *testing.T, ep Endpoint) bool {
	t.Helper()
	ce, ok := ep.(ConnectingEndpoint)
	if !ok {
		t.Fatalf("endpoint %T is not a ConnectingEndpoint", ep)
	}
	ce.Lock()
	defer ce.Unlock()
	return ce.Connected()
}

// testPeerCredsConnect connects one client to one listener with Connect.
func testPeerCredsConnect(t *testing.T, stype linux.SockType, name string) {
	t.Helper()
	ctx := context.Background()
	ids := &idsForTest{}
	listenerCreds := &peerCredsForTest{name: "listener"}
	listener := newListenerForTest(t, stype, ids, "peercred-"+name+"-connect", 1, listenerCreds)

	clientCreds := &peerCredsForTest{name: "client"}
	client := newClientForTest(t, stype, ids, clientCreds)
	if err := client.Connect(ctx, listener); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !isConnectedForTest(t, client) {
		t.Fatal("client is not connected after Connect")
	}

	acceptedEP := acceptForTest(t, listener)
	if got := acceptedEP.PeerCreds(); got != clientCreds {
		t.Errorf("accepted endpoint peer creds = %v, want the client creds %v", got, clientCreds)
	}
	if got := client.PeerCreds(); got != listenerCreds {
		t.Errorf("client peer creds = %v, want the listener creds %v", got, listenerCreds)
	}
}

// testPeerCredsBacklog fills the backlog of a listener. The refused client
// keeps its own peer credentials, because the swap runs only on success.
func testPeerCredsBacklog(t *testing.T, stype linux.SockType, name string) {
	t.Helper()
	ctx := context.Background()
	ids := &idsForTest{}
	listenerCreds := &peerCredsForTest{name: "listener"}
	listener := newListenerForTest(t, stype, ids, "peercred-"+name+"-backlog", 1, listenerCreds)

	firstCreds := &peerCredsForTest{name: "first"}
	first := newClientForTest(t, stype, ids, firstCreds)
	if err := first.Connect(ctx, listener); err != nil {
		t.Fatalf("first Connect: %v", err)
	}

	secondCreds := &peerCredsForTest{name: "second"}
	second := newClientForTest(t, stype, ids, secondCreds)
	if err := second.Connect(ctx, listener); err != syserr.ErrTryAgain {
		t.Fatalf("second Connect = %v, want %v", err, syserr.ErrTryAgain)
	}
	if isConnectedForTest(t, second) {
		t.Error("second client is connected after ErrTryAgain")
	}
	if got := second.PeerCreds(); got != secondCreds {
		t.Errorf("second client peer creds = %v, want its own creds %v", got, secondCreds)
	}

	acceptedEP := acceptForTest(t, listener)
	if got := acceptedEP.PeerCreds(); got != firstCreds {
		t.Errorf("accepted endpoint peer creds = %v, want the first client creds %v", got, firstCreds)
	}
	if got := first.PeerCreds(); got != listenerCreds {
		t.Errorf("first client peer creds = %v, want the listener creds %v", got, listenerCreds)
	}
}
