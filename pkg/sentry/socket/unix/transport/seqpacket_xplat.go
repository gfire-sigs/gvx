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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/syserr"
)

// seqpacketEndpoint is a SOCK_SEQPACKET connectioned endpoint. A connect to
// it swaps the peer credentials of the client and of the accepted endpoint.
// Linux swaps them for SOCK_STREAM and SOCK_SEQPACKET. The upstream endpoint
// swaps them for SOCK_STREAM only.
//
// +stateify savable
type seqpacketEndpoint struct {
	*connectionedEndpoint
}

// NewSeqpacketConnectioned returns an unbound SOCK_SEQPACKET endpoint. Its
// connections get the peer credentials that Linux gives them.
func NewSeqpacketConnectioned(ctx context.Context, uid uniqueid.Provider) Endpoint {
	return &seqpacketEndpoint{connectionedEndpoint: newConnectioned(ctx, linux.SOCK_SEQPACKET, uid)}
}

// BidirectionalConnect implements BoundEndpoint.BidirectionalConnect.
func (e *seqpacketEndpoint) BidirectionalConnect(ctx context.Context, ce ConnectingEndpoint, returnConnect func(Receiver, Sender)) *syserr.Error {
	return e.connectionedEndpoint.BidirectionalConnect(ctx, ce, func(r Receiver, peer Sender) {
		swapSeqpacketPeerCreds(ce, peer)
		returnConnect(r, peer)
	})
}

// swapSeqpacketPeerCreds swaps the peer credentials of the client cend and of
// the accepted endpoint that peer sends to. It changes nothing when an
// endpoint has another type, as the upstream connect does for SOCK_SEQPACKET.
//
// Preconditions: BidirectionalConnect holds the locks of cend and of the
// listener. The accepted endpoint is in the accept queue of the listener.
// Accept takes it from the queue only with the lock of the listener, so no
// other goroutine can read it yet.
func swapSeqpacketPeerCreds(cend ConnectingEndpoint, peer Sender) {
	ce, ok := cend.(*connectionedEndpoint)
	if !ok {
		return
	}
	sender, ok := peer.(*queueSender)
	if !ok {
		return
	}
	ne, ok := sender.endpoint.(*connectionedEndpoint)
	if !ok {
		return
	}
	ne.peerCreds, ce.peerCreds = ce.peerCreds, ne.peerCreds
}
