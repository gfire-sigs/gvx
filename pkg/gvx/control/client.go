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

package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"
)

// DialOptions configures Dial.
type DialOptions struct {
	Endpoint         string
	Token            string
	TokenFile        string
	ClientName       string
	HandshakeTimeout time.Duration
}

// Client is an authenticated gvx-ctrl/2 client session.
type Client struct {
	conn         *Conn
	sandboxID    string
	capabilities []string
	features     []string
	maxFrame     int
	network      string
	address      string
}

// Dial connects to a control endpoint, performs the v2 HELLO handshake, and
// returns a multiplexed Client.
func Dial(ctx context.Context, opts DialOptions) (*Client, error) {
	network, address, err := ParseEndpoint(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	nc, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("connect control socket %s://%s: %w", network, address, err)
	}
	token := opts.Token
	if token == "" {
		token, err = ReadToken(network, address, opts.TokenFile)
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		// Listen() writes the per-run token file immediately after net.Listen.
		// If a client dials a freshly bound TCP endpoint during that window,
		// retry briefly before sending an empty token.
		if token == "" && opts.TokenFile == "" && TokenRequired(network) {
			waitEnd := time.Now().Add(250 * time.Millisecond)
			for token == "" && time.Now().Before(waitEnd) {
				select {
				case <-ctx.Done():
					_ = nc.Close()
					return nil, ctx.Err()
				case <-time.After(15 * time.Millisecond):
				}
				token, err = ReadToken(network, address, "")
				if err != nil {
					_ = nc.Close()
					return nil, err
				}
			}
		}
	}
	opts.Token = token
	return dialEstablishedConn(ctx, nc, network, address, opts)
}

// DialConn performs the v2 HELLO handshake on an already-established net.Conn
// (for example a pre-opened pipe pair to a pre-lockdown helper) and returns a
// multiplexed Client.
func DialConn(ctx context.Context, nc net.Conn, opts DialOptions) (*Client, error) {
	return dialEstablishedConn(ctx, nc, "pipe", "pipe", opts)
}

func dialEstablishedConn(ctx context.Context, nc net.Conn, network, address string, opts DialOptions) (*Client, error) {
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	connected := false
	defer func() {
		if !connected {
			_ = nc.Close()
		}
	}()
	ioError := func(err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil && (errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)) {
			return ctxErr
		}
		return err
	}
	timeout := opts.HandshakeTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = nc.SetDeadline(deadline)

	if _, err := nc.Write([]byte(Preface)); err != nil {
		return nil, fmt.Errorf("write control preface: %w", ioError(err))
	}
	helloReq := HelloRequest{
		Version:  ProtocolVersion,
		Token:    opts.Token,
		Client:   opts.ClientName,
		Features: []string{"zstd", "scm_rights", FeatureNetQoS, FeatureEth0Link, FeatureRPCFSRootAttrs},
	}
	reqBytes, err := json.Marshal(helloReq)
	if err != nil {
		return nil, err
	}
	if err := WriteFrame(nc, Frame{
		Type:     FrameHello,
		StreamID: 0,
		Payload:  reqBytes,
	}, HandshakeMaxFrameBytes); err != nil {
		return nil, fmt.Errorf("write control hello: %w", ioError(err))
	}

	respFrame, err := ReadFrame(nc, HandshakeMaxFrameBytes)
	if err != nil {
		return nil, fmt.Errorf("read control hello response: %w", ioError(err))
	}
	if respFrame.Type != FrameHello || respFrame.StreamID != 0 {
		return nil, fmt.Errorf("unexpected control hello frame type 0x%02x", byte(respFrame.Type))
	}
	var helloResp HelloResponse
	if err := json.Unmarshal(respFrame.Payload, &helloResp); err != nil {
		return nil, fmt.Errorf("decode control hello response: %w", err)
	}
	if !helloResp.OK {
		if helloResp.Error != nil {
			return nil, helloResp.Error
		}
		return nil, NewError(CodeUnauthorized, "control handshake rejected")
	}

	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	_ = nc.SetDeadline(time.Time{})
	connected = true
	maxFrame := helloResp.MaxFrameBytes
	if maxFrame <= 0 || maxFrame > AbsoluteMaxFrameBytes {
		maxFrame = DefaultMaxFrameBytes
	}
	c := newConn(nc, nil, maxFrame, false, false, nil)
	c.startReadLoop()
	return &Client{
		conn:         c,
		sandboxID:    helloResp.SandboxID,
		capabilities: helloResp.Capabilities,
		features:     helloResp.Features,
		maxFrame:     maxFrame,
		network:      network,
		address:      address,
	}, nil
}

// SandboxID returns the sandbox identifier reported in HELLO.
func (c *Client) SandboxID() string {
	return c.sandboxID
}

// Capabilities returns the server-advertised capabilities.
func (c *Client) Capabilities() []string {
	return slices.Clone(c.capabilities)
}

// HasCapability reports whether capName was advertised by the server.
func (c *Client) HasCapability(capName string) bool {
	return slices.Contains(c.capabilities, capName)
}

// HasFeature reports whether the server advertised feature during HELLO.
func (c *Client) HasFeature(feature string) bool {
	return slices.Contains(c.features, feature)
}

// Network returns the transport network ("unix" or "tcp").
func (c *Client) Network() string {
	return c.network
}

// MaxFrameBytes returns the negotiated maximum payload length per wire frame.
func (c *Client) MaxFrameBytes() int {
	return c.maxFrame
}

// Done returns a channel closed when the underlying control connection ends.
func (c *Client) Done() <-chan struct{} {
	return c.conn.Done()
}

// Ping executes a wire-level ping/pong round-trip.
func (c *Client) Ping(ctx context.Context) error {
	return c.conn.Ping(ctx)
}

// Close closes the underlying control connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// OpenStream opens a new multiplexed RPC stream, sends FrameRequest (plus any
// SCM_RIGHTS fds), and returns the active stream before waiting for FrameResponse.
// Bandwidth fields in resource.update require FeatureNetQoS, and the fields of
// eth0 require FeatureEth0Link.
func (c *Client) OpenStream(ctx context.Context, method string, params any, fds ...int) (*Stream, error) {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("control: marshal params for %q: %w", method, err)
		}
		rawParams = b
	}
	if method == MethodResourceUpdate && len(rawParams) != 0 {
		var update ResourceUpdateRequest
		if err := json.Unmarshal(rawParams, &update); err != nil {
			return nil, NewErrorf(CodeInvalidArgument, "invalid resource.update params: %v", err)
		}
		if (update.NetTXBPS != nil || update.NetRXBPS != nil) && !c.HasFeature(FeatureNetQoS) {
			return nil, NewError(CodeUnsupported, "control server does not support NAT bandwidth updates")
		}
		if update.HasEth0Link() && !c.HasFeature(FeatureEth0Link) {
			return nil, NewError(CodeUnsupported, "control server does not support updates of the eth0 link")
		}
	}
	payload, err := json.Marshal(RequestEnvelope{
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return nil, fmt.Errorf("control: marshal request %q: %w", method, err)
	}
	stream, err := c.conn.allocStream(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.conn.writeFrame(Frame{
		Type:     FrameRequest,
		StreamID: stream.id,
		Payload:  payload,
		FDs:      fds,
	}); err != nil {
		stream.abort(err)
		return nil, err
	}
	return stream, nil
}

// Call executes a unary RPC and decodes the JSON result into out when non-nil.
// When WaitResponse fails after ctx ended, Call cancels the stream with
// ctx.Err() so the server stops the request. Closing an unfinished stream also
// cancels it on the server.
func (c *Client) Call(ctx context.Context, method string, params, out any, fds ...int) error {
	stream, err := c.OpenStream(ctx, method, params, fds...)
	if err != nil {
		return err
	}
	defer stream.Close()
	err = stream.WaitResponse(ctx, out)
	if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
		stream.Cancel(ctxErr)
	}
	return err
}
