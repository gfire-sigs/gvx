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
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// GuestTCPDialer dials TCP endpoints in a guest Netstack for host relays. A
// gonet call that blocks leaves a channel waiter on the guest endpoint, and the
// state encoder cannot save a channel. Drain ends every connection of the
// dialer and waits for its calls in flight, so a checkpoint can save the guest
// Netstack. The zero value is ready to use.
type GuestTCPDialer struct {
	mu sync.Mutex
	// draining is true from Drain until Resume, or until Drain fails. Dial
	// fails while it is set.
	draining bool                       // +checklocks:mu
	conns    map[*GuestTCPConn]struct{} // +checklocks:mu
	// calls counts dials and connection calls in flight.
	calls int // +checklocks:mu
	// idle is closed when calls drops to zero while a Drain waits.
	idle chan struct{} // +checklocks:mu
}

// guestStream is the guest Netstack end of a GuestTCPConn.
type guestStream interface {
	net.Conn
	CloseWrite() error
}

type guestDatagramStream struct {
	net.Conn
}

func (guestDatagramStream) CloseWrite() error { return nil }

// Dial connects to addr in s. It fails with net.ErrClosed while d drains, and
// when Drain ends the dial.
func (d *GuestTCPDialer) Dial(ctx context.Context, s *stack.Stack, addr tcpip.FullAddress) (*GuestTCPConn, error) {
	return d.dial(ctx, func(ctx context.Context) (guestStream, error) {
		conn, err := gonet.DialContextTCP(ctx, s, addr, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		return conn, nil
	})
}

func (d *GuestTCPDialer) dialConn(ctx context.Context, connect func(context.Context) (net.Conn, error)) (*GuestTCPConn, error) {
	return d.dial(ctx, func(ctx context.Context) (guestStream, error) {
		conn, err := connect(ctx)
		if err != nil {
			return nil, err
		}
		if stream, ok := conn.(guestStream); ok {
			return stream, nil
		}
		return guestDatagramStream{conn}, nil
	})
}

func (d *GuestTCPDialer) dial(ctx context.Context, connect func(context.Context) (guestStream, error)) (*GuestTCPConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &GuestTCPConn{dialer: d, cancelDial: cancel, done: make(chan struct{})}
	d.mu.Lock()
	if d.draining {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	if d.conns == nil {
		d.conns = make(map[*GuestTCPConn]struct{})
	}
	d.conns[c] = struct{}{}
	d.calls++
	d.mu.Unlock()
	defer d.exit()

	conn, err := connect(ctx)
	c.mu.Lock()
	ended := c.ended
	if err == nil && !ended {
		c.stream = conn
		c.localAddr = conn.LocalAddr()
		c.remoteAddr = conn.RemoteAddr()
	} else if !ended {
		c.ended = true
		close(c.done)
	}
	c.mu.Unlock()
	if err == nil && !ended {
		return c, nil
	}
	d.forget(c)
	if err == nil {
		_ = conn.Close()
	}
	if ended {
		return nil, net.ErrClosed
	}
	return nil, err
}

// Drain ends every connection of d and refuses new dials. It returns nil once
// no dial and no connection call is in flight, and d refuses dials until
// Resume. When ctx ends first, Drain accepts dials again and returns an error
// that wraps the cause of ctx. The calls still in flight keep running. Callers
// must serialize Drain and Resume calls; Sandbox.Checkpoint enforces this via
// ckptMu.
func (d *GuestTCPDialer) Drain(ctx context.Context) error {
	d.mu.Lock()
	d.draining = true
	conns := slices.Collect(maps.Keys(d.conns))
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	d.mu.Lock()
	if d.calls == 0 {
		d.mu.Unlock()
		return nil
	}
	if d.idle == nil {
		d.idle = make(chan struct{})
	}
	idle := d.idle
	d.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
	}
	d.mu.Lock()
	if d.calls == 0 {
		d.mu.Unlock()
		return nil
	}
	d.draining = false
	calls := d.calls
	d.mu.Unlock()
	return fmt.Errorf("netbackend: %d guest TCP calls still in flight: %w", calls, context.Cause(ctx))
}

// Resume lets Dial connect again after a Drain that returned nil.
func (d *GuestTCPDialer) Resume() {
	d.mu.Lock()
	d.draining = false
	d.mu.Unlock()
}

// exit ends a call that dial or GuestTCPConn.enter admitted.
func (d *GuestTCPDialer) exit() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls--
	if d.calls == 0 && d.idle != nil {
		close(d.idle)
		d.idle = nil
	}
}

func (d *GuestTCPDialer) forget(c *GuestTCPConn) {
	d.mu.Lock()
	delete(d.conns, c)
	d.mu.Unlock()
}

// GuestTCPConn is a connection of a GuestTCPDialer. Read, Write, CloseWrite,
// Close, and deadline setters count as calls for Drain, and fail with
// net.ErrClosed after Close.
type GuestTCPConn struct {
	stream     guestStream
	localAddr  net.Addr
	remoteAddr net.Addr
	dialer     *GuestTCPDialer
	cancelDial context.CancelFunc
	done       chan struct{}
	mu         sync.Mutex
	ended      bool // +checklocks:mu
}

var _ net.Conn = (*GuestTCPConn)(nil)

// Done returns a channel that closes when c is closed or drained.
func (c *GuestTCPConn) Done() <-chan struct{} {
	return c.done
}

func (c *GuestTCPConn) isEnded() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ended
}

// enter admits one call until c ends, and ends c when end is set. The caller
// calls c.dialer.exit after the call.
func (c *GuestTCPConn) enter(end bool) (guestStream, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return nil, false
	}
	if end {
		c.ended = true
		if c.done != nil {
			close(c.done)
		}
	}
	c.dialer.mu.Lock()
	c.dialer.calls++
	c.dialer.mu.Unlock()
	return c.stream, true
}

// Read implements net.Conn.Read. A local Close or Drain makes
// gonet.TCPConn.Read return io.EOF. Read translates that to net.ErrClosed so
// relays do not mistake it for a peer FIN.
func (c *GuestTCPConn) Read(p []byte) (int, error) {
	conn, ok := c.enter(false)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.dialer.exit()
	n, err := conn.Read(p)
	if n == 0 && errors.Is(err, io.EOF) && c.isEnded() {
		return 0, net.ErrClosed
	}
	return n, err
}

// Write implements net.Conn.Write.
func (c *GuestTCPConn) Write(p []byte) (int, error) {
	conn, ok := c.enter(false)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.dialer.exit()
	return conn.Write(p)
}

// LocalAddr implements net.Conn.LocalAddr.
func (c *GuestTCPConn) LocalAddr() net.Addr {
	return c.localAddr
}

// RemoteAddr implements net.Conn.RemoteAddr.
func (c *GuestTCPConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// SetDeadline implements net.Conn.SetDeadline.
func (c *GuestTCPConn) SetDeadline(t time.Time) error {
	conn, ok := c.enter(false)
	if !ok {
		return net.ErrClosed
	}
	defer c.dialer.exit()
	return conn.SetDeadline(t)
}

// SetReadDeadline implements net.Conn.SetReadDeadline.
func (c *GuestTCPConn) SetReadDeadline(t time.Time) error {
	conn, ok := c.enter(false)
	if !ok {
		return net.ErrClosed
	}
	defer c.dialer.exit()
	return conn.SetReadDeadline(t)
}

// SetWriteDeadline implements net.Conn.SetWriteDeadline.
func (c *GuestTCPConn) SetWriteDeadline(t time.Time) error {
	conn, ok := c.enter(false)
	if !ok {
		return net.ErrClosed
	}
	defer c.dialer.exit()
	return conn.SetWriteDeadline(t)
}

// CloseWrite half-closes the connection.
func (c *GuestTCPConn) CloseWrite() error {
	conn, ok := c.enter(false)
	if !ok {
		return net.ErrClosed
	}
	defer c.dialer.exit()
	return conn.CloseWrite()
}

// Close ends c and cancels its dial when the dial is still running. Later
// calls fail with net.ErrClosed.
func (c *GuestTCPConn) Close() error {
	conn, ok := c.enter(true)
	if !ok {
		return nil
	}
	defer c.dialer.exit()
	c.cancelDial()
	c.dialer.forget(c)
	if conn == nil {
		return nil
	}
	return conn.Close()
}
