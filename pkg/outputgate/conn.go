package outputgate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// gatedConn is a connection to a peer outside the sandbox, behind a gate. A
// relay copies the bytes of a guest socket into it.
type gatedConn struct {
	net.Conn
	// ctx ends the wait of a close. sendCtx ends the wait of a write and of
	// a half-close: it is a child of ctx, and stop ends it with the close.
	ctx     context.Context
	sendCtx context.Context
	stop    context.CancelFunc
	g       *Gate

	// gone is true after the connection failed. The peer then sees nothing
	// of a later close.
	gone atomic.Bool
	// readEnd is true after the peer ended its write side.
	readEnd atomic.Bool
	// writeEnd is true after the write side ended.
	writeEnd atomic.Bool

	// relayEnd runs EndRelay once.
	relayEnd  sync.Once
	closeOnce sync.Once
	closeErr  error
}

// NewConn puts the host side of a relayed connection behind g. The peer of c
// is outside the sandbox, and a relay writes the output of a guest socket to
// c. Without a gate NewConn returns c.
//
// Each step that the peer can see waits until the promises of that moment are
// durable: a write, the end of the write side, and the close. The relay read
// the bytes of a write from the guest before the call, so the write depends on
// no later promise. The relay does not read from the guest while it waits, so
// the socket buffer of the guest bounds the held output.
//
// A wait ends with ctx. A write or a half-close then fails and sends nothing.
// A close always closes c: after a failure of the gate the peer sees the end
// of the connection without the held bytes, as it does after a power failure.
// A close does not wait when the peer can see nothing of it: after the
// connection failed, and after both sides ended. Only the first close has an
// effect, and each other close returns after it.
//
// The connection is a relay of the gate (Gate.BeginRelay) until its write
// side ends or it closes. The caller makes it when the guest socket exists,
// and it closes it on every path.
//
// The read side has no gate. The peer can see how fast the guest reads, as a
// change of its send window.
func NewConn(ctx context.Context, g *Gate, c net.Conn) net.Conn {
	if g == nil {
		return c
	}
	g.BeginRelay()
	sendCtx, stop := context.WithCancel(ctx)
	return &gatedConn{Conn: c, ctx: ctx, sendCtx: sendCtx, stop: stop, g: g}
}

// failed reports whether err shows that the peer is gone. A timeout and the
// end of the stream do not show that.
func failed(err error) bool {
	if err == nil || errors.Is(err, io.EOF) {
		return false
	}
	var ne net.Error
	return !errors.As(err, &ne) || !ne.Timeout()
}

// Read implements net.Conn.Read.
func (c *gatedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	switch {
	case errors.Is(err, io.EOF):
		c.readEnd.Store(true)
	case failed(err):
		c.gone.Store(true)
	}
	return n, err
}

// Write implements net.Conn.Write.
func (c *gatedConn) Write(p []byte) (int, error) {
	if err := c.g.WaitNow(c.sendCtx); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(p)
	if failed(err) {
		c.gone.Store(true)
	}
	return n, err
}

// CloseWrite ends the write side of the connection, when the connection
// supports that.
func (c *gatedConn) CloseWrite() error {
	cw, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.ErrUnsupported
	}
	if err := c.g.WaitNow(c.sendCtx); err != nil {
		return err
	}
	err := cw.CloseWrite()
	if err == nil {
		c.writeEnd.Store(true)
		c.relayEnd.Do(c.g.EndRelay)
	}
	return err
}

// Close implements net.Conn.Close.
func (c *gatedConn) Close() error {
	c.closeOnce.Do(func() {
		// The close can tell the peer that the guest closed or refused the
		// connection, so it waits too. It does not depend on the result.
		if !c.gone.Load() && !(c.readEnd.Load() && c.writeEnd.Load()) {
			_ = c.g.WaitNow(c.ctx)
		}
		c.closeErr = c.Conn.Close()
		// A write that waits has no connection now.
		c.stop()
		c.relayEnd.Do(c.g.EndRelay)
	})
	return c.closeErr
}
