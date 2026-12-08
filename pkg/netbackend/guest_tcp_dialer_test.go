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
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestGuestTCPDrainCancelsDialInFlight(t *testing.T) {
	s, ep := newTestStack(t, 1500, netip.MustParsePrefix("10.9.0.1/24"))
	var d GuestTCPDialer
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := d.Dial(ctx, s, fullAddr(netip.MustParseAddr("10.9.0.2"), 80))
		errc <- err
	}()
	pkt := ep.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("no SYN left the stack")
	}
	pkt.DecRef()

	drainCtx, drainCancel := context.WithTimeout(ctx, 2*time.Second)
	defer drainCancel()
	if err := d.Drain(drainCtx); err != nil {
		t.Fatalf("Drain with a dial that waits for SYN-ACK: %v", err)
	}
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial ended by Drain = %v; want net.ErrClosed", err)
	}
}

func TestGuestTCPDrainWaitsForDialThatIgnoresCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var d GuestTCPDialer
		release := make(chan struct{})
		err := requireDrainWaits(t, &d, release, func() error {
			_, err := d.dial(t.Context(), func(context.Context) (guestStream, error) {
				<-release
				return &blockingStream{}, nil
			})
			return err
		})
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("dial ended by Drain = %v; want net.ErrClosed", err)
		}
	})
}

// TestGuestTCPDrainWaitsForConnCallInFlight holds a call of each kind in the
// guest end until the test releases it, also after Drain closed the connection.
func TestGuestTCPDrainWaitsForConnCallInFlight(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*GuestTCPConn) error
	}{
		{"Read", func(c *GuestTCPConn) error {
			_, err := c.Read(make([]byte, 1))
			return err
		}},
		{"Write", func(c *GuestTCPConn) error {
			_, err := c.Write(make([]byte, 1))
			return err
		}},
		{"CloseWrite", (*GuestTCPConn).CloseWrite},
		{"Close", (*GuestTCPConn).Close},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var d GuestTCPDialer
				s := &blockingStream{release: make(chan struct{}), blockClose: tc.name == "Close"}
				c := dialStream(t, &d, s)
				requireDrainWaits(t, &d, s.release, func() error { return tc.call(c) })
			})
		})
	}
}

func TestGuestTCPDrainStopsWaitingWhenContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var d GuestTCPDialer
		s := &blockingStream{release: make(chan struct{})}
		c := dialStream(t, &d, s)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _ = c.Read(make([]byte, 1))
		}()
		synctest.Wait()

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := d.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Drain with a Read that outlives the context = %v; want %v", err, context.DeadlineExceeded)
		}
		// The failed Drain accepts dials again without Resume.
		if _, err := d.dial(t.Context(), func(context.Context) (guestStream, error) { return &blockingStream{}, nil }); err != nil {
			close(s.release)
			<-readDone
			t.Fatalf("dial after a Drain that failed = %v; want a connection", err)
		}
		close(s.release)
		<-readDone
		if err := d.Drain(t.Context()); err != nil {
			t.Fatalf("Drain after the late Read returned: %v", err)
		}
	})
}

func TestGuestTCPConnReadTranslatesEOFOnDrainAndPreservesPeerFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var d GuestTCPDialer

		// Peer FIN while open returns io.EOF and leaves Done open.
		peerStream := &blockingStream{release: make(chan struct{})}
		peerConn := dialStream(t, &d, peerStream)
		close(peerStream.release)
		if n, err := peerConn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("Read on peer FIN = %d, %v; want 0, io.EOF", n, err)
		}
		select {
		case <-peerConn.Done():
			t.Fatal("Done closed on peer FIN while connection was still open")
		default:
		}
		_ = peerConn.Close()
		select {
		case <-peerConn.Done():
		default:
			t.Fatal("Done did not close after Close")
		}

		// Local Drain unblocking a Read that returns io.EOF translates to net.ErrClosed.
		drainStream := &blockingStream{release: make(chan struct{}), releaseOnClose: true}
		drainConn := dialStream(t, &d, drainStream)
		readErr := make(chan error, 1)
		go func() {
			_, err := drainConn.Read(make([]byte, 1))
			readErr <- err
		}()
		synctest.Wait()
		if err := d.Drain(t.Context()); err != nil {
			t.Fatalf("Drain: %v", err)
		}
		if err := <-readErr; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read unblocked by Drain = %v; want net.ErrClosed", err)
		}
		select {
		case <-drainConn.Done():
		default:
			t.Fatal("Done did not close after Drain")
		}
		if err := drainConn.SetReadDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("SetReadDeadline after Drain = %v; want net.ErrClosed", err)
		}
	})
}

func TestGuestTCPDrainTieWithCanceledContextKeepsDraining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var d GuestTCPDialer
		for range 64 {
			s := &blockingStream{release: make(chan struct{})}
			c := dialStream(t, &d, s)
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				_, _ = c.Read(make([]byte, 1))
			}()
			synctest.Wait()

			baseCtx, cancel := context.WithCancel(t.Context())
			var once sync.Once
			// When Drain evaluates ctx.Done() for its select, finish the sole
			// in-flight call and cancel baseCtx so both select cases are ready.
			// Over 64 runs, select chooses ctx.Done() roughly half the time and
			// must recheck d.calls == 0 under d.mu instead of clearing draining.
			ctx := releaseOnDoneCtx{
				Context: baseCtx,
				onDone: func() {
					once.Do(func() {
						close(s.release)
						<-readDone
						cancel()
					})
				},
			}
			if err := d.Drain(ctx); err != nil {
				t.Fatalf("Drain when calls reached 0 at cancel = %v; want nil", err)
			}
			// Because Drain returned nil, draining must remain set until Resume.
			if _, err := d.dial(t.Context(), func(context.Context) (guestStream, error) { return &blockingStream{}, nil }); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("dial while drained = %v; want net.ErrClosed", err)
			}
			d.Resume()
		}
	})
}

type releaseOnDoneCtx struct {
	context.Context
	onDone func()
}

func (c releaseOnDoneCtx) Done() <-chan struct{} {
	c.onDone()
	return c.Context.Done()
}

// requireDrainWaits runs call, which waits until release closes, and fails t
// when Drain returns before call does. It returns the error of call. Run it
// in a synctest bubble.
func requireDrainWaits(t *testing.T, d *GuestTCPDialer, release chan struct{}, call func() error) error {
	t.Helper()
	called := make(chan error, 1)
	go func() { called <- call() }()
	synctest.Wait()
	drained := make(chan error, 1)
	go func() { drained <- d.Drain(t.Context()) }()
	synctest.Wait()
	select {
	case err := <-drained:
		close(release)
		<-called
		t.Fatalf("Drain returned %v while a call was in flight", err)
	default:
	}
	close(release)
	if err := <-drained; err != nil {
		t.Fatalf("Drain after the call returned: %v", err)
	}
	return <-called
}

// dialStream returns a connection of d whose guest end is s.
func dialStream(t *testing.T, d *GuestTCPDialer, s *blockingStream) *GuestTCPConn {
	t.Helper()
	c, err := d.dial(t.Context(), func(context.Context) (guestStream, error) { return s, nil })
	if err != nil {
		t.Fatalf("dial a blocking guest end: %v", err)
	}
	return c
}

// blockingStream is a guest end whose Read, Write, and CloseWrite wait until
// release closes, as a call that has not yet seen Close does. Close waits too
// when blockClose is set.
type blockingStream struct {
	release        chan struct{}
	blockClose     bool
	releaseOnClose bool
}

func (s *blockingStream) Read([]byte) (int, error) {
	<-s.release
	return 0, io.EOF
}

func (s *blockingStream) Write(p []byte) (int, error) {
	<-s.release
	return len(p), nil
}

func (s *blockingStream) CloseWrite() error {
	<-s.release
	return nil
}

func (s *blockingStream) Close() error {
	if s.releaseOnClose {
		close(s.release)
	}
	if s.blockClose {
		<-s.release
	}
	return nil
}

func (s *blockingStream) LocalAddr() net.Addr              { return nil }
func (s *blockingStream) RemoteAddr() net.Addr             { return nil }
func (s *blockingStream) SetDeadline(time.Time) error      { return nil }
func (s *blockingStream) SetReadDeadline(time.Time) error  { return nil }
func (s *blockingStream) SetWriteDeadline(time.Time) error { return nil }
