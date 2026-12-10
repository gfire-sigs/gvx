// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package outputgate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// recordConn is the host side of a relayed connection. It records each step
// that the peer can see.
type recordConn struct {
	net.Conn
	mu    sync.Mutex
	steps []string
	// readErr is the result of each read, and writeErr of each write.
	readErr  error
	writeErr error
}

func (c *recordConn) add(step string) {
	c.mu.Lock()
	c.steps = append(c.steps, step)
	c.mu.Unlock()
}

func (c *recordConn) seen() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.steps...)
}

func (c *recordConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.add("write:" + string(p))
	return len(p), nil
}

func (c *recordConn) Read(p []byte) (int, error) {
	return 0, c.readErr
}

func (c *recordConn) CloseWrite() error {
	c.add("closewrite")
	return nil
}

func (c *recordConn) Close() error {
	c.add("close")
	return nil
}

// plainConn has no CloseWrite.
type plainConn struct{ net.Conn }

func (plainConn) Close() error { return nil }

func expectSteps(t *testing.T, c *recordConn, when string, want ...string) {
	t.Helper()
	got := c.seen()
	if len(got) != len(want) {
		t.Fatalf("%s the peer saw %q, want %q", when, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s the peer saw %q, want %q", when, got, want)
		}
	}
}

// blocked runs step and makes sure that it does not return while the promise
// waits. It returns the channel that receives the result of step.
func blocked(t *testing.T, what string, step func() error) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- step() }()
	select {
	case err := <-done:
		t.Fatalf("%s returned %v while a promise waits", what, err)
	case <-time.After(20 * time.Millisecond):
	}
	return done
}

func result(t *testing.T, what string, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

func TestNewConnWithoutAGateKeepsTheConnection(t *testing.T) {
	inner := &recordConn{}
	if got := NewConn(context.Background(), nil, inner); got != net.Conn(inner) {
		t.Fatalf("NewConn without a gate returned %T, want the connection itself", got)
	}
}

// TestConnHoldsEachStepUntilThePromiseIsDurable makes sure that a write, the
// end of the write side, and the close each wait for the promise.
func TestConnHoldsEachStepUntilThePromiseIsDurable(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	inner := &recordConn{}
	c := NewConn(context.Background(), &g, inner)

	if _, err := c.Write([]byte("a")); err != nil {
		t.Fatalf("Write without a promise: %v", err)
	}
	expectSteps(t, inner, "without a promise", "write:a")

	steps := []struct {
		name string
		step func() error
		want string
	}{
		{"Write", func() error { _, err := c.Write([]byte("b")); return err }, "write:b"},
		{"CloseWrite", func() error { return c.(interface{ CloseWrite() error }).CloseWrite() }, "closewrite"},
		{"Close", c.Close, "close"},
	}
	want := []string{"write:a"}
	for i, s := range steps {
		seq := uint64(i + 1)
		src.Promised(seq)
		done := blocked(t, s.name, s.step)
		expectSteps(t, inner, "while a promise waits", want...)
		src.Durable(seq)
		if err := result(t, s.name, done); err != nil {
			t.Fatalf("%s after the durable event: %v", s.name, err)
		}
		want = append(want, s.want)
		expectSteps(t, inner, "after the durable event", want...)
	}
}

// TestConnAfterALostChangeSendsNothingAndStillCloses makes sure that the
// held bytes never leave, and that the peer still sees the end.
func TestConnAfterALostChangeSendsNothingAndStillCloses(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	inner := &recordConn{}
	c := NewConn(context.Background(), &g, inner)

	src.Promised(1)
	done := blocked(t, "Write", func() error { _, err := c.Write([]byte("lost")); return err })
	lost := errors.New("the flush failed")
	src.Failed(lost)
	if err := result(t, "Write", done); !errors.Is(err, lost) {
		t.Fatalf("Write after a lost change = %v, want the failure of the gate", err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); !errors.Is(err, lost) {
		t.Fatalf("CloseWrite after a lost change = %v, want the failure of the gate", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close after a lost change: %v", err)
	}
	expectSteps(t, inner, "after a lost change", "close")
}

// TestConnWaitEndsWithTheContext makes sure that the owner of a relay can end
// it during a flush that does not end.
func TestConnWaitEndsWithTheContext(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	inner := &recordConn{}
	ctx, cancel := context.WithCancel(context.Background())
	c := NewConn(ctx, &g, inner)

	src.Promised(1)
	done := blocked(t, "Write", func() error { _, err := c.Write([]byte("held")); return err })
	cancel()
	if err := result(t, "Write", done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Write after the end of the context = %v, want context.Canceled", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close after the end of the context: %v", err)
	}
	expectSteps(t, inner, "after the end of the context", "close")
}

func TestConnWithoutHalfCloseReportsThat(t *testing.T) {
	var g Gate
	c := NewConn(context.Background(), &g, plainConn{})
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite of a connection without half-close = %v, want errors.ErrUnsupported", err)
	}
}

// TestConnCopyKeepsItsOrderWhileEachWriteWaits copies a stream through the connection, as a
// relay does, while promises come and go.
func TestConnCopyKeepsItsOrderWhileEachWriteWaits(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	hostSide, peer := net.Pipe()
	defer peer.Close()
	c := NewConn(context.Background(), &g, hostSide)
	guestR, guestW := io.Pipe()

	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(c, guestR)
		_ = c.Close()
		copied <- err
	}()
	got := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(peer)
		got <- string(b)
	}()
	// A flusher makes each promise durable on its own, as the flusher of a
	// volume does. The copy can wait for a promise that follows its chunk.
	flush := make(chan uint64, 20)
	go func() {
		for seq := range flush {
			src.Durable(seq)
		}
	}()
	want := ""
	for i := range 20 {
		seq := uint64(i + 1)
		src.Promised(seq)
		flush <- seq
		chunk := string(rune('a' + i))
		want += chunk
		if _, err := guestW.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	close(flush)
	_ = guestW.Close()
	if err := result(t, "the copy", copied); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	select {
	case s := <-got:
		if s != want {
			t.Fatalf("the peer read %q, want %q", s, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the peer did not see the end of the stream")
	}
}

// TestConnCloseWaitsOnlyForWhatThePeerCanSee makes sure that a close does not
// wait for a host flush when the peer can see nothing of it. A relay that
// ended, and a relay whose peer is gone, then keep no goroutine until the
// next flush.
func TestConnCloseWaitsOnlyForWhatThePeerCanSee(t *testing.T) {
	cases := []struct {
		name  string
		reach func(t *testing.T, c net.Conn, inner *recordConn)
		waits bool
	}{
		{"an open connection", func(*testing.T, net.Conn, *recordConn) {}, true},
		{"only the peer ended its side", func(t *testing.T, c net.Conn, inner *recordConn) {
			inner.readErr = io.EOF
			_, _ = c.Read(make([]byte, 1))
		}, true},
		{"only the write side ended", func(t *testing.T, c net.Conn, _ *recordConn) {
			if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"a read reached a timeout", func(t *testing.T, c net.Conn, inner *recordConn) {
			inner.readErr = &net.OpError{Op: "read", Err: timeoutError{}}
			_, _ = c.Read(make([]byte, 1))
		}, true},
		{"both sides ended", func(t *testing.T, c net.Conn, inner *recordConn) {
			if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			inner.readErr = io.EOF
			_, _ = c.Read(make([]byte, 1))
		}, false},
		{"a read failed", func(t *testing.T, c net.Conn, inner *recordConn) {
			inner.readErr = errors.New("connection reset by peer")
			_, _ = c.Read(make([]byte, 1))
		}, false},
		{"a write failed", func(t *testing.T, c net.Conn, inner *recordConn) {
			inner.writeErr = errors.New("broken pipe")
			_, _ = c.Write([]byte("x"))
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var g Gate
			src := g.NewSource("data")
			inner := &recordConn{}
			c := NewConn(context.Background(), &g, inner)
			tc.reach(t, c, inner)
			src.Promised(1)
			if !tc.waits {
				done := make(chan error, 1)
				go func() { done <- c.Close() }()
				if err := result(t, "the close", done); err != nil {
					t.Fatal(err)
				}
				return
			}
			done := blocked(t, "the close", c.Close)
			src.Durable(1)
			if err := result(t, "the close", done); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// TestConnSecondCloseDoesNotCloseBeforeTheFirst makes sure that a second
// close does not close the connection while the first close waits. Both
// directions of a relay close the connection when the guest resets it, and
// the peer must not see that reset before the flush.
func TestConnSecondCloseDoesNotCloseBeforeTheFirst(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	inner := &recordConn{}
	c := NewConn(context.Background(), &g, inner)
	src.Promised(1)
	first := blocked(t, "the first close", c.Close)
	second := blocked(t, "the second close", c.Close)
	expectSteps(t, inner, "while the promise waits")
	src.Durable(1)
	for _, done := range []<-chan error{first, second} {
		if err := result(t, "a close", done); err != nil {
			t.Fatal(err)
		}
	}
	expectSteps(t, inner, "after the durable event", "close")
}

// TestConnCloseEndsAWriteThatWaits makes sure that a write does not wait for
// a flush after the connection closed without a wait.
func TestConnCloseEndsAWriteThatWaits(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	inner := &recordConn{}
	c := NewConn(context.Background(), &g, inner)
	inner.readErr = errors.New("connection reset by peer")
	_, _ = c.Read(make([]byte, 1))
	src.Promised(1)
	write := blocked(t, "the write", func() error {
		_, err := c.Write([]byte("held"))
		return err
	})
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := result(t, "the write", write); !errors.Is(err, context.Canceled) {
		t.Fatalf("the write returned %v, want the end of its wait", err)
	}
	expectSteps(t, inner, "after the close", "close")
	src.Durable(1)
}

// TestGateCountsARelayUntilItsOutputEnds makes sure that WaitRelays returns
// only after each connection ended its write side or closed. The owner of a
// sandbox uses the wait so that it does not drop the last bytes of a guest.
func TestGateCountsARelayUntilItsOutputEnds(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	ctx := context.Background()
	if err := g.WaitRelays(ctx); err != nil {
		t.Fatalf("without a relay WaitRelays returned %v", err)
	}

	halfClosed := NewConn(ctx, &g, &recordConn{})
	closed := NewConn(ctx, &g, plainConn{})
	src.Promised(1)
	wait := blocked(t, "WaitRelays", func() error { return g.WaitRelays(ctx) })
	end := blocked(t, "the half-close", halfClosed.(interface{ CloseWrite() error }).CloseWrite)
	src.Durable(1)
	if err := result(t, "the half-close", end); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-wait:
		t.Fatalf("WaitRelays returned %v while one relay can still give output", err)
	case <-time.After(20 * time.Millisecond):
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := result(t, "WaitRelays", wait); err != nil {
		t.Fatal(err)
	}
	// A close after the half-close does not end the relay a second time.
	if err := halfClosed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.WaitRelays(ctx); err != nil {
		t.Fatal(err)
	}

	open := NewConn(ctx, &g, &recordConn{})
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := g.WaitRelays(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitRelays with an open relay returned %v, want the end of its context", err)
	}
	_ = open.Close()
}

// TestConnTakesNoCopyPathAroundItsWrite makes sure that a copy cannot reach
// the connection below without the wait of Write.
func TestConnTakesNoCopyPathAroundItsWrite(t *testing.T) {
	var g Gate
	// A TCP connection has both methods, and the gated connection hides
	// them.
	c := NewConn(context.Background(), &g, &net.TCPConn{})
	if _, ok := c.(io.ReaderFrom); ok {
		t.Fatal("the gated connection has ReadFrom, which a copy uses in place of Write")
	}
	if _, ok := c.(io.WriterTo); ok {
		t.Fatal("the gated connection has WriteTo")
	}
}
