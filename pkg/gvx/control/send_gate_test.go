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
	"net"
	"sync"
	"testing"
	"time"
)

// testSendGate is a send gate that a test closes and opens. A call that finds
// the gate closed reports itself on waiting before it blocks, so a test knows
// that the server reached the gate.
type testSendGate struct {
	mu      sync.Mutex
	closed  bool
	err     error
	opened  chan struct{}
	waiting chan struct{}
	// held tells a handler that the test closed the gate.
	held chan struct{}
}

func newTestSendGate() *testSendGate {
	return &testSendGate{opened: make(chan struct{}), waiting: make(chan struct{}, 64), held: make(chan struct{})}
}

func (g *testSendGate) heldSignal() <-chan struct{} { return g.held }
func (g *testSendGate) signalHeld()                 { close(g.held) }

func (g *testSendGate) hold() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.closed = true
		g.opened = make(chan struct{})
	}
}

func (g *testSendGate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		g.closed = false
		close(g.opened)
	}
}

func (g *testSendGate) fail(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.err = err
	if g.closed {
		g.closed = false
		close(g.opened)
	}
}

func (g *testSendGate) wait(ctx context.Context) error {
	for {
		g.mu.Lock()
		err, closed, opened := g.err, g.closed, g.opened
		g.mu.Unlock()
		if err != nil {
			return err
		}
		if !closed {
			return nil
		}
		g.waiting <- struct{}{}
		select {
		case <-opened:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (g *testSendGate) expectWaiter(t *testing.T) {
	t.Helper()
	select {
	case <-g.waiting:
	case <-time.After(5 * time.Second):
		t.Fatalf("no frame reached the send gate")
	}
}

func expectNotDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
		t.Fatalf("%s while the send gate held its frame", what)
	case <-time.After(50 * time.Millisecond):
	}
}

func expectDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not happen after the send gate opened", what)
	}
}

// TestServerSendGateHoldsFrames makes sure that a response, the data of a
// stream, and an event leave only after the send gate opens. The handshake
// does not wait.
func TestServerSendGateHoldsFrames(t *testing.T) {
	gate := newTestSendGate()
	responded := make(chan struct{})
	writeData := make(chan struct{})
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if req.Method != MethodExecStart {
				return stream.Reply(map[string]string{"method": req.Method})
			}
			if err := stream.SendResponse(nil); err != nil {
				return err
			}
			close(responded)
			<-writeData
			if err := stream.WriteData(ctx, ChannelStdout, []byte("data"), false); err != nil {
				return err
			}
			return stream.SendFinalEvent(ctx, "exec.exit", map[string]int{"code": 0})
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   handler,
		SendGate:  gate.wait,
	})
	gate.hold()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The handshake carries no state of the sandbox, so it does not wait.
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address, Token: ep.Token})
	if err != nil {
		t.Fatalf("Dial while the send gate is closed: %v", err)
	}
	defer client.Close()

	// A response waits.
	var reply map[string]string
	var callErr error
	called := make(chan struct{})
	go func() {
		defer close(called)
		callErr = client.Call(ctx, MethodPing, nil, &reply)
	}()
	gate.expectWaiter(t)
	expectNotDone(t, called, "the response arrived")
	gate.open()
	expectDone(t, called, "the response")
	if callErr != nil || reply["method"] != MethodPing {
		t.Fatalf("Call = (%v, %v), want the reply of the handler", reply, callErr)
	}

	// The data of a stream and its last event wait.
	st, err := client.OpenStream(ctx, MethodExecStart, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	if err := st.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}
	<-responded
	gate.hold()
	close(writeData)
	var out [8]byte
	var n int
	var readErr error
	read := make(chan struct{})
	go func() {
		defer close(read)
		n, readErr = st.ChannelReader(ctx, ChannelStdout).Read(out[:])
	}()
	gate.expectWaiter(t)
	expectNotDone(t, read, "the data arrived")
	gate.open()
	expectDone(t, read, "the data")
	if readErr != nil || string(out[:n]) != "data" {
		t.Fatalf("stream data = (%q, %v), want data", out[:n], readErr)
	}
	ev, err := st.RecvEvent(ctx)
	if err != nil || ev.Type != "exec.exit" {
		t.Fatalf("RecvEvent = (%+v, %v), want exec.exit", ev, err)
	}
}

// TestServerSendGateErrorEndsTheConnection fails the gate, as a sandbox does
// after a lost change. No frame leaves, and the client sees the end of the
// connection instead of a wait without an end.
func TestServerSendGateErrorEndsTheConnection(t *testing.T) {
	gate := newTestSendGate()
	lost := errors.New("injected lost change")
	replyErr := make(chan error, 1)
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			err := stream.Reply(map[string]string{"secret": "state of the guest"})
			replyErr <- err
			return err
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   handler,
		SendGate:  gate.wait,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address, Token: ep.Token})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	gate.hold()
	var reply map[string]string
	var callErr error
	called := make(chan struct{})
	go func() {
		defer close(called)
		callErr = client.Call(ctx, MethodPing, nil, &reply)
	}()
	gate.expectWaiter(t)
	gate.fail(lost)
	expectDone(t, called, "the end of the call")
	if callErr == nil || len(reply) != 0 {
		t.Fatalf("Call = (%v, %v), want an error and no reply", reply, callErr)
	}
	if err := <-replyErr; !errors.Is(err, lost) {
		t.Fatalf("Reply of the handler = %v, want the error of the gate", err)
	}
	select {
	case <-client.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("the connection stays open after the send gate failed")
	}
}

// TestServerSendGateWaitEndsWithTheStream cancels a stream whose data waits
// at the gate. The wait ends with the stream, and the connection stays usable.
func TestServerSendGateWaitEndsWithTheStream(t *testing.T) {
	gate := newTestSendGate()
	responded := make(chan struct{})
	writeErr := make(chan error, 1)
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if req.Method != MethodExecStart {
				return stream.Reply(map[string]string{"method": req.Method})
			}
			if err := stream.SendResponse(nil); err != nil {
				return err
			}
			close(responded)
			<-gate.heldSignal()
			err := stream.WriteData(ctx, ChannelStdout, []byte("data"), false)
			writeErr <- err
			return err
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   handler,
		SendGate:  gate.wait,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address, Token: ep.Token})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	st, err := client.OpenStream(ctx, MethodExecStart, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if err := st.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}
	<-responded
	gate.hold()
	gate.signalHeld()
	gate.expectWaiter(t)
	st.Cancel(errors.New("the client lost interest"))
	select {
	case err := <-writeErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("WriteData of a canceled stream = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the data of a canceled stream still waits at the send gate")
	}
	gate.open()
	var reply map[string]string
	if err := client.Call(ctx, MethodPing, nil, &reply); err != nil || reply["method"] != MethodPing {
		t.Fatalf("Call after a canceled wait = (%v, %v), want the reply of the handler", reply, err)
	}
}

// TestLegacyResponseWaitsAtTheSendGate makes sure that the response of a
// legacy checkpoint request passes the send gate.
func TestLegacyResponseWaitsAtTheSendGate(t *testing.T) {
	gate := newTestSendGate()
	handler := &testHandler{}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   handler,
		SendGate:  gate.wait,
	})
	gate.hold()
	conn, err := net.Dial("tcp", ep.Address)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	req, _ := json.Marshal(LegacyCheckpointRequest{Dir: "/tmp/cp", Token: ep.Token})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		t.Fatalf("write the request: %v", err)
	}
	gate.expectWaiter(t)
	var buf [256]byte
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := conn.Read(buf[:]); err == nil {
		t.Fatalf("the response %q arrived while the send gate held it", buf[:n])
	}
	gate.open()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatalf("read the response: %v", err)
	}
	var resp LegacyCheckpointResponse
	if err := json.Unmarshal(buf[:n], &resp); err != nil || !resp.OK {
		t.Fatalf("response = %q (%v), want OK", buf[:n], err)
	}
}

// TestServerShutdownDoesNotOutlastItsContextAtTheSendGate shuts the server
// down while the gate is closed. The GOAWAY frame waits at the gate, and that
// wait must end with the context of the shutdown.
func TestServerShutdownDoesNotOutlastItsContextAtTheSendGate(t *testing.T) {
	gate := newTestSendGate()
	ep, srv, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   &testHandler{},
		SendGate:  gate.wait,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address, Token: ep.Token})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	var reply map[string]string
	if err := client.Call(ctx, MethodPing, nil, &reply); err != nil {
		t.Fatalf("Call: %v", err)
	}
	gate.hold()
	t.Cleanup(gate.open)
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer shutCancel()
	done := make(chan error, 1)
	go func() { done <- srv.Shutdown(shutCtx) }()
	gate.expectWaiter(t)
	// The end of the context ends the wait at the gate, and the server then
	// closes the connection. Shutdown can see the closed connection before it
	// sees its context, so it returns nil or the error of the context.
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v, want nil or the end of its context", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Shutdown still waits at the send gate after its context ended")
	}
	select {
	case <-client.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("the connection stays open after the shutdown")
	}
}

// TestGatedConnectionKeepsItsPongs sends more pings than the short control
// queue holds while the gate is closed. Each ping gets its pong after the
// gate opens.
func TestGatedConnectionKeepsItsPongs(t *testing.T) {
	gate := newTestSendGate()
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   &testHandler{},
		SendGate:  gate.wait,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address, Token: ep.Token})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	gate.hold()
	const pings = 100
	errs := make(chan error, pings)
	for range pings {
		go func() { errs <- client.Ping(ctx) }()
	}
	gate.expectWaiter(t)
	select {
	case err := <-errs:
		t.Fatalf("a ping ended with %v while the send gate held its pong", err)
	case <-time.After(100 * time.Millisecond):
	}
	gate.open()
	for range pings {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("Ping: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("a pong is missing after the send gate opened")
		}
	}
}

// TestEventThatEndsAtTheSendGateDoesNotLeave ends the context of an event
// while the event waits at the gate. The event must not leave after the gate
// opens. A served mount relies on this: a request that the guest gave up
// must not reach the peer later.
func TestEventThatEndsAtTheSendGateDoesNotLeave(t *testing.T) {
	gate := newTestSendGate()
	responded := make(chan struct{})
	sendFirst := make(chan struct{})
	firstErr := make(chan error, 1)
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if err := stream.SendResponse(nil); err != nil {
				return err
			}
			close(responded)
			<-sendFirst
			eventCtx, cancel := context.WithCancel(ctx)
			go func() {
				<-gate.waiting
				cancel()
			}()
			err := stream.SendEvent(eventCtx, "first", nil)
			firstErr <- err
			gate.open()
			return stream.SendFinalEvent(ctx, "second", nil)
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-gate",
		Handler:   handler,
		SendGate:  gate.wait,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address, Token: ep.Token})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	st, err := client.OpenStream(ctx, MethodExecStart, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	if err := st.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}
	<-responded
	gate.hold()
	close(sendFirst)
	select {
	case err := <-firstErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendEvent whose context ended at the gate = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		gate.open()
		t.Fatalf("SendEvent still waits at the send gate after its context ended")
	}
	ev, err := st.RecvEvent(ctx)
	if err != nil || ev.Type != "second" {
		t.Fatalf("first event after the gate opened = (%+v, %v), want the event that did not end", ev, err)
	}
}
