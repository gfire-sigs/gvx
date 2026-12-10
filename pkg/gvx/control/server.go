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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"time"
)

// Handler dispatches authenticated control RPC requests for one sandbox.
type Handler interface {
	// HandleStream serves one v2 RPC stream. Ownership of fds transfers to
	// HandleStream, which must close every descriptor when finished.
	HandleStream(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error
	// HandleLegacyCheckpoint serves a v1 single-JSON checkpoint request.
	HandleLegacyCheckpoint(ctx context.Context, req LegacyCheckpointRequest) error
}

// ServerConfig configures a Server instance.
type ServerConfig struct {
	SandboxID        string
	Token            string
	Capabilities     []string
	Features         []string
	AllowFDs         bool
	MaxConnections   int
	MaxFrameBytes    int
	HandshakeTimeout time.Duration
	Handler          Handler
	// SendGate, when not nil, runs before the server sends a frame of an
	// open connection or the response to a legacy checkpoint call. It can
	// block. When it returns an error, the server does not send that output.
	// The handshake and the refusal of a bad legacy request do not pass it,
	// because they carry only the fields of this configuration and of the
	// request.
	SendGate func(ctx context.Context) error
}

// gatedCtrlQueue is the length of the queue for pongs and refusals of a
// connection with a send gate. A connection without a gate uses 32.
const gatedCtrlQueue = 1024

// Server accepts v2 framed control connections and legacy v1 JSON checkpoint
// requests on a single net.Listener.
type Server struct {
	cfg      ServerConfig
	listener net.Listener

	sem chan struct{}

	mu          sync.Mutex
	conns       map[*Conn]struct{}
	rawConn     map[net.Conn]struct{}
	legacyConn  map[net.Conn]struct{}
	closed      bool
	serveCancel context.CancelFunc
	closeDone   chan struct{}
	wg          sync.WaitGroup
}

// NewServer constructs a control server bound to ln.
func NewServer(ln net.Listener, cfg ServerConfig) *Server {
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 64
	}
	if cfg.MaxFrameBytes <= 0 || cfg.MaxFrameBytes > AbsoluteMaxFrameBytes {
		cfg.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	return &Server{
		cfg:        cfg,
		listener:   ln,
		sem:        make(chan struct{}, cfg.MaxConnections),
		conns:      make(map[*Conn]struct{}),
		rawConn:    make(map[net.Conn]struct{}),
		legacyConn: make(map[net.Conn]struct{}),
	}
}

// Serve accepts connections until ctx is canceled or Close/Shutdown is called.
func (s *Server) Serve(ctx context.Context) error {
	serveCtx, cancelServe := context.WithCancel(ctx)
	s.mu.Lock()
	s.serveCancel = cancelServe
	alreadyClosed := s.closed
	s.mu.Unlock()
	if alreadyClosed {
		cancelServe()
	}
	defer func() {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if !closed {
			cancelServe()
		}
	}()
	serveDone := make(chan struct{})
	defer close(serveDone)
	go func() {
		select {
		case <-serveCtx.Done():
			_ = s.listener.Close()
		case <-serveDone:
		}
	}()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || serveCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			<-s.sem
			_ = conn.Close()
			return nil
		}
		s.rawConn[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go func(nc net.Conn) {
			defer func() {
				s.mu.Lock()
				delete(s.rawConn, nc)
				s.mu.Unlock()
				<-s.sem
				s.wg.Done()
			}()
			s.serveConn(serveCtx, nc)
		}(conn)
	}
}

func (s *Server) ensureCloseDoneLocked() chan struct{} {
	if s.closeDone == nil {
		done := make(chan struct{})
		s.closeDone = done
		cancelServe := s.serveCancel
		go func() {
			s.wg.Wait()
			if cancelServe != nil {
				cancelServe()
			}
			close(done)
		}()
	}
	return s.closeDone
}

// BeginClose stops accepting new connections, cancels active server contexts,
// and closes active connections without waiting for in-flight handlers. The
// returned channel closes once every connection and handler goroutine exits.
func (s *Server) BeginClose() <-chan struct{} {
	s.mu.Lock()
	s.closed = true
	cancelServe := s.serveCancel
	conns := make([]*Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	raws := make([]net.Conn, 0, len(s.rawConn))
	for rc := range s.rawConn {
		raws = append(raws, rc)
	}
	legacies := make([]net.Conn, 0, len(s.legacyConn))
	for lc := range s.legacyConn {
		legacies = append(legacies, lc)
	}
	done := s.ensureCloseDoneLocked()
	s.mu.Unlock()

	if cancelServe != nil {
		cancelServe()
	}
	_ = s.listener.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	for _, rc := range raws {
		_ = rc.Close()
	}
	for _, lc := range legacies {
		_ = lc.Close()
	}
	return done
}

// Shutdown stops accepting new connections, sends GOAWAY to active v2 peers,
// closes idle connections, and waits up to ctx for in-flight RPCs to drain.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	cancelServe := s.serveCancel
	conns := make([]*Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	raws := make([]net.Conn, 0, len(s.rawConn))
	for rc := range s.rawConn {
		raws = append(raws, rc)
	}
	done := s.ensureCloseDoneLocked()
	s.mu.Unlock()

	_ = s.listener.Close()

	// Mark every v2 connection going away synchronously so no new stream is
	// admitted, then dispatch FrameGoAway asynchronously so a stalled stream
	// holding c.writeMu cannot block Shutdown from reaching ctx.Done().
	var goAwayWG sync.WaitGroup
	for _, c := range conns {
		c.markGoingAway()
		goAwayWG.Add(1)
		go func(c *Conn) {
			defer goAwayWG.Done()
			_ = c.sendGoAway(ctx, "sandbox exiting")
			if c.activeStreams() == 0 {
				_ = c.Close()
			}
		}(c)
	}
	// Close connections still stuck in pre-auth handshake immediately.
	for _, rc := range raws {
		_ = rc.SetDeadline(time.Now())
	}

	select {
	case <-done:
		goAwayWG.Wait()
		return nil
	case <-ctx.Done():
		if cancelServe != nil {
			cancelServe()
		}
		s.mu.Lock()
		legacies := make([]net.Conn, 0, len(s.legacyConn))
		for lc := range s.legacyConn {
			legacies = append(legacies, lc)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		for _, rc := range raws {
			_ = rc.Close()
		}
		for _, lc := range legacies {
			_ = lc.Close()
		}
		<-done
		goAwayWG.Wait()
		return ctx.Err()
	}
}

// Close closes the listener and waits briefly for connections to exit.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

func (s *Server) serveConn(ctx context.Context, nc net.Conn) {
	if err := VerifyPeerCredentials(nc); err != nil {
		_ = nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	br := bufio.NewReaderSize(nc, 4096)
	first, err := br.Peek(1)
	if err != nil {
		_ = nc.Close()
		return
	}
	if first[0] == '{' {
		s.serveLegacyV1(ctx, nc, br)
		return
	}
	if first[0] != Preface[0] {
		_ = nc.Close()
		return
	}
	var magic [4]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil || string(magic[:]) != Preface {
		_ = nc.Close()
		return
	}

	// Drain any extra buffered bytes from bufio.Reader so subsequent direct reads
	// on nc stay aligned for SCM_RIGHTS.
	var prefix []byte
	if buffered := br.Buffered(); buffered > 0 {
		prefix = make([]byte, buffered)
		if _, err := io.ReadFull(br, prefix); err != nil {
			_ = nc.Close()
			return
		}
	}
	pr := &prefixReader{prefix: prefix, conn: nc}

	helloFrame, err := ReadFrame(pr, HandshakeMaxFrameBytes)
	if err != nil || helloFrame.Type != FrameHello || helloFrame.StreamID != 0 {
		_ = nc.Close()
		return
	}
	var helloReq HelloRequest
	if err := json.Unmarshal(helloFrame.Payload, &helloReq); err != nil {
		s.writeHelloFailure(nc, NewError(CodeInvalidArgument, "invalid hello payload"))
		_ = nc.Close()
		return
	}
	if helloReq.Version != ProtocolVersion {
		s.writeHelloFailure(nc, NewErrorf(CodeUnsupported, "unsupported control protocol version %d (want %d)", helloReq.Version, ProtocolVersion))
		_ = nc.Close()
		return
	}
	if !TokenMatches(s.cfg.Token, helloReq.Token) {
		s.writeHelloFailure(nc, NewError(CodeUnauthorized, "unauthorized control token"))
		_ = nc.Close()
		return
	}

	_, isUnix := nc.(*net.UnixConn)
	allowFDs := s.cfg.AllowFDs && isUnix && supportsControlFDs(runtime.GOOS)
	features := []string{"zstd"}
	if allowFDs {
		features = append(features, "scm_rights")
	}
	features = append(features, s.cfg.Features...)
	helloResp := HelloResponse{
		OK:            true,
		Version:       ProtocolVersion,
		SandboxID:     s.cfg.SandboxID,
		MaxFrameBytes: s.cfg.MaxFrameBytes,
		Capabilities:  s.cfg.Capabilities,
		Features:      features,
	}
	respBytes, err := json.Marshal(helloResp)
	if err != nil {
		_ = nc.Close()
		return
	}
	if err := WriteFrame(nc, Frame{
		Type:     FrameHello,
		StreamID: 0,
		Payload:  respBytes,
	}, s.cfg.MaxFrameBytes); err != nil {
		_ = nc.Close()
		return
	}

	// Clear handshake deadline once authenticated.
	_ = nc.SetDeadline(time.Time{})

	var c *Conn
	c = newConn(nc, pr.prefix, s.cfg.MaxFrameBytes, true, allowFDs, func(req incomingRequest) {
		c.inFlightWG.Add(1)
		go func() {
			defer c.inFlightWG.Done()
			s.dispatchStream(ctx, req)
		}()
	})

	if s.cfg.SendGate != nil {
		c.sendGate = s.cfg.SendGate
		// The loop that sends pongs and refusals waits at the gate too, and
		// a frame for a full queue is dropped. A longer queue covers the
		// time of one host flush.
		c.ctrlOut = make(chan Frame, gatedCtrlQueue)
	}

	s.mu.Lock()
	delete(s.rawConn, nc)
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()

	c.startReadLoop()
	<-c.Done()
	c.waitReadLoop()
	c.inFlightWG.Wait()
}

func (s *Server) writeHelloFailure(nc net.Conn, pe *ProtoError) {
	payload, err := json.Marshal(HelloResponse{
		OK:      false,
		Version: ProtocolVersion,
		Error:   pe,
	})
	if err != nil {
		return
	}
	_ = WriteFrame(nc, Frame{
		Type:     FrameHello,
		StreamID: 0,
		Payload:  payload,
	}, HandshakeMaxFrameBytes)
}

func (s *Server) dispatchStream(serverCtx context.Context, req incomingRequest) {
	stream := req.stream
	defer stream.Close()

	if !MethodAllowed(req.env.Method, s.cfg.Capabilities) {
		closeFDs(req.fds)
		_ = stream.SendError(NewErrorf(CodeForbiddenByPolicy, "method %q is disabled by sandbox policy", req.env.Method))
		return
	}
	if s.cfg.Handler == nil {
		closeFDs(req.fds)
		_ = stream.SendError(NewError(CodeInternal, "control handler not configured"))
		return
	}

	hctx, cancel := context.WithCancel(serverCtx)
	defer cancel()
	go func() {
		select {
		case <-stream.Context().Done():
			cancel()
		case <-hctx.Done():
		}
	}()

	err := s.cfg.Handler.HandleStream(hctx, stream, req.env, req.fds)
	if err != nil {
		if !stream.respSent.Load() {
			_ = stream.SendError(err)
		} else {
			stream.Cancel(err)
		}
		return
	}
	if !stream.respSent.Load() {
		_ = stream.Reply(nil)
	}
}

func (s *Server) serveLegacyV1(ctx context.Context, nc net.Conn, br *bufio.Reader) {
	defer nc.Close()
	writeResp := func(ok bool, msg string) {
		b, _ := json.Marshal(LegacyCheckpointResponse{OK: ok, Error: msg})
		b = append(b, '\n')
		_, _ = nc.Write(b)
	}
	var req LegacyCheckpointRequest
	dec := json.NewDecoder(io.LimitReader(br, HandshakeMaxFrameBytes))
	if err := dec.Decode(&req); err != nil {
		writeResp(false, fmt.Sprintf("decode request: %v", err))
		return
	}
	if !TokenMatches(s.cfg.Token, req.Token) {
		writeResp(false, "unauthorized")
		return
	}
	if !MethodAllowed(MethodCheckpoint, s.cfg.Capabilities) {
		writeResp(false, "checkpoint is disabled by sandbox policy")
		return
	}
	if s.cfg.Handler == nil {
		writeResp(false, "control handler not configured")
		return
	}
	// Handshake is complete; move nc from rawConn to legacyConn so graceful
	// Shutdown keeps the response writable while BeginClose and forced Shutdown
	// expiry can still abort a blocked response write.
	s.mu.Lock()
	delete(s.rawConn, nc)
	if s.closed {
		s.mu.Unlock()
		writeResp(false, "server closing")
		return
	}
	s.legacyConn[nc] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.legacyConn, nc)
		s.mu.Unlock()
	}()
	_ = nc.SetDeadline(time.Time{})
	err := s.cfg.Handler.HandleLegacyCheckpoint(ctx, req)
	if s.cfg.SendGate != nil {
		if gateErr := s.cfg.SendGate(ctx); gateErr != nil {
			return
		}
	}
	if err != nil {
		writeResp(false, err.Error())
		return
	}
	writeResp(true, "")
}

func supportsControlFDs(goos string) bool {
	return goos == "linux" || goos == "android" || goos == "darwin"
}
