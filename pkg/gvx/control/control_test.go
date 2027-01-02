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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testHandler struct {
	mu               sync.Mutex
	legacyReqs       []LegacyCheckpointRequest
	streamHandler    func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error
	legacyHandler    func(ctx context.Context, req LegacyCheckpointRequest) error
	legacyHandlerErr error
}

func (h *testHandler) HandleStream(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
	if h.streamHandler != nil {
		return h.streamHandler(ctx, stream, req, fds)
	}
	closeFDs(fds)
	return stream.Reply(map[string]string{"method": req.Method})
}

func (h *testHandler) HandleLegacyCheckpoint(ctx context.Context, req LegacyCheckpointRequest) error {
	h.mu.Lock()
	h.legacyReqs = append(h.legacyReqs, req)
	fn := h.legacyHandler
	err := h.legacyHandlerErr
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return err
}

func startTestServer(t *testing.T, addr string, opts ListenOptions, cfg ServerConfig) (*Endpoint, *Server, context.CancelFunc) {
	t.Helper()
	ep, err := Listen(addr, opts)
	if err != nil {
		t.Fatalf("Listen(%q): %v", addr, err)
	}
	if cfg.Token == "" {
		cfg.Token = ep.Token
	}
	if len(cfg.Capabilities) == 0 {
		cfg.Capabilities = []string{
			CapPing, CapInspect, CapCheckpointLocal, CapFSExport, CapFSImport, CapMountVolumeAttach, CapExec,
		}
	}
	srv := NewServer(ep.Listener, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
		if ep.Cleanup != nil {
			ep.Cleanup()
		}
	})
	return ep, srv, cancel
}

func TestV2HandshakeAuthAndPolicy(t *testing.T) {
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if req.Method == MethodPing {
				return stream.Reply(PingResponse{Version: ProtocolVersion, SandboxID: "sbx-1", State: "running"})
			}
			return stream.Reply(nil)
		},
	}

	// Bind on TCP so a per-run token is automatically generated and enforced.
	caps := FilterCapabilities(
		[]string{CapPing, CapInspect, CapExec, CapFSExport, CapFSImport},
		PolicyReadOnly,
		[]string{"fs"},
	)
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID:    "sbx-1",
		Capabilities: caps,
		Handler:      handler,
	})

	// Reject wrong token.
	if _, err := Dial(context.Background(), DialOptions{
		Endpoint: ep.Address,
		Token:    "wrong-token",
	}); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("wrong token Dial error = %v, want UNAUTHORIZED", err)
	}

	// Connect with automatic token discovery from the token file.
	dialCtx, cancelDial := context.WithCancel(context.Background())
	client, err := Dial(dialCtx, DialOptions{
		Endpoint: ep.Address,
	})
	cancelDial()
	if err != nil {
		t.Fatalf("Dial with auto token: %v", err)
	}
	defer client.Close()

	if client.SandboxID() != "sbx-1" {
		t.Fatalf("SandboxID = %q, want sbx-1", client.SandboxID())
	}
	if !client.HasCapability(CapPing) || client.HasCapability(CapExec) || client.HasCapability(CapFSExport) {
		t.Fatalf("unexpected capabilities after readonly+disable(fs): %v", client.Capabilities())
	}

	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("wire Ping: %v", err)
	}

	var pingResp PingResponse
	if err := client.Call(context.Background(), MethodPing, nil, &pingResp); err != nil {
		t.Fatalf("Call(system.ping): %v", err)
	}
	if pingResp.SandboxID != "sbx-1" || pingResp.State != "running" {
		t.Fatalf("unexpected PingResponse: %+v", pingResp)
	}

	// Disabled method must fail with FORBIDDEN_BY_POLICY.
	err = client.Call(context.Background(), MethodExecStart, ExecStartRequest{Argv: []string{"/bin/true"}}, nil)
	if !IsCode(err, CodeForbiddenByPolicy) {
		t.Fatalf("Call(exec.start) error = %v, want FORBIDDEN_BY_POLICY", err)
	}
}

// An old server ignores the fields of resource.update that it does not know. So the client refuses them.
func TestUpdateNeedsFeature(t *testing.T) {
	for field, other := range map[string]string{
		"eth0_tx_bps": FeatureNetQoS, "eth0_rx_bps": FeatureNetQoS, "eth0_delay_usec": FeatureNetQoS,
		"net_tx_bps": FeatureEth0Link, "net_rx_bps": FeatureEth0Link,
	} {
		c := &Client{features: []string{other}}
		if _, err := c.OpenStream(t.Context(), MethodResourceUpdate, map[string]int{field: 1}); !IsCode(err, CodeUnsupported) {
			t.Errorf("%s with only the feature %s gives %v, want %s", field, other, err, CodeUnsupported)
		}
	}
}

func TestLegacyV1CheckpointCompatibility(t *testing.T) {
	handler := &testHandler{}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID:    "sbx-v1",
		Capabilities: []string{CapPing, CapCheckpointLocal},
		Handler:      handler,
	})

	sendLegacy := func(req LegacyCheckpointRequest) LegacyCheckpointResponse {
		conn, err := net.Dial("tcp", ep.Address)
		if err != nil {
			t.Fatalf("dial legacy: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// Real v1 clients send one JSON object without calling CloseWrite()
		// and immediately read the JSON reply.
		if err := json.NewEncoder(conn).Encode(req); err != nil {
			t.Fatalf("write legacy: %v", err)
		}
		var resp LegacyCheckpointResponse
		if err := json.NewDecoder(conn).Decode(&resp); err != nil {
			t.Fatalf("decode legacy: %v", err)
		}
		return resp
	}

	bad := sendLegacy(LegacyCheckpointRequest{Dir: "/tmp/cp", Token: "bad"})
	if bad.OK {
		t.Fatalf("expected unauthorized rejection for bad token")
	}

	ok := sendLegacy(LegacyCheckpointRequest{Dir: "/tmp/cp", LeaveRunning: true, Token: ep.Token})
	if !ok.OK {
		t.Fatalf("expected legacy v1 checkpoint OK, got error: %s", ok.Error)
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if len(handler.legacyReqs) != 1 || handler.legacyReqs[0].Dir != "/tmp/cp" || !handler.legacyReqs[0].LeaveRunning {
		t.Fatalf("unexpected legacy requests: %+v", handler.legacyReqs)
	}
}

func TestOversizedPolicyResponseReturnsLimitExceeded(t *testing.T) {
	const limit = 16 << 10
	handler := &testHandler{streamHandler: func(_ context.Context, stream *Stream, _ RequestEnvelope, fds []int) error {
		closeFDs(fds)
		return stream.Reply(NATPolicyState{Policy: json.RawMessage(`"` + string(bytes.Repeat([]byte{'x'}, limit)) + `"`)})
	}}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		MaxFrameBytes: limit,
		Capabilities:  []string{CapNATPolicyRead},
		Handler:       handler,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Call(ctx, MethodNATPolicyGet, nil, nil); !IsCode(err, CodeLimitExceeded) {
		t.Fatalf("policy response exceeds frame size: %v, want LIMIT_EXCEEDED", err)
	}
}

func TestChannelWriterReportsFramesBeforeCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	writeCtx, stopWrite := context.WithCancel(ctx)
	defer stopWrite()
	payload := bytes.Repeat([]byte("gvx"), InitialStreamWindow/3+2)
	type result struct {
		n   int
		err error
	}
	resultC := make(chan result, 1)
	handler := &testHandler{
		streamHandler: func(_ context.Context, s *Stream, _ RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if err := s.SendResponse(FSExportResponse{}); err != nil {
				return err
			}
			w := s.ChannelWriter(writeCtx, ChannelGeneric, false)
			n, err := w.Write(payload)
			resultC <- result{n, err}
			return w.Close()
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		Handler: handler, MaxFrameBytes: 64 << 10,
	})
	client, err := Dial(ctx, DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s, err := client.OpenStream(ctx, MethodFSExport, FSExportRequest{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.WaitResponse(ctx, nil); err != nil {
		t.Fatal(err)
	}
	reader := s.ChannelReader(ctx, ChannelGeneric)
	var first [1]byte
	if _, err := io.ReadFull(reader, first[:]); err != nil {
		t.Fatal(err)
	}
	stopWrite()
	var written result
	select {
	case written = <-resultC:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	got := append(first[:], rest...)
	if !errors.Is(written.err, context.Canceled) || written.n != len(got) ||
		len(got) >= len(payload) || !bytes.Equal(got, payload[:len(got)]) {
		t.Fatalf("write returned (%d, %v) after delivering %d of %d bytes", written.n, written.err, len(got), len(payload))
	}
}

func TestChannelWriterCancellationPreservesFrameBoundary(t *testing.T) {
	raw, peer := net.Pipe()
	conn := newConn(raw, nil, DefaultMaxFrameBytes, false, false, nil)
	var writers sync.WaitGroup
	defer func() {
		_ = peer.Close()
		_ = conn.Close()
		writers.Wait()
	}()
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	first, err := conn.allocStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := conn.allocStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	const committed = "committed"
	firstErr := make(chan error, 1)
	writers.Go(func() {
		firstErr <- first.WriteData(ctx, ChannelGeneric, []byte(committed), false)
	})
	var header [FrameHeaderSize]byte
	if _, err := io.ReadFull(peer, header[:]); err != nil {
		t.Fatalf("read first frame header: %v", err)
	}
	// net.Pipe holds the first write until the peer reads its payload.
	started := make(chan struct{})
	type result struct {
		n   int
		err error
	}
	secondResult := make(chan result, 1)
	writers.Go(func() {
		w := second.ChannelWriter(ctx, ChannelGeneric, false)
		close(started)
		n, err := io.WriteString(w, "canceled")
		secondResult <- result{n, err}
		_ = w.Close()
	})
	<-started
	cancel()

	f, err := ReadFrame(io.MultiReader(bytes.NewReader(header[:]), peer), DefaultMaxFrameBytes)
	if err != nil || f.Type != FrameData || f.StreamID != first.ID() || string(f.Payload) != committed {
		t.Fatalf("committed frame = %+v, %v; want DATA on stream %d with %q", f, err, first.ID(), committed)
	}
	if err := <-firstErr; err != nil {
		t.Fatalf("write committed frame: %v", err)
	}
	f, err = ReadFrame(peer, DefaultMaxFrameBytes)
	if err != nil || f.Type != FrameData || f.StreamID != second.ID() || f.Flags != FlagEndStream || len(f.Payload) != 0 {
		t.Fatalf("next frame = %+v, %v; want empty end-of-stream DATA on stream %d", f, err, second.ID())
	}
	got := <-secondResult
	if got.n != 0 || !errors.Is(got.err, context.Canceled) {
		t.Fatalf("canceled write = (%d, %v); want (0, context.Canceled)", got.n, got.err)
	}
}

func TestMultiplexedFlowControlAndCompression(t *testing.T) {
	// Transfer 3 MiB (> 3x InitialStreamWindow) concurrently across two streams
	// with zstd compression enabled on one and disabled on the other.
	const payloadSize = 3 << 20
	want := bytes.Repeat([]byte("gvx-ctrl-v2-flow-control-test-payload-0123456789\n"), payloadSize/49+1)[:payloadSize]

	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			switch req.Method {
			case MethodFSExport:
				var p FSExportRequest
				_ = json.Unmarshal(req.Params, &p)
				if err := stream.SendResponse(FSExportResponse{Stat: FSStatResponse{Exists: true, Size: int64(len(want))}}); err != nil {
					return err
				}
				w := stream.ChannelWriter(ctx, ChannelGeneric, p.Compress)
				if _, err := w.Write(want); err != nil {
					return err
				}
				return w.Close()

			case MethodFSImport:
				data, err := io.ReadAll(stream.ChannelReader(ctx, ChannelGeneric))
				if err != nil {
					return err
				}
				if !bytes.Equal(data, want) {
					return NewError(CodeInternal, "imported payload mismatch")
				}
				return stream.Reply(FSImportResponse{FilesWritten: 1, BytesWritten: int64(len(data))})
			}
			return NewError(CodeUnsupported, "unknown method")
		},
	}

	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID:     "sbx-stream",
		Capabilities:  []string{CapFSExport, CapFSImport},
		MaxFrameBytes: 64 << 10,
		Handler:       handler,
	})

	client, err := Dial(context.Background(), DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 3)

	// Stream 1: compressed export (server -> client).
	wg.Add(1)
	go func() {
		defer wg.Done()
		s, err := client.OpenStream(context.Background(), MethodFSExport, FSExportRequest{Path: "/a", Compress: true})
		if err != nil {
			errs <- err
			return
		}
		defer s.Close()
		var meta FSExportResponse
		if err := s.WaitResponse(context.Background(), &meta); err != nil {
			errs <- err
			return
		}
		got, err := io.ReadAll(s.ChannelReader(context.Background(), ChannelGeneric))
		if err != nil {
			errs <- err
			return
		}
		if !bytes.Equal(got, want) {
			errs <- errors.New("compressed export payload mismatch")
		}
	}()

	// Stream 2: uncompressed export (server -> client).
	wg.Add(1)
	go func() {
		defer wg.Done()
		s, err := client.OpenStream(context.Background(), MethodFSExport, FSExportRequest{Path: "/b", Compress: false})
		if err != nil {
			errs <- err
			return
		}
		defer s.Close()
		if err := s.WaitResponse(context.Background(), nil); err != nil {
			errs <- err
			return
		}
		got, err := io.ReadAll(s.ChannelReader(context.Background(), ChannelGeneric))
		if err != nil {
			errs <- err
			return
		}
		if !bytes.Equal(got, want) {
			errs <- errors.New("raw export payload mismatch")
		}
	}()

	// Stream 3: request-stream-first import (client -> server, then server replies).
	wg.Add(1)
	go func() {
		defer wg.Done()
		s, err := client.OpenStream(context.Background(), MethodFSImport, FSImportRequest{DestPath: "/tmp", Compress: true})
		if err != nil {
			errs <- err
			return
		}
		defer s.Close()
		w := s.ChannelWriter(context.Background(), ChannelGeneric, true)
		if _, err := w.Write(want); err != nil {
			errs <- err
			return
		}
		if err := w.Close(); err != nil {
			errs <- err
			return
		}
		var resp FSImportResponse
		if err := s.WaitResponse(context.Background(), &resp); err != nil {
			errs <- err
			return
		}
		if resp.BytesWritten != int64(len(want)) {
			errs <- errors.New("unexpected BytesWritten")
		}
	}()

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestOversizedCompressedFrameRejected(t *testing.T) {
	// Highly compressible 512 KiB buffer compresses well below 64 KiB on the wire,
	// but ReadFrame must reject it because decompressed length exceeds maxPayload.
	big := bytes.Repeat([]byte("A"), 512<<10)
	var wire bytes.Buffer
	if err := WriteFrame(&wire, Frame{
		Type:     FrameData,
		Flags:    FlagCompressedZstd,
		StreamID: 1,
		Payload:  big,
	}, 512<<10); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if _, err := ReadFrame(&wire, 64<<10); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadFrame decompressed bomb error = %v, want ErrFrameTooLarge", err)
	}
}

func TestUnixSocketSCMRightsAndLiveConflict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SCM_RIGHTS is Unix-only")
	}
	dir, err := os.MkdirTemp("/tmp", "gvx-ctrl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "c.sock")

	var gotContent atomic.Value
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			if len(fds) != 1 {
				closeFDs(fds)
				return NewError(CodeInvalidArgument, "expected 1 fd")
			}
			f := os.NewFile(uintptr(fds[0]), "received")
			defer f.Close()
			data, err := io.ReadAll(f)
			if err != nil {
				return err
			}
			gotContent.Store(string(data))
			return stream.Reply(map[string]int{"bytes": len(data)})
		},
	}

	_, _, _ = startTestServer(t, sockPath, ListenOptions{}, ServerConfig{
		SandboxID:    "sbx-unix",
		Capabilities: []string{CapMountVolumeAttach},
		AllowFDs:     true,
		Handler:      handler,
	})

	// Second Listen on the same live socket must fail without unlinking it.
	if _, err := Listen(sockPath, ListenOptions{}); err == nil {
		t.Fatalf("expected Listen conflict on active Unix socket")
	}

	client, err := Dial(context.Background(), DialOptions{Endpoint: sockPath})
	if err != nil {
		t.Fatalf("Dial unix: %v", err)
	}
	defer client.Close()

	tmpFile := filepath.Join(t.TempDir(), "vol.img")
	if err := os.WriteFile(tmpFile, []byte("ext4lite-backing-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(tmpFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var resp map[string]int
	if err := client.Call(context.Background(), MethodMountAdd, MountAddRequest{
		Type:   "volume",
		Target: "/data",
	}, &resp, int(f.Fd())); err != nil {
		t.Fatalf("Call with SCM_RIGHTS: %v", err)
	}
	if v, _ := gotContent.Load().(string); v != "ext4lite-backing-payload" {
		t.Fatalf("received FD content = %q, want ext4lite-backing-payload", v)
	}
}

func TestSupportsControlFDsPlatforms(t *testing.T) {
	for _, goos := range []string{"linux", "android", "darwin"} {
		if !supportsControlFDs(goos) {
			t.Errorf("supportsControlFDs(%q) = false, want true", goos)
		}
	}
	if supportsControlFDs("windows") {
		t.Errorf("supportsControlFDs(windows) = true, want false")
	}
}

func TestShutdownDrainsInFlightAndClosesIdle(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			close(started)
			<-release
			return stream.Reply(PingResponse{SandboxID: "drained"})
		},
	}

	ep, srv, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID:    "sbx-drain",
		Capabilities: []string{CapPing},
		Handler:      handler,
	})

	idleClient, err := Dial(context.Background(), DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatalf("Dial idle: %v", err)
	}
	defer idleClient.Close()

	busyClient, err := Dial(context.Background(), DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatalf("Dial busy: %v", err)
	}
	defer busyClient.Close()

	callDone := make(chan error, 1)
	var resp PingResponse
	go func() {
		callDone <- busyClient.Call(context.Background(), MethodPing, nil, &resp)
	}()

	<-started

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(ctx)
	}()

	// Idle connection should be closed promptly while busy call is still running.
	select {
	case <-idleClient.Done():
	case <-time.After(time.Second):
		t.Fatalf("idle connection was not closed during Shutdown")
	}

	close(release)
	if err := <-callDone; err != nil {
		t.Fatalf("in-flight call failed during graceful shutdown: %v", err)
	}
	if resp.SandboxID != "drained" {
		t.Fatalf("unexpected drained response: %+v", resp)
	}
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown returned error: %v", err)
	}
}

func TestControlFrameSecurityAndLimits(t *testing.T) {
	// WriteFrame must reject an uncompressed payload exceeding maxPayload even when zstd could shrink it.
	var wire bytes.Buffer
	big := bytes.Repeat([]byte("Z"), 128<<10)
	if err := WriteFrame(&wire, Frame{
		Type:     FrameData,
		Flags:    FlagCompressedZstd,
		StreamID: 1,
		Payload:  big,
	}, 64<<10); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame oversized compressible payload = %v, want ErrFrameTooLarge", err)
	}

	// ReadFrame must reject FlagCompressedZstd on non-DATA frames (such as pre-auth HELLO).
	var badHello bytes.Buffer
	hdr := make([]byte, FrameHeaderSize)
	hdr[0] = byte(FrameHello)
	hdr[1] = byte(FlagCompressedZstd)
	hdr[11] = 2
	badHello.Write(hdr)
	badHello.WriteString("{}")
	if _, err := ReadFrame(&badHello, HandshakeMaxFrameBytes); err == nil {
		t.Fatal("ReadFrame accepted FlagCompressedZstd on FrameHello, want error")
	}

	// Server with AllowFDs=false must reject FlagHasFDs frames cleanly without calling RecvFDs.
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID:    "sbx-nofd",
		Capabilities: []string{CapPing},
		AllowFDs:     false,
		Handler:      &testHandler{},
	})
	rawConn, err := net.DialTimeout("tcp", ep.Address, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := rawConn.Write([]byte(Preface)); err != nil {
		t.Fatal(err)
	}
	helloPayload, _ := json.Marshal(HelloRequest{Version: ProtocolVersion, Token: ep.Token})
	if err := WriteFrame(rawConn, Frame{Type: FrameHello, Payload: helloPayload}, HandshakeMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(rawConn, HandshakeMaxFrameBytes); err != nil {
		t.Fatalf("read HELLO reply: %v", err)
	}
	// Send FramePing with FlagHasFDs set; server must close connection cleanly.
	if err := WriteFrame(rawConn, Frame{Type: FramePing, Flags: FlagHasFDs}, DefaultMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(rawConn, DefaultMaxFrameBytes); err == nil {
		t.Fatal("expected server to reject FlagHasFDs when AllowFDs=false")
	}
}

func TestControlMaxConnectionsHandshakeTimeoutAndCancel(t *testing.T) {
	ctxCanceled := make(chan struct{})
	started := make(chan struct{})
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if req.Method == MethodEvents {
				close(started)
				<-ctx.Done()
				close(ctxCanceled)
				return ctx.Err()
			}
			return stream.Reply(PingResponse{Version: ProtocolVersion, SandboxID: "sbx-lim", State: "running"})
		},
	}

	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID:        "sbx-lim",
		Capabilities:     []string{CapPing, CapInspect, CapEvents},
		MaxConnections:   1,
		HandshakeTimeout: 200 * time.Millisecond,
		Handler:          handler,
	})

	// 1. Stalled raw connection times out after HandshakeTimeout and frees the slot.
	stalled, err := net.DialTimeout("tcp", ep.Address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	_ = stalled.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := stalled.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected stalled handshake connection to be closed")
	}

	// 2. First active client occupies MaxConnections=1; second client fails to connect.
	// Poll briefly because the server releases its semaphore slot in a defer right
	// after closing the timed-out raw connection.
	var c1 *Client
	deadline := time.Now().Add(2 * time.Second)
	for {
		c1, err = Dial(context.Background(), DialOptions{Endpoint: ep.Address})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Dial c1 after HandshakeTimeout slot release: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer c1.Close()

	dialCtx, dialCancel := context.WithTimeout(context.Background(), time.Second)
	defer dialCancel()
	if c2, err := Dial(dialCtx, DialOptions{Endpoint: ep.Address}); err == nil {
		_ = c2.Close()
		t.Fatal("second client succeeded while MaxConnections=1 was occupied")
	}

	// 3. Stream.Cancel propagates FrameCancel to cancel the server handler context.
	st, err := c1.OpenStream(context.Background(), MethodEvents, nil)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("server handler did not start for MethodEvents")
	}
	st.Cancel(errors.New("client stop"))
	select {
	case <-ctxCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("server handler context was not canceled after FrameCancel")
	}
}

// TestWaitResponseContextEndKeepsStream verifies that ending a WaitResponse
// wait leaves the stream open, so the caller can still signal the server and
// read its response on the same stream.
func TestWaitResponseContextEndKeepsStream(t *testing.T) {
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			ev, err := stream.RecvEvent(ctx)
			if err != nil {
				return err
			}
			var sig ExecSignalEvent
			if err := json.Unmarshal(ev.Data, &sig); err != nil {
				return err
			}
			return stream.Reply(map[string]string{"signal": sig.Signal})
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-wait",
		Handler:   handler,
	})
	client, err := Dial(context.Background(), DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.OpenStream(ctx, MethodExecStart, ExecStartRequest{Argv: []string{"/bin/sleep", "60"}})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	waitCtx, stopWait := context.WithCancel(ctx)
	stopWait()
	if err := st.WaitResponse(waitCtx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitResponse(ended context) = %v, want context.Canceled", err)
	}
	if err := st.SendEvent(ctx, "exec.signal", ExecSignalEvent{Signal: "SIGKILL"}); err != nil {
		t.Fatalf("SendEvent after ended wait: %v", err)
	}
	var resp map[string]string
	if err := st.WaitResponse(ctx, &resp); err != nil {
		t.Fatalf("WaitResponse after signal: %v", err)
	}
	if resp["signal"] != "SIGKILL" {
		t.Fatalf("server received signal %q, want SIGKILL", resp["signal"])
	}
}

// TestCallContextEndCancelsServerHandler verifies that Call, which owns its
// stream, cancels the server handler when the caller's context ends.
func TestCallContextEndCancelsServerHandler(t *testing.T) {
	started := make(chan struct{})
	handlerCanceled := make(chan struct{})
	handler := &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			close(started)
			<-ctx.Done()
			close(handlerCanceled)
			return ctx.Err()
		},
	}
	ep, _, _ := startTestServer(t, "127.0.0.1:0", ListenOptions{}, ServerConfig{
		SandboxID: "sbx-call",
		Handler:   handler,
	})
	client, err := Dial(context.Background(), DialOptions{Endpoint: ep.Address})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	if err := client.Call(ctx, MethodInspect, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Call(canceled) = %v, want context.Canceled", err)
	}
	select {
	case <-handlerCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("server handler context was not canceled after Call's context ended")
	}
}

func TestControlEndpointsTokensAndValidation(t *testing.T) {
	// Single-character sandbox name must be accepted by NamedSocketPath.
	if p, err := NamedSocketPath("a"); err != nil || p == "" {
		t.Fatalf("NamedSocketPath(\"a\") = (%q, %v), want valid path", p, err)
	}
	if _, err := NamedSocketPath("../bad"); err == nil {
		t.Fatal("NamedSocketPath accepted traversal name")
	}

	// Verify platform runtime socket directory selection, including Android
	// where /tmp does not exist and os.TempDir() defaults to /data/local/tmp
	// when TMPDIR is unset.
	noCache := func() (string, error) { return "", errors.New("unavailable") }
	for _, tc := range []struct {
		name     string
		goos     string
		xdgRun   string
		tmpEnv   string
		cacheDir func() (string, error)
		tempDir  string
		uid      int
		want     string
	}{
		{
			name:     "windows uses UserCacheDir",
			goos:     "windows",
			cacheDir: func() (string, error) { return "/localappdata", nil },
			tempDir:  "/temp",
			want:     filepath.Join("/localappdata", "gvx", "run"),
		},
		{
			name:     "windows falls back to tempDir",
			goos:     "windows",
			cacheDir: noCache,
			tempDir:  "/temp",
			want:     filepath.Join("/temp", "gvx-run"),
		},
		{
			name:     "linux prefers XDG_RUNTIME_DIR",
			goos:     "linux",
			xdgRun:   "/run/user/1000",
			cacheDir: noCache,
			tempDir:  "/tmp",
			uid:      1000,
			want:     filepath.Join("/run/user/1000", "gvx"),
		},
		{
			name:     "linux falls back to /tmp uid dir",
			goos:     "linux",
			cacheDir: noCache,
			tempDir:  "/tmp",
			uid:      1000,
			want:     filepath.Join("/tmp", "gvx-run-1000"),
		},
		{
			name:     "android prefers explicit TMPDIR",
			goos:     "android",
			tmpEnv:   "/data/user/0/app/cache",
			cacheDir: func() (string, error) { return "/data/user/0/app/other-cache", nil },
			tempDir:  "/data/user/0/app/cache",
			uid:      10234,
			want:     filepath.Join("/data/user/0/app/cache", "gvx-run"),
		},
		{
			name:     "android uses UserCacheDir when TMPDIR is unset and os.TempDir is /data/local/tmp",
			goos:     "android",
			cacheDir: func() (string, error) { return "/data/user/0/app/cache", nil },
			tempDir:  "/data/local/tmp",
			uid:      10234,
			want:     filepath.Join("/data/user/0/app/cache", "gvx-run"),
		},
		{
			name:     "android falls back to shorter UserCacheDir when TMPDIR exceeds sun_path budget",
			goos:     "android",
			tmpEnv:   "/data/user/0/com.example.very.long.android.application.package.identifier.segment/cache",
			cacheDir: func() (string, error) { return "/data/user/0/app/cache", nil },
			tempDir:  "/data/local/tmp",
			uid:      10234,
			want:     filepath.Join("/data/user/0/app/cache", "gvx-run"),
		},
		{
			name:     "android adb shell falls back to uid-scoped /data/local/tmp",
			goos:     "android",
			cacheDir: noCache,
			tempDir:  "/data/local/tmp",
			uid:      2000,
			want:     filepath.Join("/data/local/tmp", "gvx-run-2000"),
		},
		{
			name:     "darwin uses short /tmp uid dir",
			goos:     "darwin",
			xdgRun:   "/ignored",
			cacheDir: func() (string, error) { return "/Users/u/Library/Caches", nil },
			tempDir:  "/var/folders/long",
			uid:      501,
			want:     filepath.Join("/tmp", "gvx-run-501"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string {
				switch k {
				case "XDG_RUNTIME_DIR":
					return tc.xdgRun
				case "TMPDIR":
					return tc.tmpEnv
				default:
					return ""
				}
			}
			got, err := runtimeSocketDirFor(tc.goos, getenv, tc.cacheDir, func() string { return tc.tempDir }, func() int { return tc.uid })
			if err != nil || got != tc.want {
				t.Fatalf("runtimeSocketDirFor(%s) = (%q, %v), want %q", tc.goos, got, err, tc.want)
			}
		})
	}

	// IPv4 and IPv6 loopback tokens on the same port must use distinct token files.
	p4, err := DefaultTokenPath("tcp", "127.0.0.1:4567")
	if err != nil {
		t.Fatalf("DefaultTokenPath ipv4: %v", err)
	}
	p6, err := DefaultTokenPath("tcp", "[::1]:4567")
	if err != nil {
		t.Fatalf("DefaultTokenPath ipv6: %v", err)
	}
	if p4 == p6 {
		t.Fatalf("IPv4 and IPv6 token paths collided: %q", p4)
	}

	// ValidateDisableList accepts known groups/capabilities and rejects typos.
	if err := ValidateDisableList([]string{"exec", "net.dial", "mount", CapKernelLogClear}); err != nil {
		t.Fatalf("ValidateDisableList valid: %v", err)
	}
	if err := ValidateDisableList([]string{"exce"}); err == nil {
		t.Fatal("ValidateDisableList accepted unknown capability typo")
	}

	// FilterCapabilities under readonly must exclude kernel.log_clear.
	ro := FilterCapabilities([]string{CapKernelLog, CapKernelLogClear, CapPing}, PolicyReadOnly, nil)
	for _, c := range ro {
		if c == CapKernelLogClear {
			t.Fatalf("PolicyReadOnly unexpectedly kept %q", CapKernelLogClear)
		}
	}

	// Portable HostErrorToLinuxErrno checks.
	if got := HostErrorToLinuxErrno(os.ErrNotExist); got != LinuxENOENT {
		t.Fatalf("HostErrorToLinuxErrno(ErrNotExist) = %d, want %d", got, LinuxENOENT)
	}
	if got := HostErrorToLinuxErrno(os.ErrExist); got != LinuxEEXIST {
		t.Fatalf("HostErrorToLinuxErrno(ErrExist) = %d, want %d", got, LinuxEEXIST)
	}
	if got := HostErrorToLinuxErrno(os.ErrPermission); got != LinuxEACCES {
		t.Fatalf("HostErrorToLinuxErrno(ErrPermission) = %d, want %d", got, LinuxEACCES)
	}
}

// TestServerBeginCloseDrainJoinsAdmittedRequestReadLoop races concurrent v2
// RPC admissions against Server.BeginClose and verifies that no handler starts
// or runs after the drain channel closes.
func TestServerBeginCloseDrainJoinsAdmittedRequestReadLoop(t *testing.T) {
	for iter := range 128 {
		var drained atomic.Bool
		var active atomic.Int32
		var late atomic.Bool

		handler := &testHandler{
			streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
				active.Add(1)
				defer active.Add(-1)
				if drained.Load() {
					late.Store(true)
				}
				runtime.Gosched()
				if drained.Load() {
					late.Store(true)
				}
				return stream.Reply(PingResponse{Version: ProtocolVersion, SandboxID: "sbx-race", State: "running"})
			},
		}

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("iter %d net.Listen: %v", iter, err)
		}
		reqRead := make(chan struct{})
		var reqReadOnce sync.Once
		ln := &notifyReadListener{
			Listener: rawLn,
			match:    []byte(MethodPing),
			onMatch:  func() { reqReadOnce.Do(func() { close(reqRead) }) },
		}
		srv := NewServer(ln, ServerConfig{
			SandboxID:    "sbx-race",
			Token:        "race-tok",
			Capabilities: []string{CapPing},
			Handler:      handler,
		})
		serveCtx, cancelServe := context.WithCancel(context.Background())
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(serveCtx) }()

		client, err := Dial(context.Background(), DialOptions{
			Endpoint: "tcp://" + rawLn.Addr().String(),
			Token:    "race-tok",
		})
		if err != nil {
			cancelServe()
			<-srv.BeginClose()
			<-serveDone
			t.Fatalf("iter %d Dial: %v", iter, err)
		}

		start := make(chan struct{})
		var reqWG sync.WaitGroup
		for range 16 {
			reqWG.Add(1)
			go func() {
				defer reqWG.Done()
				<-start
				_ = client.Call(context.Background(), MethodPing, nil, nil)
			}()
		}
		close(start)

		select {
		case <-reqRead:
		case <-time.After(3 * time.Second):
			_ = client.Close()
			cancelServe()
			<-srv.BeginClose()
			t.Fatalf("iter %d server never read MethodPing request", iter)
		}

		drain := srv.BeginClose()
		select {
		case <-drain:
		case <-time.After(5 * time.Second):
			_ = client.Close()
			cancelServe()
			t.Fatalf("iter %d BeginClose drain timed out", iter)
		}
		drained.Store(true)
		if got := active.Load(); got != 0 {
			_ = client.Close()
			cancelServe()
			t.Fatalf("iter %d active handlers after drain = %d, want 0", iter, got)
		}
		_ = client.Close()
		reqWG.Wait()
		cancelServe()
		<-serveDone
		if late.Load() {
			t.Fatalf("iter %d handler ran after BeginClose drain closed", iter)
		}
	}
}

type notifyReadListener struct {
	net.Listener
	match   []byte
	onMatch func()
}

func (l *notifyReadListener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &notifyReadConn{Conn: nc, match: l.match, onMatch: l.onMatch}, nil
}

type notifyReadConn struct {
	net.Conn
	match   []byte
	onMatch func()
}

func (c *notifyReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && bytes.Contains(p[:n], c.match) {
		c.onMatch()
	}
	return n, err
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 4),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) dial() net.Conn {
	c, s := net.Pipe()
	select {
	case l.ch <- s:
		return c
	case <-l.closed:
		_ = c.Close()
		_ = s.Close()
		return nil
	}
}

type notifyWriteConn struct {
	net.Conn
	onWrite func()
}

func (c *notifyWriteConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	return c.Conn.Write(p)
}

type legacyClosingReadConn struct {
	net.Conn
	onRead  func()
	once    sync.Once
	mu      sync.Mutex
	written bytes.Buffer
}

func (c *legacyClosingReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.onRead != nil {
		c.once.Do(c.onRead)
	}
	return n, err
}

func (c *legacyClosingReadConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *legacyClosingReadConn) writtenString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.String()
}

func (l *pipeListener) dialNotifyWrite() (net.Conn, <-chan struct{}) {
	c, s := net.Pipe()
	writing := make(chan struct{})
	var once sync.Once
	wrapped := &notifyWriteConn{
		Conn:    s,
		onWrite: func() { once.Do(func() { close(writing) }) },
	}
	select {
	case l.ch <- wrapped:
		return c, writing
	case <-l.closed:
		_ = c.Close()
		_ = s.Close()
		return nil, writing
	}
}

func (l *pipeListener) dialWrapped(wrap func(net.Conn) net.Conn) net.Conn {
	c, s := net.Pipe()
	wrapped := wrap(s)
	select {
	case l.ch <- wrapped:
		return c
	case <-l.closed:
		_ = c.Close()
		_ = s.Close()
		return nil
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case nc := <-l.ch:
		return nc, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "pipe-listener", Net: "unix"}
}

// TestServerBeginCloseAndExpiredShutdownAbortBlockedLegacyV1Response verifies
// that promoted legacy v1 sockets are closed on BeginClose and expired
// Shutdown when the response write blocks, while ordinary graceful Shutdown
// keeps the response writable.
func TestServerBeginCloseAndExpiredShutdownAbortBlockedLegacyV1Response(t *testing.T) {
	sendLegacyReq := func(t *testing.T, nc net.Conn, token string) {
		t.Helper()
		b, err := json.Marshal(LegacyCheckpointRequest{Token: token, Dir: "/tmp/ckpt"})
		if err != nil {
			t.Fatalf("marshal legacy request: %v", err)
		}
		if _, err := nc.Write(append(b, '\n')); err != nil {
			t.Fatalf("write legacy request: %v", err)
		}
	}

	t.Run("BeginClose_aborts_blocked_response", func(t *testing.T) {
		ln := newPipeListener()
		entered := make(chan struct{})
		srv := NewServer(ln, ServerConfig{
			SandboxID:    "sbx-v1-begin",
			Token:        "v1-tok",
			Capabilities: []string{CapCheckpointLocal},
			Handler: &testHandler{
				legacyHandler: func(ctx context.Context, req LegacyCheckpointRequest) error {
					close(entered)
					return nil
				},
			},
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(context.Background()) }()

		clientConn, writing := ln.dialNotifyWrite()
		defer clientConn.Close()
		sendLegacyReq(t, clientConn, "v1-tok")

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleLegacyCheckpoint did not run")
		}
		select {
		case <-writing:
		case <-time.After(3 * time.Second):
			t.Fatal("serveLegacyV1 did not enter response Write")
		}

		drain := srv.BeginClose()
		select {
		case <-drain:
		case <-time.After(1 * time.Second):
			_ = clientConn.Close()
			t.Fatal("BeginClose drain blocked on promoted legacy v1 socket response write")
		}
		<-serveDone
	})

	t.Run("Shutdown_timeout_aborts_blocked_response", func(t *testing.T) {
		ln := newPipeListener()
		entered := make(chan struct{})
		srv := NewServer(ln, ServerConfig{
			SandboxID:    "sbx-v1-shut",
			Token:        "v1-tok",
			Capabilities: []string{CapCheckpointLocal},
			Handler: &testHandler{
				legacyHandler: func(ctx context.Context, req LegacyCheckpointRequest) error {
					close(entered)
					return nil
				},
			},
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(context.Background()) }()

		clientConn, writing := ln.dialNotifyWrite()
		defer clientConn.Close()
		sendLegacyReq(t, clientConn, "v1-tok")

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleLegacyCheckpoint did not run")
		}
		select {
		case <-writing:
		case <-time.After(3 * time.Second):
			t.Fatal("serveLegacyV1 did not enter response Write")
		}

		shutCtx, shutCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer shutCancel()
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Shutdown(shutCtx) }()
		select {
		case err := <-errCh:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Shutdown(100ms) = %v, want context.DeadlineExceeded", err)
			}
		case <-time.After(1 * time.Second):
			_ = clientConn.Close()
			t.Fatal("expired Shutdown blocked on promoted legacy v1 socket response write")
		}
		<-serveDone
	})

	t.Run("Graceful_Shutdown_preserves_writable_response", func(t *testing.T) {
		ln := newPipeListener()
		entered := make(chan struct{})
		release := make(chan struct{})
		srv := NewServer(ln, ServerConfig{
			SandboxID:    "sbx-v1-graceful",
			Token:        "v1-tok",
			Capabilities: []string{CapCheckpointLocal},
			Handler: &testHandler{
				legacyHandler: func(ctx context.Context, req LegacyCheckpointRequest) error {
					close(entered)
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
			},
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(context.Background()) }()

		clientConn := ln.dial()
		defer clientConn.Close()
		sendLegacyReq(t, clientConn, "v1-tok")

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleLegacyCheckpoint did not run")
		}

		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		shutCh := make(chan error, 1)
		go func() { shutCh <- srv.Shutdown(shutCtx) }()

		select {
		case <-ln.closed:
		case <-time.After(3 * time.Second):
			t.Fatal("Shutdown did not close listener before handler release")
		}
		close(release)
		var resp LegacyCheckpointResponse
		if err := json.NewDecoder(clientConn).Decode(&resp); err != nil {
			t.Fatalf("decode graceful legacy response: %v", err)
		}
		if !resp.OK {
			t.Fatalf("graceful legacy response = %+v, want OK=true", resp)
		}
		select {
		case err := <-shutCh:
			if err != nil {
				t.Fatalf("graceful Shutdown = %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("graceful Shutdown did not return after legacy response")
		}
		<-serveDone
	})

	t.Run("LegacyV1_during_Close_rejected_without_handler", func(t *testing.T) {
		ln := newPipeListener()
		var handlerCalls atomic.Int32
		srv := NewServer(ln, ServerConfig{
			SandboxID:    "sbx-v1-closing",
			Token:        "v1-tok",
			Capabilities: []string{CapCheckpointLocal},
			Handler: &testHandler{
				legacyHandler: func(ctx context.Context, req LegacyCheckpointRequest) error {
					handlerCalls.Add(1)
					return nil
				},
			},
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(context.Background()) }()

		drainCh := make(chan (<-chan struct{}), 1)
		var serverSide *legacyClosingReadConn
		clientConn := ln.dialWrapped(func(s net.Conn) net.Conn {
			serverSide = &legacyClosingReadConn{
				Conn: s,
				onRead: func() {
					// Trigger BeginClose after the full valid JSON line is read
					// into bufio.Reader so serveLegacyV1 passes Decode/auth and
					// hits the s.closed promotion guard.
					drainCh <- srv.BeginClose()
				},
			}
			return serverSide
		})
		defer clientConn.Close()

		sendLegacyReq(t, clientConn, "v1-tok")
		var drain <-chan struct{}
		select {
		case drain = <-drainCh:
		case <-time.After(3 * time.Second):
			t.Fatal("server did not read legacy request")
		}
		select {
		case <-drain:
		case <-time.After(3 * time.Second):
			t.Fatal("BeginClose did not drain pre-promotion legacy connection")
		}
		<-serveDone
		if got := handlerCalls.Load(); got != 0 {
			t.Fatalf("legacy handler invoked %d times during Close, want 0", got)
		}
		if got := serverSide.writtenString(); !bytes.Contains([]byte(got), []byte(`"server closing"`)) {
			t.Fatalf("legacy response = %q, want %q from s.closed promotion guard", got, "server closing")
		}
	})
}

// blockOnDataFrameConn stalls Write inside c.raw.Write (while Conn.writeMu is
// held) on the first FrameData frame until Close is called.
type blockOnDataFrameConn struct {
	net.Conn
	stalled     chan struct{}
	closed      chan struct{}
	stallOnce   sync.Once
	closeOnce   sync.Once
	sawDataHead atomic.Bool
}

func (c *blockOnDataFrameConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.closed) })
	return err
}

func (c *blockOnDataFrameConn) Write(p []byte) (int, error) {
	if len(p) == FrameHeaderSize && FrameType(p[0]) == FrameData {
		c.sawDataHead.Store(true)
	} else if c.sawDataHead.Load() {
		c.stallOnce.Do(func() { close(c.stalled) })
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

type blockOnDataListener struct {
	net.Listener
	stalled chan struct{}
}

func (l *blockOnDataListener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &blockOnDataFrameConn{
		Conn:    nc,
		stalled: l.stalled,
		closed:  make(chan struct{}),
	}, nil
}

// TestServerShutdownDoesNotDeadlockOnStalledV2Stream verifies that
// Server.Shutdown respects its context deadline even when a v2 stream handler
// blocks inside c.raw.Write while holding c.writeMu.
func TestServerShutdownDoesNotDeadlockOnStalledV2Stream(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	stalled := make(chan struct{})
	ln := &blockOnDataListener{Listener: rawLn, stalled: stalled}

	srv := NewServer(ln, ServerConfig{
		SandboxID:    "sbx-v2-stalled-shut",
		Token:        "v2-tok",
		Capabilities: []string{CapCheckpointStream},
		Handler: &testHandler{
			streamHandler: func(ctx context.Context, stream *Stream, _ RequestEnvelope, _ []int) error {
				if err := stream.SendResponse(CheckpointStreamResponse{}); err != nil {
					return err
				}
				return stream.WriteData(ctx, ChannelGeneric, bytes.Repeat([]byte("x"), 1024), false)
			},
		},
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(context.Background()) }()

	client, err := Dial(context.Background(), DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    "v2-tok",
	})
	if err != nil {
		_ = srv.Close()
		<-serveDone
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	st, err := client.OpenStream(context.Background(), MethodCheckpointStream, CheckpointStreamRequest{LeaveRunning: true})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	if err := st.WaitResponse(context.Background(), nil); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}

	select {
	case <-stalled:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler did not stall in FrameData Write")
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer shutCancel()
	shutCh := make(chan error, 1)
	go func() { shutCh <- srv.Shutdown(shutCtx) }()
	select {
	case err := <-shutCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown(150ms) = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Shutdown deadlocked on stalled v2 stream holding writeMu")
	}
	<-serveDone
}

// TestClientCloseCancelsOpenServerStream closes client streams in each
// lifecycle state and verifies whether the server stream receives a cancel.
func TestClientCloseCancelsOpenServerStream(t *testing.T) {
	for _, tc := range []struct {
		name       string
		noResponse bool
		serve      func(*Stream) error
		finish     func(context.Context, *Stream) error
		wantCancel bool
		wantTail   bool
	}{
		{
			name:       "before_response",
			noResponse: true,
			wantCancel: true,
		},
		{
			name:       "open_stream",
			serve:      func(s *Stream) error { return s.SendResponse(nil) },
			wantCancel: true,
		},
		{
			name:  "terminal_response",
			serve: func(s *Stream) error { return s.Reply(nil) },
		},
		{
			name: "peer_closed_channel",
			serve: func(s *Stream) error {
				if err := s.SendResponse(nil); err != nil {
					return err
				}
				return s.CloseChannel(ChannelGeneric)
			},
			finish: func(ctx context.Context, s *Stream) error {
				if _, err := s.ReadData(ctx, ChannelGeneric, make([]byte, 1)); !errors.Is(err, io.EOF) {
					return fmt.Errorf("client read = %v; want EOF", err)
				}
				return nil
			},
			wantCancel: true,
		},
		{
			name: "channel_closed_both_ways",
			serve: func(s *Stream) error {
				if err := s.SendResponse(nil); err != nil {
					return err
				}
				return s.CloseChannel(ChannelGeneric)
			},
			finish: func(ctx context.Context, s *Stream) error {
				if err := s.WriteData(ctx, ChannelGeneric, []byte("tail"), false); err != nil {
					return err
				}
				if err := s.CloseChannel(ChannelGeneric); err != nil {
					return err
				}
				if _, err := s.ReadData(ctx, ChannelGeneric, make([]byte, 1)); !errors.Is(err, io.EOF) {
					return fmt.Errorf("client read = %v; want EOF", err)
				}
				return nil
			},
			wantTail: true,
		},
		{
			name: "server_closed_events_after_peer_data_eof",
			serve: func(s *Stream) error {
				if err := s.SendResponse(nil); err != nil {
					return err
				}
				if err := s.CloseChannel(ChannelStdout); err != nil {
					return err
				}
				return s.SendFinalEvent(s.Context(), "exec.exit", map[string]int{"exit_code": 0})
			},
			finish: func(ctx context.Context, s *Stream) error {
				if err := s.WriteData(ctx, ChannelStdin, []byte("in"), false); err != nil {
					return err
				}
				if _, err := s.ReadData(ctx, ChannelStdout, make([]byte, 1)); !errors.Is(err, io.EOF) {
					return fmt.Errorf("stdout read = %v; want EOF", err)
				}
				if _, err := s.RecvEvent(ctx); err != nil {
					return fmt.Errorf("recv final event: %w", err)
				}
				return nil
			},
		},
		{
			name: "multi_channel_partial_close_still_cancels",
			serve: func(s *Stream) error {
				if err := s.SendResponse(nil); err != nil {
					return err
				}
				return s.CloseChannel(ChannelGeneric)
			},
			finish: func(ctx context.Context, s *Stream) error {
				if err := s.CloseChannel(ChannelGeneric); err != nil {
					return err
				}
				if _, err := s.ReadData(ctx, ChannelGeneric, make([]byte, 1)); !errors.Is(err, io.EOF) {
					return fmt.Errorf("generic read = %v; want EOF", err)
				}
				return s.WriteData(ctx, ChannelStdin, []byte("open"), false)
			},
			wantCancel: true,
		},
		{
			name: "closed_channel_with_open_event_stream_still_cancels",
			serve: func(s *Stream) error {
				if err := s.SendResponse(nil); err != nil {
					return err
				}
				if err := s.SendEvent(s.Context(), "tick", nil); err != nil {
					return err
				}
				return s.CloseChannel(ChannelGeneric)
			},
			finish: func(ctx context.Context, s *Stream) error {
				if _, err := s.RecvEvent(ctx); err != nil {
					return fmt.Errorf("recv tick event: %w", err)
				}
				if err := s.CloseChannel(ChannelGeneric); err != nil {
					return err
				}
				if _, err := s.ReadData(ctx, ChannelGeneric, make([]byte, 1)); !errors.Is(err, io.EOF) {
					return fmt.Errorf("generic read = %v; want EOF", err)
				}
				return nil
			},
			wantCancel: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			clientRaw, serverRaw := net.Pipe()
			requests := make(chan *Stream, 1)
			server := newConn(serverRaw, nil, DefaultMaxFrameBytes, true, false, func(req incomingRequest) {
				requests <- req.stream
			})
			client := &Client{conn: newConn(clientRaw, nil, DefaultMaxFrameBytes, false, false, nil)}
			server.startReadLoop()
			client.conn.startReadLoop()
			defer func() {
				_ = client.Close()
				_ = server.Close()
			}()

			cs, err := client.OpenStream(ctx, MethodNetDial, NetDialRequest{GuestPort: 1})
			if err != nil {
				t.Fatal(err)
			}
			ss := <-requests
			if tc.serve != nil {
				if err := tc.serve(ss); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.noResponse {
				if err := cs.WaitResponse(ctx, nil); err != nil {
					t.Fatal(err)
				}
			}
			if tc.finish != nil {
				if err := tc.finish(ctx, cs); err != nil {
					t.Fatal(err)
				}
			}
			cs.Close()
			// The server reads frames in order, so the pong follows any cancel.
			if err := client.Ping(ctx); err != nil {
				t.Fatal(err)
			}
			if canceled := ss.Context().Err() != nil; canceled != tc.wantCancel {
				t.Fatalf("server stream canceled = %v after client Close; want %v", canceled, tc.wantCancel)
			}
			if tc.wantTail {
				data, err := io.ReadAll(ss.ChannelReader(ctx, ChannelGeneric))
				if err != nil || string(data) != "tail" {
					t.Fatalf("server read = %q, %v; want tail", data, err)
				}
			}
		})
	}
}

type failWriteConn struct {
	net.Conn
	writes atomic.Int32
	err    error
}

func (c *failWriteConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return 0, c.err
}

// TestClientCallSendsNoCancelAfterTerminalResponse runs many unary calls and
// verifies that no server stream sees a cancel after its terminal response.
// The race it guards is short, so it needs many calls to fail reliably.
func TestClientCallSendsNoCancelAfterTerminalResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	clientRaw, serverRaw := net.Pipe()
	requests := make(chan *Stream, 1)
	server := newConn(serverRaw, nil, DefaultMaxFrameBytes, true, false, func(req incomingRequest) {
		requests <- req.stream
	})
	client := &Client{conn: newConn(clientRaw, nil, DefaultMaxFrameBytes, false, false, nil)}
	server.startReadLoop()
	client.conn.startReadLoop()
	defer func() {
		_ = client.Close()
		_ = server.Close()
	}()

	for i := range 2000 {
		callErr := make(chan error, 1)
		go func() { callErr <- client.Call(ctx, MethodPing, nil, nil) }()
		var ss *Stream
		select {
		case ss = <-requests:
		case err := <-callErr:
			t.Fatalf("call %d returned before the server saw it: %v", i, err)
		}
		if err := ss.Reply(nil); err != nil {
			t.Fatal(err)
		}
		if err := <-callErr; err != nil {
			t.Fatal(err)
		}
		// The server reads frames in order, so the pong follows any cancel.
		if err := client.Ping(ctx); err != nil {
			t.Fatal(err)
		}
		if err := ss.Context().Err(); err != nil {
			t.Fatalf("call %d: server stream canceled after its terminal response", i)
		}
		ss.Close()
	}
}

// TestStreamCloseFrameGuarantees verifies wire-level cancel frame invariants.
// Failed OpenStream writes, server closes, and post-cancel closes emit no
// cancel, while concurrent Cancel and Close emit one frame.
func TestStreamCloseFrameGuarantees(t *testing.T) {
	readFrames := func(t *testing.T, peer net.Conn) chan Frame {
		t.Helper()
		frames := make(chan Frame, 8)
		go func() {
			defer close(frames)
			for {
				f, err := ReadFrame(peer, DefaultMaxFrameBytes)
				if err != nil {
					return
				}
				frames <- f
			}
		}()
		return frames
	}

	t.Run("open_stream_write_failure_sends_no_cancel", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer raw.Close()
		defer peer.Close()
		fc := &failWriteConn{Conn: raw, err: errors.New("write failed")}
		client := &Client{conn: newConn(fc, nil, DefaultMaxFrameBytes, false, false, nil)}
		if _, err := client.OpenStream(t.Context(), MethodPing, nil); err == nil {
			t.Fatal("OpenStream succeeded on failing transport")
		}
		if got := fc.writes.Load(); got != 1 {
			t.Fatalf("transport Write count = %d, want 1 (no FrameCancel after failed FrameRequest)", got)
		}
	})

	t.Run("server_close_sends_no_cancel", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close()
		frames := readFrames(t, peer)
		conn := newConn(raw, nil, DefaultMaxFrameBytes, true, false, nil)
		s := newStream(t.Context(), conn, 1)
		conn.mu.Lock()
		conn.streams[1] = s
		conn.mu.Unlock()
		s.Close()
		_ = conn.Close()
		for f := range frames {
			if f.Type == FrameCancel {
				t.Fatalf("server Stream.Close emitted unexpected FrameCancel: %+v", f)
			}
		}
	})

	t.Run("close_after_received_cancel_sends_no_echo", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close()
		frames := readFrames(t, peer)
		conn := newConn(raw, nil, DefaultMaxFrameBytes, false, false, nil)
		s, err := conn.allocStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		s.abort(ErrStreamClosed)
		s.Close()
		_ = conn.Close()
		for f := range frames {
			if f.Type == FrameCancel {
				t.Fatalf("Close after abort emitted unexpected FrameCancel: %+v", f)
			}
		}
	})

	t.Run("cancel_and_close_emit_at_most_one_cancel", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close()
		frames := readFrames(t, peer)
		conn := newConn(raw, nil, DefaultMaxFrameBytes, false, false, nil)
		s, err := conn.allocStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.Cancel(errors.New("stop"))
		}()
		go func() {
			defer wg.Done()
			s.Close()
		}()
		wg.Wait()
		_ = conn.Close()
		cancels := 0
		for f := range frames {
			if f.Type == FrameCancel {
				cancels++
			}
		}
		if cancels != 1 {
			t.Fatalf("concurrent Cancel and Close emitted %d FrameCancel frames, want 1", cancels)
		}
	})
}

// TestConnCloseDoesNotWaitForBlockedStreamClose closes a connection while a
// stream Close is blocked writing its cancel to a peer that stopped reading.
func TestConnCloseDoesNotWaitForBlockedStreamClose(t *testing.T) {
	raw, peer := net.Pipe()
	defer peer.Close()
	conn := newConn(raw, nil, DefaultMaxFrameBytes, false, false, nil)
	s, err := conn.allocStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		s.Close()
	}()
	// net.Pipe holds the cancel write until the peer reads all of it.
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var first [1]byte
	if _, err := io.ReadFull(peer, first[:]); err != nil {
		t.Fatal(err)
	}
	if FrameType(first[0]) != FrameCancel {
		t.Fatalf("first wire byte = %#x, want FrameCancel (%#x)", first[0], FrameCancel)
	}
	// Verify a concurrent abort does not block on closeOnce while Close writes.
	aborted := make(chan struct{})
	go func() {
		defer close(aborted)
		s.abort(ErrConnClosed)
	}()
	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("Stream.abort blocked on closeOnce while Close wrote FrameCancel")
	}
	connClosed := make(chan struct{})
	go func() {
		defer close(connClosed)
		_ = conn.Close()
	}()
	select {
	case <-connClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("Conn.Close waited for a stream Close blocked on its cancel write")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Stream.Close did not return after Conn.Close unblocked the pipe")
	}
}
