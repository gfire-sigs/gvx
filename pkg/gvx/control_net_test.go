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

package gvx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func TestCheckpointEndsOpenNetDialTunnel(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mode         NetworkMode
		stream       bool
		leaveRunning bool
		rxBPS        uint64
	}{
		{"stream_nat_leave_running", NetModeNAT, true, true, 0},
		{"stream_nat_stop", NetModeNAT, true, false, 0},
		{"stream_none_leave_running", NetModeNone, true, true, 0},
		{"dir_nat_leave_running", NetModeNAT, false, true, 0},
		{"dir_nat_stop", NetModeNAT, false, false, 0},
		{"stream_shaped_leave_running", NetModeNAT, true, true, 8000},
		{"dir_shaped_leave_running", NetModeNAT, false, true, 8000},
		{"dir_shaped_stop", NetModeNAT, false, false, 8000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testCheckpointEndsOpenNetDialTunnel(t, tc.mode, tc.stream, tc.leaveRunning, tc.rxBPS)
		})
	}
}

func testCheckpointEndsOpenNetDialTunnel(t *testing.T, mode NetworkMode, stream, leaveRunning bool, rxBPS uint64) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	cfg := Config{
		Name:             "net-dial-ckpt",
		OCIImage:         imgRef,
		OCICacheDir:      cacheDir,
		RegistryBaseURL:  regURL,
		NetworkMode:      mode,
		NetworkBandwidth: netbackend.BandwidthRates{RXBPS: rxBPS},
	}
	if !stream {
		cfg.CheckpointDir = t.TempDir()
	}
	rs := startControlTestSandbox(t, cfg)
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	st := guestStack(rs.sb)

	tunnel, guest := dialGuestEcho(ctx, t, rs.client, st, 18081)
	if rxBPS != 0 {
		holdWriteInShaper(ctx, t, tunnel, guest)
	}
	var bundle io.Reader
	if stream {
		ckpt, err := rs.client.OpenStream(ctx, control.MethodCheckpointStream, control.CheckpointStreamRequest{LeaveRunning: leaveRunning})
		if err != nil {
			t.Fatal(err)
		}
		defer ckpt.Close()
		if err := ckpt.WaitResponse(ctx, nil); err != nil {
			t.Fatalf("checkpoint_stream with an open net.dial tunnel: %v", err)
		}
		bundle = ckpt.ChannelReader(ctx, control.ChannelGeneric)
	} else if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: leaveRunning}); err != nil {
		t.Fatalf("Checkpoint with an open net.dial tunnel: %v", err)
	}
	var b [1]byte
	if n, err := tunnel.ReadData(ctx, control.ChannelGeneric, b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("tunnel read after checkpoint = %d bytes, %v; want EOF", n, err)
	}
	if bundle != nil {
		if data, err := io.ReadAll(bundle); err != nil || len(data) == 0 {
			t.Fatalf("checkpoint_stream bundle = %d bytes, %v", len(data), err)
		}
	}
	if leaveRunning {
		dialGuestEcho(ctx, t, rs.client, st, 18082)
	}
}

// TestCheckpointStreamResumesNetDialBeforeTransfer dials a new net.dial tunnel
// while a leave-running checkpoint stream still transfers its bundle. The save
// already ended, so the dial must succeed instead of failing with BUSY.
func TestCheckpointStreamResumesNetDialBeforeTransfer(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	cfg := Config{
		Name:            "net-dial-ckpt-stream-resume",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
	}
	rs := startControlTestSandbox(t, cfg)
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	st := guestStack(rs.sb)

	tunnel, _ := dialGuestEcho(ctx, t, rs.client, st, 18081)

	ckpt, err := rs.client.OpenStream(ctx, control.MethodCheckpointStream, control.CheckpointStreamRequest{LeaveRunning: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ckpt.Close()
	if err := ckpt.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("checkpoint_stream with an open net.dial tunnel: %v", err)
	}
	// The save ended before the transfer, so a new dial must succeed while
	// the bundle still transfers.
	dialGuestEcho(ctx, t, rs.client, st, 18082)

	var b [1]byte
	if n, err := tunnel.ReadData(ctx, control.ChannelGeneric, b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("tunnel read after checkpoint = %d bytes, %v; want EOF", n, err)
	}
	if data, err := io.ReadAll(ckpt.ChannelReader(ctx, control.ChannelGeneric)); err != nil || len(data) == 0 {
		t.Fatalf("checkpoint_stream bundle = %d bytes, %v", len(data), err)
	}
}

// holdWriteInShaper sends client bytes into tunnel and verifies that none
// reach guest, so the relay waits for receive bandwidth.
func holdWriteInShaper(ctx context.Context, t *testing.T, tunnel *control.Stream, guest net.Conn) {
	t.Helper()
	if err := tunnel.WriteData(ctx, control.ChannelGeneric, make([]byte, 64<<10), false); err != nil {
		t.Fatal(err)
	}
	if err := guest.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err := guest.Read(make([]byte, 1))
	if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
		t.Fatalf("guest read under the receive limit = %d bytes, %v; want a timeout", n, err)
	}
}

// TestNetDialRefusedByCheckpointDrainIsBusy dials while a checkpoint drains
// the guest TCP connections.
func TestNetDialRefusedByCheckpointDrainIsBusy(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "net-dial-busy",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if err := rs.sb.guestTCP.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	for _, req := range []control.NetDialRequest{
		{GuestIP: "127.0.0.1", GuestPort: 18084},
		{GuestIP: "", GuestPort: 18084},
	} {
		tunnel, err := rs.client.OpenStream(ctx, control.MethodNetDial, req)
		if err != nil {
			t.Fatal(err)
		}
		if err := tunnel.WaitResponse(ctx, nil); !control.IsCode(err, control.CodeBusy) {
			tunnel.Close()
			t.Fatalf("net.dial(%q) during a checkpoint drain = %v; want BUSY", req.GuestIP, err)
		}
		tunnel.Close()
	}
	rs.sb.guestTCP.Resume()
	dialGuestEcho(ctx, t, rs.client, guestStack(rs.sb), 18084)
}

// TestCheckpointStreamLeaveRunningExitDoesNotClobberLaterDrain verifies that a
// leave-running CheckpointStream finishing its transfer does not call
// guestTCP.Resume and clear a later checkpoint drain.
func TestCheckpointStreamLeaveRunningExitDoesNotClobberLaterDrain(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "net-dial-ckpt-stream-race",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	inStream := make(chan struct{})
	releaseStream := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- rs.sb.checkpointStreamRun(ctx, CheckpointOptions{LeaveRunning: true}, func(_ []byte, _, _, _ *chunkFile) error {
			close(inStream)
			<-releaseStream
			return nil
		})
	}()
	select {
	case <-inStream:
	case err := <-done:
		t.Fatalf("checkpointStreamRun returned early: %v", err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for streamFn: %v", ctx.Err())
	}

	// Simulate a second checkpoint entering its drain while the first still transfers.
	if err := rs.sb.guestTCP.Drain(ctx); err != nil {
		close(releaseStream)
		<-done
		t.Fatalf("second Drain: %v", err)
	}
	defer rs.sb.guestTCP.Resume()

	// Let the first checkpoint stream return completely.
	close(releaseStream)
	if err := <-done; err != nil {
		t.Fatalf("checkpointStreamRun: %v", err)
	}

	// The second drain must still hold: net.dial must fail with BUSY.
	tunnel, err := rs.client.OpenStream(ctx, control.MethodNetDial, control.NetDialRequest{GuestIP: "127.0.0.1", GuestPort: 18087})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if err := tunnel.WaitResponse(ctx, nil); !control.IsCode(err, control.CodeBusy) {
		t.Fatalf("net.dial while second drain is active = %v; want BUSY", err)
	}
}

// TestCheckpointShapedNetDialDoesNotStallSubsequentRX verifies that draining a
// shaped net.dial tunnel cancels its RX pump so later tunnels do not wait
// behind drained bytes.
func TestCheckpointShapedNetDialDoesNotStallSubsequentRX(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:             "net-dial-shaped-rx",
		OCIImage:         imgRef,
		OCICacheDir:      cacheDir,
		RegistryBaseURL:  regURL,
		NetworkMode:      NetModeNAT,
		CheckpointDir:    t.TempDir(),
		NetworkBandwidth: netbackend.BandwidthRates{RXBPS: 8000},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	st := guestStack(rs.sb)

	tunnel1, guest1 := dialGuestEcho(ctx, t, rs.client, st, 18088)
	holdWriteInShaper(ctx, t, tunnel1, guest1)

	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}

	tunnel2, guest2 := dialGuestEcho(ctx, t, rs.client, st, 18089)
	if err := tunnel2.WriteData(ctx, control.ChannelGeneric, []byte("ok"), false); err != nil {
		t.Fatal(err)
	}
	if err := guest2.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got [2]byte
	if _, err := io.ReadFull(guest2, got[:]); err != nil || string(got[:]) != "ok" {
		t.Fatalf("guest2 RX after drained shaped tunnel = %q, %v; want ok", got, err)
	}
}

// TestCheckpointShapedNetDialDoesNotStallSubsequentTX verifies that draining a
// shaped net.dial tunnel cancels its TX pump so later tunnels do not wait
// behind drained bytes.
func TestCheckpointShapedNetDialDoesNotStallSubsequentTX(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:             "net-dial-shaped-tx",
		OCIImage:         imgRef,
		OCICacheDir:      cacheDir,
		RegistryBaseURL:  regURL,
		NetworkMode:      NetModeNAT,
		CheckpointDir:    t.TempDir(),
		NetworkBandwidth: netbackend.BandwidthRates{TXBPS: 8000},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	st := guestStack(rs.sb)

	tunnel1, guest1 := dialGuestEcho(ctx, t, rs.client, st, 18090)
	payload := make([]byte, 64<<10)
	if _, err := guest1.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Drain any initial burst credit until the TX pump parks in the shaper.
	buf := make([]byte, 4096)
	var received int
	for {
		rctx, rcancel := context.WithTimeout(ctx, 250*time.Millisecond)
		n, err := tunnel1.ReadData(rctx, control.ChannelGeneric, buf)
		rcancel()
		received += n
		if errors.Is(err, context.DeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatalf("tunnel1 read under TX limit after %d bytes: %v", received, err)
		}
		if received >= len(payload) {
			t.Fatalf("tunnel1 received all %d bytes without hitting TX limit", received)
		}
	}

	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}

	fastCtx, fastCancel := context.WithTimeout(ctx, 3*time.Second)
	defer fastCancel()
	tunnel2, guest2 := dialGuestEcho(fastCtx, t, rs.client, st, 18091)
	if _, err := guest2.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var got [2]byte
	if _, err := io.ReadFull(tunnel2.ChannelReader(fastCtx, control.ChannelGeneric), got[:]); err != nil || string(got[:]) != "ok" {
		t.Fatalf("tunnel2 TX after drained shaped tunnel = %q, %v; want ok", got, err)
	}
}

func TestCheckpointGuestTCPDrainTimeoutIsBusy(t *testing.T) {
	err := fmt.Errorf("%w: %w", ErrCheckpointNATTunnelActive, context.DeadlineExceeded)
	if got := mapControlErr(err); !control.IsCode(got, control.CodeBusy) {
		t.Fatalf("mapControlErr(%v) = %v; want BUSY", err, got)
	}
}

func TestCheckpointRPCDrainTimeoutIsBusy(t *testing.T) {
	err := fmt.Errorf("quiesce rpcfs mount: %w", linuxerr.EBUSY)
	if got := mapControlErr(err); !control.IsCode(got, control.CodeBusy) {
		t.Fatalf("mapControlErr(%v) = %v; want BUSY", err, got)
	}
}

func TestCheckpointPublishedUDPActiveIsBusy(t *testing.T) {
	if got := mapControlErr(ErrCheckpointPublishedUDPActive); !control.IsCode(got, control.CodeBusy) {
		t.Fatalf("mapControlErr(%v) = %v; want BUSY", ErrCheckpointPublishedUDPActive, got)
	}
}

// TestCheckpointIgnoresStalledNetDialClient stops reading a tunnel client's
// control socket after the guest fills the tunnel. The relay blocks without a
// write deadline, yet checkpoint must still finish and end the tunnel.
func TestCheckpointIgnoresStalledNetDialClient(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "net-dial-stall",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
		CheckpointDir:   t.TempDir(),
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	raw, err := net.Dial(rs.ep.Network, rs.ep.Address)
	if err != nil {
		t.Fatal(err)
	}
	conn := &stallConn{Conn: raw, release: make(chan struct{})}
	unstall := sync.OnceFunc(func() {
		close(conn.release)
		_ = raw.Close()
	})
	t.Cleanup(unstall)
	client, err := control.DialConn(ctx, conn, control.DialOptions{Token: rs.ep.Token})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	_, guest := dialGuestEcho(ctx, t, client, guestStack(rs.sb), 18083)
	conn.stalled.Store(true)
	fillUntilBlocked(t, guest)
	checkpointWithin(ctx, t, rs.sb, unstall)
	if err := guest.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// The relay end holds unread guest bytes, so closing it resets the guest end.
	n, err := guest.Read(make([]byte, 1))
	if ope, ok := errors.AsType[*net.OpError](err); n != 0 || !ok || ope.Err.Error() != (&tcpip.ErrConnectionReset{}).String() {
		t.Fatalf("guest read after checkpoint = %d bytes, %v; want a connection reset", n, err)
	}
}

// TestCheckpointEndsNetDialTunnelBlockedInGuestWrite fills a tunnel toward a
// guest end that never reads, so the relay waits in a write on the guest
// Netstack when the checkpoint starts.
func TestCheckpointEndsNetDialTunnelBlockedInGuestWrite(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "net-dial-write",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
		CheckpointDir:   t.TempDir(),
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	tunnel, guest := dialGuestEcho(ctx, t, rs.client, guestStack(rs.sb), 18085)
	chunk := make([]byte, 64<<10)
	for written := 0; ; written += len(chunk) {
		if written >= 64<<20 {
			t.Fatal("the tunnel took 64 MiB without blocking")
		}
		wctx, wcancel := context.WithTimeout(ctx, 250*time.Millisecond)
		err := tunnel.WriteData(wctx, control.ChannelGeneric, chunk, false)
		wcancel()
		if errors.Is(err, context.DeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	checkpointWithin(ctx, t, rs.sb, func() { _ = guest.Close() })
}

// TestNetDialClientCloseEndsGuestConnection closes the client side of a
// net.dial stream and expects the guest connection to end.
func TestNetDialClientCloseEndsGuestConnection(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "net-dial-close",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	tunnel, guest := dialGuestEcho(ctx, t, rs.client, guestStack(rs.sb), 18092)
	tunnel.Close()
	if err := guest.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := guest.Read(make([]byte, 1))
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatal("the guest connection stayed open 5 s after the client closed the net.dial stream")
	}
	if n != 0 || err == nil {
		t.Fatalf("guest read after the client closed the stream = %d bytes, %v; want EOF or reset", n, err)
	}
}

// TestNetDialClientCloseAfterHalfClosesKeepsQueuedBytes closes the client
// stream after both sides half-closed while the receive limit still holds
// client bytes in the sandbox. The guest must receive every byte.
func TestNetDialClientCloseAfterHalfClosesKeepsQueuedBytes(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:             "net-dial-close-half",
		OCIImage:         imgRef,
		OCICacheDir:      cacheDir,
		RegistryBaseURL:  regURL,
		NetworkMode:      NetModeNAT,
		NetworkBandwidth: netbackend.BandwidthRates{RXBPS: 1_000_000},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	tunnel, guest := dialGuestEcho(ctx, t, rs.client, guestStack(rs.sb), 18093)
	if err := guest.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := tunnel.ReadData(ctx, control.ChannelGeneric, make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("tunnel read after the guest half-closed = %d bytes, %v; want EOF", n, err)
	}
	tail := make([]byte, 256<<10)
	for i := range tail {
		tail[i] = byte(i)
	}
	if err := tunnel.WriteData(ctx, control.ChannelGeneric, tail, false); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.CloseChannel(control.ChannelGeneric); err != nil {
		t.Fatal(err)
	}
	tunnel.Close()
	if err := guest.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(guest)
	if err != nil || !bytes.Equal(got, tail) {
		t.Fatalf("guest read %d of %d bytes, %v; want all bytes and EOF", len(got), len(tail), err)
	}
}

// checkpointWithin runs a checkpoint that leaves sb running and fails when it
// takes longer than 10 seconds. unblock releases whatever held the checkpoint,
// so the failing test can end.
func checkpointWithin(ctx context.Context, t *testing.T, sb *Sandbox, unblock func()) {
	t.Helper()
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Checkpoint: %v", err)
		}
	case <-time.After(10 * time.Second):
		unblock()
		err := <-done
		t.Fatalf("Checkpoint returned %v after %v, only once the test released the relay", err, time.Since(start))
	}
}

// stallConn stops passing control frames to the client once stalled is set,
// until release closes.
type stallConn struct {
	net.Conn
	stalled atomic.Bool
	release chan struct{}
}

func (c *stallConn) Read(p []byte) (int, error) {
	if c.stalled.Load() {
		<-c.release
		return 0, net.ErrClosed
	}
	return c.Conn.Read(p)
}

// fillUntilBlocked writes into conn until a write waits past its deadline, so
// every buffer between conn and its reader is full. The timed-out write
// unregisters its waiter, so no test goroutine waits on the guest Netstack.
func fillUntilBlocked(t *testing.T, conn net.Conn) {
	t.Helper()
	chunk := make([]byte, 64<<10)
	for written := 0; written < 64<<20; written += len(chunk) {
		if err := conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		_, err := conn.Write(chunk)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("the tunnel took 64 MiB without blocking")
}

func guestStack(sb *Sandbox) *stack.Stack {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.netStack
}

// dialGuestEcho opens a net.dial tunnel to a one-shot listener on the guest
// loopback and returns once one byte crossed it. It returns the tunnel and the
// guest end. The guest end never reads, so only the relay waits on the guest
// Netstack.
func dialGuestEcho(ctx context.Context, t *testing.T, client *control.Client, st *stack.Stack, port uint16) (*control.Stream, net.Conn) {
	t.Helper()
	var tunnel *control.Stream
	guest := acceptGuestTCP(ctx, t, st, tcpip.FullAddress{
		NIC:  netbackend.LoopbackNICID,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: port,
	}, func() {
		var err error
		tunnel, err = client.OpenStream(ctx, control.MethodNetDial, control.NetDialRequest{GuestIP: "127.0.0.1", GuestPort: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(tunnel.Close)
		if err := tunnel.WaitResponse(ctx, nil); err != nil {
			t.Fatalf("net.dial port %d: %v", port, err)
		}
	})
	if _, err := guest.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(tunnel.ChannelReader(ctx, control.ChannelGeneric), b[:]); err != nil || b[0] != 'x' {
		t.Fatalf("tunnel read on port %d = %q, %v; want x", port, b, err)
	}
	return tunnel, guest
}

// acceptGuestTCP listens on addr in the guest Netstack, runs connect, and
// returns the one connection it accepts. It fails t when no connection arrives
// within 10 seconds or before ctx ends. The listener closes before the return,
// so no Accept call waits on the guest Netstack afterward.
func acceptGuestTCP(ctx context.Context, t *testing.T, st *stack.Stack, addr tcpip.FullAddress, connect func()) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ln, err := gonet.ListenTCP(st, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		defer close(accepted)
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	defer func() {
		_ = ln.Close()
		select {
		case c, ok := <-accepted:
			if ok {
				_ = c.Close()
			}
		case <-time.After(10 * time.Second):
			t.Errorf("Accept on guest port %d still waits after the listener closed", addr.Port)
		}
	}()
	connect()
	select {
	case guest, ok := <-accepted:
		if !ok {
			t.Fatalf("Accept on guest port %d failed", addr.Port)
		}
		t.Cleanup(func() { _ = guest.Close() })
		return guest
	case <-ctx.Done():
		t.Fatalf("guest port %d accepted no connection: %v", addr.Port, context.Cause(ctx))
		return nil
	}
}
