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
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// fifoOpenProbeSource is a guest that blocks one task in the kernel: it opens
// a FIFO that has no writer for reading, which blocks until a writer appears.
// It prints "ready" first.
const fifoOpenProbeSource = `package main

import (
	"fmt"
	"os"
	"syscall"
)

const fifoPath = "/tmp/gvx-close-fifo"

func main() {
	_ = os.MkdirAll("/tmp", 0o777)
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "mkfifo: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ready")
	f, err := os.OpenFile(fifoPath, os.O_RDONLY, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open fifo: %v\n", err)
		os.Exit(1)
	}
	f.Close()
}
`

func buildGuestFIFOOpenProbeELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module fifoprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(fifoOpenProbeSource), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "fifoprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest fifoprobe: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read fifoprobe: %v", err)
	}
	return data
}

// TestSandboxCloseDuringRunTeardownWaitsForRun cancels Run while a guest task
// is blocked in a FIFO open, and calls Close concurrently with the Run
// teardown. Close must not destroy the backing MemoryFile, the platform, or
// the mounts until Run returns.
func TestSandboxCloseDuringRunTeardownWaitsForRun(t *testing.T) {
	requireCheckpointGuestBackend(t)
	probe := buildGuestFIFOOpenProbeELF(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/fifoprobe", Data: probe, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/fifoprobe"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	runCh := make(chan error, 1)
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 30*time.Second)

	// Let the guest enter the blocking FIFO open.
	time.Sleep(200 * time.Millisecond)

	// Start the Run teardown and close the sandbox concurrently.
	cancelRun()
	closeErr := make(chan error, 1)
	go func() { closeErr <- sb.Close() }()
	select {
	case err := <-closeErr:
		select {
		case <-sb.runDone:
		default:
			t.Fatal("Close returned before Run finished its teardown, so it destroyed the MemoryFile under the running kernel")
		}
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Close did not return")
	}
	select {
	case <-runCh:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after Close")
	}
}

type stalledStreamWriter struct {
	writes      atomic.Int32
	enterOnce   sync.Once
	entered     chan struct{}
	releaseOnce sync.Once
	release     chan struct{}
}

func newStalledStreamWriter() *stalledStreamWriter {
	return &stalledStreamWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (w *stalledStreamWriter) Write(p []byte) (int, error) {
	n := w.writes.Add(1)
	if n == 1 {
		w.enterOnce.Do(func() { close(w.entered) })
		<-w.release
	}
	return len(p), nil
}

func (w *stalledStreamWriter) unblock() {
	w.releaseOnce.Do(func() { close(w.release) })
}

// TestSandboxCloseTimesOutDuringStalledCheckpointStreamAndAbortsBetweenWrites
// stalls CheckpointStream(LeaveRunning=false) on its first writer call, runs
// concurrent Close calls, verifies timeout and retained resources, unblocks
// the stalled write to verify early abort before remaining tar writes, and
// retries Close cleanly.
func TestSandboxCloseTimesOutDuringStalledCheckpointStreamAndAbortsBetweenWrites(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sb.extStopTimeout = 100 * time.Millisecond

	mf := sb.memFile
	backing := mf.File()
	innerPlat := sb.plat
	var platCloses atomic.Int32
	sb.plat = memoryLifetimePlatform{
		Platform: innerPlat,
		close: func() error {
			platCloses.Add(1)
			if closer, ok := innerPlat.(io.Closer); ok {
				return closer.Close()
			}
			return nil
		},
	}

	w := newStalledStreamWriter()
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	t.Cleanup(func() {
		w.unblock()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	streamErrCh := make(chan error, 1)
	go func() {
		streamErrCh <- sb.CheckpointStream(context.Background(), CheckpointOptions{LeaveRunning: false}, w)
	}()
	select {
	case <-w.entered:
	case err := <-streamErrCh:
		t.Fatalf("CheckpointStream exited before entering writer: %v (stderr=%q)", err, stderr.String())
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for CheckpointStream to enter writer (stderr=%q)", stderr.String())
	}

	// Launch two concurrent Close calls while CheckpointStream holds ckptMu.
	closeStart := make(chan struct{})
	closeErr1 := make(chan error, 1)
	closeErr2 := make(chan error, 1)
	go func() {
		<-closeStart
		closeErr1 <- sb.Close()
	}()
	go func() {
		<-closeStart
		closeErr2 <- sb.Close()
	}()
	close(closeStart)

	for i, ch := range []chan error{closeErr1, closeErr2} {
		select {
		case err := <-ch:
			if err == nil || !strings.Contains(err.Error(), "did not exit within") {
				t.Fatalf("concurrent Close[%d] = %v, want stop timeout error", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("concurrent Close[%d] hung past stopTimeout while CheckpointStream held ckptMu", i)
		}
	}

	// Timeout must retain platform, memory, and mounts while Run is still active.
	if got := platCloses.Load(); got != 0 {
		t.Fatalf("Platform.Close called %d times on timeout, want 0", got)
	}
	if !mf.IsBackingOpen() {
		t.Fatal("MemoryFile destroyed on timed-out Close, want retained")
	}
	if _, err := backing.Stat(); err != nil {
		t.Fatalf("backing file closed on timed-out Close: %v", err)
	}
	select {
	case <-sb.runDone:
		t.Fatal("runDone closed while CheckpointStream writer was still stalled")
	default:
	}

	// After a timed-out Close, Checkpoint, CheckpointStream, and ServeControl
	// must reject immediately with ErrSandboxClosing rather than blocking on opMu.
	rejectCh := make(chan error, 3)
	go func() { rejectCh <- sb.Checkpoint(context.Background(), CheckpointOptions{}) }()
	go func() { rejectCh <- sb.CheckpointStream(context.Background(), CheckpointOptions{}, io.Discard) }()
	go func() { rejectCh <- sb.ServeControl(context.Background()) }()
	for range 3 {
		select {
		case err := <-rejectCh:
			if !errors.Is(err, ErrSandboxClosing) {
				t.Fatalf("post-timeout call = %v, want ErrSandboxClosing", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("post-timeout Checkpoint/CheckpointStream/ServeControl blocked instead of returning ErrSandboxClosing")
		}
	}

	// A retry while the writer is still stalled must join the same stop and time out cleanly.
	retryErrCh := make(chan error, 1)
	go func() { retryErrCh <- sb.Close() }()
	select {
	case err := <-retryErrCh:
		if err == nil || !strings.Contains(err.Error(), "did not exit within") {
			t.Fatalf("stalled retry Close = %v, want stop timeout error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled retry Close hung past stopTimeout")
	}
	if got := platCloses.Load(); got != 0 {
		t.Fatalf("Platform.Close called %d times on stalled retry, want 0", got)
	}

	// Unblock the stalled first write; CheckpointStream must abort before writing
	// the next tar header or chunk and release ckptMu.
	w.unblock()
	select {
	case err := <-streamErrCh:
		if !errors.Is(err, ErrSandboxClosing) {
			t.Fatalf("CheckpointStream after Close = %v, want ErrSandboxClosing", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("CheckpointStream did not return after stalled write unblocked")
	}
	if got := w.writes.Load(); got != 1 {
		t.Fatalf("CheckpointStream issued %d writer calls after Close, want 1 (early abort between writes)", got)
	}

	// Retry Close after the stalled stream aborts: must join stopDone and runDone
	// and tear down all resources cleanly.
	sb.mu.Lock()
	sb.extStopTimeout = 10 * time.Second
	sb.mu.Unlock()
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close after stream abort: %v", err)
	}
	select {
	case <-sb.runDone:
	default:
		t.Fatal("retry Close returned before runDone closed")
	}
	if got := platCloses.Load(); got != 1 {
		t.Fatalf("Platform.Close called %d times after retry, want 1", got)
	}
	assertBackingClosedAfterTeardown(t, "stalled-stream-retry", mf, backing)

	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}

	// Subsequent Close calls remain idempotent.
	if err := sb.Close(); err != nil {
		t.Fatalf("idempotent Close after teardown: %v", err)
	}
	if got := platCloses.Load(); got != 1 {
		t.Fatalf("Platform.Close called %d times after idempotent Close, want 1", got)
	}
}

const memoryTouchProbeSource = `package main

import (
	"fmt"
	"os"
	"strconv"
)

var touched []byte

func main() {
	size := 1 << 20
	if len(os.Args) > 1 {
		mib, err := strconv.Atoi(os.Args[1])
		if err != nil {
			panic(err)
		}
		size = mib << 20
	}
	touched = make([]byte, size)
	for i := 0; i < len(touched); i += 4096 {
		touched[i] = byte(i/4096 + 1)
	}
	fmt.Println("ready")
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
}
`

func buildGuestMemoryTouchProbeELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module memprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(memoryTouchProbeSource), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "memprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest memprobe: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read memprobe: %v", err)
	}
	return data
}

type largeChunkStallWriter struct {
	minStallLen int
	maxWriteLen atomic.Int64
	writesAfter atomic.Int32
	stalled     atomic.Bool
	enterOnce   sync.Once
	entered     chan struct{}
	releaseOnce sync.Once
	release     chan struct{}
}

func newLargeChunkStallWriter(minStallLen int) *largeChunkStallWriter {
	return &largeChunkStallWriter{
		minStallLen: minStallLen,
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
	}
}

func (w *largeChunkStallWriter) Write(p []byte) (int, error) {
	for {
		cur := w.maxWriteLen.Load()
		if int64(len(p)) <= cur || w.maxWriteLen.CompareAndSwap(cur, int64(len(p))) {
			break
		}
	}
	if w.stalled.Load() {
		w.writesAfter.Add(1)
		return len(p), nil
	}
	if len(p) >= w.minStallLen && w.stalled.CompareAndSwap(false, true) {
		w.enterOnce.Do(func() { close(w.entered) })
		<-w.release
	}
	return len(p), nil
}

func (w *largeChunkStallWriter) unblock() {
	w.releaseOnce.Do(func() { close(w.release) })
}

// TestCheckpointStreamAbortsMidPayloadBetween256KiBChunks runs a real guest
// with more than 1 MiB of dirty pages, stalls on the first large pages.img
// chunk write, calls Close, unblocks that write, and verifies that writes stay
// within 256 KiB and abort before the next chunk.
func TestCheckpointStreamAbortsMidPayloadBetween256KiBChunks(t *testing.T) {
	requireCheckpointGuestBackend(t)
	const maxChunk = 256 << 10
	probe := buildGuestMemoryTouchProbeELF(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/memprobe", Data: probe, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/memprobe"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sb.extStopTimeout = 100 * time.Millisecond

	w := newLargeChunkStallWriter(64 << 10)
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	t.Cleanup(func() {
		w.unblock()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 30*time.Second)

	streamErrCh := make(chan error, 1)
	go func() {
		streamErrCh <- sb.CheckpointStream(context.Background(), CheckpointOptions{LeaveRunning: false}, w)
	}()
	select {
	case <-w.entered:
	case err := <-streamErrCh:
		t.Fatalf("CheckpointStream exited before writing a large payload chunk: %v (stderr=%q)", err, stderr.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for large payload chunk write (stderr=%q)", stderr.String())
	}

	if err := sb.Close(); err == nil || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("Close while stalled on payload chunk = %v, want stop timeout error", err)
	}
	w.unblock()

	select {
	case err := <-streamErrCh:
		if !errors.Is(err, ErrSandboxClosing) {
			t.Fatalf("CheckpointStream after Close = %v, want ErrSandboxClosing", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("CheckpointStream did not return after payload chunk unblocked")
	}
	if got := w.maxWriteLen.Load(); got > maxChunk {
		t.Fatalf("max payload write = %d bytes, want <= %d", got, maxChunk)
	}
	if got := w.writesAfter.Load(); got != 0 {
		t.Fatalf("writes after stalled 256 KiB chunk = %d, want 0", got)
	}

	sb.mu.Lock()
	sb.extStopTimeout = 10 * time.Second
	sb.mu.Unlock()
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}
}

type pauseAfterFirstDataListener struct {
	net.Listener
	enterOnce   sync.Once
	entered     chan struct{}
	releaseOnce sync.Once
	release     chan struct{}
}

func newPauseAfterFirstDataListener(ln net.Listener) *pauseAfterFirstDataListener {
	return &pauseAfterFirstDataListener{
		Listener: ln,
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
}

func (l *pauseAfterFirstDataListener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &pauseAfterFirstDataConn{Conn: nc, parent: l, closed: make(chan struct{})}, nil
}

func (l *pauseAfterFirstDataListener) unblock() {
	l.releaseOnce.Do(func() { close(l.release) })
}

type pauseAfterFirstDataConn struct {
	net.Conn
	parent     *pauseAfterFirstDataListener
	sawDataHdr atomic.Bool
	paused     atomic.Bool
	closeOnce  sync.Once
	closed     chan struct{}
}

// Close closes the underlying connection first, then signals a paused Write so
// handlers cannot flush FrameCancel after the socket is considered torn down.
func (c *pauseAfterFirstDataConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.closed) })
	return err
}

func (c *pauseAfterFirstDataConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		return n, err
	}
	if len(p) == control.FrameHeaderSize && control.FrameType(p[0]) == control.FrameData {
		c.sawDataHdr.Store(true)
		return n, nil
	}
	// Pause after flushing the first FrameData payload (the 512-byte manifest
	// tar header) so Close runs after the client receives a complete frame.
	if c.sawDataHdr.Load() && c.paused.CompareAndSwap(false, true) {
		c.parent.enterOnce.Do(func() { close(c.parent.entered) })
		select {
		case <-c.parent.release:
		case <-c.closed:
			return n, net.ErrClosed
		}
	}
	return n, nil
}

// TestControlCheckpointStreamStallCloseRetryWithoutExtensions stalls a control
// CheckpointStream(LeaveRunning=false) of a sandbox without extensions after
// the first tar data frame. The stalled handler holds ckptMu, so the first
// Close times out. That Close must still begin closing the control endpoints:
// it fails the stalled write, the handler releases ckptMu, and a retried Close
// succeeds without any release of the stall.
func TestControlCheckpointStreamStallCloseRetryWithoutExtensions(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	pauseLn := newPauseAfterFirstDataListener(rawLn)

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.ControlListener = pauseLn
	cfg.ControlToken = "test-ctrl-stall-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sb.extStopTimeout = 500 * time.Millisecond

	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	ctrlDone := make(chan error, 1)
	t.Cleanup(func() {
		pauseLn.unblock()
		cancelCtrl()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    cfg.ControlToken,
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}
	defer client.Close()
	st, err := client.OpenStream(context.Background(), control.MethodCheckpointStream, control.CheckpointStreamRequest{
		LeaveRunning: false,
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	var resp control.CheckpointStreamResponse
	if err := st.WaitResponse(context.Background(), &resp); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, st.ChannelReader(context.Background(), control.ChannelGeneric)) }()
	select {
	case <-pauseLn.entered:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for first checkpoint tar data frame")
	}

	if err := sb.Close(); err == nil || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("first Close = %v, want stop timeout error", err)
	}
	// The stall stays in place. Only the endpoint close of the first Close
	// can end the stalled write.
	sb.mu.Lock()
	sb.extStopTimeout = 10 * time.Second
	sb.mu.Unlock()
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close with the stream still stalled: %v", err)
	}
	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}
	cancelCtrl()
	<-ctrlDone
}

// TestControlCheckpointStreamAbortPropagatesCancelErrorToClient aborts an
// active control-socket CheckpointStream after the first tar header frame via
// Sandbox.Close and verifies that the real control client receives a stream
// error instead of a clean 512-byte EOF.
func TestControlCheckpointStreamAbortPropagatesCancelErrorToClient(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	pauseLn := newPauseAfterFirstDataListener(rawLn)

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.ControlListener = pauseLn
	cfg.ControlToken = "test-ctrl-abort-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Use a long stop timeout so Close sets streamAbort without timing out and
	// tearing down the TCP socket before the handler sends FrameCancel.
	sb.extStopTimeout = 10 * time.Second

	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	ctrlDone := make(chan error, 1)
	t.Cleanup(func() {
		pauseLn.unblock()
		cancelCtrl()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    cfg.ControlToken,
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}
	defer client.Close()

	st, err := client.OpenStream(context.Background(), control.MethodCheckpointStream, control.CheckpointStreamRequest{
		LeaveRunning: false,
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	var resp control.CheckpointStreamResponse
	if err := st.WaitResponse(context.Background(), &resp); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}

	type readResult struct {
		data []byte
		err  error
	}
	readCh := make(chan readResult, 1)
	go func() {
		data, rErr := io.ReadAll(st.ChannelReader(context.Background(), control.ChannelGeneric))
		readCh <- readResult{data: data, err: rErr}
	}()

	select {
	case <-pauseLn.entered:
	case rr := <-readCh:
		t.Fatalf("client read finished before first data frame paused: len=%d err=%v", len(rr.data), rr.err)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for first checkpoint tar data frame")
	}

	closeErrCh := make(chan error, 1)
	go func() { closeErrCh <- sb.Close() }()

	deadline := time.Now().Add(5 * time.Second)
	for !sb.streamAbort.Load() {
		if time.Now().After(deadline) {
			t.Fatal("Close did not set streamAbort within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	pauseLn.unblock()

	select {
	case rr := <-readCh:
		if !control.IsCode(rr.err, control.CodeSandboxExiting) {
			t.Fatalf("control client read err = %v (len=%d), want CodeSandboxExiting FrameCancel", rr.err, len(rr.data))
		}
	case <-time.After(15 * time.Second):
		t.Fatal("control client ReadAll did not finish after stream abort")
	}

	select {
	case err := <-closeErrCh:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Close did not finish after stream abort")
	}
	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}
	cancelCtrl()
	<-ctrlDone
}

// TestCheckpointStreamAbortReportsErrorToKernelObserverAndSaveStatus verifies
// that an aborted stop-after-stream CheckpointStream reports its error to
// Kernel checkpoint observers and does not mark SaveStatus as succeeded.
func TestCheckpointStreamAbortReportsErrorToKernelObserverAndSaveStatus(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sb.extStopTimeout = 100 * time.Millisecond

	w := newStalledStreamWriter()
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	t.Cleanup(func() {
		w.unblock()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	sb.mu.Lock()
	k := sb.runningKernel
	sb.mu.Unlock()
	if k == nil {
		t.Fatal("runningKernel = nil after guest printed ready")
	}

	// Run a successful LeaveRunning=true CheckpointStream first. Its per-attempt
	// notification must deliver nil, without latching Kernel.SaveStatus before
	// a terminating checkpoint runs.
	liveObsCh := make(chan error, 1)
	liveKey := k.CheckpointWait.Register(func(_ kernel.CheckpointGeneration, err error) {
		liveObsCh <- err
	}, k.CheckpointGen().Count+1)
	if err := sb.CheckpointStream(context.Background(), CheckpointOptions{LeaveRunning: true}, io.Discard); err != nil {
		k.CheckpointWait.Unregister(liveKey)
		t.Fatalf("prior LeaveRunning CheckpointStream: %v", err)
	}
	k.CheckpointWait.Unregister(liveKey)
	select {
	case liveErr := <-liveObsCh:
		if liveErr != nil {
			t.Fatalf("LeaveRunning observer err = %v, want nil", liveErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LeaveRunning checkpoint observer did not fire")
	}
	if saved, _, saveErr := k.SaveStatus(); saved || saveErr != nil {
		t.Fatalf("Kernel.SaveStatus() after LeaveRunning = (saved=%t, err=%v), want (false, nil)", saved, saveErr)
	}

	obsErrCh := make(chan error, 1)
	key := k.CheckpointWait.Register(func(_ kernel.CheckpointGeneration, err error) {
		obsErrCh <- err
	}, k.CheckpointGen().Count+1)
	defer k.CheckpointWait.Unregister(key)

	streamErrCh := make(chan error, 1)
	go func() {
		streamErrCh <- sb.CheckpointStream(context.Background(), CheckpointOptions{LeaveRunning: false}, w)
	}()
	select {
	case <-w.entered:
	case err := <-streamErrCh:
		t.Fatalf("CheckpointStream exited early: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for CheckpointStream writer")
	}

	if err := sb.Close(); err == nil || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("first Close = %v, want stop timeout error", err)
	}
	w.unblock()

	select {
	case err := <-streamErrCh:
		if !errors.Is(err, ErrSandboxClosing) {
			t.Fatalf("CheckpointStream = %v, want ErrSandboxClosing", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("CheckpointStream did not return after unblock")
	}

	select {
	case obsErr := <-obsErrCh:
		if !errors.Is(obsErr, ErrSandboxClosing) {
			t.Fatalf("OnCheckpointAttempt observer err = %v, want ErrSandboxClosing", obsErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint observer did not fire")
	}

	saved, _, saveErr := k.SaveStatus()
	if saved {
		t.Fatalf("Kernel.SaveStatus() reported saved=true after aborted CheckpointStream (err=%v)", saveErr)
	}
	if !errors.Is(saveErr, ErrSandboxClosing) {
		t.Fatalf("Kernel.SaveStatus() err = %v, want ErrSandboxClosing", saveErr)
	}

	sb.mu.Lock()
	sb.extStopTimeout = 10 * time.Second
	sb.mu.Unlock()
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}
}

type closeTestExtension struct {
	name    string
	policy  CheckpointPolicy
	onAbort func()
	mu      sync.Mutex
	closes  []bool
}

func (e *closeTestExtension) Name() string                 { return e.name }
func (e *closeTestExtension) Validate(ValidationEnv) error { return nil }
func (e *closeTestExtension) OpenPreLockdown(context.Context, PreLockdownEnv) (BoundExtension, error) {
	return e, nil
}
func (e *closeTestExtension) NeedsHelperSpawn() bool                         { return false }
func (e *closeTestExtension) LockdownRequirements() ExtensionLockdown        { return ExtensionLockdown{} }
func (e *closeTestExtension) CheckpointPolicy() CheckpointPolicy             { return e.policy }
func (e *closeTestExtension) SysfsTopologies() []sys.TopologyAddition        { return nil }
func (e *closeTestExtension) AttachKernel(context.Context, *KernelEnv) error { return nil }
func (e *closeTestExtension) AbortPending() {
	if e.onAbort != nil {
		e.onAbort()
	}
}
func (e *closeTestExtension) Close(guestUnmapped bool) error {
	e.mu.Lock()
	e.closes = append(e.closes, guestUnmapped)
	e.mu.Unlock()
	return nil
}
func (e *closeTestExtension) Inspect() (json.RawMessage, error) { return nil, nil }
func (e *closeTestExtension) Stats() (json.RawMessage, error)   { return nil, nil }

type readMatchListener struct {
	net.Listener
	match             []byte
	matchOnce         sync.Once
	matched           chan struct{}
	deadlineClearOnce sync.Once
	deadlineCleared   chan struct{}
}

func newReadMatchListener(ln net.Listener, match string) *readMatchListener {
	return &readMatchListener{
		Listener:        ln,
		match:           []byte(match),
		matched:         make(chan struct{}),
		deadlineCleared: make(chan struct{}),
	}
}

func (l *readMatchListener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &readMatchConn{Conn: nc, parent: l}, nil
}

type readMatchConn struct {
	net.Conn
	parent *readMatchListener
}

func (c *readMatchConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && bytes.Contains(p[:n], c.parent.match) {
		c.parent.matchOnce.Do(func() { close(c.parent.matched) })
	}
	return n, err
}

func (c *readMatchConn) SetDeadline(t time.Time) error {
	err := c.Conn.SetDeadline(t)
	if err == nil && t.IsZero() {
		c.parent.deadlineClearOnce.Do(func() { close(c.parent.deadlineCleared) })
	}
	return err
}

// TestExtensionCloseTimeoutWithQueuedUnpauseRPCBoundsCloseAndDrainsOnRetry
// stalls CheckpointStream(LeaveRunning=false) on a sandbox with a
// checkpoint-capable extension, queues a real Unpause RPC on opMu, verifies
// that Close times out near stopTimeout without waiting on the blocked RPC
// handler, and verifies that the retry joins the handler drain before
// releasing platform and memory resources.
func TestExtensionCloseTimeoutWithQueuedUnpauseRPCBoundsCloseAndDrainsOnRetry(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	matchLn := newReadMatchListener(rawLn, control.MethodUnpause)

	ext := &closeTestExtension{
		name:   "ckpt-ext",
		policy: CheckpointSupported,
	}

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.Extensions = []Extension{ext}
	cfg.ControlListener = matchLn
	cfg.ControlToken = "test-ext-unpause-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sb.extStopTimeout = 100 * time.Millisecond

	mf := sb.memFile
	backing := mf.File()
	innerPlat := sb.plat
	var platCloses atomic.Int32
	sb.plat = memoryLifetimePlatform{
		Platform: innerPlat,
		close: func() error {
			platCloses.Add(1)
			if closer, ok := innerPlat.(io.Closer); ok {
				return closer.Close()
			}
			return nil
		},
	}

	w := newStalledStreamWriter()
	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	runCtx, cancelRun := context.WithCancel(context.Background())
	ctrlDone := make(chan error, 1)
	runCh := make(chan error, 1)
	t.Cleanup(func() {
		w.unblock()
		cancelCtrl()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    cfg.ControlToken,
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}
	defer client.Close()

	streamErrCh := make(chan error, 1)
	go func() {
		streamErrCh <- sb.CheckpointStream(context.Background(), CheckpointOptions{LeaveRunning: false}, w)
	}()
	select {
	case <-w.entered:
	case err := <-streamErrCh:
		t.Fatalf("CheckpointStream exited early: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for CheckpointStream writer")
	}

	// Send a real Unpause RPC that queues on s.opMu behind the stalled stream.
	unpauseErrCh := make(chan error, 1)
	go func() {
		unpauseErrCh <- client.Call(context.Background(), control.MethodUnpause, nil, nil)
	}()
	select {
	case <-matchLn.matched:
	case err := <-unpauseErrCh:
		t.Fatalf("Unpause returned early before queuing on opMu: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Unpause request on control server")
	}

	// Close must time out promptly near stopTimeout (100ms), not hang in srv.Close.
	closeErrCh := make(chan error, 1)
	go func() { closeErrCh <- sb.Close() }()
	select {
	case err := <-closeErrCh:
		if err == nil || !strings.Contains(err.Error(), "did not exit within") {
			t.Fatalf("first Close = %v, want stop timeout error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close with 100ms timeout blocked past 3s waiting for queued Unpause handler")
	}

	// Control endpoint stopped accepting and canceled active client connections,
	// while platform and backing memory remain retained.
	if got := platCloses.Load(); got != 0 {
		t.Fatalf("Platform.Close called %d times on timeout, want 0", got)
	}
	if !mf.IsBackingOpen() {
		t.Fatal("MemoryFile destroyed on timed-out Close, want retained")
	}
	select {
	case err := <-unpauseErrCh:
		if err == nil {
			t.Fatal("Unpause RPC succeeded during timed-out Close, want error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("queued Unpause client call did not observe canceled control endpoint")
	}

	// ShutdownControl must still wait on the pending drain rather than returning
	// nil while the queued Unpause handler remains blocked on opMu.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	if err := sb.ShutdownControl(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		shortCancel()
		t.Fatalf("ShutdownControl while queued Unpause handler is blocked = %v, want context.DeadlineExceeded", err)
	}
	shortCancel()

	// Release stalled writer; CheckpointStream aborts and frees opMu so the
	// queued Unpause handler drains, then ShutdownControl and retry Close finish.
	w.unblock()
	select {
	case err := <-streamErrCh:
		if !errors.Is(err, ErrSandboxClosing) {
			t.Fatalf("CheckpointStream = %v, want ErrSandboxClosing", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("CheckpointStream did not return after unblock")
	}

	drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := sb.ShutdownControl(drainCtx); err != nil {
		drainCancel()
		t.Fatalf("ShutdownControl after queued Unpause handler drained = %v, want nil", err)
	}
	drainCancel()

	sb.mu.Lock()
	sb.extStopTimeout = 10 * time.Second
	sb.mu.Unlock()
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	if got := platCloses.Load(); got != 1 {
		t.Fatalf("Platform.Close called %d times after retry, want 1", got)
	}
	assertBackingClosedAfterTeardown(t, "ext-unpause-retry", mf, backing)
	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}
	select {
	case <-ctrlDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeControl did not return after Close")
	}
}

// TestCloseWithoutRunUnblocksLegacyCheckpointAndRejectsDirectCheckpointStream
// verifies that closing a Sandbox that never started Run signals startup
// waiters before draining ServeControl (so an in-flight legacy v1 checkpoint
// finishes promptly without hitting Server.Close's 2s fallback) and prevents a
// subsequent direct CheckpointStream from hanging on kernelReady/runDone.
func TestCloseWithoutRunUnblocksLegacyCheckpointAndRejectsDirectCheckpointStream(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	matchLn := newReadMatchListener(rawLn, "test-legacy-no-run-token")

	ckptDir := filepath.Join(t.TempDir(), "ckpt")
	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.CheckpointDir = ckptDir
	cfg.ControlListener = matchLn
	cfg.ControlToken = "test-legacy-no-run-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	ctrlDone := make(chan error, 1)
	t.Cleanup(func() {
		cancelCtrl()
		_ = sb.Close()
	})
	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()

	// Send a real legacy v1 JSON checkpoint request while Run has never started.
	legacyConn, err := net.DialTimeout("tcp", rawLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("net.Dial legacy control: %v", err)
	}
	defer legacyConn.Close()
	reqBytes, err := json.Marshal(control.LegacyCheckpointRequest{
		Token:        cfg.ControlToken,
		Dir:          ckptDir,
		LeaveRunning: false,
	})
	if err != nil {
		t.Fatalf("marshal legacy request: %v", err)
	}
	if _, err := legacyConn.Write(append(reqBytes, '\n')); err != nil {
		t.Fatalf("write legacy request: %v", err)
	}

	select {
	case <-matchLn.deadlineCleared:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for legacy checkpoint handshake to enter HandleLegacyCheckpoint")
	}
	// Let serveLegacyV1 pass validateCheckpointDir and park on kernelReady/runDone.
	time.Sleep(20 * time.Millisecond)
	respCh := make(chan control.LegacyCheckpointResponse, 1)
	respErrCh := make(chan error, 1)
	go func() {
		var resp control.LegacyCheckpointResponse
		if err := json.NewDecoder(legacyConn).Decode(&resp); err != nil {
			respErrCh <- err
			return
		}
		respCh <- resp
	}()

	closeErrCh := make(chan error, 1)
	go func() { closeErrCh <- sb.Close() }()
	// The legacy handler must unblock via runDone and write ErrSandboxClosing
	// before Server.Close's 2s timeout aborts the socket. Platform.Close can
	// take longer on slow runners, so bound it separately below.
	select {
	case resp := <-respCh:
		if resp.OK || !strings.Contains(resp.Error, ErrSandboxClosing.Error()) {
			t.Fatalf("legacy checkpoint response = %+v, want OK=false with ErrSandboxClosing", resp)
		}
	case err := <-respErrCh:
		t.Fatalf("decode legacy checkpoint response: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("legacy checkpoint client did not receive response promptly after Close")
	}

	select {
	case err := <-closeErrCh:
		if err != nil {
			t.Fatalf("Close without Run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Close without Run stalled draining legacy checkpoint handler or closing platform")
	}

	// A direct CheckpointStream on the closed never-run sandbox must return
	// immediately with an error rather than hanging on kernelReady/runDone.
	directCh := make(chan error, 1)
	go func() {
		directCh <- sb.CheckpointStream(context.Background(), CheckpointOptions{}, io.Discard)
	}()
	select {
	case err := <-directCh:
		if !errors.Is(err, ErrSandboxClosing) {
			t.Fatalf("direct CheckpointStream on closed never-run sandbox = %v, want ErrSandboxClosing", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("direct CheckpointStream hung on closed never-run sandbox")
	}

	cancelCtrl()
	select {
	case <-ctrlDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeControl did not return after Close")
	}
}

// TestRunCancelRejectsConcurrentPauseBeforeSIGKILLAndExitsCleanly holds the
// window between Run cancellation's unpauseForShutdown and SIGKILL via a real
// extension AbortPending hook, calls Pause during that window, and verifies
// that Pause returns ErrSandboxClosing and Run exits instead of hanging at
// tg.WaitExited under an external stop.
func TestRunCancelRejectsConcurrentPauseBeforeSIGKILLAndExitsCleanly(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}

	abortEntered := make(chan struct{})
	abortRelease := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	unblockAbort := func() { releaseOnce.Do(func() { close(abortRelease) }) }

	ext := &closeTestExtension{
		name:   "cancel-pause-ext",
		policy: CheckpointSupported,
		onAbort: func() {
			enterOnce.Do(func() {
				close(abortEntered)
				<-abortRelease
			})
		},
	}

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.Extensions = []Extension{ext}

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	t.Cleanup(func() {
		unblockAbort()
		cancelRun()
		_ = sb.Unpause(context.Background())
		_ = sb.Close()
	})

	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	if err := sb.Pause(context.Background(), false); err != nil {
		t.Fatalf("initial Pause: %v", err)
	}

	cancelRun()
	select {
	case <-abortEntered:
	case err := <-runCh:
		t.Fatalf("Run exited before AbortPending hook: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Run cancellation to enter AbortPending")
	}

	// Pause, Checkpoint, and CheckpointStream must all be rejected once Run
	// cancellation has begun shutdown.
	pauseErr := sb.Pause(context.Background(), false)
	ckptErr := sb.Checkpoint(context.Background(), CheckpointOptions{})
	streamErr := sb.CheckpointStream(context.Background(), CheckpointOptions{}, io.Discard)
	unblockAbort()

	if !errors.Is(pauseErr, ErrSandboxClosing) {
		t.Fatalf("Pause during Run cancellation = %v, want ErrSandboxClosing", pauseErr)
	}
	if !errors.Is(ckptErr, ErrSandboxClosing) {
		t.Fatalf("Checkpoint during Run cancellation = %v, want ErrSandboxClosing", ckptErr)
	}
	if !errors.Is(streamErr, ErrSandboxClosing) {
		t.Fatalf("CheckpointStream during Run cancellation = %v, want ErrSandboxClosing", streamErr)
	}

	select {
	case err := <-runCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run after cancel = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run hung at tg.WaitExited after concurrent Pause")
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("Close after canceled Run: %v", err)
	}
}

// TestExtensionControlCheckpointStreamTimeoutReturnsUnexpectedEOFToClient runs
// a checkpoint-capable extension, pauses the control stream after the first
// 512-byte tar header frame reaches the client, and lets Close time out so
// BeginClose closes the TCP connection before FrameCancel can be sent. The
// control client must see io.ErrUnexpectedEOF rather than a clean 512-byte EOF.
func TestExtensionControlCheckpointStreamTimeoutReturnsUnexpectedEOFToClient(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	pauseLn := newPauseAfterFirstDataListener(rawLn)
	ext := &closeTestExtension{
		name:   "ckpt-eof-ext",
		policy: CheckpointSupported,
	}

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.Extensions = []Extension{ext}
	cfg.ControlListener = pauseLn
	cfg.ControlToken = "test-ext-ctrl-eof-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sb.extStopTimeout = 100 * time.Millisecond

	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	ctrlDone := make(chan error, 1)
	t.Cleanup(func() {
		pauseLn.unblock()
		cancelCtrl()
		cancelRun()
		sb.mu.Lock()
		sb.extStopTimeout = 10 * time.Second
		sb.mu.Unlock()
		_ = sb.Close()
	})

	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    cfg.ControlToken,
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}
	defer client.Close()

	st, err := client.OpenStream(context.Background(), control.MethodCheckpointStream, control.CheckpointStreamRequest{
		LeaveRunning: false,
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	var resp control.CheckpointStreamResponse
	if err := st.WaitResponse(context.Background(), &resp); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}

	type readResult struct {
		data []byte
		err  error
	}
	readCh := make(chan readResult, 1)
	go func() {
		data, rErr := io.ReadAll(st.ChannelReader(context.Background(), control.ChannelGeneric))
		readCh <- readResult{data: data, err: rErr}
	}()

	select {
	case <-pauseLn.entered:
	case rr := <-readCh:
		t.Fatalf("client read finished before first data frame paused: len=%d err=%v", len(rr.data), rr.err)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for first checkpoint tar data frame")
	}

	// Extension Outcome 2 times out and calls BeginClose, closing the TCP socket
	// before FrameCancel can be sent.
	if err := sb.Close(); err == nil || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("first Close = %v, want stop timeout error", err)
	}

	select {
	case rr := <-readCh:
		if rr.err == nil {
			t.Fatalf("control client read %d bytes with nil error after transport close without FlagEndStream, want io.ErrUnexpectedEOF", len(rr.data))
		}
		if !errors.Is(rr.err, io.ErrUnexpectedEOF) {
			t.Fatalf("control client read err = %v (len=%d), want io.ErrUnexpectedEOF", rr.err, len(rr.data))
		}
	case <-time.After(15 * time.Second):
		t.Fatal("control client ReadAll did not finish after BeginClose closed TCP socket")
	}

	pauseLn.unblock()
	sb.mu.Lock()
	sb.extStopTimeout = 10 * time.Second
	sb.mu.Unlock()
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	select {
	case <-runCh:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after retry Close")
	}
	cancelCtrl()
	<-ctrlDone
}

// TestSandboxCloseDoesNotDeadlockOnStalledLeaveRunningCheckpointStream verifies
// that Sandbox.Close finishes within the control shutdown timeout even when a
// LeaveRunning=true checkpoint stream is stalled inside socket Write holding
// Conn.writeMu (so stopRunForClose succeeds without calling BeginClose).
func TestSandboxCloseDoesNotDeadlockOnStalledLeaveRunningCheckpointStream(t *testing.T) {
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	pauseLn := newPauseAfterFirstDataListener(rawLn)

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.ControlListener = pauseLn
	cfg.ControlToken = "test-ctrl-lr-stall-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	ctrlDone := make(chan error, 1)
	t.Cleanup(func() {
		pauseLn.unblock()
		cancelCtrl()
		cancelRun()
		_ = sb.Close()
	})

	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    cfg.ControlToken,
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}
	defer client.Close()

	st, err := client.OpenStream(context.Background(), control.MethodCheckpointStream, control.CheckpointStreamRequest{
		LeaveRunning: true,
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	var resp control.CheckpointStreamResponse
	if err := st.WaitResponse(context.Background(), &resp); err != nil {
		t.Fatalf("WaitResponse: %v", err)
	}

	readCh := make(chan error, 1)
	go func() {
		_, rErr := io.ReadAll(st.ChannelReader(context.Background(), control.ChannelGeneric))
		readCh <- rErr
	}()

	select {
	case <-pauseLn.entered:
	case rErr := <-readCh:
		t.Fatalf("client read finished before first data frame paused: %v", rErr)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for first checkpoint tar data frame")
	}

	// Do NOT unblock pauseLn: Close must stop Run and tear down control.Server
	// via Shutdown's 2s deadline instead of deadlocking in SendGoAway.
	closeCh := make(chan error, 1)
	go func() { closeCh <- sb.Close() }()
	select {
	case err := <-closeCh:
		if err != nil {
			t.Fatalf("Close on stalled LeaveRunning stream: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Sandbox.Close deadlocked on stalled LeaveRunning checkpoint stream")
	}

	select {
	case rErr := <-readCh:
		if !errors.Is(rErr, io.ErrUnexpectedEOF) {
			t.Fatalf("stalled client read err = %v, want io.ErrUnexpectedEOF", rErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled client ReadAll did not exit after Close")
	}
	select {
	case <-runCh:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit after Close")
	}
	cancelCtrl()
	<-ctrlDone
}

type holdEndStreamListener struct {
	net.Listener
	enterOnce       sync.Once
	entered         chan struct{}
	releaseOnce     sync.Once
	release         chan struct{}
	failedEndStream atomic.Bool
}

func newHoldEndStreamListener(ln net.Listener) *holdEndStreamListener {
	return &holdEndStreamListener{
		Listener: ln,
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
}

func (l *holdEndStreamListener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &holdEndStreamConn{Conn: nc, parent: l, closed: make(chan struct{})}, nil
}

func (l *holdEndStreamListener) unblock() {
	l.releaseOnce.Do(func() { close(l.release) })
}

type holdEndStreamConn struct {
	net.Conn
	parent           *holdEndStreamListener
	remainingPayload int
	closeOnce        sync.Once
	closed           chan struct{}
}

func (c *holdEndStreamConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.closed) })
	return err
}

func (c *holdEndStreamConn) Write(p []byte) (int, error) {
	if c.remainingPayload > 0 {
		c.remainingPayload -= len(p)
		return c.Conn.Write(p)
	}
	if len(p) == control.FrameHeaderSize {
		payloadLen := int(binary.BigEndian.Uint32(p[8:12]))
		if control.FrameType(p[0]) == control.FrameData && control.FrameFlags(p[1])&control.FlagEndStream != 0 && payloadLen == 0 {
			c.parent.enterOnce.Do(func() { close(c.parent.entered) })
			select {
			case <-c.closed:
				c.parent.failedEndStream.Store(true)
				return 0, net.ErrClosed
			case <-c.parent.release:
			}
		} else {
			c.remainingPayload = payloadLen
		}
	}
	return c.Conn.Write(p)
}

// TestControlCheckpointStreamClientClosesAfterTarEOFExitsZero verifies that a
// non-leave-running control checkpoint.stream stops the sandbox with exit 0
// when the client closes at tar EOF. It holds the trailing FlagEndStream write
// until the peer closes so w.Close deterministically fails with net.ErrClosed.
func TestControlCheckpointStreamClientClosesAfterTarEOFExitsZero(t *testing.T) {
	requireCheckpointGuestBackend(t)
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "ready.txt"), []byte("ready\n"), 0o600); err != nil {
		t.Fatalf("write ready.txt: %v", err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	holdLn := newHoldEndStreamListener(rawLn)

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountBind, HostPath: hostDir, GuestPath: "/mnt/host"}}
	cfg.Argv = []string{"/bin/cat", "/mnt/host/ready.txt", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	cfg.ControlListener = holdLn
	cfg.ControlToken = "test-tar-eof-close-token"

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctrlCtx, cancelCtrl := context.WithCancel(context.Background())
	runCtx, cancelRun := context.WithCancel(context.Background())
	ctrlDone := make(chan error, 1)
	type runRes struct {
		code int
		err  error
	}
	runCh := make(chan runRes, 1)
	t.Cleanup(func() {
		holdLn.unblock()
		cancelCtrl()
		cancelRun()
		_ = sb.Close()
	})

	go func() { ctrlDone <- sb.ServeControl(ctrlCtx) }()
	go func() {
		code, rErr := sb.Run(runCtx)
		runCh <- runRes{code: code, err: rErr}
	}()
	stdout.waitForSubstring(t, "ready\n", 15*time.Second)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{
		Endpoint: "tcp://" + rawLn.Addr().String(),
		Token:    cfg.ControlToken,
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}

	stream, err := client.OpenStream(context.Background(), control.MethodCheckpointStream, control.CheckpointStreamRequest{
		LeaveRunning: false,
		Compress:     true,
	})
	if err != nil {
		_ = client.Close()
		t.Fatalf("OpenStream: %v", err)
	}
	if err := stream.WaitResponse(context.Background(), nil); err != nil {
		stream.Close()
		_ = client.Close()
		t.Fatalf("WaitResponse: %v", err)
	}

	// Drain only the tar entries and EOF trailer, wait for the server to enter
	// w.Close() (FlagEndStream), then close the client socket so w.Close fails.
	tr := tar.NewReader(stream.ChannelReader(context.Background(), control.ChannelGeneric))
	files := 0
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			stream.Close()
			_ = client.Close()
			t.Fatalf("tar.Next: %v", nextErr)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			stream.Close()
			_ = client.Close()
			t.Fatalf("read tar entry %s: %v", hdr.Name, err)
		}
		files++
	}
	select {
	case <-holdLn.entered:
	case <-time.After(5 * time.Second):
		stream.Close()
		_ = client.Close()
		t.Fatal("timed out waiting for server to write FlagEndStream")
	}
	stream.Close()
	_ = client.Close()
	if files != 4 {
		t.Fatalf("tar entry count = %d, want 4", files)
	}

	select {
	case rr := <-runCh:
		if rr.err != nil || rr.code != 0 {
			t.Fatalf("Run after streamed checkpoint = (code=%d, err=%v), want (0, nil)", rr.code, rr.err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not exit after streamed checkpoint")
	}
	if !holdLn.failedEndStream.Load() {
		t.Fatal("FlagEndStream write did not fail after client close; test did not exercise w.Close() error path")
	}

	if err := sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-ctrlDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeControl did not return after Close")
	}
}
