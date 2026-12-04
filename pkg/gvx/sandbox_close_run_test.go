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
	"context"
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
	"z.gfire.dev/gvx/pkg/sentry/iouring"
)

// fifoOpenProbeSource is a guest that leaves one io_uring worker blocked: it
// submits IORING_OP_OPENAT for reading on a FIFO that has no writer, prints
// "ready", and then blocks reading stdin.
const fifoOpenProbeSource = `package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type sqOffsets struct {
	Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
	UserAddr                                                       uint64
}

type cqOffsets struct {
	Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
	UserAddr                                                        uint64
}

type params struct {
	SQEntries, CQEntries, Flags, SQThreadCPU, SQThreadIdle, Features, WQFd uint32
	Resv                                                                   [3]uint32
	SQOff                                                                  sqOffsets
	CQOff                                                                  cqOffsets
}

type sqe struct {
	Opcode      uint8
	Flags       uint8
	IOPrio      uint16
	Fd          int32
	Off         uint64
	Addr        uint64
	Len         uint32
	OpFlags     uint32
	UserData    uint64
	BufIndex    uint16
	Personality uint16
	SpliceFdIn  int32
	Addr3       uint64
	Pad         uint64
}

const (
	setupNoSQArray = 1 << 16
	opOpenat       = 18
	offSQEs        = 0x10000000
	atFDCWD        = -100
)

var fifoPath = []byte("/tmp/gvx-close-fifo\x00")

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	_ = os.MkdirAll("/tmp", 0o777)
	if err := syscall.Mkfifo(string(fifoPath[:len(fifoPath)-1]), 0o600); err != nil {
		fail("mkfifo: %v", err)
	}
	p := params{Flags: setupNoSQArray}
	fd, _, errno := syscall.Syscall(425, 8, uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		fail("io_uring_setup: %v", errno)
	}
	ringSize := int(p.CQOff.Cqes) + int(p.CQEntries)*16
	ring, err := syscall.Mmap(int(fd), 0, ringSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		fail("mmap ring: %v", err)
	}
	sqes, err := syscall.Mmap(int(fd), offSQEs, int(p.SQEntries)*64, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		fail("mmap sqes: %v", err)
	}
	tailPtr := (*uint32)(unsafe.Pointer(&ring[p.SQOff.Tail]))
	mask := *(*uint32)(unsafe.Pointer(&ring[p.SQOff.RingMask]))
	tail := atomic.LoadUint32(tailPtr)
	entry := (*sqe)(unsafe.Pointer(&sqes[uintptr(tail&mask)*64]))
	*entry = sqe{
		Opcode:   opOpenat,
		Fd:       atFDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&fifoPath[0]))),
		OpFlags:  uint32(syscall.O_RDONLY),
		UserData: 1,
	}
	atomic.StoreUint32(tailPtr, tail+1)
	n, _, errno := syscall.Syscall6(426, fd, 1, 0, 0, 0, 0)
	if errno != 0 || n != 1 {
		fail("io_uring_enter = %d, %v", n, errno)
	}
	fmt.Println("ready")
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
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

// TestSandboxCloseDuringRunTeardownWaitsForIOUringWorker cancels Run while an
// io_uring worker of the guest is blocked, and calls Close concurrently with
// the Run teardown. Close must not destroy the backing MemoryFile, the
// platform, or the mounts until Run, including iouring.Shutdown, returns.
func TestSandboxCloseDuringRunTeardownWaitsForIOUringWorker(t *testing.T) {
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
	cfg.IOUring = IOUringConfig{Enabled: true}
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

	deadline := time.Now().Add(10 * time.Second)
	for {
		sb.mu.Lock()
		k := sb.runningKernel
		sb.mu.Unlock()
		if k != nil && iouring.SandboxStats(k).Workers >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no io_uring worker in flight; stderr=%q", stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Start the Run teardown and close the sandbox concurrently.
	cancelRun()
	closeErr := make(chan error, 1)
	go func() { closeErr <- sb.Close() }()
	select {
	case err := <-closeErr:
		select {
		case <-sb.runDone:
		default:
			t.Fatal("Close returned before Run finished its teardown, so it destroyed the MemoryFile under the io_uring worker")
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
	sb.mu.Lock()
	retainedPlat := sb.plat != nil
	retainedRunMF := sb.runMemFile != nil
	retainedMounts := len(sb.mounts) > 0
	firstStopDone := sb.stopDone
	sb.mu.Unlock()
	if !retainedPlat || !retainedRunMF || !retainedMounts {
		t.Fatalf("resources not retained on timeout: plat=%t runMemFile=%t mounts=%t", retainedPlat, retainedRunMF, retainedMounts)
	}
	if firstStopDone == nil {
		t.Fatal("stopDone = nil after timed-out Close, want single-flight stop channel")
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
	sb.mu.Lock()
	secondStopDone := sb.stopDone
	sb.mu.Unlock()
	if secondStopDone != firstStopDone {
		t.Fatal("stalled retry Close replaced stopDone instead of joining the active stop")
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

	// Verify writeCheckpointTar chunks payloads above 256 KiB and aborts between chunks.
	t.Run("abort_between_256KiB_chunks", func(t *testing.T) {
		var abort atomic.Bool
		var maxWrite int
		var chunkWrites int
		largePages := make([]byte, 2*checkpointTarChunkSize+4096)
		dst := chunkAbortWriter{
			onWrite: func(n int) {
				if n > maxWrite {
					maxWrite = n
				}
				if n == checkpointTarChunkSize {
					chunkWrites++
					abort.Store(true)
				}
			},
		}
		err := writeCheckpointTar(dst, &abort, []byte("{}\n"), []byte("state"), []byte("meta"), largePages)
		if !errors.Is(err, ErrSandboxClosing) {
			t.Fatalf("writeCheckpointTar = %v, want ErrSandboxClosing", err)
		}
		if maxWrite > checkpointTarChunkSize {
			t.Fatalf("max write size = %d, want <= %d", maxWrite, checkpointTarChunkSize)
		}
		if chunkWrites != 1 {
			t.Fatalf("256 KiB chunk writes = %d, want 1 (abort before second chunk)", chunkWrites)
		}
	})
}

type chunkAbortWriter struct {
	onWrite func(n int)
}

func (w chunkAbortWriter) Write(p []byte) (int, error) {
	if w.onWrite != nil {
		w.onWrite(len(p))
	}
	return len(p), nil
}
