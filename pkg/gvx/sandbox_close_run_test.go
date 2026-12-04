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
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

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
