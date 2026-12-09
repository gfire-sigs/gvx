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

package rungvx

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

// gatedWriteCloser blocks writes while held so a test can hold back frames
// that the unix-forward helper sends. Close unblocks any waiting write.
type gatedWriteCloser struct {
	w         io.WriteCloser
	mu        sync.Mutex
	gate      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newGatedWriteCloser(w io.WriteCloser) *gatedWriteCloser {
	return &gatedWriteCloser{
		w:      w,
		closed: make(chan struct{}),
	}
}

func (g *gatedWriteCloser) Hold() {
	g.mu.Lock()
	if g.gate == nil {
		g.gate = make(chan struct{})
	}
	g.mu.Unlock()
}

func (g *gatedWriteCloser) Release() {
	g.mu.Lock()
	if g.gate != nil {
		close(g.gate)
		g.gate = nil
	}
	g.mu.Unlock()
}

func (g *gatedWriteCloser) Write(p []byte) (int, error) {
	g.mu.Lock()
	gate := g.gate
	g.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-g.closed:
			return 0, io.ErrClosedPipe
		}
	}
	return g.w.Write(p)
}

func (g *gatedWriteCloser) Close() error {
	g.closeOnce.Do(func() {
		close(g.closed)
	})
	return g.w.Close()
}

// TestBootUnixForwardDialContextEndClosesHelperHostConn ends a boot helper
// dial before the helper's response arrives. The helper must then close its
// host connection rather than relay it for a dial that nobody waits on.
func TestBootUnixForwardDialContextEndClosesHelperHostConn(t *testing.T) {
	sock := filepath.Join(shortSocketDir(t), "host.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stopAccept := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopAccept()

	c2hR, c2hW := io.Pipe()
	h2cR, h2cW := io.Pipe()
	helperOut := newGatedWriteCloser(h2cW)
	pc := &pipeConn{r: h2cR, w: c2hW}
	helperDone := make(chan int, 1)
	go func() {
		helperDone <- runUnixForwardHelper(ctx, []string{sock}, c2hR, helperOut)
	}()
	defer func() {
		_ = pc.Close()
		_ = helperOut.Close()
		<-helperDone
	}()

	client, err := control.DialConn(ctx, pc, control.DialOptions{
		ClientName:       "test-boot-dial",
		HandshakeTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialConn helper: %v", err)
	}
	defer func() {
		_ = client.Close()
	}()

	// Hold back the helper's response until the dial context has ended.
	helperOut.Hold()
	defer helperOut.Release()
	dialCtx, dialCancel := context.WithCancel(ctx)
	defer dialCancel()
	dialErr := make(chan error, 1)
	go func() {
		conn, err := dialHelperUnixAccept(dialCtx, client, 1)
		if conn != nil {
			_ = conn.Close()
		}
		dialErr <- err
	}()
	hostConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept helper host connection: %v", err)
	}
	defer hostConn.Close()
	dialCancel()
	select {
	case err = <-dialErr:
	case <-ctx.Done():
		t.Fatalf("dial did not return after cancel: %v", ctx.Err())
	}
	helperOut.Release()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dial after its context ended = %v; want context.Canceled", err)
	}

	if err := hostConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := hostConn.Read(make([]byte, 1))
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatal("the helper kept its host connection open 5 s after the dial context ended")
	}
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("host read after the dial context ended = %d bytes, %v; want EOF", n, err)
	}
}
