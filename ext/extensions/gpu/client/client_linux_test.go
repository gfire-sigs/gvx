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

//go:build linux && !android

package gpurender

import (
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

func TestPinnedSocketDrainsUnreadRights(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sockets[1])
	file := os.NewFile(uintptr(sockets[0]), "renderer-socket")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{raw: raw}
	if !c.PinForLockdown() {
		t.Fatal("could not pin renderer socket")
	}

	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[1])
	_, sendErr := unix.SendmsgN(sockets[1], []byte{1}, unix.UnixRights(pipe[0]), nil, 0)
	_ = unix.Close(pipe[0])
	if sendErr != nil {
		t.Fatal(sendErr)
	}
	c.shutdownRendererSocket()
	writeEnd := []unix.PollFd{{Fd: int32(pipe[1])}}
	if n, err := unix.Poll(writeEnd, 0); n != 0 || err != nil {
		t.Fatalf("before drain: poll = %d, %v; want a queued reader", n, err)
	}
	c.drainPinnedRendererSocket()
	if n, err := unix.Poll(writeEnd, 0); n != 1 || err != nil || writeEnd[0].Revents&unix.POLLERR == 0 {
		t.Fatalf("after drain: poll = %d, %v, events %#x; want no readers", n, err, writeEnd[0].Revents)
	}
	if c.RecvMsgFD() < 0 {
		t.Fatal("drain closed the reserved socket")
	}
}

func TestRendererSocketPinLifecycle(t *testing.T) {
	t.Run("loss after pin retains disconnected socket until close", func(t *testing.T) {
		c, peer, _, _ := newWireTestClient(t, time.Second)
		t.Cleanup(func() { _ = c.Close() })
		if !c.PinForLockdown() {
			t.Fatal("could not pin the live renderer socket")
		}
		fd := c.RecvMsgFD()
		if fd < 0 {
			t.Fatal("missing renderer socket")
		}
		before := identityOfFD(t, fd)

		c.lose(errClosed, false)
		if got := c.RecvMsgFD(); got != fd || identityOfFD(t, got) != before {
			t.Fatalf("renderer loss changed its reserved socket: fd = %d, want %d", got, fd)
		}
		var buf [1]byte
		if n, _, err := unix.Recvfrom(peer, buf[:], unix.MSG_DONTWAIT); n != 0 || err != nil {
			t.Fatalf("renderer peer read = %d, %v; want EOF", n, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if got := c.RecvMsgFD(); got != -1 {
			t.Fatalf("unlocked close kept descriptor %d", got)
		}
	})

	t.Run("loss before pin cannot grant a descriptor", func(t *testing.T) {
		c, _, _, _ := newWireTestClient(t, time.Second)
		c.lose(errClosed, false)
		if c.PinForLockdown() || c.RecvMsgFD() != -1 {
			t.Fatal("a closed renderer socket could be pinned")
		}
	})
}

func renderNodeEnv(env []string) (string, bool) {
	for _, kv := range env {
		if node, ok := strings.CutPrefix(kv, EnvRenderNode+"="); ok {
			return node, true
		}
	}
	return "", false
}

func TestLinuxRenderNodeEnvironment(t *testing.T) {
	t.Run("default render node and virgl argv", func(t *testing.T) {
		t.Setenv(EnvRenderNode, "")
		args, env := rendererCommandLine(Options{Mode: gpuproto.ModeVirgl})

		if !slices.Contains(args, gpuproto.ArgMode+gpuproto.ModeNameVirgl) {
			t.Fatalf("args = %v, want virgl mode argument", args)
		}
		node, ok := renderNodeEnv(env)
		if !ok {
			t.Fatalf("renderer env %v missing %s", env, EnvRenderNode)
		}
		if node != DefaultRenderNode {
			t.Fatalf("%s = %q, want default %q", EnvRenderNode, node, DefaultRenderNode)
		}
		// The child environment is scrubbed: no ambient host variable such as
		// PATH reaches the renderer.
		for _, kv := range env {
			if strings.HasPrefix(kv, "PATH=") {
				t.Fatalf("scrubbed renderer env inherited PATH: %v", env)
			}
		}
	})

	t.Run("ambient render node overrides default", func(t *testing.T) {
		const override = "/dev/dri/renderD129"
		t.Setenv(EnvRenderNode, override)
		_, env := rendererCommandLine(Options{Mode: gpuproto.ModeVirgl})

		node, ok := renderNodeEnv(env)
		if !ok {
			t.Fatalf("renderer env %v missing %s", env, EnvRenderNode)
		}
		if node != override {
			t.Fatalf("%s = %q, want %q", EnvRenderNode, node, override)
		}
		if slices.Contains(env, EnvRenderNode+"="+DefaultRenderNode) {
			t.Fatalf("override env still carries the default node: %v", env)
		}
	})

	t.Run("test mode adds its flag env without a render node change", func(t *testing.T) {
		t.Setenv(EnvRenderNode, "")
		_, env := rendererCommandLine(Options{Mode: gpuproto.ModeVirgl, TestOps: true})
		if node, ok := renderNodeEnv(env); !ok || node != DefaultRenderNode {
			t.Fatalf("render node env = %q,%v, want %q", node, ok, DefaultRenderNode)
		}
		if !slices.Contains(env, gpuproto.EnvTestMode+"=1") {
			t.Fatalf("env = %v, want %s=1", env, gpuproto.EnvTestMode)
		}
	})
}

func TestLinuxOmittedModeDefaultsToVirgl(t *testing.T) {
	// codebase-details-1-4: the Linux worker accepts VirGL only, so the
	// zero-value client default must not be Venus. The CLI passes an explicit
	// mode; this covers direct callers that leave Options.Mode unset.
	if got := defaultClientMode(); got != gpuproto.ModeVirgl {
		t.Fatalf("defaultClientMode() = %v, want %v", got, gpuproto.ModeVirgl)
	}

	t.Run("withDefaults selects virgl", func(t *testing.T) {
		opts := Options{}.withDefaults()
		if opts.Mode != gpuproto.ModeVirgl {
			t.Fatalf("omitted Mode after withDefaults = %v, want %v", opts.Mode, gpuproto.ModeVirgl)
		}
	})

	t.Run("omitted mode reaches virgl argv", func(t *testing.T) {
		// Start applies withDefaults before startProcess, so this is the
		// argv path a direct Start caller gets on Linux.
		args, _ := rendererCommandLine(Options{}.withDefaults())
		if !slices.Contains(args, gpuproto.ArgMode+gpuproto.ModeNameVirgl) {
			t.Fatalf("omitted-mode args = %v, want the virgl mode argument", args)
		}
		if slices.Contains(args, gpuproto.ArgMode+gpuproto.ModeNameVenus) {
			t.Fatalf("omitted-mode args = %v, unexpectedly contains the venus mode argument", args)
		}
	})

	t.Run("explicit mode is preserved", func(t *testing.T) {
		for _, mode := range []gpuproto.Mode{gpuproto.ModeVenus, gpuproto.ModeVirgl} {
			opts := Options{Mode: mode}.withDefaults()
			if opts.Mode != mode {
				t.Fatalf("explicit Mode %v after withDefaults = %v, want %v", mode, opts.Mode, mode)
			}
		}
	})
}

func TestRecvMsgFDReturnsTheSocketDescriptor(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	// fds[0] is transferred to parentFile below and closed through it, then
	// through the net.Conn duplicate. Do not defer a raw close here: after
	// parentFile.Close the number can be reused, and a second close would
	// close that reused descriptor. fds[1] stays owned by this test.
	defer unix.Close(fds[1])
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])

	parentFile := os.NewFile(uintptr(fds[0]), "recvfd-test")
	conn, err := net.FileConn(parentFile)
	_ = parentFile.Close()
	if err != nil {
		t.Fatalf("FileConn: %v", err)
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		t.Fatalf("connection type %T, want *net.UnixConn", conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}

	c := &Client{raw: raw}
	fd := c.RecvMsgFD()
	if fd < 0 {
		t.Fatalf("RecvMsgFD = %d, want a live descriptor", fd)
	}

	var want uintptr
	if err := raw.Control(func(f uintptr) { want = f }); err != nil {
		t.Fatalf("RawConn.Control: %v", err)
	}
	if fd != int(want) {
		t.Fatalf("RecvMsgFD = %d, want the raw socket fd %d", fd, want)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		t.Fatalf("F_GETFD(%d): %v", fd, err)
	}

	var nilClient *Client
	if got := nilClient.RecvMsgFD(); got != -1 {
		t.Fatalf("nil Client RecvMsgFD = %d, want -1", got)
	}
	if got := (&Client{}).RecvMsgFD(); got != -1 {
		t.Fatalf("Client with nil raw RecvMsgFD = %d, want -1", got)
	}
}
