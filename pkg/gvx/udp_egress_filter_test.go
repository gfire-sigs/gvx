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
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
)

// udpEgressProbe sends one datagram to the host gateway port in argv[1], then
// one to the port in argv[2], and waits for the echo of the second.
const udpEgressProbe = `package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func send(port, payload string) *net.UDPConn {
	addr, err := net.ResolveUDPAddr("udp4", "10.0.2.2:"+port)
	if err != nil {
		fmt.Println("resolve:", err)
		os.Exit(2)
	}
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(2)
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		fmt.Println("send:", err)
		os.Exit(2)
	}
	return conn
}

func main() {
	send(os.Args[1], "denied")
	conn := send(os.Args[2], "allowed")
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		fmt.Println("echo:", err)
		os.Exit(3)
	}
	fmt.Printf("echo %s\n", buf[:n])
}
`

func buildGuestUDPEgressProbeELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module udpprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(udpEgressProbe), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "udpprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest udpprobe: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read udpprobe: %v", err)
	}
	return data
}

// A guest process sends UDP through NAT while the embedder owns TCP egress
// with a StreamInterceptor. UDPEgressFilter must keep the denied datagram
// from the host and pass the allowed one.
func TestUDPEgressFilterDropsGuestDatagram(t *testing.T) {
	listen := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen UDP: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	allowed, denied := listen(), listen()
	allowedPort := allowed.LocalAddr().(*net.UDPAddr).Port
	deniedPort := denied.LocalAddr().(*net.UDPAddr).Port
	echoed := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, from, err := allowed.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _ = allowed.WriteToUDP(buf[:n], from)
		echoed <- string(buf[:n])
	}()

	cfg := newCheckpointTestConfig(t, t.TempDir())
	layer, err := testimage.Tar(testimage.File{Name: "bin/udpprobe", Data: buildGuestUDPEgressProbeELF(t), Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	var stdout, stderr bytes.Buffer
	cfg.NetworkMode = NetModeNAT
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/udpprobe", strconv.Itoa(deniedPort), strconv.Itoa(allowedPort)}
	cfg.Stdout = &stdout
	cfg.Stderr = &stderr
	cfg.StreamInterceptor = func(context.Context, string, net.Conn, net.Conn) error {
		return errors.New("unexpected TCP stream")
	}
	cfg.UDPEgressFilter = func(dst netip.AddrPort) bool { return dst.Port() == uint16(allowedPort) }

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	sb, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	code, runErr := sb.Run(ctx)
	if err := sb.Close(); runErr == nil {
		runErr = err
	}
	if runErr != nil || code != 0 || !strings.Contains(stdout.String(), "echo allowed") {
		t.Fatalf("guest probe = exit %d, err %v, stdout %q, stderr %q; want the echo of the allowed datagram", code, runErr, stdout.String(), stderr.String())
	}
	if got := <-echoed; got != "allowed" {
		t.Fatalf("allowed port received %q, want %q", got, "allowed")
	}
	// This read can miss a relayed datagram, because Close may cancel a relay
	// before it writes. TestNATUDPEgressFilterDropsDeniedFlowBeforeHostDial in
	// pkg/netbackend records each host dial, so it proves the drop.
	if err := denied.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, _, err := denied.ReadFromUDP(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("denied port received %q (err %v), want no datagram", buf[:n], err)
	}
}
