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
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestParsePortForwardDockerForms(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want PortForward
	}{
		{"80", PortForward{HostPort: 0, GuestPort: 80, Protocol: "tcp", BindAddress: "127.0.0.1"}},
		{"53/udp", PortForward{HostPort: 0, GuestPort: 53, Protocol: "udp", BindAddress: "127.0.0.1"}},
		{"127.0.0.1:8080:80", PortForward{HostPort: 8080, GuestPort: 80, Protocol: "tcp", BindAddress: "127.0.0.1"}},
		{"0.0.0.0:8080:80/udp", PortForward{HostPort: 8080, GuestPort: 80, Protocol: "udp", BindAddress: "0.0.0.0"}},
		{"10.1.2.3::80", PortForward{HostPort: 0, GuestPort: 80, Protocol: "tcp", BindAddress: "10.1.2.3"}},
		{"[::1]:8080:80", PortForward{HostPort: 8080, GuestPort: 80, Protocol: "tcp", BindAddress: "::1"}},
		{"[::]::443/tcp", PortForward{HostPort: 0, GuestPort: 443, Protocol: "tcp", BindAddress: "::"}},
		{"unix:/tmp/docker.sock:unix:/var/run/docker.sock", PortForward{Protocol: "unix", HostSocket: "/tmp/docker.sock", GuestSocket: "/var/run/docker.sock"}},
		{"127.0.0.1:2375:unix:/var/run/docker.sock", PortForward{HostPort: 2375, Protocol: "unix", BindAddress: "127.0.0.1", GuestSocket: "/var/run/docker.sock"}},
		{"2375:unix:/var/run/docker.sock", PortForward{HostPort: 2375, Protocol: "unix", BindAddress: "127.0.0.1", GuestSocket: "/var/run/docker.sock"}},
		{"[::1]:2375:unix:/var/run/docker.sock", PortForward{HostPort: 2375, Protocol: "unix", BindAddress: "::1", GuestSocket: "/var/run/docker.sock"}},
	} {
		got, err := ParsePortForward(tc.spec)
		if err != nil || got != tc.want {
			t.Errorf("ParsePortForward(%q) = (%+v, %v), want %+v", tc.spec, got, err, tc.want)
		}
	}
}

func TestParsePortForwardRejectsMalformedSpecifications(t *testing.T) {
	for _, spec := range []string{
		"8000-8010:80",        // host range with one guest port
		"8000-8001",           // two ports: ParsePortForwards takes ranges
		"999.1.1.1:80:80",     // bad IPv4
		"::1:8080:80",         // IPv6 without brackets
		"[::1:8080:80",        // unclosed bracket
		"[127.0.0.1]:8080:80", // IPv4 in brackets
		"[::1]",               // no port
		"1.2.3.4:80:80:80",    // too many parts
		"80:",                 // empty guest port
		"127.0.0.1:8080:0",    // guest port zero
		"65536",               // guest port out of range
		"8080:80/",            // empty protocol
		"unix::unix:/var/run/docker.sock",
		"unix:/tmp/d.sock:unix:relative.sock",
		":unix:/var/run/docker.sock",
	} {
		if got, err := ParsePortForward(spec); err == nil {
			t.Errorf("ParsePortForward(%q) = %+v, want an error", spec, got)
		}
	}
}

func TestConfigNormalizeGuestUnixPortForward(t *testing.T) {
	for _, mode := range []NetworkMode{NetModeNone, NetModeNAT, NetModeWireGuard, NetModeLink} {
		cfg := Config{
			OCIImage:    "alpine:latest",
			NetworkMode: mode,
			PortForwards: []PortForward{{
				HostSocket:  "/tmp/gvx-test-docker.sock",
				GuestSocket: "/var/run/docker.sock",
			}},
		}
		if mode == NetModeWireGuard {
			cfg.WireGuardConfigPath = "/tmp/wg0.conf"
		}
		if mode == NetModeLink {
			a, b := net.Pipe()
			t.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			cfg.LinkConn = a
		}
		if err := cfg.normalize(); err != nil {
			t.Errorf("normalize() with mode=%q and GuestSocket failed: %v", mode, err)
		}
	}

	for _, tc := range []struct {
		name string
		pf   PortForward
	}{
		{"guest port set alongside guest socket", PortForward{HostSocket: "/tmp/a.sock", GuestPort: 2375, GuestSocket: "/var/run/docker.sock"}},
		{"non-unix protocol with guest socket", PortForward{Protocol: "tcp", HostSocket: "/tmp/a.sock", GuestSocket: "/var/run/docker.sock"}},
		{"relative guest socket path", PortForward{HostSocket: "/tmp/a.sock", GuestSocket: "var/run/docker.sock"}},
		{"unclean guest socket path", PortForward{HostSocket: "/tmp/a.sock", GuestSocket: "/var/run/../docker.sock"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				OCIImage:     "alpine:latest",
				NetworkMode:  NetModeNone,
				PortForwards: []PortForward{tc.pf},
			}
			if err := cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestParsePortRemoveQueryGuestUnix(t *testing.T) {
	workDir := t.TempDir()
	homeDir := t.TempDir()
	absSock := filepath.Join(workDir, "abs-d.sock")

	q1, err := parsePortRemoveQueryWith("unix:"+absSock, workDir, homeDir, true)
	if err != nil || q1.HostSocket != absSock || q1.Proto != "" {
		t.Fatalf("parsePortRemoveQueryWith(unix:%s) = (%+v, %v), want HostSocket=%q Proto=\"\"", absSock, q1, err, absSock)
	}
	q2, err := parsePortRemoveQueryWith("unix:"+absSock+":unix:/var/run/docker.sock", workDir, homeDir, true)
	if err != nil || q2.HostSocket != absSock || q2.GuestSocket != "/var/run/docker.sock" || q2.Proto != "unix" {
		t.Fatalf("parsePortRemoveQueryWith(unix:...:unix:...) = (%+v, %v)", q2, err)
	}
	q3, err := parsePortRemoveQueryWith("127.0.0.1:2375:unix:/var/run/docker.sock", workDir, homeDir, false)
	if err != nil || q3.HostIP != "127.0.0.1" || q3.HostPort != 2375 || q3.GuestSocket != "/var/run/docker.sock" || q3.Proto != "unix" {
		t.Fatalf("parsePortRemoveQueryWith(127.0.0.1:2375:unix:...) = (%+v, %v)", q3, err)
	}
	q4, err := parsePortRemoveQueryWith("2375/unix", workDir, homeDir, false)
	if err != nil || q4.HostPort != 2375 || q4.Proto != "unix" {
		t.Fatalf("parsePortRemoveQueryWith(2375/unix) = (%+v, %v)", q4, err)
	}
	// Under lockdown (allowHostLookup=false), relative and ~/ paths resolve in memory.
	qRel, err := parsePortRemoveQueryWith("unix:docker.sock", workDir, homeDir, false)
	if err != nil || qRel.HostSocket != filepath.Join(workDir, "docker.sock") {
		t.Fatalf("parsePortRemoveQueryWith(relative locked) = (%+v, %v), want %q", qRel, err, filepath.Join(workDir, "docker.sock"))
	}
	qHome, err := parsePortRemoveQueryWith("unix:~/.gvx/docker.sock", workDir, homeDir, false)
	if err != nil || qHome.HostSocket != filepath.Join(homeDir, ".gvx", "docker.sock") {
		t.Fatalf("parsePortRemoveQueryWith(tilde locked) = (%+v, %v), want %q", qHome, err, filepath.Join(homeDir, ".gvx", "docker.sock"))
	}
	if _, err := parsePortRemoveQueryWith("unix:docker.sock", "", "", false); err == nil {
		t.Fatal("parsePortRemoveQueryWith(relative locked, empty workDir) = nil, want error")
	}
}

// TestSandboxCloseConcurrentGuestUnixDialNoDeadlock verifies that Sandbox.Close
// releases s.mu before calling PortForwarder.Close so concurrent dialGuestUnix
// attempts (which acquire s.mu) never AB-BA deadlock with shutdown.
func TestSandboxCloseConcurrentGuestUnixDialNoDeadlock(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "gvx-close")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "d.sock")

	sb := &Sandbox{
		cfg:         Config{NetworkMode: NetModeNone},
		kernelReady: make(chan struct{}),
		runDone:     make(chan struct{}),
	}
	sb.initControlState()

	pf := netbackend.NewPortForwarder(tuning.Values{})
	pf.SetGuestUnixDialer(sb.dialGuestUnix)
	if err := pf.PreBind([]netbackend.PortForwardRule{{
		Proto:       "unix",
		HostSocket:  sockPath,
		GuestSocket: "/var/run/docker.sock",
	}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	pf.Start(nil)
	sb.portForwarder = pf

	// Dial the host socket concurrently while kernelReady is still open (so
	// dialGuestUnix enters activeKernelChecked and touches s.mu).
	var dialWG sync.WaitGroup
	dialed := make(chan struct{}, 4)
	for range 4 {
		dialWG.Add(1)
		go func() {
			defer dialWG.Done()
			c, err := net.DialTimeout("unix", sockPath, 2*time.Second)
			if err != nil {
				return
			}
			dialed <- struct{}{}
			_, _ = c.Read(make([]byte, 1))
			_ = c.Close()
		}()
	}
	select {
	case <-dialed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for host client to connect")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- sb.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Sandbox.Close(): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Sandbox.Close() deadlocked against concurrent dialGuestUnix")
	}
	dialWG.Wait()
}

// TestCheckpointEndsIdlePublishedTCPConnection checkpoints while a published
// TCP connection is idle, so its relay waits in a read on the guest Netstack.
func TestCheckpointEndsIdlePublishedTCPConnection(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "pf-ckpt",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
		CheckpointDir:   t.TempDir(),
		PortForwards: []PortForward{
			{GuestPort: 18090, Protocol: "tcp", BindAddress: "127.0.0.1"},
			{GuestPort: 18091, Protocol: "tcp", BindAddress: "127.0.0.1"},
		},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	st := guestStack(rs.sb)
	published := rs.sb.PublishedPorts()

	connect := func(p PublishedPort) net.Conn {
		var host net.Conn
		guest := acceptGuestTCP(ctx, t, st, tcpip.FullAddress{Port: p.GuestPort}, func() {
			var err error
			if host, err = new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(p.HostAddr, strconv.Itoa(int(p.HostPort)))); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = host.Close() })
		})
		if _, err := guest.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := host.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(host, b[:]); err != nil || b[0] != 'x' {
			t.Fatalf("published read on guest port %d = %q, %v; want x", p.GuestPort, b, err)
		}
		return host
	}

	host := connect(published[0])
	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("Checkpoint with an idle published connection: %v", err)
	}
	if err := host.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := host.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("published read after checkpoint = %d bytes, %v; want EOF", n, err)
	}
	connect(published[1])
}

// TestCheckpointFailsWithIdlePublishedUDPSession records a limit of the
// checkpoint drain. The drain ends guest TCP relays only, so Checkpoint
// refuses while a published UDP session is open, leaves prior checkpoint files
// and open TCP tunnels intact, returns BUSY over control RPC, and succeeds
// after net.udp.idle_timeout expires.
func TestCheckpointFailsWithIdlePublishedUDPSession(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	ckptDir := t.TempDir()
	tv, err := (tuning.Values{}).WithDuration(tuning.UDPIdleTimeout, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("WithDuration: %v", err)
	}
	rs := startControlTestSandbox(t, Config{
		Name:            "pf-udp-ckpt",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
		CheckpointDir:   ckptDir,
		Tuning:          tv,
		PortForwards:    []PortForward{{GuestPort: 18092, Protocol: "udp", BindAddress: "127.0.0.1"}},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Seed a valid prior checkpoint bundle to verify a refused checkpoint does
	// not truncate or corrupt existing files.
	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("initial Checkpoint: %v", err)
	}
	manifestPath := filepath.Join(ckptDir, checkpointManifestFileName)
	wantManifest, err := os.ReadFile(manifestPath)
	if err != nil || len(wantManifest) == 0 {
		t.Fatalf("read initial manifest: %d bytes, %v", len(wantManifest), err)
	}

	// Open a live net.dial TCP tunnel that must remain open when Checkpoint refuses.
	tunnel, tcpGuest := dialGuestEcho(ctx, t, rs.client, guestStack(rs.sb), 18093)

	p := rs.sb.PublishedPorts()[0]
	guest, err := gonet.DialUDP(guestStack(rs.sb), &tcpip.FullAddress{Port: p.GuestPort}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guest.Close() })
	host, err := net.Dial("udp", net.JoinHostPort(p.HostAddr, strconv.Itoa(int(p.HostPort))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	exchange := func(b byte) {
		t.Helper()
		if _, err := host.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		if err := guest.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if n, _, err := guest.ReadFrom(got[:]); err != nil || n != 1 || got[0] != b {
			t.Fatalf("guest datagram = %q, %v; want %q", got[:n], err, b)
		}
	}

	exchange('x')
	err = rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true})
	if !errors.Is(err, ErrCheckpointPublishedUDPActive) {
		t.Fatalf("Checkpoint with an idle published UDP session = %v; want %v. Update docs/components/sandbox.md when the drain covers published UDP", err, ErrCheckpointPublishedUDPActive)
	}

	// Prior checkpoint bundle must remain intact.
	gotManifest, err := os.ReadFile(manifestPath)
	if err != nil || string(gotManifest) != string(wantManifest) {
		t.Fatalf("manifest after refused Checkpoint changed or truncated (len=%d, want %d, err=%v)", len(gotManifest), len(wantManifest), err)
	}

	// Existing TCP tunnel must still be alive because UDP refusal precedes TCP drain.
	if _, err := tcpGuest.Write([]byte("z")); err != nil {
		t.Fatalf("tcpGuest.Write after UDP refusal: %v", err)
	}
	var tcpByte [1]byte
	if _, err := io.ReadFull(tunnel.ChannelReader(ctx, control.ChannelGeneric), tcpByte[:]); err != nil || tcpByte[0] != 'z' {
		t.Fatalf("tunnel read after UDP refusal = %q, %v; want z", tcpByte, err)
	}

	// Wire-level control checkpoint.stream must return BUSY while the UDP session is active.
	exchange('y')
	ckptStream, err := rs.client.OpenStream(ctx, control.MethodCheckpointStream, control.CheckpointStreamRequest{LeaveRunning: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := ckptStream.WaitResponse(ctx, nil); !control.IsCode(err, control.CodeBusy) {
		ckptStream.Close()
		t.Fatalf("checkpoint.stream with active UDP session = %v; want BUSY", err)
	}
	ckptStream.Close()

	// After net.udp.idle_timeout expires without datagrams, Checkpoint succeeds.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true})
		if err == nil {
			break
		}
		if !errors.Is(err, ErrCheckpointPublishedUDPActive) || time.Now().After(deadline) {
			t.Fatalf("Checkpoint after UDP idle timeout = %v; want nil", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
