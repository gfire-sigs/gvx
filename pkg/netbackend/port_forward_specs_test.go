// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package netbackend

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestParsePortForwardSpecsRangesAndSockets(t *testing.T) {
	tcp := func(ip string, host, guest uint16) PortForwardRule {
		return PortForwardRule{Proto: "tcp", HostIP: ip, HostPort: host, GuestIP: DefaultGuestIPv4, GuestPort: guest}
	}
	for _, tc := range []struct {
		spec string
		want []PortForwardRule
	}{
		{"8080:80", []PortForwardRule{tcp("127.0.0.1", 8080, 80)}},
		{"8000-8002:9000-9002", []PortForwardRule{tcp("127.0.0.1", 8000, 9000), tcp("127.0.0.1", 8001, 9001), tcp("127.0.0.1", 8002, 9002)}},
		{"0.0.0.0:8000-8001:8000-8001", []PortForwardRule{tcp("0.0.0.0", 8000, 8000), tcp("0.0.0.0", 8001, 8001)}},
		{"8000-8001", []PortForwardRule{tcp("127.0.0.1", 0, 8000), tcp("127.0.0.1", 0, 8001)}},
		{"10.1.2.3::7000-7001", []PortForwardRule{tcp("10.1.2.3", 0, 7000), tcp("10.1.2.3", 0, 7001)}},
		{"[::1]:8000-8001:80-81", []PortForwardRule{tcp("::1", 8000, 80), tcp("::1", 8001, 81)}},
		{"5000-5001:5000-5001/udp", []PortForwardRule{
			{Proto: "udp", HostIP: "127.0.0.1", HostPort: 5000, GuestIP: DefaultGuestIPv4, GuestPort: 5000},
			{Proto: "udp", HostIP: "127.0.0.1", HostPort: 5001, GuestIP: DefaultGuestIPv4, GuestPort: 5001},
		}},
		{"unix:/run/user/docker.sock:2375", []PortForwardRule{{Proto: "tcp", GuestIP: DefaultGuestIPv4, GuestPort: 2375, HostSocket: "/run/user/docker.sock"}}},
		{"unix:~/.gvx/docker.sock:2375/tcp", []PortForwardRule{{Proto: "tcp", GuestIP: DefaultGuestIPv4, GuestPort: 2375, HostSocket: "~/.gvx/docker.sock"}}},
		{`unix:C:\Users\me\docker.sock:2375`, []PortForwardRule{{Proto: "tcp", GuestIP: DefaultGuestIPv4, GuestPort: 2375, HostSocket: `C:\Users\me\docker.sock`}}},
		{"unix:/run/user/docker.sock:unix:/var/run/docker.sock", []PortForwardRule{{Proto: "unix", HostSocket: "/run/user/docker.sock", GuestSocket: "/var/run/docker.sock"}}},
		{"unix:~/.gvx/docker.sock:unix:/var/run/docker.sock", []PortForwardRule{{Proto: "unix", HostSocket: "~/.gvx/docker.sock", GuestSocket: "/var/run/docker.sock"}}},
		{`unix:C:\Users\me\docker.sock:unix:/var/run/docker.sock`, []PortForwardRule{{Proto: "unix", HostSocket: `C:\Users\me\docker.sock`, GuestSocket: "/var/run/docker.sock"}}},
		{"127.0.0.1:2375:unix:/var/run/docker-engine.sock", []PortForwardRule{{Proto: "unix", HostIP: "127.0.0.1", HostPort: 2375, GuestSocket: "/var/run/docker-engine.sock"}}},
		{"2375:unix:/var/run/docker.sock", []PortForwardRule{{Proto: "unix", HostIP: "127.0.0.1", HostPort: 2375, GuestSocket: "/var/run/docker.sock"}}},
		{"127.0.0.1::unix:/var/run/docker.sock", []PortForwardRule{{Proto: "unix", HostIP: "127.0.0.1", HostPort: 0, GuestSocket: "/var/run/docker.sock"}}},
		{"[::1]:2375:unix:/var/run/docker.sock", []PortForwardRule{{Proto: "unix", HostIP: "::1", HostPort: 2375, GuestSocket: "/var/run/docker.sock"}}},
	} {
		got, err := ParsePortForwardSpecs(tc.spec, true, true, tuning.Values{})
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParsePortForwardSpecs(%q) = (%+v, %v), want %+v", tc.spec, got, err, tc.want)
		}
	}
	for _, spec := range []string{
		"8000-8010:80",                    // host range with one guest port
		"8000:9000-9001",                  // guest range with one host port
		"8000-8002:9000-9001",             // ranges of different lengths
		"8002-8000:8002-8000",             // descending range
		"0-1:0-1",                         // port zero
		"1-2000",                          // longer than net.forward.max_port_range
		"unix:/tmp/x.sock",                // no guest port
		"unix:/tmp/x.sock:53/udp",         // Unix sockets forward tcp only
		"unix::2375",                      // empty path
		"unix::unix:/var/run/docker.sock", // empty host Unix path
		"unix:/tmp/x.sock:unix:",          // empty guest Unix path
		"unix:/tmp/x.sock:unix:var/run/docker.sock",          // relative guest Unix path
		"unix:/tmp/x.sock:unix:/var/run/../docker.sock",      // uncleaned guest Unix path
		"unix:/tmp/x.sock:unix:/",                            // root guest Unix path
		"unix:/tmp/x.sock:unix:/" + strings.Repeat("a", 107), // exceeds Linux sun_path limit
		":unix:/var/run/docker.sock",                         // missing host endpoint
		"8000-8001:unix:/var/run/docker.sock",                // port range with guest Unix socket
		"127.0.0.1:2375:unix:relative.sock",                  // relative guest path with TCP host
		"999.1.1.1:2375:unix:/var/run/docker.sock",           // invalid host IPv4
		"[::1:2375:unix:/var/run/docker.sock",                // unclosed IPv6 bracket
		"127.0.0.1:2375/tcp:unix:/var/run/docker.sock",       // unexpected proto suffix on host port
	} {
		if got, err := ParsePortForwardSpecs(spec, true, true, tuning.Values{}); err == nil {
			t.Errorf("ParsePortForwardSpecs(%q) = %+v, want an error", spec, got)
		}
	}
}

// shortTempDir returns a directory with a short path. A Unix socket path has
// a limit of about 104 bytes on macOS, and t.TempDir can pass it.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestPortForwarderUnixSocketForwardsToGuestTCP(t *testing.T) {
	s := newForwardStack(t)
	sock := filepath.Join(shortTempDir(t), "d.sock")
	// A socket file that an earlier run left behind does not block the bind.
	stale, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", GuestPort: 2375, HostSocket: sock}}); err != nil {
		t.Fatalf("PreBind over a stale socket: %v", err)
	}
	// Windows keeps no permission bits on the socket file.
	if info, err := os.Stat(sock); err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Errorf("socket mode = %v, %v; want access for the owner only", info, err)
	}
	if got := pf.BoundRules(); len(got) != 1 || got[0].HostSocket != sock {
		t.Errorf("BoundRules() = %+v, want the socket rule", got)
	}
	guestLn, err := gonet.ListenTCP(s, guestFullAddr(2375), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	tcpEchoServer(t, guestLn)
	pf.Start(s)
	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	roundTripTCP(t, client, []byte("docker-api"))
}

func TestPortForwarderUnixSocketRefusesARegularFile(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "notasocket")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	pf := NewPortForwarder(tuning.Values{})
	defer pf.Close()
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", GuestPort: 2375, HostSocket: path}}); err == nil {
		t.Fatal("PreBind replaced a regular file with a socket")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Errorf("the regular file changed: %q, %v", data, err)
	}
}

func TestPortForwarderUnixSocketDoesNotUnlinkOnClose(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "lockdown.sock")
	pf := NewPortForwarder(tuning.Values{})
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", GuestPort: 2375, HostSocket: sock}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	info, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("socket file disappeared on Close (SetUnlinkOnClose(false) missing): %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("path %s mode = %v, want socket", sock, info.Mode())
	}

	// A subsequent PreBind must replace the leftover socket cleanly.
	pf2 := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf2.Close() })
	if err := pf2.PreBind([]PortForwardRule{{Proto: "tcp", GuestPort: 2375, HostSocket: sock}}); err != nil {
		t.Fatalf("second PreBind over leftover socket: %v", err)
	}
}

func startHalfCloseEchoListener(t *testing.T, prefix string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = io.WriteString(conn, prefix+string(req))
			}(c)
		}
	}()
	return ln
}

func TestPortForwarderHostUnixToGuestUnixRelay(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "guest-docker.sock")
	// Leave a stale socket behind to confirm PreBind replaces it.
	stale, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	guestLn := startHalfCloseEchoListener(t, "guest-unix:")

	tv, err := (tuning.Values{}).Set("net.forward.guest_dial_interval", "10ms")
	if err != nil {
		t.Fatal(err)
	}
	pf := NewPortForwarder(tv)
	var attempts atomic.Int32
	pf.SetGuestUnixDialer(func(ctx context.Context, guestPath string) (net.Conn, error) {
		if guestPath != "/var/run/docker.sock" {
			return nil, errors.New("unexpected guest socket path: " + guestPath)
		}
		if attempts.Add(1) < 3 {
			return nil, errors.New("guest socket not ready yet")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", guestLn.Addr().String())
	})
	if err := pf.PreBind([]PortForwardRule{{
		Proto:       "unix",
		HostSocket:  sock,
		GuestSocket: "/var/run/docker.sock",
	}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	if info, err := os.Stat(sock); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = (%v, %v), want 0600", info, err)
	}
	if got := pf.BoundRules(); len(got) != 1 || got[0].Proto != "unix" || got[0].HostSocket != sock || got[0].GuestSocket != "/var/run/docker.sock" {
		t.Fatalf("BoundRules() = %+v, want unix %s -> /var/run/docker.sock", got, sock)
	}

	// Start with nil Netstack: guest Unix forwards do not require NAT.
	pf.Start(nil)

	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(client, "ping-half-close"); err != nil {
		t.Fatal(err)
	}
	if uc, ok := client.(*net.UnixConn); ok {
		if err := uc.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
	}
	reply, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(reply) != "guest-unix:ping-half-close" {
		t.Fatalf("reply = %q, want %q", string(reply), "guest-unix:ping-half-close")
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("dial attempts = %d, want 3", got)
	}

	// Verify ErrGuestUnixUnavailable stops retrying immediately.
	var unavailAttempts atomic.Int32
	pf.SetGuestUnixDialer(func(context.Context, string) (net.Conn, error) {
		unavailAttempts.Add(1)
		return nil, ErrGuestUnixUnavailable
	})
	c2, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(c2)
	_ = c2.Close()
	if got := unavailAttempts.Load(); got != 1 {
		t.Fatalf("unavailable dial attempts = %d, want 1", got)
	}

	if err := pf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if info, err := os.Lstat(sock); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("leftover socket after Close = (%v, %v), want socket file preserved", info, err)
	}
}

func TestPortForwarderHostTCPToGuestUnixRelay(t *testing.T) {
	guestLn := startHalfCloseEchoListener(t, "tcp-to-unix:")
	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	pf.SetGuestUnixDialer(func(ctx context.Context, guestPath string) (net.Conn, error) {
		if guestPath != "/var/run/docker.sock" {
			return nil, errors.New("unexpected guest socket path: " + guestPath)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", guestLn.Addr().String())
	})
	if err := pf.PreBind([]PortForwardRule{{
		Proto:       "unix",
		HostIP:      "127.0.0.1",
		HostPort:    0,
		GuestSocket: "/var/run/docker.sock",
	}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	rules := pf.BoundRules()
	if len(rules) != 1 || rules[0].HostPort == 0 || rules[0].GuestSocket != "/var/run/docker.sock" {
		t.Fatalf("BoundRules() = %+v, want bound host port for /var/run/docker.sock", rules)
	}
	pf.Start(nil)

	client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(rules[0].HostPort))))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(client, "hello"); err != nil {
		t.Fatal(err)
	}
	if tc, ok := client.(*net.TCPConn); ok {
		if err := tc.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
	}
	reply, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(reply) != "tcp-to-unix:hello" {
		t.Fatalf("reply = %q, want %q", string(reply), "tcp-to-unix:hello")
	}
}
