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

package gvx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

// externalSyncHold is the time that a test waits to see that an output of
// the guest does not leave while a promise waits.
const externalSyncHold = 300 * time.Millisecond

// freeLoopbackPort returns a port of the given protocol that is free now.
func freeLoopbackPort(t *testing.T, proto string) uint16 {
	t.Helper()
	if proto == "udp" {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// lineConn is the host side of a published stream.
type lineConn struct {
	net.Conn
	r *bufio.Reader
}

// dialPublished connects to a published TCP port. The forwarder can need a
// moment to see the listener of the guest, so the dial repeats.
func dialPublished(t *testing.T, port uint16) *lineConn {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			return &lineConn{Conn: c, r: bufio.NewReader(c)}
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial the published port %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (c *lineConn) send(t *testing.T, line string) {
	t.Helper()
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatalf("write to the published port: %v", err)
	}
}

// line reads one line for at most wait. It reports a timeout as ("", false).
func (c *lineConn) line(t *testing.T, wait time.Duration) (string, bool) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	s, err := c.r.ReadString('\n')
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && s == "" {
			return "", false
		}
		t.Fatalf("read from the published port: (%q, %v)", s, err)
	}
	return s, true
}

func (c *lineConn) expectSilence(t *testing.T, when string) {
	t.Helper()
	if got, ok := c.line(t, externalSyncHold); ok {
		t.Fatalf("%s the host read %q from the published port, want nothing", when, got)
	}
}

func (c *lineConn) expectLine(t *testing.T, when, want string) {
	t.Helper()
	if got, ok := c.line(t, 30*time.Second); !ok || got != want+"\n" {
		t.Fatalf("%s the host read (%q, %t) from the published port, want %q", when, got, ok, want)
	}
}

// TestExternalSyncPublishedPortsWaitForTheFlush runs a real guest with a
// published TCP port and a published UDP port. While a promise waits, the
// answers of the guest stay inside the sandbox. They leave after the durable
// event. The requests of the host reach the guest at once.
func TestExternalSyncPublishedPortsWaitForTheFlush(t *testing.T) {
	tcpPort := freeLoopbackPort(t, "tcp")
	udpPort := freeLoopbackPort(t, "udp")
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.NetworkMode = NetModeNAT
		cfg.PortForwards = []PortForward{
			{HostPort: tcpPort, GuestPort: 8080, BindAddress: "127.0.0.1"},
			{HostPort: udpPort, GuestPort: 9053, Protocol: "udp", BindAddress: "127.0.0.1"},
		}
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	r.send(t, "serve 8080")
	r.stdout.waitForSubstring(t, "SERVING\n", 30*time.Second)
	r.send(t, "userve 9053")
	r.stdout.waitForSubstring(t, "USERVING\n", 30*time.Second)

	stream := dialPublished(t, tcpPort)
	stream.send(t, "one")
	stream.expectLine(t, "without a promise", "echo:one")
	datagram, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(udpPort))))
	if err != nil {
		t.Fatal(err)
	}
	defer datagram.Close()
	readDatagram := func(wait time.Duration) (string, error) {
		if err := datagram.SetReadDeadline(time.Now().Add(wait)); err != nil {
			t.Fatal(err)
		}
		var buf [256]byte
		n, err := datagram.Read(buf[:])
		return string(buf[:n]), err
	}
	if _, err := datagram.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if got, err := readDatagram(30 * time.Second); err != nil || got != "echo:one" {
		t.Fatalf("without a promise the host read (%q, %v), want the reply", got, err)
	}

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "create /mnt/file data")
	stream.send(t, "two")
	if _, err := datagram.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	stream.expectSilence(t, "while a promise waits")
	if got, err := readDatagram(externalSyncHold); err == nil {
		t.Fatalf("while a promise waits the host read the reply %q", got)
	}
	delayed.Durable(1)
	stream.expectLine(t, "after the durable event", "echo:two")
	if got, err := readDatagram(30 * time.Second); err != nil || got != "echo:two" {
		t.Fatalf("after the durable event the host read (%q, %v), want the reply", got, err)
	}

	// The end of a stream waits too.
	delayed.Promised(2)
	stream.send(t, "bye")
	stream.expectSilence(t, "while the second promise waits")
	delayed.Durable(2)
	if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if s, err := stream.r.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Fatalf("after the guest closed the stream the host read (%q, %v), want the end", s, err)
	}

	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncAutoPublishWaitsForTheFlush runs a real guest with the
// automatic publication of its listeners. A listener that the guest opens
// while a promise waits appears on the host after the durable event.
func TestExternalSyncAutoPublishWaitsForTheFlush(t *testing.T) {
	port := freeLoopbackPort(t, "tcp")
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.NetworkMode = NetModeNAT
		cfg.AutoPublishPorts = true
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, fmt.Sprintf("serve %d", port))
	// The guest printed SERVING after it opened the listener. The gate of
	// its standard output holds that line now.
	r.waitHeld(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	deadline := time.Now().Add(4 * externalSyncHold)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			_ = c.Close()
			t.Fatalf("while a promise waits the host port %s accepts a connection", addr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	delayed.Durable(1)
	stream := dialPublished(t, port)
	stream.send(t, "late")
	stream.expectLine(t, "after the durable event", "echo:late")

	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncUnixForwardWaitsForTheFlush runs a real guest with a unix
// forward to a socket of the host. While a promise waits, the host socket
// sees no connection of the guest. The connection and its bytes arrive after
// the durable event.
func TestExternalSyncUnixForwardWaitsForTheFlush(t *testing.T) {
	hostPath := shortControlSocketPath(t, "h.sock")
	hostLn, err := net.Listen("unix", hostPath)
	if err != nil {
		t.Fatal(err)
	}
	defer hostLn.Close()
	// The host service reports each connection, and it answers each line
	// with "host:LINE".
	connected := make(chan struct{}, 8)
	lines := make(chan string, 8)
	go func() {
		for {
			c, err := hostLn.Accept()
			if err != nil {
				return
			}
			connected <- struct{}{}
			go func() {
				defer c.Close()
				in := bufio.NewReader(c)
				for {
					line, err := in.ReadString('\n')
					if err != nil {
						return
					}
					lines <- line
					if _, err := c.Write([]byte("host:" + line)); err != nil {
						return
					}
				}
			}()
		}
	}()
	expectEvent := func(when, what string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s the host service saw no %s", when, what)
		}
	}
	expectLine := func(when, want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want+"\n" {
				t.Fatalf("%s the host service read %q, want %q", when, got, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s the host service read no line", when)
		}
	}

	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.UnixForwards = []UnixForward{{GuestPath: "/scratch/host.sock", HostSocket: hostPath}}
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	r.send(t, "uopen /scratch/host.sock")
	expectEvent("without a promise", "connection", connected)
	r.stdout.waitForSubstring(t, "UOPENED\n", 30*time.Second)
	r.send(t, "usend first")
	expectLine("without a promise", "first")
	r.stdout.waitForSubstring(t, "REPLY:host:first\n", 30*time.Second)

	// The bytes of an open connection wait for the promise.
	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "usend second")
	select {
	case got := <-lines:
		t.Fatalf("while a promise waits the host service read %q", got)
	case <-time.After(externalSyncHold):
	}
	delayed.Durable(1)
	expectLine("after the durable event", "second")
	r.stdout.waitForSubstring(t, "REPLY:host:second\n", 30*time.Second)

	// A new connection waits for the promise too. The guest connects to the
	// listener of the sandbox at once, so UOPENED is in the gate of the
	// standard output when the check starts.
	delayed.Promised(2)
	r.send(t, "uopen /scratch/host.sock")
	r.waitHeld(t)
	select {
	case <-connected:
		t.Fatalf("while a promise waits the host service saw a connection of the guest")
	case <-time.After(externalSyncHold):
	}
	delayed.Durable(2)
	expectEvent("after the durable event", "connection", connected)
	r.send(t, "usend third")
	expectLine("on the second connection", "third")
	r.stdout.waitForSubstring(t, "REPLY:host:third\n", 30*time.Second)

	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncPortAddPublishesBehindTheGate publishes a port of a running
// guest with the control method port.add. The port uses the forwarder of the
// sandbox, so the answers of the guest wait for the flush.
func TestExternalSyncPortAddPublishesBehindTheGate(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	port := freeLoopbackPort(t, "tcp")
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.NetworkMode = NetModeNAT
		cfg.DynamicPorts = true
		cfg.ControlListener = ep.Listener
		cfg.ControlToken = ep.Token
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	r.send(t, "serve 8080")
	r.stdout.waitForSubstring(t, "SERVING\n", 30*time.Second)
	client := startExternalSyncControl(t, r, ep)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var added control.PortAddResponse
	if err := client.Call(ctx, control.MethodPortAdd, control.PortAddRequest{
		Specs: []string{fmt.Sprintf("127.0.0.1:%d:8080", port)},
	}, &added); err != nil {
		t.Fatalf("port.add: %v", err)
	}
	if len(added.Ports) != 1 {
		t.Fatalf("port.add returned %+v, want one port", added.Ports)
	}

	stream := dialPublished(t, port)
	stream.send(t, "one")
	stream.expectLine(t, "without a promise", "echo:one")
	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	stream.send(t, "two")
	stream.expectSilence(t, "while a promise waits")
	delayed.Durable(1)
	stream.expectLine(t, "after the durable event", "echo:two")

	r.send(t, "quit")
	r.waitRun(t)
}

// TestExternalSyncControlUnixForwardWaitsForTheFlush forwards a unix socket
// of the guest to a control client. The method sends only frames of the
// control connection, so the event of a connection waits for the flush at
// the gate of the frames.
func TestExternalSyncControlUnixForwardWaitsForTheFlush(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.ControlListener = ep.Listener
		cfg.ControlToken = ep.Token
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	client := startExternalSyncControl(t, r, ep)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx, control.MethodUnixForward, control.UnixForwardRequest{GuestPath: "/scratch/ctl.sock"})
	if err != nil {
		t.Fatalf("net.unix_forward: %v", err)
	}
	defer stream.Close()
	if err := stream.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("net.unix_forward response: %v", err)
	}
	events := make(chan string, 4)
	go func() {
		for {
			ev, err := stream.RecvEvent(ctx)
			if err != nil {
				return
			}
			events <- ev.Type
		}
	}()

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "uopen /scratch/ctl.sock")
	// UOPENED is in the gate of the standard output now, so the guest is
	// connected.
	r.waitHeld(t)
	select {
	case ev := <-events:
		t.Fatalf("while a promise waits the client got the event %q", ev)
	case <-time.After(externalSyncHold):
	}
	delayed.Durable(1)
	select {
	case ev := <-events:
		if ev != "unix.accept" {
			t.Fatalf("after the durable event the client got the event %q, want unix.accept", ev)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("after the durable event the client got no event")
	}

	r.send(t, "quit")
	r.waitRun(t)
}

// TestExternalSyncGuestThatEndsKeepsItsLastBytes ends a guest while the
// relays of a published port and of a unix forward hold its last bytes. The
// sandbox must wait for the flush and deliver the bytes, and Run returns
// after that. A sandbox that closes its forwards first loses them.
func TestExternalSyncGuestThatEndsKeepsItsLastBytes(t *testing.T) {
	hostPath := shortControlSocketPath(t, "h.sock")
	hostLn, err := net.Listen("unix", hostPath)
	if err != nil {
		t.Fatal(err)
	}
	defer hostLn.Close()
	// The host service reports each line, and then the end of the stream as
	// "END".
	seen := make(chan string, 8)
	go func() {
		c, err := hostLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		in := bufio.NewReader(c)
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				seen <- "END"
				return
			}
			seen <- line
		}
	}()
	expectSeen := func(when, want string) {
		t.Helper()
		select {
		case got := <-seen:
			if got != want {
				t.Fatalf("%s the host service saw %q, want %q", when, got, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s the host service saw nothing, want %q", when, want)
		}
	}

	port := freeLoopbackPort(t, "tcp")
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.NetworkMode = NetModeNAT
		cfg.PortForwards = []PortForward{{HostPort: port, GuestPort: 8080, BindAddress: "127.0.0.1"}}
		cfg.UnixForwards = []UnixForward{{GuestPath: "/scratch/host.sock", HostSocket: hostPath}}
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	r.send(t, "serve 8080")
	r.stdout.waitForSubstring(t, "SERVING\n", 30*time.Second)
	stream := dialPublished(t, port)
	stream.send(t, "one")
	stream.expectLine(t, "without a promise", "echo:one")
	r.send(t, "uopen /scratch/host.sock")
	r.stdout.waitForSubstring(t, "UOPENED\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	stream.send(t, "last")
	r.send(t, "uwrite last")
	// The guest wrote both answers when this wait ends.
	stream.expectSilence(t, "while a promise waits")
	r.send(t, "quit")
	// The guest ends in this time.
	stream.expectSilence(t, "after the guest ended, while a promise waits")
	select {
	case got := <-seen:
		t.Fatalf("after the guest ended, while a promise waits, the host service saw %q", got)
	case <-r.done:
		t.Fatalf("Run returned (%d, %v) while the relays hold the last bytes of the guest", r.code, r.err)
	default:
	}

	delayed.Durable(1)
	stream.expectLine(t, "after the durable event", "echo:last")
	if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if s, err := stream.r.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Fatalf("after the last line the host read (%q, %v), want the end", s, err)
	}
	expectSeen("after the durable event", "last\n")
	// On the windows/amd64 runners of CI, the peer of an AF_UNIX socket does
	// not always see the end of the stream (see unixEndIsUnreliable in
	// pkg/netbackend/port_gate_test.go). The cause is not known.
	if runtime.GOOS != "windows" {
		expectSeen("after the last line", "END")
	}
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}
