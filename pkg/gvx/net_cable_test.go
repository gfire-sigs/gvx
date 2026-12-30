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
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

// serveEcho gives each byte of the clients of ln back until ln closes.
func serveEcho(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

// startHostEcho returns the address at which a guest finds an echo server of the host.
func startHostEcho(t *testing.T) tcpip.FullAddress {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serveEcho(ln)
	return tcpip.FullAddress{Addr: netip.MustParseAddr(netbackend.HostGatewayIPv4), Port: ln.Addr().(*net.TCPAddr).AddrPort().Port()}
}

// echo sends n blocks of size bytes on c, one after the other, and it returns the shortest round trip. The
// other end of c gives each byte back.
func echo(t *testing.T, c net.Conn, n byte, size int) time.Duration {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	shortest := time.Hour
	for b := make([]byte, size); b[0] < n; b[0]++ {
		start, sent := time.Now(), b[0]
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, b); err != nil || b[0] != sent {
			t.Fatalf("the echo of %d is %d, %v", sent, b[0], err)
		}
		shortest = min(shortest, time.Since(start))
	}
	return shortest
}

// eth0Echo returns the shortest of some round trips from the guest to the echo server of the host.
func eth0Echo(ctx context.Context, t *testing.T, sb *Sandbox, server tcpip.FullAddress) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, err := gonet.DialContextTCP(ctx, guestStack(sb), server, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return echo(t, c, 5, 1)
}

// publishedEcho returns the shortest of some round trips from the host to an echo server of the guest at a
// published port. With 8000 bits per second, one direction needs 10 seconds.
func publishedEcho(ctx context.Context, t *testing.T, rs *runningControlSandbox) time.Duration {
	t.Helper()
	const port = 7000
	ln, err := gonet.ListenTCP(guestStack(rs.sb), tcpip.FullAddress{Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveEcho(ln)
	var added control.PortAddResponse
	if err := rs.client.Call(ctx, control.MethodPortAdd, control.PortAddRequest{Specs: []string{"127.0.0.1:0:7000"}}, &added); err != nil || len(added.Ports) != 1 {
		t.Fatalf("port.add gives %+v, %v", added, err)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(added.Ports[0].HostPort))), 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return echo(t, c, 2, 10_000)
}

// fullDisk accepts the header of a capture and one packet.
type fullDisk struct{ writes int }

func (d *fullDisk) Write(b []byte) (int, error) {
	if d.writes++; d.writes > 2 {
		return 0, errors.New("the disk is full")
	}
	return len(b), nil
}

// A control client sets the speeds and the delay of eth0. They stay after a checkpoint. They have no effect on
// a published port and on another sandbox in the same process. The end of the capture gives one warning.
func TestControlEth0Link(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	var warnings syncBuffer
	cfg := Config{
		OCIImage: imgRef, OCICacheDir: cacheDir, RegistryBaseURL: regURL,
		NetworkMode: NetModeNAT, DynamicPorts: true, CheckpointDir: t.TempDir(), Warnings: &warnings,
	}
	start := func(name string, disable ...string) *runningControlSandbox {
		cfg := cfg
		cfg.Name, cfg.ControlDisable, cfg.Eth0Capture = name, disable, &fullDisk{}
		rs := startControlTestSandbox(t, cfg)
		rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
		return rs
	}
	slow, other := start("slow"), start("other", control.CapResourceNetwork)
	ctx, server := t.Context(), startHostEcho(t)
	type link struct {
		TX    int64 `json:"eth0_tx_bps"`
		RX    int64 `json:"eth0_rx_bps"`
		Delay int64 `json:"eth0_delay_usec"`
	}
	update := func(params string) (got link, err error) {
		t.Helper()
		got = link{-1, -1, -1}
		err = slow.client.Call(ctx, control.MethodResourceUpdate, json.RawMessage(params), &got)
		return got, err
	}
	// A packet with one byte has 41 bytes, so it needs 41 ms in each direction. The delay comes one time.
	const least = 382 * time.Millisecond
	if got, err := update(`{"eth0_tx_bps":8000,"eth0_rx_bps":8000,"eth0_delay_usec":300000}`); got != (link{8000, 8000, 300000}) || err != nil {
		t.Fatalf("the update gives %+v, %v", got, err)
	}
	if got := eth0Echo(ctx, t, slow.sb, server); got < least {
		t.Errorf("a round trip on the slow link takes %v, want %v or more", got, least)
	}
	if got := publishedEcho(ctx, t, slow); got >= time.Second {
		t.Errorf("a round trip at the published port takes %v", got)
	}
	if got := eth0Echo(ctx, t, other.sb, server); got >= least {
		t.Errorf("a round trip of the other sandbox takes %v", got)
	}
	refuseEth0Updates(ctx, t, slow.client, other.client)
	if err := slow.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatal(err)
	}
	if got := eth0Echo(ctx, t, slow.sb, server); got < least {
		t.Errorf("after a checkpoint, a round trip on the slow link takes %v, want %v or more", got, least)
	}
	// A field that is not in the request keeps its value.
	if got, err := update(`{"eth0_tx_bps":0,"eth0_delay_usec":0}`); got != (link{RX: 8000}) || err != nil {
		t.Errorf("the update gives %+v, %v", got, err)
	}
	if got, err := update(`{"eth0_rx_bps":0}`); got != (link{}) || err != nil {
		t.Errorf("the update gives %+v, %v", got, err)
	}
	if got := eth0Echo(ctx, t, slow.sb, server); got >= 41*time.Millisecond {
		t.Errorf("without a limit, a round trip takes %v", got)
	}
	wantCaptureWarnings(t, warnings.String(), "slow", "other")
	// The whpx backend cannot restore while another sandbox of the process runs.
	for _, rs := range []*runningControlSandbox{slow, other} {
		_ = rs.client.Close()
		_ = rs.sb.Close()
		<-rs.runDone
	}
	restoreEth0Link(ctx, t, cfg, server)
}

// restoreEth0Link restores the checkpoint of cfg with a link and a capture of its own.
func restoreEth0Link(ctx context.Context, t *testing.T, cfg Config, server tcpip.FullAddress) {
	t.Helper()
	const delay = 200 * time.Millisecond
	var capture syncBuffer
	cfg.Name, cfg.Eth0Link, cfg.Eth0Capture = "restored", Eth0Link{Delay: delay}, &capture
	cfg.Platform, cfg.AllowUnconfinedSystrap, cfg.DisableHostLockdown = PlatformAuto, runtime.GOOS == "windows", true
	sb, err := Restore(ctx, cfg, RestoreOptions{Dir: cfg.CheckpointDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = sb.Run(ctx)
	}()
	defer func() {
		cancel()
		_ = sb.Close()
		<-ended
	}()
	if got := eth0Echo(ctx, t, sb, server); got < delay || got >= 2*delay {
		t.Errorf("after the restore, a round trip takes %v, want %v and not two times this", got, delay)
	}
	if n := len(capture.String()); n < 200 { // the header has 24 bytes, and each packet has 40 or more
		t.Errorf("after the restore, the capture has only %d bytes", n)
	}
}

// refuseEth0Updates sends updates with bad values on client, and a good one on forbidden, the client of a
// sandbox whose policy forbids them.
func refuseEth0Updates(ctx context.Context, t *testing.T, client, forbidden *control.Client) {
	t.Helper()
	for _, params := range []string{
		`{"eth0_delay_usec":-1}`, `{"eth0_delay_usec":10000001}`, `{"eth0_delay_usec":9223372036854775807}`,
		`{"eth0_tx_bps":1000000000001}`, `{"eth0_rx_bps":1000000000001}`,
	} {
		if err := client.Call(ctx, control.MethodResourceUpdate, json.RawMessage(params), nil); !control.IsCode(err, control.CodeInvalidArgument) {
			t.Errorf("the update %s gives %v, want INVALID_ARGUMENT", params, err)
		}
	}
	if err := forbidden.Call(ctx, control.MethodResourceUpdate, json.RawMessage(`{"eth0_tx_bps":0}`), nil); !control.IsCode(err, control.CodeForbiddenByPolicy) {
		t.Errorf("an update that the policy forbids gives %v", err)
	}
}

// wantCaptureWarnings looks for one warning about a full disk for each sandbox.
func wantCaptureWarnings(t *testing.T, warnings string, names ...string) {
	t.Helper()
	for _, name := range names {
		if want := "gvx: warning: the capture of eth0 of sandbox \"" + name + "\" ends: the disk is full\n"; strings.Count(warnings, want) != 1 {
			t.Errorf("the warnings are %q, want %q one time", warnings, want)
		}
	}
}
