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

//go:build darwin || windows || linux

package e2e

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

func buildE2EDNSStubProbeELF(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for compiling guest DNS stub probe")
	}
	srcDir := t.TempDir()
	src := `package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
		os.Exit(1)
	}
}

func buildQuery(id uint16, name string) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
}

func checkDNS(tag string) {
	// UDP query to 127.0.0.11:53.
	uconn, err := net.DialTimeout("udp4", "127.0.0.11:53", 3*time.Second)
	must(err, tag+" dial udp")
	defer uconn.Close()
	must(uconn.SetDeadline(time.Now().Add(3*time.Second)), tag+" udp deadline")
	_, err = uconn.Write(buildQuery(0x1111, "stub.test"))
	must(err, tag+" udp write")
	var ubuf [512]byte
	n, err := uconn.Read(ubuf[:])
	must(err, tag+" udp read")
	if n < 16 || ubuf[0] != 0x11 || ubuf[1] != 0x11 || ubuf[3]&0x0f != 0 || ubuf[7] != 1 || ubuf[n-4] != 192 || ubuf[n-3] != 0 || ubuf[n-2] != 2 || ubuf[n-1] != 55 {
		must(fmt.Errorf("bad udp answer len=%d hdr=%x tail=%v", n, ubuf[:min(n, 8)], ubuf[max(0, n-4):n]), tag+" udp answer")
	}

	// TCP query to 127.0.0.11:53.
	tconn, err := net.DialTimeout("tcp4", "127.0.0.11:53", 3*time.Second)
	must(err, tag+" dial tcp")
	defer tconn.Close()
	must(tconn.SetDeadline(time.Now().Add(3*time.Second)), tag+" tcp deadline")
	q := buildQuery(0x2222, "stub.test")
	pkt := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(q)))
	copy(pkt[2:], q)
	_, err = tconn.Write(pkt)
	must(err, tag+" tcp write")
	var hdr [2]byte
	_, err = io.ReadFull(tconn, hdr[:])
	must(err, tag+" tcp len")
	resp := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	_, err = io.ReadFull(tconn, resp)
	must(err, tag+" tcp read")
	if len(resp) < 16 || resp[0] != 0x22 || resp[1] != 0x22 || resp[3]&0x0f != 0 || resp[7] != 1 || resp[len(resp)-4] != 192 || resp[len(resp)-3] != 0 || resp[len(resp)-2] != 2 || resp[len(resp)-1] != 55 {
		must(fmt.Errorf("bad tcp answer len=%d hdr=%x tail=%v", len(resp), resp[:min(len(resp), 8)], resp[max(0, len(resp)-4):]), tag+" tcp answer")
	}
}

func main() {
	hosts, err := os.ReadFile("/etc/hosts")
	must(err, "read /etc/hosts")
	if !strings.Contains(string(hosts), "Platypus platypus") {
		must(fmt.Errorf("missing lowercase alias in /etc/hosts:\n%s", hosts), "hosts check")
	}
	fmt.Println("HOSTS-OK")

	// Non-DNS listener on 127.0.0.11:8080 keeps working on loopback.
	ln, err := net.Listen("tcp4", "127.0.0.11:8080")
	must(err, "listen 127.0.0.11:8080")
	defer ln.Close()
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		_, _ = c.Write([]byte("loop-ok"))
		_ = c.Close()
	}()
	lc, err := net.DialTimeout("tcp4", "127.0.0.11:8080", 2*time.Second)
	must(err, "dial 127.0.0.11:8080")
	lbuf, err := io.ReadAll(lc)
	_ = lc.Close()
	must(err, "read 127.0.0.11:8080")
	if string(lbuf) != "loop-ok" {
		must(fmt.Errorf("got %q want loop-ok", string(lbuf)), "loopback body")
	}
	fmt.Println("LOOP-OK")

	checkDNS("before")
	fmt.Println("PHASE1-OK")

	deadline := time.Now().Add(30 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/work/phase2"); err == nil {
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		must(fmt.Errorf("timed out waiting for /work/phase2"), "phase2 wait")
	}
	checkDNS("after")
	fmt.Println("PHASE2-OK")
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module dnsstubprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	out := filepath.Join(t.TempDir(), "dnsstubprobe")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if res, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build dnsstubprobe: %v\n%s", err, res)
	}
	return out
}

func TestE2EDNSStubAndHostsCase(t *testing.T) {
	bin := buildE2EDNSStubProbeELF(t)
	stubAddr := netip.MustParseAddrPort("127.0.0.11:53")
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.TrimSuffix(host, ".") == "stub.test" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.55")}, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}

	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			workDir := t.TempDir()
			ckptDir := t.TempDir()
			stdout1 := newCheckpointNotifyBuffer()
			stderr1 := newCheckpointNotifyBuffer()

			baseCfg := gvx.Config{
				Platform:            b.plat,
				BinaryPath:          bin,
				OCICacheDir:         t.TempDir(),
				Hostname:            "Platypus",
				NetworkMode:         gvx.NetModeNAT,
				DNSStubAddrs:        []netip.AddrPort{stubAddr},
				LookupHost:          lookup,
				Mounts:              []gvx.Mount{{Kind: gvx.MountBind, HostPath: workDir, GuestPath: "/work"}},
				CheckpointDir:       ckptDir,
				Stdout:              stdout1,
				Stderr:              stderr1,
				DisableHostLockdown: true,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			sb, err := gvx.New(ctx, baseCfg)
			skipWhenFixedAddressRefused(t, "New(dnsstubprobe)", err)
			runDone := make(chan error, 1)
			go func() {
				code, rErr := sb.Run(ctx)
				if rErr != nil {
					runDone <- rErr
					return
				}
				if code != 0 {
					runDone <- fmt.Errorf("guest exited with code %d", code)
					return
				}
				runDone <- nil
			}()

			stdout1.waitForSubstring(t, "PHASE1-OK\n", 30*time.Second, stderr1)
			if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: false}); err != nil {
				_ = sb.Close()
				t.Fatalf("Checkpoint: %v\nstdout:\n%s\nstderr:\n%s", err, stdout1.String(), stderr1.String())
			}
			if err := <-runDone; err != nil {
				_ = sb.Close()
				t.Fatalf("Run before checkpoint: %v\nstdout:\n%s\nstderr:\n%s", err, stdout1.String(), stderr1.String())
			}
			if err := sb.Close(); err != nil {
				t.Fatalf("Close before restore: %v", err)
			}

			if err := os.WriteFile(filepath.Join(workDir, "phase2"), []byte("go"), 0o644); err != nil {
				t.Fatalf("write phase2 signal: %v", err)
			}

			stdout2 := newCheckpointNotifyBuffer()
			stderr2 := newCheckpointNotifyBuffer()
			restoreCfg := baseCfg
			restoreCfg.CheckpointDir = ""
			restoreCfg.Stdout = stdout2
			restoreCfg.Stderr = stderr2
			sb2, err := gvx.Restore(ctx, restoreCfg, gvx.RestoreOptions{Dir: ckptDir})
			skipWhenFixedAddressRefused(t, "Restore(dnsstubprobe)", err)
			defer func() {
				if cerr := sb2.Close(); cerr != nil {
					t.Errorf("Close restored: %v", cerr)
				}
			}()
			code, err := sb2.Run(ctx)
			if err != nil || code != 0 {
				t.Fatalf("restored Run = (%d, %v)\nstdout:\n%s\nstderr:\n%s", code, err, stdout2.String(), stderr2.String())
			}
			requireContains(t, "phase1 stdout", stdout1.String(), "HOSTS-OK\n", "LOOP-OK\n", "PHASE1-OK\n")
			requireContains(t, "phase2 stdout", stdout2.String(), "PHASE2-OK\n")
		})
	}
}
