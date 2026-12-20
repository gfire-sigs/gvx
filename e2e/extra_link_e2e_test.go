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
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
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
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

func buildE2EExtraLinkProbeELF(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for compiling guest extra-link probe")
	}
	srcDir := t.TempDir()
	src := `package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
		os.Exit(1)
	}
}

func netlinkReq(msg []byte) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	must(err, "netlink socket")
	defer syscall.Close(fd)
	must(syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}), "netlink bind")
	must(syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}), "netlink sendto")
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	must(err, "netlink recvfrom")
	if n < 20 || binary.LittleEndian.Uint16(buf[4:6]) != syscall.NLMSG_ERROR {
		must(fmt.Errorf("unexpected netlink reply len=%d type=%d", n, binary.LittleEndian.Uint16(buf[4:6])), "netlink reply")
	}
	code := int32(binary.LittleEndian.Uint32(buf[16:20]))
	if code != 0 {
		must(syscall.Errno(-code), "netlink error")
	}
}

func addIPv4Addr(ifIndex int, ip [4]byte, prefixLen uint8) {
	// nlmsghdr(16) + ifaddrmsg(8) + IFA_LOCAL(8) + IFA_ADDRESS(8) = 40
	var b [40]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:6], syscall.RTM_NEWADDR)
	binary.LittleEndian.PutUint16(b[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL)
	binary.LittleEndian.PutUint32(b[8:12], 1)
	b[16] = syscall.AF_INET
	b[17] = prefixLen
	binary.LittleEndian.PutUint32(b[20:24], uint32(ifIndex))
	binary.LittleEndian.PutUint16(b[24:26], 8)
	binary.LittleEndian.PutUint16(b[26:28], syscall.IFA_LOCAL)
	copy(b[28:32], ip[:])
	binary.LittleEndian.PutUint16(b[32:34], 8)
	binary.LittleEndian.PutUint16(b[34:36], syscall.IFA_ADDRESS)
	copy(b[36:40], ip[:])
	netlinkReq(b[:])
}

func addIPv4Route(ifIndex int, dst [4]byte, prefixLen uint8) {
	// nlmsghdr(16) + rtmsg(12) + RTA_DST(8) + RTA_OIF(8) = 44
	var b [44]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:6], syscall.RTM_NEWROUTE)
	binary.LittleEndian.PutUint16(b[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE)
	binary.LittleEndian.PutUint32(b[8:12], 2)
	b[16] = syscall.AF_INET
	b[17] = prefixLen
	b[19] = 0
	b[20] = syscall.RT_TABLE_MAIN
	b[21] = syscall.RTPROT_STATIC
	b[22] = syscall.RT_SCOPE_LINK
	b[23] = syscall.RTN_UNICAST
	binary.LittleEndian.PutUint16(b[28:30], 8)
	binary.LittleEndian.PutUint16(b[30:32], syscall.RTA_DST)
	copy(b[32:36], dst[:])
	binary.LittleEndian.PutUint16(b[36:38], 8)
	binary.LittleEndian.PutUint16(b[38:40], syscall.RTA_OIF)
	binary.LittleEndian.PutUint32(b[40:44], uint32(ifIndex))
	netlinkReq(b[:])
}

func checkStubDNS(tag string) {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split("stub.test", ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	c, err := net.DialTimeout("udp4", "127.0.0.11:53", 3*time.Second)
	must(err, tag+" dial dns")
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(3*time.Second)), tag+" dns deadline")
	_, err = c.Write(q)
	must(err, tag+" dns write")
	var buf [512]byte
	n, err := c.Read(buf[:])
	must(err, tag+" dns read")
	if n < 16 || buf[0] != 0x12 || buf[1] != 0x34 || buf[3]&0x0f != 0 || buf[7] != 1 || buf[n-4] != 192 || buf[n-3] != 0 || buf[n-2] != 2 || buf[n-1] != 88 {
		must(fmt.Errorf("unexpected dns reply len=%d tail=%v", n, buf[max(0, n-4):n]), tag+" dns reply")
	}
}

func checkExtraLink(tag string) {
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 88, 0, 2)}, &net.UDPAddr{IP: net.IPv4(10, 88, 0, 3), Port: 7000})
	must(err, tag+" dial gvx0")
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(3*time.Second)), tag+" gvx0 deadline")
	_, err = c.Write(bytes.Repeat([]byte("X"), 4096))
	must(err, tag+" gvx0 write")
	var rbuf [64]byte
	n, err := c.Read(rbuf[:])
	must(err, tag+" gvx0 read")
	if string(rbuf[:n]) != "pong-4096" {
		must(fmt.Errorf("got %q want pong-4096", string(rbuf[:n])), tag+" gvx0 body")
	}
}

func main() {
	ifi, err := net.InterfaceByName("gvx0")
	must(err, "find gvx0")
	if ifi.Flags&net.FlagUp == 0 || ifi.MTU != 60000 {
		must(fmt.Errorf("unexpected gvx0 flags=%v mtu=%d", ifi.Flags, ifi.MTU), "gvx0 state")
	}
	addrs, err := ifi.Addrs()
	must(err, "gvx0 addrs")
	if len(addrs) != 0 {
		must(fmt.Errorf("gvx0 started with addresses: %v", addrs), "gvx0 initial addrs")
	}
	addIPv4Addr(ifi.Index, [4]byte{10, 88, 0, 2}, 24)
	addIPv4Route(ifi.Index, [4]byte{10, 88, 0, 0}, 24)
	checkExtraLink("phase1")
	checkStubDNS("phase1")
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
	ifi2, err := net.InterfaceByName("gvx0")
	must(err, "find gvx0 phase2")
	if ifi2.MTU != 60000 {
		must(fmt.Errorf("restored gvx0 mtu=%d want 60000", ifi2.MTU), "gvx0 restored mtu")
	}
	addrs2, err := ifi2.Addrs()
	must(err, "gvx0 phase2 addrs")
	found := false
	for _, a := range addrs2 {
		if strings.HasPrefix(a.String(), "10.88.0.2/") {
			found = true
		}
	}
	if !found {
		must(fmt.Errorf("restored gvx0 missing 10.88.0.2/24: %v", addrs2), "gvx0 restored addr")
	}
	checkExtraLink("phase2")
	checkStubDNS("phase2")
	fmt.Println("PHASE2-OK")
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module extralinkprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	out := filepath.Join(t.TempDir(), "extralinkprobe")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if res, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build extralinkprobe: %v\n%s", err, res)
	}
	return out
}

func readExtraLinkProbeFrame(conn net.Conn, wantPayload []byte, wantDst netip.Addr) (header.IPv4, header.UDP, error) {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, nil, fmt.Errorf("read frame hdr: %w", err)
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > 65535 {
			return nil, nil, fmt.Errorf("invalid frame length %d", n)
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(conn, frame); err != nil {
			return nil, nil, fmt.Errorf("read frame body: %w", err)
		}
		ip, uh, matched, err := parseExtraLinkProbePacket(frame, wantPayload, wantDst)
		if err != nil {
			return nil, nil, err
		}
		if matched {
			return ip, uh, nil
		}
	}
}

func parseExtraLinkProbePacket(frame, wantPayload []byte, wantDst netip.Addr) (header.IPv4, header.UDP, bool, error) {
	if header.IPVersion(frame) != header.IPv4Version {
		return nil, nil, false, nil
	}
	ip := header.IPv4(frame)
	if !ip.IsValid(len(frame)) || ip.Protocol() != uint8(header.UDPProtocolNumber) || ip.DestinationAddress() != wantDst {
		return nil, nil, false, nil
	}
	ipPayload := ip.Payload()
	if len(ipPayload) < header.UDPMinimumSize {
		return nil, nil, false, nil
	}
	uh := header.UDP(ipPayload)
	if uh.DestinationPort() != 7000 || len(uh.Payload()) != len(wantPayload) {
		return nil, nil, false, nil
	}
	if !bytes.Equal(uh.Payload(), wantPayload) {
		return nil, nil, false, fmt.Errorf("unexpected UDP payload bytes")
	}
	return ip, uh, true, nil
}

func startExtraLinkPong(t *testing.T, conn net.Conn, holdOpen <-chan struct{}) <-chan error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		ip, uh, err := readExtraLinkProbeFrame(conn, bytes.Repeat([]byte("X"), 4096), netip.AddrFrom4([4]byte{10, 88, 0, 3}))
		if err != nil {
			errCh <- err
			return
		}
		replyPayload := []byte("pong-4096")
		udpLen := header.UDPMinimumSize + len(replyPayload)
		resp := make([]byte, header.IPv4MinimumSize+udpLen)
		rip := header.IPv4(resp[:header.IPv4MinimumSize])
		rip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(resp)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     ip.DestinationAddress(),
			DstAddr:     ip.SourceAddress(),
		})
		rip.SetChecksum(^rip.CalculateChecksum())
		ruh := header.UDP(resp[header.IPv4MinimumSize:])
		ruh.Encode(&header.UDPFields{
			SrcPort: uh.DestinationPort(),
			DstPort: uh.SourcePort(),
			Length:  uint16(udpLen),
		})
		copy(resp[header.IPv4MinimumSize+header.UDPMinimumSize:], replyPayload)
		xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, rip.SourceAddress(), rip.DestinationAddress(), uint16(udpLen))
		ruh.SetChecksum(^checksum.Checksum(ruh, xsum))
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(resp)))
		if _, err := conn.Write(append(hdr[:], resp...)); err != nil {
			errCh <- fmt.Errorf("write pong frame: %w", err)
			return
		}
		errCh <- nil
		if holdOpen != nil {
			<-holdOpen
		}
	}()
	return errCh
}

func TestE2EExtraLinkWithDNSStubAndRestore(t *testing.T) {
	bin := buildE2EExtraLinkProbeELF(t)
	stubAddr := netip.MustParseAddrPort("127.0.0.11:53")
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.TrimSuffix(host, ".") == "stub.test" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.88")}, nil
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

			g1, h1 := net.Pipe()
			hold1 := make(chan struct{})
			defer close(hold1)
			pong1 := startExtraLinkPong(t, h1, hold1)
			baseCfg := gvx.Config{
				Platform:            b.plat,
				BinaryPath:          bin,
				OCICacheDir:         t.TempDir(),
				NetworkMode:         gvx.NetModeNAT,
				DNSStubAddrs:        []netip.AddrPort{stubAddr},
				LookupHost:          lookup,
				ExtraLinks:          []gvx.LinkNIC{{Name: "gvx0", Conn: g1, MTU: 60000}},
				Mounts:              []gvx.Mount{{Kind: gvx.MountBind, HostPath: workDir, GuestPath: "/work"}},
				CheckpointDir:       ckptDir,
				Stdout:              stdout1,
				Stderr:              stderr1,
				DisableHostLockdown: true,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			sb, err := gvx.New(ctx, baseCfg)
			skipWhenFixedAddressRefused(t, "New(extralinkprobe)", err)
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
			if pErr := <-pong1; pErr != nil {
				_ = sb.Close()
				t.Fatalf("phase1 pong: %v", pErr)
			}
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

			g2, h2 := net.Pipe()
			hold2 := make(chan struct{})
			defer close(hold2)
			pong2 := startExtraLinkPong(t, h2, hold2)
			stdout2 := newCheckpointNotifyBuffer()
			stderr2 := newCheckpointNotifyBuffer()
			restoreCfg := baseCfg
			restoreCfg.CheckpointDir = ""
			restoreCfg.ExtraLinks = []gvx.LinkNIC{{Name: "gvx0", Conn: g2, MTU: 1500}}
			restoreCfg.Stdout = stdout2
			restoreCfg.Stderr = stderr2
			sb2, err := gvx.Restore(ctx, restoreCfg, gvx.RestoreOptions{Dir: ckptDir})
			skipWhenFixedAddressRefused(t, "Restore(extralinkprobe)", err)
			defer func() {
				if cerr := sb2.Close(); cerr != nil {
					t.Errorf("Close restored: %v", cerr)
				}
			}()
			code, err := sb2.Run(ctx)
			if err != nil || code != 0 {
				t.Fatalf("restored Run = (%d, %v)\nstdout:\n%s\nstderr:\n%s", code, err, stdout2.String(), stderr2.String())
			}
			if pErr := <-pong2; pErr != nil {
				t.Fatalf("phase2 pong: %v", pErr)
			}
			requireContains(t, "phase1 stdout", stdout1.String(), "PHASE1-OK\n")
			requireContains(t, "phase2 stdout", stdout2.String(), "PHASE2-OK\n")
		})
	}
}
