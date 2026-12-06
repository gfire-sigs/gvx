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

//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
)

const (
	solNetlink           = 270
	netlinkNoEnobufs     = 5
	netlinkCapAck        = 10
	netlinkExtAck        = 11
	netlinkDumpStrictChk = 12
	nlmFCapped           = 0x100
	nfnlSubsysAcct       = 7
)

// checkNetlinkCapAckAndEcho verifies Linux netlink_ack semantics from guest
// userspace: SOL_NETLINK option round-trips, full 4-byte-aligned request echo
// when NETLINK_CAP_ACK is off (matching vishvananda/netlink v1.3.2+), and
// NLM_F_CAPPED 16-byte echo when NETLINK_CAP_ACK is on.
func checkNetlinkCapAckAndEcho() error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("socket(NETLINK_NETFILTER): %w", err)
	}
	defer syscall.Close(fd)

	for _, opt := range []int{netlinkCapAck, netlinkExtAck, netlinkNoEnobufs} {
		v, err := syscall.GetsockoptInt(fd, solNetlink, opt)
		if err != nil || v != 0 {
			return fmt.Errorf("default getsockopt(%d) = (%d, %v), want (0, nil)", opt, v, err)
		}
		if err := syscall.SetsockoptInt(fd, solNetlink, opt, 1); err != nil {
			return fmt.Errorf("setsockopt(%d, 1): %w", opt, err)
		}
		v, err = syscall.GetsockoptInt(fd, solNetlink, opt)
		if err != nil || v != 1 {
			return fmt.Errorf("getsockopt(%d) after set 1 = (%d, %v), want (1, nil)", opt, v, err)
		}
		if err := syscall.SetsockoptInt(fd, solNetlink, opt, 0); err != nil {
			return fmt.Errorf("setsockopt(%d, 0): %w", opt, err)
		}
		v, err = syscall.GetsockoptInt(fd, solNetlink, opt)
		if err != nil || v != 0 {
			return fmt.Errorf("getsockopt(%d) after set 0 = (%d, %v), want (0, nil)", opt, v, err)
		}
	}
	if _, err := syscall.GetsockoptInt(fd, solNetlink, netlinkDumpStrictChk); !errors.Is(err, syscall.ENOPROTOOPT) {
		return fmt.Errorf("getsockopt(NETLINK_DUMP_STRICT_CHK) = %v, want ENOPROTOOPT", err)
	}

	buildAcctReq := func(seq uint32) []byte {
		req := make([]byte, 36)
		binary.NativeEndian.PutUint32(req[0:4], 36)
		binary.NativeEndian.PutUint16(req[4:6], (nfnlSubsysAcct<<8)|1)
		binary.NativeEndian.PutUint16(req[6:8], nlmFRequest|nlmFAck)
		binary.NativeEndian.PutUint32(req[8:12], seq)
		for i := 16; i < len(req); i++ {
			req[i] = byte(0xa0 + (i - 16))
		}
		return req
	}

	sendRecv := func(sockFD int, req []byte) ([]byte, error) {
		if err := syscall.Sendto(sockFD, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := syscall.Read(sockFD, buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}

	// 1. Default NETLINK_CAP_ACK=0: full 36-byte request echoed, NLM_F_CAPPED clear.
	req1 := buildAcctReq(77)
	reply1, err := sendRecv(fd, req1)
	if err != nil {
		return fmt.Errorf("uncapped NFNL_SUBSYS_ACCT: %w", err)
	}
	if len(reply1) != 56 {
		return fmt.Errorf("uncapped reply len = %d, want 56", len(reply1))
	}
	if gotLen := binary.NativeEndian.Uint32(reply1[0:4]); gotLen != 56 {
		return fmt.Errorf("uncapped nlmsg_len = %d, want 56", gotLen)
	}
	if gotType := binary.NativeEndian.Uint16(reply1[4:6]); gotType != nlmsgError {
		return fmt.Errorf("uncapped nlmsg_type = %d, want NLMSG_ERROR", gotType)
	}
	if gotFlags := binary.NativeEndian.Uint16(reply1[6:8]); gotFlags&nlmFCapped != 0 {
		return fmt.Errorf("uncapped nlmsg_flags = %#x unexpectedly set NLM_F_CAPPED", gotFlags)
	}
	if gotSeq := binary.NativeEndian.Uint32(reply1[8:12]); gotSeq != 77 {
		return fmt.Errorf("uncapped nlmsg_seq = %d, want 77", gotSeq)
	}
	if code := int32(binary.NativeEndian.Uint32(reply1[16:20])); code != -int32(syscall.EINVAL) {
		return fmt.Errorf("uncapped nlmsgerr.error = %d, want -EINVAL", code)
	}
	if !bytes.Equal(reply1[20:56], req1) {
		return fmt.Errorf("uncapped echoed request bytes mismatch")
	}

	// 2. NETLINK_CAP_ACK=1: 16-byte header echoed, NLM_F_CAPPED set.
	if err := syscall.SetsockoptInt(fd, solNetlink, netlinkCapAck, 1); err != nil {
		return fmt.Errorf("enable NETLINK_CAP_ACK: %w", err)
	}
	req2 := buildAcctReq(78)
	reply2, err := sendRecv(fd, req2)
	if err != nil {
		return fmt.Errorf("capped NFNL_SUBSYS_ACCT: %w", err)
	}
	if len(reply2) != 36 {
		return fmt.Errorf("capped reply len = %d, want 36", len(reply2))
	}
	if gotLen := binary.NativeEndian.Uint32(reply2[0:4]); gotLen != 36 {
		return fmt.Errorf("capped nlmsg_len = %d, want 36", gotLen)
	}
	if gotType := binary.NativeEndian.Uint16(reply2[4:6]); gotType != nlmsgError {
		return fmt.Errorf("capped nlmsg_type = %d, want NLMSG_ERROR", gotType)
	}
	if gotFlags := binary.NativeEndian.Uint16(reply2[6:8]); gotFlags&nlmFCapped == 0 {
		return fmt.Errorf("capped nlmsg_flags = %#x missing NLM_F_CAPPED", gotFlags)
	}
	if gotSeq := binary.NativeEndian.Uint32(reply2[8:12]); gotSeq != 78 {
		return fmt.Errorf("capped nlmsg_seq = %d, want 78", gotSeq)
	}
	if code := int32(binary.NativeEndian.Uint32(reply2[16:20])); code != -int32(syscall.EINVAL) {
		return fmt.Errorf("capped nlmsgerr.error = %d, want -EINVAL", code)
	}
	if !bytes.Equal(reply2[20:36], req2[:16]) {
		return fmt.Errorf("capped echoed header mismatch")
	}

	// 3. Unaligned 17-byte request on NETLINK_ROUTE with NETLINK_CAP_ACK=0:
	// reply echoes 17 bytes + 3 zero padding bytes (total 40 bytes), and
	// nlmsg_len itself must be 40 (not 37) so syscall.ParseNetlinkMessage and
	// vishvananda/netlink v1.3.2+ read the full aligned echo.
	rfd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("socket(NETLINK_ROUTE): %w", err)
	}
	defer syscall.Close(rfd)
	req3 := make([]byte, 17)
	binary.NativeEndian.PutUint32(req3[0:4], 17)
	binary.NativeEndian.PutUint16(req3[4:6], rtmGetLink)
	binary.NativeEndian.PutUint16(req3[6:8], nlmFRequest)
	binary.NativeEndian.PutUint32(req3[8:12], 79)
	req3[16] = 0x5a
	reply3, err := sendRecv(rfd, req3)
	if err != nil {
		return fmt.Errorf("unaligned RTM_GETLINK: %w", err)
	}
	if len(reply3) != 40 {
		return fmt.Errorf("unaligned reply len = %d, want 40", len(reply3))
	}
	if gotLen := binary.NativeEndian.Uint32(reply3[0:4]); gotLen != 40 {
		return fmt.Errorf("unaligned nlmsg_len = %d, want 40", gotLen)
	}
	if gotType := binary.NativeEndian.Uint16(reply3[4:6]); gotType != nlmsgError {
		return fmt.Errorf("unaligned nlmsg_type = %d, want NLMSG_ERROR", gotType)
	}
	if gotFlags := binary.NativeEndian.Uint16(reply3[6:8]); gotFlags&nlmFCapped != 0 {
		return fmt.Errorf("unaligned reply unexpectedly set NLM_F_CAPPED")
	}
	if gotSeq := binary.NativeEndian.Uint32(reply3[8:12]); gotSeq != 79 {
		return fmt.Errorf("unaligned nlmsg_seq = %d, want 79", gotSeq)
	}
	if code := int32(binary.NativeEndian.Uint32(reply3[16:20])); code != -int32(syscall.EINVAL) {
		return fmt.Errorf("unaligned error = %d, want -EINVAL", code)
	}
	if !bytes.Equal(reply3[20:37], req3) || !bytes.Equal(reply3[37:40], []byte{0, 0, 0}) {
		return fmt.Errorf("unaligned echoed payload/padding mismatch: %x", reply3[20:40])
	}
	return nil
}

// newIsolatedNetns creates a fresh network namespace on a dedicated locked OS
// thread and returns an open FD to it plus a cleanup closure.
func newIsolatedNetns() (int, func(), error) {
	type res struct {
		fd  int
		err error
	}
	ch := make(chan res, 1)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		// Intentionally do not unlock: the thread leaves the initial netns, so
		// Go terminates it when this goroutine exits instead of recycling it.
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			ch <- res{err: fmt.Errorf("unshare(CLONE_NEWNET): %w", err)}
			return
		}
		path := fmt.Sprintf("/proc/self/task/%d/ns/net", syscall.Gettid())
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			ch <- res{err: fmt.Errorf("open %s: %w", path, err)}
			return
		}
		ch <- res{fd: fd}
		<-done
	}()
	r := <-ch
	if r.err != nil {
		return -1, nil, r.err
	}
	return r.fd, func() {
		_ = syscall.Close(r.fd)
		close(done)
	}, nil
}

// runInNetns runs fn on a dedicated OS thread switched into netnsFD.
func runInNetns(netnsFD int, fn func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// Intentionally do not unlock after setns so Go discards the thread.
		if _, _, errno := syscall.Syscall(sysSetns, uintptr(netnsFD), syscall.CLONE_NEWNET, 0); errno != 0 {
			ch <- fmt.Errorf("setns: %w", errno)
			return
		}
		ch <- fn()
	}()
	return <-ch
}

func configureNSLink(nsFD int, name, cidr string) error {
	return runInNetns(nsFD, func() error {
		link, err := netlink.LinkByName(name)
		if err != nil {
			return err
		}
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			return err
		}
		return netlink.LinkSetUp(link)
	})
}

// checkBridgePortIsolated exercises real github.com/vishvananda/netlink bridge
// isolation calls (LinkSetIsolated, LinkGetProtinfo, LinkByName type
// classification with IFLA_INFO_SLAVE_KIND="bridge", LinkSetNoMaster) and
// verifies real UDP packet isolation between isolated and non-isolated ports.
func checkBridgePortIsolated() error {
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "k3sbr0"}}
	if err := netlink.LinkAdd(br); err != nil {
		return fmt.Errorf("LinkAdd(k3sbr0): %w", err)
	}
	defer func() { _ = netlink.LinkDel(br) }()
	brAddr, err := netlink.ParseAddr("10.200.0.1/24")
	if err != nil {
		return err
	}
	if err := netlink.AddrAdd(br, brAddr); err != nil {
		return fmt.Errorf("AddrAdd(k3sbr0): %w", err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		return fmt.Errorf("LinkSetUp(k3sbr0): %w", err)
	}

	type portSpec struct {
		hostName string
		peerName string
		cidr     string
		isolated bool
	}
	specs := []portSpec{
		{"k3sv0", "k3sp0", "10.200.0.2/24", true},
		{"k3sv1", "k3sp1", "10.200.0.3/24", true},
		{"k3sv2", "k3sp2", "10.200.0.4/24", false},
	}

	nsFDs := make([]int, len(specs))
	for i, sp := range specs {
		veth := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: sp.hostName},
			PeerName:  sp.peerName,
		}
		if err := netlink.LinkAdd(veth); err != nil {
			return fmt.Errorf("LinkAdd(%s): %w", sp.hostName, err)
		}
		defer func(l netlink.Link) { _ = netlink.LinkDel(l) }(veth)

		hostLink, err := netlink.LinkByName(sp.hostName)
		if err != nil {
			return fmt.Errorf("LinkByName(%s): %w", sp.hostName, err)
		}
		if err := netlink.LinkSetMaster(hostLink, br); err != nil {
			return fmt.Errorf("LinkSetMaster(%s): %w", sp.hostName, err)
		}
		if err := netlink.LinkSetUp(hostLink); err != nil {
			return fmt.Errorf("LinkSetUp(%s): %w", sp.hostName, err)
		}
		if sp.isolated {
			if err := netlink.LinkSetIsolated(hostLink, true); err != nil {
				return fmt.Errorf("LinkSetIsolated(%s, true): %w", sp.hostName, err)
			}
		}

		peerLink, err := netlink.LinkByName(sp.peerName)
		if err != nil {
			return fmt.Errorf("LinkByName(%s): %w", sp.peerName, err)
		}
		nsFD, cleanup, err := newIsolatedNetns()
		if err != nil {
			return err
		}
		defer cleanup()
		nsFDs[i] = nsFD
		if err := netlink.LinkSetNsFd(peerLink, nsFD); err != nil {
			return fmt.Errorf("LinkSetNsFd(%s): %w", sp.peerName, err)
		}
		if err := configureNSLink(nsFD, sp.peerName, sp.cidr); err != nil {
			return fmt.Errorf("configureNSLink(%s): %w", sp.peerName, err)
		}
	}

	// Verify LinkGetProtinfo and LinkByName concrete type classification.
	v0, err := netlink.LinkByName("k3sv0")
	if err != nil {
		return fmt.Errorf("LinkByName(k3sv0): %w", err)
	}
	if _, ok := v0.(*netlink.Veth); !ok {
		return fmt.Errorf("LinkByName(k3sv0) returned %T, want *netlink.Veth", v0)
	}
	if v0.Attrs().MasterIndex != br.Attrs().Index {
		return fmt.Errorf("k3sv0 MasterIndex = %d, want %d", v0.Attrs().MasterIndex, br.Attrs().Index)
	}
	p0, err := netlink.LinkGetProtinfo(v0)
	if err != nil {
		return fmt.Errorf("LinkGetProtinfo(k3sv0): %w", err)
	}
	if !p0.Isolated {
		return fmt.Errorf("k3sv0 Protinfo.Isolated = false, want true")
	}
	v1, err := netlink.LinkByName("k3sv1")
	if err != nil {
		return fmt.Errorf("LinkByName(k3sv1): %w", err)
	}
	p1, err := netlink.LinkGetProtinfo(v1)
	if err != nil {
		return fmt.Errorf("LinkGetProtinfo(k3sv1): %w", err)
	}
	if !p1.Isolated {
		return fmt.Errorf("k3sv1 Protinfo.Isolated = false, want true")
	}
	v2, err := netlink.LinkByName("k3sv2")
	if err != nil {
		return fmt.Errorf("LinkByName(k3sv2): %w", err)
	}
	p2, err := netlink.LinkGetProtinfo(v2)
	if err != nil {
		return fmt.Errorf("LinkGetProtinfo(k3sv2): %w", err)
	}
	if p2.Isolated {
		return fmt.Errorf("k3sv2 Protinfo.Isolated = true, want false")
	}

	// Helper to test UDP delivery between namespaces (nsFD == -1 means current root ns).
	udpCheck := func(srcNS, dstNS int, dstIP string, wantDelivered bool) error {
		listenReady := make(chan int, 1)
		recvErr := make(chan error, 1)
		runListener := func() error {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(dstIP), Port: 0})
			if err != nil {
				listenReady <- 0
				return err
			}
			defer conn.Close()
			listenReady <- conn.LocalAddr().(*net.UDPAddr).Port
			_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			var buf [64]byte
			n, _, err := conn.ReadFromUDP(buf[:])
			if err != nil {
				return err
			}
			if string(buf[:n]) != "iso-probe" {
				return fmt.Errorf("unexpected payload %q", buf[:n])
			}
			return nil
		}
		go func() {
			if dstNS < 0 {
				recvErr <- runListener()
			} else {
				recvErr <- runInNetns(dstNS, runListener)
			}
		}()
		port := <-listenReady
		if port == 0 {
			return fmt.Errorf("listener failed on %s: %w", dstIP, <-recvErr)
		}
		sendOnce := func() error {
			conn, err := net.ListenUDP("udp4", nil)
			if err != nil {
				return err
			}
			defer conn.Close()
			dst := &net.UDPAddr{IP: net.ParseIP(dstIP), Port: port}
			for range 3 {
				if _, err := conn.WriteToUDP([]byte("iso-probe"), dst); err != nil {
					return err
				}
				time.Sleep(40 * time.Millisecond)
			}
			return nil
		}
		if err := runInNetns(srcNS, sendOnce); err != nil {
			return fmt.Errorf("send to %s: %w", dstIP, err)
		}
		err := <-recvErr
		if wantDelivered && err != nil {
			return fmt.Errorf("expected UDP delivery to %s, got %v", dstIP, err)
		}
		if !wantDelivered && err == nil {
			return fmt.Errorf("UDP from isolated port unexpectedly reached isolated peer %s", dstIP)
		}
		return nil
	}

	// Isolated port 0 to bridge IP (10.200.0.1): allowed.
	if err := udpCheck(nsFDs[0], -1, "10.200.0.1", true); err != nil {
		return fmt.Errorf("isolated to bridge (port 0): %w", err)
	}
	// Isolated port 1 to bridge IP (10.200.0.1): allowed (positively verifies port 1 before negative isolation check).
	if err := udpCheck(nsFDs[1], -1, "10.200.0.1", true); err != nil {
		return fmt.Errorf("isolated to bridge (port 1): %w", err)
	}
	// Isolated port 0 to non-isolated port 2 (10.200.0.4): allowed.
	if err := udpCheck(nsFDs[0], nsFDs[2], "10.200.0.4", true); err != nil {
		return fmt.Errorf("isolated to non-isolated: %w", err)
	}
	// Non-isolated port 2 to isolated port 0 (10.200.0.2): allowed.
	if err := udpCheck(nsFDs[2], nsFDs[0], "10.200.0.2", true); err != nil {
		return fmt.Errorf("non-isolated to isolated: %w", err)
	}
	// Isolated port 0 to isolated port 1 (10.200.0.3): must be blocked.
	if err := udpCheck(nsFDs[0], nsFDs[1], "10.200.0.3", false); err != nil {
		return fmt.Errorf("isolated to isolated: %w", err)
	}

	// LinkSetNoMaster detaches k3sv0 cleanly.
	if err := netlink.LinkSetNoMaster(v0); err != nil {
		return fmt.Errorf("LinkSetNoMaster(k3sv0): %w", err)
	}
	v0After, err := netlink.LinkByName("k3sv0")
	if err != nil {
		return fmt.Errorf("LinkByName(k3sv0) after nomaster: %w", err)
	}
	if v0After.Attrs().MasterIndex != 0 {
		return fmt.Errorf("k3sv0 MasterIndex after nomaster = %d, want 0", v0After.Attrs().MasterIndex)
	}
	return nil
}

// checkCgroup2K3sControlFiles verifies the cgroup v2 files that k3s/kubelet
// and runc read and write on root and non-root cgroups.
func checkCgroup2K3sControlFiles() error {
	const rootDir = "/sys/fs/cgroup"
	// Root cgroup exposes cpuset.*.effective, but NOT non-root memory/cpu controls.
	cpusEff, err := os.ReadFile(rootDir + "/cpuset.cpus.effective")
	if err != nil || strings.TrimSpace(string(cpusEff)) == "" {
		return fmt.Errorf("root cpuset.cpus.effective = (%q, %v), want non-empty", cpusEff, err)
	}
	memsEff, err := os.ReadFile(rootDir + "/cpuset.mems.effective")
	if err != nil || string(memsEff) != "0\n" {
		return fmt.Errorf("root cpuset.mems.effective = (%q, %v), want \"0\\n\"", memsEff, err)
	}
	for _, absent := range []string{"memory.min", "memory.low", "memory.swap.max", "memory.events.local", "cpu.max.burst", "cpu.idle"} {
		if _, err := os.Stat(rootDir + "/" + absent); !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("root %s stat = %v, want ENOENT", absent, err)
		}
	}

	if err := os.WriteFile(rootDir+"/cgroup.subtree_control", []byte("+memory +cpu +cpuset"), 0o644); err != nil {
		return fmt.Errorf("enable root subtree_control: %w", err)
	}
	dir := rootDir + "/k3s-parity-probe"
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	defer os.Remove(dir)

	// memory.min and memory.low round-trip.
	for _, name := range []string{"memory.min", "memory.low"} {
		p := dir + "/" + name
		got, err := os.ReadFile(p)
		if err != nil || string(got) != "0\n" {
			return fmt.Errorf("%s default = (%q, %v), want \"0\\n\"", name, got, err)
		}
		if err := os.WriteFile(p, []byte("64M\n"), 0o644); err != nil {
			return fmt.Errorf("write %s 64M: %w", name, err)
		}
		got, err = os.ReadFile(p)
		if err != nil || string(got) != "67108864\n" {
			return fmt.Errorf("%s after 64M = (%q, %v), want 67108864", name, got, err)
		}
		if err := os.WriteFile(p, []byte("max\n"), 0o644); err != nil {
			return fmt.Errorf("write %s max: %w", name, err)
		}
		got, err = os.ReadFile(p)
		if err != nil || string(got) != "max\n" {
			return fmt.Errorf("%s after max = (%q, %v), want max", name, got, err)
		}
	}

	// memory.swap.* and memory.events.local.
	if err := os.WriteFile(dir+"/memory.swap.max", []byte("0\n"), 0o644); err != nil {
		return fmt.Errorf("write memory.swap.max: %w", err)
	}
	for _, tc := range []struct{ name, want string }{
		{"memory.swap.max", "0\n"},
		{"memory.swap.high", "max\n"},
		{"memory.swap.current", "0\n"},
		{"memory.swap.peak", "0\n"},
		{"memory.swap.events", "high 0\nmax 0\nfail 0\n"},
		{"memory.events.local", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\nsock_throttled 0\n"},
	} {
		got, err := os.ReadFile(dir + "/" + tc.name)
		if err != nil || string(got) != tc.want {
			return fmt.Errorf("%s = (%q, %v), want %q", tc.name, got, err, tc.want)
		}
	}

	// cpu.max.burst and cpu.idle.
	if err := os.WriteFile(dir+"/cpu.max", []byte("50000 100000\n"), 0o644); err != nil {
		return fmt.Errorf("write cpu.max: %w", err)
	}
	if err := os.WriteFile(dir+"/cpu.max.burst", []byte("25000\n"), 0o644); err != nil {
		return fmt.Errorf("write cpu.max.burst: %w", err)
	}
	if err := os.WriteFile(dir+"/cpu.max.burst", []byte("60000\n"), 0o644); !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("write cpu.max.burst > quota = %v, want EINVAL", err)
	}
	if got, err := os.ReadFile(dir + "/cpu.max.burst"); err != nil || string(got) != "25000\n" {
		return fmt.Errorf("cpu.max.burst = (%q, %v), want 25000", got, err)
	}
	if err := os.WriteFile(dir+"/cpu.idle", []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("write cpu.idle: %w", err)
	}
	if got, err := os.ReadFile(dir + "/cpu.idle"); err != nil || string(got) != "1\n" {
		return fmt.Errorf("cpu.idle = (%q, %v), want 1", got, err)
	}

	// Child cpuset.*.effective.
	if got, err := os.ReadFile(dir + "/cpuset.cpus.effective"); err != nil || strings.TrimSpace(string(got)) == "" {
		return fmt.Errorf("child cpuset.cpus.effective = (%q, %v)", got, err)
	}
	if got, err := os.ReadFile(dir + "/cpuset.mems.effective"); err != nil || string(got) != "0\n" {
		return fmt.Errorf("child cpuset.mems.effective = (%q, %v)", got, err)
	}
	return nil
}
