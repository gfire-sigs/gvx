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
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

func openNonBlockTun() (int, error) {
	return unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
}

func ioctlSetQueue(fd int, flags uint16) error {
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	ifr.SetUint16(flags)
	return unix.IoctlIfreq(fd, unix.TUNSETQUEUE, ifr)
}

func pollSingleFD(fd int, events int16, timeout time.Duration) (int16, error) {
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		ms := 0
		if rem > 0 {
			ms = max(int(rem.Milliseconds()), 1)
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, err := unix.Poll(pfd, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n > 0 || rem <= 0 {
			return pfd[0].Revents, nil
		}
	}
}

func buildIPv4UDPPacket(src, dst [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	sum := onesComplementSum(udp, uint32(pseudoSumV4(src, dst, unix.IPPROTO_UDP, uint16(len(udp)))))
	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	pkt := buildIPv4Header(src, dst, unix.IPPROTO_UDP, uint16(20+len(udp)))
	return append(pkt, udp...)
}

func readRawTunIPv4UDP(fd int, wantDstPort uint16, timeout time.Duration) ([]byte, error) {
	buf := make([]byte, 2048)
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, fmt.Errorf("timed out waiting for raw UDP packet to port %d", wantDstPort)
		}
		revents, err := pollSingleFD(fd, unix.POLLIN, rem)
		if err != nil {
			return nil, fmt.Errorf("poll tun fd: %w", err)
		}
		if revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return nil, fmt.Errorf("poll tun fd unexpected revents %#x", revents)
		}
		if revents&unix.POLLIN == 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n < 28 || buf[0]>>4 != 4 || buf[9] != unix.IPPROTO_UDP {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || ihl+8 > n {
			continue
		}
		if binary.BigEndian.Uint16(buf[ihl+2:ihl+4]) != wantDstPort {
			continue
		}
		return append([]byte(nil), buf[:n]...), nil
	}
}

func checkTunSingleQueueExclusivity() error {
	fd1, err := openNonBlockTun()
	if err != nil {
		return fmt.Errorf("open sq fd1: %w", err)
	}
	defer unix.Close(fd1)

	// Unattached fd returns POLLERR on poll(2) and EINVAL on TUNSETQUEUE.
	revents, err := pollSingleFD(fd1, unix.POLLIN|unix.POLLOUT, 50*time.Millisecond)
	if err != nil {
		return fmt.Errorf("poll unattached tun: %w", err)
	}
	if revents&unix.POLLERR == 0 {
		return fmt.Errorf("poll unattached tun revents = %#x, want POLLERR", revents)
	}
	if err := ioctlSetQueue(fd1, unix.IFF_DETACH_QUEUE); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("TUNSETQUEUE(detach, unattached) = %v, want EINVAL", err)
	}

	ifr1, err := unix.NewIfreq("sqtest0")
	if err != nil {
		return err
	}
	ifr1.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd1, unix.TUNSETIFF, ifr1); err != nil {
		return fmt.Errorf("TUNSETIFF(sqtest0): %w", err)
	}
	if err := ioctlSetQueue(fd1, unix.IFF_DETACH_QUEUE); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("TUNSETQUEUE(detach, single-queue) = %v, want EINVAL", err)
	}

	fd2, err := openNonBlockTun()
	if err != nil {
		return fmt.Errorf("open sq fd2: %w", err)
	}
	defer unix.Close(fd2)

	// Second single-queue attach must fail with EBUSY; multi-queue attach must fail with EINVAL.
	ifr2, err := unix.NewIfreq("sqtest0")
	if err != nil {
		return err
	}
	ifr2.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd2, unix.TUNSETIFF, ifr2); !errors.Is(err, unix.EBUSY) {
		return fmt.Errorf("second single-queue TUNSETIFF = %v, want EBUSY", err)
	}
	ifr2.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_MULTI_QUEUE)
	if err := unix.IoctlIfreq(fd2, unix.TUNSETIFF, ifr2); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("multi-queue TUNSETIFF on single-queue NIC = %v, want EINVAL", err)
	}
	return nil
}

func recvfromRetry(fd int, buf []byte) (int, error) {
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, err
	}
}

func checkTunMultiQueueDataplane(fd1, fd2 int, localV4, peerV4 [4]byte) error {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("udp socket: %w", err)
	}
	defer unix.Close(sock)
	if err := unix.Bind(sock, &unix.SockaddrInet4{Port: 55600, Addr: localV4}); err != nil {
		return fmt.Errorf("bind udp: %w", err)
	}
	if err := unix.SetsockoptTimeval(sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return fmt.Errorf("SO_RCVTIMEO: %w", err)
	}

	// Detach fd1 while fd2 stays active: fd1 must reject read/write/TUNGETIFF
	// with EBADFD and report POLLERR while fd2 receives outbound traffic.
	if err := ioctlSetQueue(fd1, unix.IFF_DETACH_QUEUE); err != nil {
		return fmt.Errorf("TUNSETQUEUE(detach fd1): %w", err)
	}
	if err := ioctlSetQueue(fd1, unix.IFF_DETACH_QUEUE); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("double TUNSETQUEUE(detach fd1) = %v, want EINVAL", err)
	}
	revents, err := pollSingleFD(fd1, unix.POLLIN|unix.POLLOUT, 50*time.Millisecond)
	if err != nil {
		return fmt.Errorf("poll detached fd1: %w", err)
	}
	if revents&unix.POLLERR == 0 {
		return fmt.Errorf("poll detached fd1 revents = %#x, want POLLERR", revents)
	}
	var scratch [64]byte
	if _, err := unix.Read(fd1, scratch[:]); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("read detached fd1 = %v, want EBADFD", err)
	}
	if _, err := unix.Write(fd1, scratch[:]); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("write detached fd1 = %v, want EBADFD", err)
	}
	getIfr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd1, unix.TUNGETIFF, getIfr); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("TUNGETIFF detached fd1 = %v, want EBADFD", err)
	}

	// Send outbound UDP packet and confirm active queue fd2 reads it.
	if err := unix.Sendto(sock, []byte("mq-on-fd2"), 0, &unix.SockaddrInet4{Port: 55601, Addr: peerV4}); err != nil {
		return fmt.Errorf("sendto mq-on-fd2: %w", err)
	}
	out2, err := readRawTunIPv4UDP(fd2, 55601, 2*time.Second)
	if err != nil {
		return fmt.Errorf("readRawTunIPv4UDP(fd2): %w", err)
	}
	if !bytes.Contains(out2, []byte("mq-on-fd2")) {
		return fmt.Errorf("fd2 packet missing payload: %x", out2)
	}

	// Inject inbound UDP packet through fd2 and confirm guest receives it.
	inPkt2 := buildIPv4UDPPacket(peerV4, localV4, 55601, 55600, []byte("reply-via-fd2"))
	if _, err := unix.Write(fd2, inPkt2); err != nil {
		return fmt.Errorf("write inbound on fd2: %w", err)
	}
	var recvBuf [128]byte
	n, err := recvfromRetry(sock, recvBuf[:])
	if err != nil {
		return fmt.Errorf("recvfrom reply-via-fd2: %w", err)
	}
	if string(recvBuf[:n]) != "reply-via-fd2" {
		return fmt.Errorf("recvfrom fd2 = %q, want reply-via-fd2", string(recvBuf[:n]))
	}

	// Re-attach fd1 and detach fd2 so traffic flows exclusively through fd1.
	if err := ioctlSetQueue(fd1, unix.IFF_ATTACH_QUEUE); err != nil {
		return fmt.Errorf("TUNSETQUEUE(attach fd1): %w", err)
	}
	if err := ioctlSetQueue(fd1, unix.IFF_ATTACH_QUEUE); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("double TUNSETQUEUE(attach fd1) = %v, want EINVAL", err)
	}
	if err := ioctlSetQueue(fd2, unix.IFF_DETACH_QUEUE); err != nil {
		return fmt.Errorf("TUNSETQUEUE(detach fd2): %w", err)
	}

	if err := unix.Sendto(sock, []byte("mq-on-fd1"), 0, &unix.SockaddrInet4{Port: 55602, Addr: peerV4}); err != nil {
		return fmt.Errorf("sendto mq-on-fd1: %w", err)
	}
	out1, err := readRawTunIPv4UDP(fd1, 55602, 2*time.Second)
	if err != nil {
		return fmt.Errorf("readRawTunIPv4UDP(fd1 after reattach): %w", err)
	}
	if !bytes.Contains(out1, []byte("mq-on-fd1")) {
		return fmt.Errorf("fd1 packet missing payload: %x", out1)
	}

	inPkt1 := buildIPv4UDPPacket(peerV4, localV4, 55602, 55600, []byte("reply-via-fd1"))
	if _, err := unix.Write(fd1, inPkt1); err != nil {
		return fmt.Errorf("write inbound on fd1: %w", err)
	}
	n, err = recvfromRetry(sock, recvBuf[:])
	if err != nil {
		return fmt.Errorf("recvfrom reply-via-fd1: %w", err)
	}
	if string(recvBuf[:n]) != "reply-via-fd1" {
		return fmt.Errorf("recvfrom fd1 = %q, want reply-via-fd1", string(recvBuf[:n]))
	}
	return nil
}

// checkTunMultiQueue verifies IFF_MULTI_QUEUE, single-queue exclusivity, and
// TUNSETQUEUE attach/detach over /dev/net/tun in an isolated netns.
func checkTunMultiQueue() error {
	return inNewThreadNamespace(unix.CLONE_NEWNET, runTunMultiQueueInNetns)
}

func runTunMultiQueueInNetns() error {
	if err := checkTunSingleQueueExclusivity(); err != nil {
		return err
	}

	fd1, err := openNonBlockTun()
	if err != nil {
		return fmt.Errorf("open mq fd1: %w", err)
	}
	defer unix.Close(fd1)

	features, err := unix.IoctlGetUint32(fd1, unix.TUNGETFEATURES)
	if err != nil {
		return fmt.Errorf("TUNGETFEATURES: %w", err)
	}
	if features&unix.IFF_MULTI_QUEUE == 0 {
		return fmt.Errorf("TUNGETFEATURES = %#x, missing IFF_MULTI_QUEUE", features)
	}

	// Linux allows IFF_ONE_QUEUE alongside IFF_MULTI_QUEUE (IFF_ONE_QUEUE is a no-op).
	mqFlags := uint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_ONE_QUEUE | unix.IFF_MULTI_QUEUE)
	ifr1, err := unix.NewIfreq("mqtest0")
	if err != nil {
		return err
	}
	ifr1.SetUint16(mqFlags)
	if err := unix.IoctlIfreq(fd1, unix.TUNSETIFF, ifr1); err != nil {
		return fmt.Errorf("TUNSETIFF(mq fd1): %w", err)
	}
	gotIfr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd1, unix.TUNGETIFF, gotIfr); err != nil {
		return fmt.Errorf("TUNGETIFF(mq fd1): %w", err)
	}
	if gotIfr.Uint16()&unix.IFF_MULTI_QUEUE == 0 {
		return fmt.Errorf("TUNGETIFF flags = %#x, missing IFF_MULTI_QUEUE", gotIfr.Uint16())
	}

	// Reject invalid TUNSETQUEUE flag combinations.
	for _, bad := range []uint16{0, unix.IFF_ATTACH_QUEUE | unix.IFF_DETACH_QUEUE} {
		if err := ioctlSetQueue(fd1, bad); !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("TUNSETQUEUE(%#x) = %v, want EINVAL", bad, err)
		}
	}

	fd2, err := openNonBlockTun()
	if err != nil {
		return fmt.Errorf("open mq fd2: %w", err)
	}
	defer unix.Close(fd2)

	// Single-queue attach onto a multi-queue NIC must fail with EINVAL.
	badSq, err := unix.NewIfreq("mqtest0")
	if err != nil {
		return err
	}
	badSq.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd2, unix.TUNSETIFF, badSq); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("single-queue TUNSETIFF on multi-queue NIC = %v, want EINVAL", err)
	}

	ifr2, err := unix.NewIfreq("mqtest0")
	if err != nil {
		return err
	}
	ifr2.SetUint16(mqFlags)
	if err := unix.IoctlIfreq(fd2, unix.TUNSETIFF, ifr2); err != nil {
		return fmt.Errorf("TUNSETIFF(mq fd2): %w", err)
	}

	idx, err := linkIndex("mqtest0")
	if err != nil {
		return fmt.Errorf("linkIndex(mqtest0): %w", err)
	}
	localV4 := netip.MustParseAddr("10.78.0.1").As4()
	peerV4 := netip.MustParseAddr("10.78.0.2").As4()
	if err := nlAddAddr(idx, unix.AF_INET, 24, localV4[:]); err != nil {
		return fmt.Errorf("add IPv4 addr: %w", err)
	}
	if err := nlSetLinkUp(idx); err != nil {
		return fmt.Errorf("set mqtest0 up: %w", err)
	}

	return checkTunMultiQueueDataplane(fd1, fd2, localV4, peerV4)
}
