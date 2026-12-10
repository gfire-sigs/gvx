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
	"io"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const virtioNetHdrLen = 10

func encodeVirtioNetHdr(flags, gsoType uint8, hdrLen, gsoSize, csumStart, csumOffset uint16) [virtioNetHdrLen]byte {
	var b [virtioNetHdrLen]byte
	b[0] = flags
	b[1] = gsoType
	binary.LittleEndian.PutUint16(b[2:4], hdrLen)
	binary.LittleEndian.PutUint16(b[4:6], gsoSize)
	binary.LittleEndian.PutUint16(b[6:8], csumStart)
	binary.LittleEndian.PutUint16(b[8:10], csumOffset)
	return b
}

func onesComplementSum(b []byte, init uint32) uint32 {
	sum := init
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return sum
}

func pseudoSumV4(src, dst [4]byte, proto uint8, l4Len uint16) uint16 {
	var ph [12]byte
	copy(ph[0:4], src[:])
	copy(ph[4:8], dst[:])
	ph[9] = proto
	binary.BigEndian.PutUint16(ph[10:12], l4Len)
	return uint16(onesComplementSum(ph[:], 0))
}

func pseudoSumV6(src, dst [16]byte, proto uint8, l4Len uint16) uint16 {
	var ph [40]byte
	copy(ph[0:16], src[:])
	copy(ph[16:32], dst[:])
	binary.BigEndian.PutUint32(ph[32:36], uint32(l4Len))
	ph[39] = proto
	return uint16(onesComplementSum(ph[:], 0))
}

func buildIPv4Header(src, dst [4]byte, proto uint8, totalLen uint16) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:4], totalLen)
	binary.BigEndian.PutUint16(hdr[4:6], 0x1234)
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], src[:])
	copy(hdr[16:20], dst[:])
	csum := ^uint16(onesComplementSum(hdr, 0))
	binary.BigEndian.PutUint16(hdr[10:12], csum)
	return hdr
}

func buildIPv6Header(src, dst [16]byte, nextHdr uint8, payloadLen uint16) []byte {
	hdr := make([]byte, 40)
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:6], payloadLen)
	hdr[6] = nextHdr
	hdr[7] = 64
	copy(hdr[8:24], src[:])
	copy(hdr[24:40], dst[:])
	return hdr
}

func buildTCPHeader(srcPort, dstPort uint16, seq, ack uint32, flags uint8, csum uint16) []byte {
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:2], srcPort)
	binary.BigEndian.PutUint16(hdr[2:4], dstPort)
	binary.BigEndian.PutUint32(hdr[4:8], seq)
	binary.BigEndian.PutUint32(hdr[8:12], ack)
	hdr[12] = 5 << 4
	hdr[13] = flags
	binary.BigEndian.PutUint16(hdr[14:16], 65535)
	binary.BigEndian.PutUint16(hdr[16:18], csum)
	return hdr
}

func nlAddAddr(ifIndex int, family uint8, prefixLen uint8, addr []byte) error {
	body := make([]byte, 8)
	body[0] = family
	body[1] = prefixLen
	binary.NativeEndian.PutUint32(body[4:8], uint32(ifIndex))
	body = append(body, nlAttr(unix.IFA_LOCAL, addr)...)
	body = append(body, nlAttr(unix.IFA_ADDRESS, addr)...)
	_, err := nlRequest(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body)
	return err
}

func nlSetLinkUp(ifIndex int) error {
	b := []byte{unix.AF_UNSPEC, 0}
	b = binary.NativeEndian.AppendUint16(b, 0)
	b = binary.NativeEndian.AppendUint32(b, uint32(ifIndex))
	b = binary.NativeEndian.AppendUint32(b, unix.IFF_UP)
	b = binary.NativeEndian.AppendUint32(b, unix.IFF_UP)
	_, err := nlRequest(unix.RTM_NEWLINK, 0, b)
	return err
}

func tunIoctlIntPtr(fd int, req uint, val *int32) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(val)))
	if errno != 0 {
		return errno
	}
	return nil
}

func readTunPacket(fd int, wantVersion uint8, wantProto uint8, wantDstPort uint16, deadline time.Time) ([]byte, error) {
	buf := make([]byte, 4096)
	pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, fmt.Errorf("timed out waiting for outbound v%d proto=%d dstPort=%d packet", wantVersion, wantProto, wantDstPort)
		}
		timeoutMS := max(int(rem.Milliseconds()), 1)
		nPoll, pErr := unix.Poll(pfds, timeoutMS)
		if errors.Is(pErr, unix.EINTR) {
			continue
		}
		if pErr != nil {
			return nil, fmt.Errorf("poll tun fd: %w", pErr)
		}
		if nPoll == 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n < virtioNetHdrLen+20 {
			continue
		}
		// Outbound non-GSO packets must carry GSO_NONE and zeroed or NEEDS_CSUM flags.
		if gsoType := buf[1]; gsoType != unix.VIRTIO_NET_HDR_GSO_NONE {
			return nil, fmt.Errorf("outbound virtio_net_hdr gso_type = %#x, want GSO_NONE", gsoType)
		}
		if flags := buf[0]; flags != 0 && flags != unix.VIRTIO_NET_HDR_F_NEEDS_CSUM {
			return nil, fmt.Errorf("outbound virtio_net_hdr flags = %#x, want 0 or NEEDS_CSUM", flags)
		}
		pkt := append([]byte(nil), buf[virtioNetHdrLen:n]...)
		if pkt[0]>>4 != wantVersion {
			continue
		}
		var l4Off int
		var proto uint8
		if wantVersion == 4 {
			l4Off = int(pkt[0]&0x0f) * 4
			proto = pkt[9]
		} else {
			l4Off = 40
			proto = pkt[6]
		}
		if proto != wantProto || len(pkt) < l4Off+4 {
			continue
		}
		if binary.BigEndian.Uint16(pkt[l4Off+2:l4Off+4]) == wantDstPort {
			return pkt, nil
		}
	}
}

func checkTunVnetIoctls(fd int) error {
	features, err := unix.IoctlGetUint32(fd, unix.TUNGETFEATURES)
	if err != nil {
		return fmt.Errorf("TUNGETFEATURES before TUNSETIFF: %w", err)
	}
	const wantFeatures = unix.IFF_TUN | unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_ONE_QUEUE | unix.IFF_VNET_HDR
	if features&wantFeatures != wantFeatures {
		return fmt.Errorf("TUNGETFEATURES = %#x, want bits %#x set", features, wantFeatures)
	}

	var hdrSz int32
	if err := tunIoctlIntPtr(fd, unix.TUNGETVNETHDRSZ, &hdrSz); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("TUNGETVNETHDRSZ before TUNSETIFF = %v, want EBADFD", err)
	}
	hdrSz = 12
	if err := tunIoctlIntPtr(fd, unix.TUNSETVNETHDRSZ, &hdrSz); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("TUNSETVNETHDRSZ before TUNSETIFF = %v, want EBADFD", err)
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("TUNSETOFFLOAD before TUNSETIFF = %v, want EBADFD", err)
	}
	unattachedIfr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, unattachedIfr); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("TUNGETIFF before TUNSETIFF = %v, want EBADFD", err)
	}
	if _, err := unix.Write(fd, nil); !errors.Is(err, unix.EBADFD) {
		return fmt.Errorf("0-byte write before TUNSETIFF = %v, want EBADFD", err)
	}

	badIfr, err := unix.NewIfreq("badtun0")
	if err != nil {
		return err
	}
	badIfr.SetUint16(unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, badIfr); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("TUNSETIFF(missing TUN/TAP) = %v, want EINVAL", err)
	}

	ifr, err := unix.NewIfreq("wgtest0")
	if err != nil {
		return err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		return fmt.Errorf("TUNSETIFF(IFF_VNET_HDR): %w", err)
	}
	gotIfr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, gotIfr); err != nil {
		return fmt.Errorf("TUNGETIFF: %w", err)
	}
	if gotFlags := gotIfr.Uint16(); gotFlags&unix.IFF_VNET_HDR == 0 || gotFlags&unix.IFF_NO_PI == 0 || gotFlags&unix.IFF_TUN == 0 {
		return fmt.Errorf("TUNGETIFF flags = %#x, want IFF_TUN|IFF_NO_PI|IFF_VNET_HDR", gotFlags)
	}

	if err := tunIoctlIntPtr(fd, unix.TUNGETVNETHDRSZ, &hdrSz); err != nil || hdrSz != virtioNetHdrLen {
		return fmt.Errorf("default TUNGETVNETHDRSZ = (%d, %v), want (10, nil)", hdrSz, err)
	}
	for _, bad := range []int32{-1, 0, 9} {
		v := bad
		if err := tunIoctlIntPtr(fd, unix.TUNSETVNETHDRSZ, &v); !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("TUNSETVNETHDRSZ(%d) = %v, want EINVAL", bad, err)
		}
	}
	hdrSz = 12
	if err := tunIoctlIntPtr(fd, unix.TUNSETVNETHDRSZ, &hdrSz); err != nil {
		return fmt.Errorf("TUNSETVNETHDRSZ(12): %w", err)
	}
	hdrSz = 0
	if err := tunIoctlIntPtr(fd, unix.TUNGETVNETHDRSZ, &hdrSz); err != nil || hdrSz != 12 {
		return fmt.Errorf("updated TUNGETVNETHDRSZ = (%d, %v), want (12, nil)", hdrSz, err)
	}
	hdrSz = virtioNetHdrLen
	if err := tunIoctlIntPtr(fd, unix.TUNSETVNETHDRSZ, &hdrSz); err != nil {
		return fmt.Errorf("TUNSETVNETHDRSZ(10): %w", err)
	}

	const tcpOffloads = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tcpOffloads); err != nil {
		return fmt.Errorf("TUNSETOFFLOAD(CSUM|TSO4|TSO6): %w", err)
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tcpOffloads|unix.TUN_F_TSO_ECN); err != nil {
		return fmt.Errorf("TUNSETOFFLOAD(CSUM|TSO4|TSO6|TSO_ECN): %w", err)
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_TSO4); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("TUNSETOFFLOAD(TSO4 without CSUM) = %v, want EINVAL", err)
	}
	return nil
}

func checkTunVnetUDPPartialChecksum(tunFD int, localV4, peerV4 [4]byte) error {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localV4[:], Port: 0})
	if err != nil {
		return fmt.Errorf("listen udp4: %w", err)
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	udpPort := uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
	udpPayload := []byte("vnet-needs-csum-udp")
	udpLen := uint16(8 + len(udpPayload))
	udpHdr := make([]byte, 8)
	binary.BigEndian.PutUint16(udpHdr[0:2], 55555)
	binary.BigEndian.PutUint16(udpHdr[2:4], udpPort)
	binary.BigEndian.PutUint16(udpHdr[4:6], udpLen)
	binary.BigEndian.PutUint16(udpHdr[6:8], pseudoSumV4(peerV4, localV4, unix.IPPROTO_UDP, udpLen))
	udpIP := append(buildIPv4Header(peerV4, localV4, unix.IPPROTO_UDP, 20+udpLen), udpHdr...)
	udpIP = append(udpIP, udpPayload...)
	udpVnet := encodeVirtioNetHdr(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_NONE, 0, 0, 20, 6)
	if _, err := unix.Write(tunFD, append(udpVnet[:], udpIP...)); err != nil {
		return fmt.Errorf("write UDP NEEDS_CSUM: %w", err)
	}
	var rxBuf [128]byte
	rn, _, err := udpConn.ReadFromUDP(rxBuf[:])
	if err != nil {
		return fmt.Errorf("recv UDP NEEDS_CSUM: %w", err)
	}
	if !bytes.Equal(rxBuf[:rn], udpPayload) {
		return fmt.Errorf("UDP payload = %q, want %q", rxBuf[:rn], udpPayload)
	}
	return nil
}

func checkTunVnetTCPGSOv4(tunFD int, localIP, peerIP [4]byte) error {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: localIP[:], Port: 0})
	if err != nil {
		return fmt.Errorf("listen tcp4: %w", err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	srvPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	const cliPort = uint16(41234)
	const cliISN = uint32(10000)

	synTCP := buildTCPHeader(cliPort, srvPort, cliISN, 0, 0x02, pseudoSumV4(peerIP, localIP, unix.IPPROTO_TCP, 20))
	synIP := append(buildIPv4Header(peerIP, localIP, unix.IPPROTO_TCP, 40), synTCP...)
	synHdr := encodeVirtioNetHdr(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_NONE, 0, 0, 20, 16)
	if _, err := unix.Write(tunFD, append(synHdr[:], synIP...)); err != nil {
		return fmt.Errorf("write IPv4 SYN: %w", err)
	}

	synAck, err := readTunPacket(tunFD, 4, unix.IPPROTO_TCP, cliPort, time.Now().Add(3*time.Second))
	if err != nil {
		return fmt.Errorf("read IPv4 SYN-ACK: %w", err)
	}
	ipHLen := int(synAck[0]&0x0f) * 4
	if len(synAck) < ipHLen+20 {
		return fmt.Errorf("short IPv4 SYN-ACK: %d bytes (ipHLen=%d)", len(synAck), ipHLen)
	}
	if synAck[ipHLen+13]&0x12 != 0x12 {
		return fmt.Errorf("unexpected IPv4 SYN-ACK flags %#x", synAck[ipHLen+13])
	}
	srvISN := binary.BigEndian.Uint32(synAck[ipHLen+4 : ipHLen+8])

	ackTCP := buildTCPHeader(cliPort, srvPort, cliISN+1, srvISN+1, 0x10, pseudoSumV4(peerIP, localIP, unix.IPPROTO_TCP, 20))
	ackIP := append(buildIPv4Header(peerIP, localIP, unix.IPPROTO_TCP, 40), ackTCP...)
	if _, err := unix.Write(tunFD, append(synHdr[:], ackIP...)); err != nil {
		return fmt.Errorf("write IPv4 ACK: %w", err)
	}

	conn, err := ln.AcceptTCP()
	if err != nil {
		return fmt.Errorf("accept tcp4: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	wantPayload := make([]byte, 4096)
	for i := range wantPayload {
		wantPayload[i] = byte(i*31 + 7)
	}
	tcpLen := uint16(20 + len(wantPayload))
	gsoTCP := buildTCPHeader(cliPort, srvPort, cliISN+1, srvISN+1, 0x18, pseudoSumV4(peerIP, localIP, unix.IPPROTO_TCP, tcpLen))
	gsoIP := append(buildIPv4Header(peerIP, localIP, unix.IPPROTO_TCP, 20+tcpLen), gsoTCP...)
	gsoIP = append(gsoIP, wantPayload...)
	gsoHdr := encodeVirtioNetHdr(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_TCPV4, 40, 1024, 20, 16)
	if _, err := unix.Write(tunFD, append(gsoHdr[:], gsoIP...)); err != nil {
		return fmt.Errorf("write IPv4 GSO_TCPV4 (4096B): %w", err)
	}

	got := make([]byte, len(wantPayload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("read tcp4 GSO payload: %w", err)
	}
	if !bytes.Equal(got, wantPayload) {
		return errors.New("tcp4 GSO payload mismatch")
	}
	return nil
}

func checkTunVnetTCPGSOv6(tunFD int, localIP, peerIP [16]byte) error {
	ln, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: localIP[:], Port: 0})
	if err != nil {
		return fmt.Errorf("listen tcp6: %w", err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	srvPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	const cliPort = uint16(41235)
	const cliISN = uint32(20000)

	synTCP := buildTCPHeader(cliPort, srvPort, cliISN, 0, 0x02, pseudoSumV6(peerIP, localIP, unix.IPPROTO_TCP, 20))
	synIP := append(buildIPv6Header(peerIP, localIP, unix.IPPROTO_TCP, 20), synTCP...)
	synHdr := encodeVirtioNetHdr(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_NONE, 0, 0, 40, 16)
	if _, err := unix.Write(tunFD, append(synHdr[:], synIP...)); err != nil {
		return fmt.Errorf("write IPv6 SYN: %w", err)
	}

	synAck, err := readTunPacket(tunFD, 6, unix.IPPROTO_TCP, cliPort, time.Now().Add(3*time.Second))
	if err != nil {
		return fmt.Errorf("read IPv6 SYN-ACK: %w", err)
	}
	if len(synAck) < 60 {
		return fmt.Errorf("short IPv6 SYN-ACK: %d bytes", len(synAck))
	}
	if synAck[40+13]&0x12 != 0x12 {
		return fmt.Errorf("unexpected IPv6 SYN-ACK flags %#x", synAck[40+13])
	}
	srvISN := binary.BigEndian.Uint32(synAck[44:48])

	ackTCP := buildTCPHeader(cliPort, srvPort, cliISN+1, srvISN+1, 0x10, pseudoSumV6(peerIP, localIP, unix.IPPROTO_TCP, 20))
	ackIP := append(buildIPv6Header(peerIP, localIP, unix.IPPROTO_TCP, 20), ackTCP...)
	if _, err := unix.Write(tunFD, append(synHdr[:], ackIP...)); err != nil {
		return fmt.Errorf("write IPv6 ACK: %w", err)
	}

	conn, err := ln.AcceptTCP()
	if err != nil {
		return fmt.Errorf("accept tcp6: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	wantPayload := make([]byte, 3000)
	for i := range wantPayload {
		wantPayload[i] = byte(i*17 + 3)
	}
	tcpLen := uint16(20 + len(wantPayload))
	gsoTCP := buildTCPHeader(cliPort, srvPort, cliISN+1, srvISN+1, 0x18, pseudoSumV6(peerIP, localIP, unix.IPPROTO_TCP, tcpLen))
	gsoIP := append(buildIPv6Header(peerIP, localIP, unix.IPPROTO_TCP, tcpLen), gsoTCP...)
	gsoIP = append(gsoIP, wantPayload...)
	gsoHdr := encodeVirtioNetHdr(unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_TCPV6, 60, 1000, 40, 16)
	if _, err := unix.Write(tunFD, append(gsoHdr[:], gsoIP...)); err != nil {
		return fmt.Errorf("write IPv6 GSO_TCPV6 (3000B): %w", err)
	}

	got := make([]byte, len(wantPayload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("read tcp6 GSO payload: %w", err)
	}
	if !bytes.Equal(got, wantPayload) {
		return errors.New("tcp6 GSO payload mismatch")
	}
	return nil
}

// checkTunVnetHdr verifies IFF_VNET_HDR ioctls, partial checksum completion,
// and TCP GSO segmentation over /dev/net/tun in an isolated netns.
func checkTunVnetHdr() error {
	return inNewThreadNamespace(unix.CLONE_NEWNET, runTunVnetHdrInNetns)
}

func runTunVnetHdrInNetns() error {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open /dev/net/tun: %w", err)
	}
	defer unix.Close(fd)

	if err := checkTunVnetIoctls(fd); err != nil {
		return err
	}

	idx, err := linkIndex("wgtest0")
	if err != nil {
		return fmt.Errorf("linkIndex(wgtest0): %w", err)
	}
	localV4 := netip.MustParseAddr("10.77.0.1").As4()
	peerV4 := netip.MustParseAddr("10.77.0.2").As4()
	localV6 := netip.MustParseAddr("fd77::1").As16()
	peerV6 := netip.MustParseAddr("fd77::2").As16()
	if err := nlAddAddr(idx, unix.AF_INET, 24, localV4[:]); err != nil {
		return fmt.Errorf("add IPv4 addr: %w", err)
	}
	if err := nlAddAddr(idx, unix.AF_INET6, 64, localV6[:]); err != nil {
		return fmt.Errorf("add IPv6 addr: %w", err)
	}
	// Verify 0-byte read and empty-queue short read before link UP so no
	// asynchronous IPv6 router solicitation can race the empty-queue check.
	if n, err := unix.Read(fd, nil); err != nil || n != 0 {
		return fmt.Errorf("0-byte read when attached = (%d, %v), want (0, nil)", n, err)
	}
	var shortRead [4]byte
	if _, err := unix.Read(fd, shortRead[:]); !errors.Is(err, unix.EAGAIN) {
		return fmt.Errorf("empty-queue short read = %v, want EAGAIN", err)
	}

	if err := nlSetLinkUp(idx); err != nil {
		return fmt.Errorf("set wgtest0 up: %w", err)
	}

	// Verify 0-byte write (wireguard-go UP probe), queued short read (EINVAL),
	// and invalid writes.
	if _, err := unix.Write(fd, nil); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("0-byte write when UP = %v, want EINVAL", err)
	}
	if err := checkTunVnetQueuedShortRead(fd, localV4, peerV4); err != nil {
		return err
	}
	if _, err := unix.Write(fd, shortRead[:]); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("short write(4B < 10B vnet_hdr) = %v, want EINVAL", err)
	}
	badGSO := make([]byte, virtioNetHdrLen+20)
	badGSO[1] = 0x7f
	badGSO[virtioNetHdrLen] = 0x45
	if _, err := unix.Write(fd, badGSO); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("invalid GSOType write = %v, want EINVAL", err)
	}

	if err := checkTunVnetUDPPartialChecksum(fd, localV4, peerV4); err != nil {
		return err
	}
	if err := checkTunVnetTCPGSOv4(fd, localV4, peerV4); err != nil {
		return err
	}
	return checkTunVnetTCPGSOv6(fd, localV6, peerV6)
}

func checkTunVnetQueuedShortRead(fd int, localV4, peerV4 [4]byte) error {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("udp socket for short-read trigger: %w", err)
	}
	defer unix.Close(sock)
	if err := unix.Bind(sock, &unix.SockaddrInet4{Addr: localV4}); err != nil {
		return fmt.Errorf("bind short-read trigger: %w", err)
	}
	if err := unix.Sendto(sock, []byte("short-read"), 0, &unix.SockaddrInet4{Port: 55556, Addr: peerV4}); err != nil {
		return fmt.Errorf("sendto short-read trigger: %w", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return errors.New("timed out waiting for queued packet before short read")
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, int(rem.Milliseconds())+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll short-read packet: %w", err)
		}
		if n > 0 && pfd[0].Revents&unix.POLLIN != 0 {
			break
		}
	}
	var shortRead [4]byte
	for {
		_, err = unix.Read(fd, shortRead[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("queued short read(4B < 10B vnet_hdr) = %v, want EINVAL", err)
		}
		break
	}
	// Drain any lingering asynchronous packets (for example IPv6 RS) before
	// subsequent dataplane checks.
	var drain [2048]byte
	for {
		_, err = unix.Read(fd, drain[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			return fmt.Errorf("drain tun after short read: %w", err)
		}
	}
	return nil
}
