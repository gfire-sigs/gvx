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

package tundev

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/tun"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestValidateTunOffload(t *testing.T) {
	accepted := []uint64{
		0,
		linux.TUN_F_CSUM,
		linux.TUN_F_CSUM | linux.TUN_F_UFO,
		linux.TUN_F_CSUM | linux.TUN_F_TSO4,
		linux.TUN_F_CSUM | linux.TUN_F_TSO6,
		linux.TUN_F_CSUM | linux.TUN_F_TSO4 | linux.TUN_F_TSO6,
		linux.TUN_F_CSUM | linux.TUN_F_TSO4 | linux.TUN_F_TSO6 | linux.TUN_F_TSO_ECN,
		linux.TUN_F_CSUM | linux.TUN_F_TSO4 | linux.TUN_F_TSO6 | linux.TUN_F_TSO_ECN | linux.TUN_F_UFO,
	}
	for _, mask := range accepted {
		if err := validateTunOffload(mask); err != nil {
			t.Errorf("validateTunOffload(%#x) = %v, want nil", mask, err)
		}
	}

	rejected := []uint64{
		linux.TUN_F_TSO4,
		linux.TUN_F_TSO6,
		linux.TUN_F_TSO_ECN,
		linux.TUN_F_UFO,
		linux.TUN_F_CSUM | linux.TUN_F_TSO_ECN,
		linux.TUN_F_CSUM | linux.TUN_F_USO4,
		linux.TUN_F_CSUM | linux.TUN_F_USO6,
		linux.TUN_F_CSUM | linux.TUN_F_TSO4 | linux.TUN_F_TSO6 | linux.TUN_F_USO4 | linux.TUN_F_USO6,
		linux.TUN_F_CSUM | (1 << 32),
	}
	for _, mask := range rejected {
		if err := validateTunOffload(mask); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("validateTunOffload(%#x) = %v, want EINVAL", mask, err)
		}
	}
}

func TestTunFDReadWriteSemantics(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	var fd tunFD
	defer fd.Release(ctx)

	if err := fd.device.SetIff(ctx, s, "tunfd0", tun.Flags{TUN: true, NoPacketInfo: true, VnetHdr: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}

	// Zero-byte read returns (0, nil); empty-queue short read returns ErrWouldBlock.
	if n, err := fd.Read(ctx, usermem.BytesIOSequence(nil), vfs.ReadOptions{}); err != nil || n != 0 {
		t.Fatalf("Read(0 bytes) = (%d, %v), want (0, nil)", n, err)
	}
	if _, err := fd.Read(ctx, usermem.BytesIOSequence(make([]byte, 4)), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Fatalf("Read(4 bytes, empty) = %v, want ErrWouldBlock", err)
	}

	enqueueOut := func() {
		outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData([]byte{0x45, 0x00, 0x00, 0x14}),
		})
		outPkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		var pkts stack.PacketBufferList
		pkts.PushBack(outPkt)
		if _, err := s.GetLinkEndpointByName("tunfd0").WritePackets(pkts); err != nil {
			t.Fatalf("WritePackets: %v", err)
		}
	}

	// Queued short read (< 10B vnet_hdr) returns EINVAL.
	enqueueOut()
	if _, err := fd.Read(ctx, usermem.BytesIOSequence(make([]byte, 4)), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("Read(4 bytes, queued) = %v, want EINVAL", err)
	}

	// Partial CopyOut fault must return (0, EFAULT), never a positive count that
	// HandleIOError would turn into a silent truncated read.
	enqueueOut()
	partialIO := &usermem.BytesIO{Bytes: make([]byte, 8)}
	partialSeq := usermem.IOSequence{
		IO:    partialIO,
		Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: 0, End: 24}),
	}
	if n, err := fd.Read(ctx, partialSeq, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("Read(partial EFAULT) = (%d, %v), want (0, EFAULT)", n, err)
	}

	// Valid read copies the full [10B zero vnet_hdr][4B payload].
	enqueueOut()
	buf := make([]byte, 24)
	n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	want := append(make([]byte, header.VirtioNetHeaderSize), 0x45, 0x00, 0x00, 0x14)
	if err != nil || n != int64(len(want)) || !bytes.Equal(buf[:n], want) {
		t.Fatalf("Read(valid) = (%d, %v, %x), want (%d, nil, %x)", n, err, buf[:n], len(want), want)
	}

	// Write exceeding MaxWriteSize returns EMSGSIZE before allocating a buffer.
	oversize := make([]byte, header.VirtioNetHeaderSize+65535+header.IPv6MinimumSize+1)
	if _, err := fd.Write(ctx, usermem.BytesIOSequence(oversize), vfs.WriteOptions{}); !linuxerr.Equals(linuxerr.EMSGSIZE, err) {
		t.Fatalf("Write(oversized) = %v, want EMSGSIZE", err)
	}
}

func TestParseTunSetQueueFlag(t *testing.T) {
	if op, err := parseTunSetQueueFlag(linux.IFF_ATTACH_QUEUE); err != nil || op != linux.IFF_ATTACH_QUEUE {
		t.Fatalf("parseTunSetQueueFlag(IFF_ATTACH_QUEUE) = (%#x, %v), want (%#x, nil)", op, err, linux.IFF_ATTACH_QUEUE)
	}
	if op, err := parseTunSetQueueFlag(linux.IFF_DETACH_QUEUE); err != nil || op != linux.IFF_DETACH_QUEUE {
		t.Fatalf("parseTunSetQueueFlag(IFF_DETACH_QUEUE) = (%#x, %v), want (%#x, nil)", op, err, linux.IFF_DETACH_QUEUE)
	}
	// Callers that reuse an ifreq from TUNGETIFF can OR IFF_DETACH_QUEUE onto existing flags.
	if op, err := parseTunSetQueueFlag(linux.IFF_TUN | linux.IFF_NO_PI | linux.IFF_MULTI_QUEUE | linux.IFF_DETACH_QUEUE); err != nil || op != linux.IFF_DETACH_QUEUE {
		t.Fatalf("parseTunSetQueueFlag(combined detach) = (%#x, %v), want (%#x, nil)", op, err, linux.IFF_DETACH_QUEUE)
	}
	for _, bad := range []uint16{0, linux.IFF_TUN, linux.IFF_ATTACH_QUEUE | linux.IFF_DETACH_QUEUE} {
		if _, err := parseTunSetQueueFlag(bad); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("parseTunSetQueueFlag(%#x) = %v, want EINVAL", bad, err)
		}
	}
}
