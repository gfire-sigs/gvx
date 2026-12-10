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

package tun

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestSingleQueueAttachBusyAndPersistentReclaim(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)

	var d1 Device
	if err := d1.SetIff(ctx, s, "tunsq0", Flags{TUN: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("d1.SetIff: %v", err)
	}

	// Second single-queue attach while d1 is open must return EBUSY.
	var d2 Device
	defer d2.Release(ctx)
	if err := d2.SetIff(ctx, s, "tunsq0", Flags{TUN: true, NoPacketInfo: true}); !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("d2.SetIff(single-queue busy) = %v, want EBUSY", err)
	}

	// Attaching with IFF_MULTI_QUEUE to a single-queue NIC must return EINVAL.
	if err := d2.SetIff(ctx, s, "tunsq0", Flags{TUN: true, NoPacketInfo: true, MultiQueue: true}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("d2.SetIff(multi-queue on single-queue) = %v, want EINVAL", err)
	}

	// Single-queue device must reject TUNSETQUEUE detach and attach with EINVAL.
	if err := d1.DetachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("d1.DetachQueue(single-queue) = %v, want EINVAL", err)
	}
	if err := d1.AttachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("d1.AttachQueue(single-queue) = %v, want EINVAL", err)
	}

	// Persistent single-queue NIC preserves vnetHdrSize and can be reclaimed once d1 closes.
	if err := d1.SetVnetHdrSize(16); err != nil {
		t.Fatalf("d1.SetVnetHdrSize(16): %v", err)
	}
	if err := d1.SetPersistent(true); err != nil {
		t.Fatalf("d1.SetPersistent(true): %v", err)
	}
	d1.Release(ctx)

	if err := d2.SetIff(ctx, s, "tunsq0", Flags{TUN: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("d2.SetIff(reclaim persistent) = %v, want nil", err)
	}
	if sz, err := d2.VnetHdrSize(); err != nil || sz != 16 {
		t.Fatalf("d2.VnetHdrSize after persistent reclaim = (%d, %v), want (16, nil)", sz, err)
	}
	if err := d2.SetPersistent(false); err != nil {
		t.Fatalf("d2.SetPersistent(false): %v", err)
	}
}

func TestMultiQueueAttachDetachReattachAndSurvival(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)

	// Unattached device returns EventErr unconditionally on Readiness and EINVAL on queue ops.
	var d1, d2, d3 Device
	if got := d1.Readiness(waiter.EventIn); got != waiter.EventErr {
		t.Fatalf("unattached Readiness(EventIn) = %#x, want EventErr (%#x)", got, waiter.EventErr)
	}
	if err := d1.DetachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("unattached DetachQueue = %v, want EINVAL", err)
	}
	if err := d1.AttachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("unattached AttachQueue = %v, want EINVAL", err)
	}

	// Verify SetIff delivers WritableEvents to a pre-registered waiter.
	wEntry, wCh := waiter.NewChannelEntry(waiter.WritableEvents)
	d1.EventRegister(&wEntry)
	mqFlags := Flags{TUN: true, NoPacketInfo: true, MultiQueue: true}
	if name, err := d1.SetIffWithName(ctx, s, "tunmq0", mqFlags); err != nil || name != "tunmq0" {
		t.Fatalf("d1.SetIffWithName = (%q, %v), want (\"tunmq0\", nil)", name, err)
	}
	select {
	case <-wCh:
	default:
		t.Fatal("SetIffWithName did not notify WritableEvents")
	}
	d1.EventUnregister(&wEntry)

	if err := d2.SetIff(ctx, s, "tunmq0", mqFlags); err != nil {
		t.Fatalf("d2.SetIff: %v", err)
	}

	// vnetHdrSize is shared across all queues attached to the same NIC.
	if err := d1.SetVnetHdrSize(12); err != nil {
		t.Fatalf("d1.SetVnetHdrSize(12): %v", err)
	}
	if sz, err := d2.VnetHdrSize(); err != nil || sz != 12 {
		t.Fatalf("d2.VnetHdrSize = (%d, %v), want (12, nil)", sz, err)
	}

	// Single-queue attach onto a multi-queue NIC must return EINVAL.
	if err := d3.SetIff(ctx, s, "tunmq0", Flags{TUN: true, NoPacketInfo: true}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("d3.SetIff(single-queue on multi-queue) = %v, want EINVAL", err)
	}

	// Already-attached queue rejects AttachQueue with EINVAL.
	if err := d1.AttachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("d1.AttachQueue(when attached) = %v, want EINVAL", err)
	}

	enqueueOut := func(payload []byte) {
		outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(payload),
		})
		outPkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		var pkts stack.PacketBufferList
		pkts.PushBack(outPkt)
		if _, err := s.GetLinkEndpointByName("tunmq0").WritePackets(pkts); err != nil {
			t.Fatalf("WritePackets: %v", err)
		}
	}

	// Enqueue two packets; detach d1 and verify queued packets are NOT drained
	// while d2 remains attached.
	pkt1 := buildTestIPv4Packet(netip.MustParseAddr("10.3.0.2"), netip.MustParseAddr("10.3.0.1"), header.UDPProtocolNumber, make([]byte, header.UDPMinimumSize))
	pkt2 := buildTestIPv4Packet(netip.MustParseAddr("10.3.0.3"), netip.MustParseAddr("10.3.0.1"), header.UDPProtocolNumber, make([]byte, header.UDPMinimumSize))
	enqueueOut(pkt1)
	enqueueOut(pkt2)

	if err := d1.DetachQueue(); err != nil {
		t.Fatalf("d1.DetachQueue: %v", err)
	}
	if d1.Attached() {
		t.Fatal("d1.Attached() after detach = true, want false")
	}
	if _, _, err := d1.GetIff(); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("detached GetIff = %v, want EBADFD", err)
	}
	if got := d1.Readiness(waiter.EventIn); got != waiter.EventErr {
		t.Fatalf("detached Readiness = %#x, want EventErr (%#x)", got, waiter.EventErr)
	}
	if _, err := d1.ReadWithLimit(64); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("detached ReadWithLimit = %v, want EBADFD", err)
	}
	vWrite := buffer.NewViewWithData(pkt1)
	defer vWrite.Release()
	if _, err := d1.Write(vWrite); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("detached Write = %v, want EBADFD", err)
	}
	if _, err := d1.MTU(); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("detached MTU = %v, want EBADFD", err)
	}
	if err := d1.SetPersistent(true); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("detached SetPersistent = %v, want EBADFD", err)
	}
	if err := d1.SetIff(ctx, s, "tunmq1", mqFlags); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("detached SetIff = %v, want EINVAL", err)
	}
	if err := d1.DetachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("double DetachQueue = %v, want EINVAL", err)
	}

	// d2 must still receive both packets untouched.
	for i, want := range [][]byte{pkt1, pkt2} {
		v, err := d2.ReadWithLimit(64)
		if err != nil {
			t.Fatalf("d2.ReadWithLimit[%d]: %v", i, err)
		}
		got := append([]byte(nil), v.AsSlice()...)
		v.Release()
		if !bytes.Equal(got, want) {
			t.Fatalf("d2 packet[%d] = %x, want %x", i, got, want)
		}
	}

	// Close d2 while d1 is still detached: NIC survives, and outbound packets
	// sent while zero queues are active must be dropped instead of buffered.
	d2.Release(ctx)
	if s.GetLinkEndpointByName("tunmq0") == nil {
		t.Fatal("NIC tunmq0 removed while detached queue d1 is still open")
	}
	enqueueOut(pkt2)

	// Re-attach d1, confirm WritableEvents fires and no stale packet was buffered,
	// then verify read and write both work.
	reEntry, reCh := waiter.NewChannelEntry(waiter.WritableEvents)
	d1.EventRegister(&reEntry)
	if err := d1.AttachQueue(); err != nil {
		t.Fatalf("d1.AttachQueue: %v", err)
	}
	select {
	case <-reCh:
	default:
		t.Fatal("AttachQueue did not notify WritableEvents")
	}
	d1.EventUnregister(&reEntry)

	if name, flags, err := d1.GetIff(); err != nil || name != "tunmq0" || !flags.MultiQueue {
		t.Fatalf("re-attached GetIff = (%q, %+v, %v)", name, flags, err)
	}
	if _, err := d1.ReadWithLimit(64); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Fatalf("ReadWithLimit after 0-queue drop = %v, want ErrWouldBlock", err)
	}
	enqueueOut(pkt1)
	v, err := d1.ReadWithLimit(64)
	if err != nil {
		t.Fatalf("re-attached d1.ReadWithLimit: %v", err)
	}
	defer v.Release()
	if !bytes.Equal(v.AsSlice(), pkt1) {
		t.Fatalf("re-attached d1 packet = %x, want %x", v.AsSlice(), pkt1)
	}
	vGood := buffer.NewViewWithData(pkt1)
	defer vGood.Release()
	if n, err := d1.Write(vGood); err != nil || n != int64(len(pkt1)) {
		t.Fatalf("re-attached d1.Write = (%d, %v), want (%d, nil)", n, err, len(pkt1))
	}

	// Closing the last open queue removes the NIC.
	d1.Release(ctx)
	if s.GetLinkEndpointByName("tunmq0") != nil {
		t.Fatal("NIC tunmq0 still present after all queues closed")
	}
}

func TestRemoveNICWakesAndDetachesOpenQueues(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)

	mqFlags := Flags{TUN: true, NoPacketInfo: true, MultiQueue: true}
	var attached, detached Device
	defer attached.Release(ctx)
	defer detached.Release(ctx)

	if err := attached.SetIff(ctx, s, "tundel0", mqFlags); err != nil {
		t.Fatalf("attached.SetIff: %v", err)
	}
	if err := detached.SetIff(ctx, s, "tundel0", mqFlags); err != nil {
		t.Fatalf("detached.SetIff: %v", err)
	}
	if err := detached.DetachQueue(); err != nil {
		t.Fatalf("detached.DetachQueue: %v", err)
	}

	// Register a waiter simulating a blocked reader/poller on the attached fd.
	entry, ch := waiter.NewChannelEntry(waiter.EventErr | waiter.EventHUp)
	attached.EventRegister(&entry)
	defer attached.EventUnregister(&entry)

	nicID := s.NICIDByName("tundel0")
	if nicID == 0 {
		t.Fatal("NIC tundel0 not found")
	}
	if err := s.RemoveNIC(nicID); err != nil {
		t.Fatalf("RemoveNIC: %v", err)
	}

	select {
	case <-ch:
	default:
		t.Fatal("RemoveNIC did not notify blocked waiter on attached queue")
	}

	if attached.Attached() {
		t.Fatal("attached.Attached() after RemoveNIC = true, want false")
	}
	if got := attached.Readiness(waiter.ReadableEvents | waiter.WritableEvents); got != waiter.EventErr {
		t.Fatalf("attached.Readiness after RemoveNIC = %#x, want EventErr", got)
	}
	if _, err := attached.ReadWithLimit(64); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("attached.ReadWithLimit after RemoveNIC = %v, want EBADFD", err)
	}
	vWrite := buffer.NewViewWithData([]byte{0x45, 0x00, 0x00, 0x14})
	defer vWrite.Release()
	if _, err := attached.Write(vWrite); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("attached.Write after RemoveNIC = %v, want EBADFD", err)
	}
	if _, err := attached.MTU(); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("attached.MTU after RemoveNIC = %v, want EBADFD", err)
	}
	if _, _, err := attached.GetIff(); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("attached.GetIff after RemoveNIC = %v, want EBADFD", err)
	}
	if _, err := attached.VnetHdrSize(); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("attached.VnetHdrSize after RemoveNIC = %v, want EBADFD", err)
	}
	if err := attached.SetVnetHdrSize(12); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("attached.SetVnetHdrSize after RemoveNIC = %v, want EBADFD", err)
	}
	if err := attached.DetachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("attached.DetachQueue after RemoveNIC = %v, want EINVAL", err)
	}
	if err := detached.AttachQueue(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("detached.AttachQueue after RemoveNIC = %v, want EINVAL", err)
	}
}

func TestMultiQueueMaxQueuesCapAndCloseWhileDetached(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)

	mqFlags := Flags{TUN: true, NoPacketInfo: true, MultiQueue: true}
	devs := make([]Device, maxTapQueues)
	for i := range devs {
		if err := devs[i].SetIff(ctx, s, "tunmax0", mqFlags); err != nil {
			t.Fatalf("devs[%d].SetIff: %v", i, err)
		}
	}
	// Detaching one queue still counts toward maxTapQueues (numQueues + numDisabled).
	if err := devs[0].DetachQueue(); err != nil {
		t.Fatalf("devs[0].DetachQueue: %v", err)
	}
	var overflow Device
	if err := overflow.SetIff(ctx, s, "tunmax0", mqFlags); !linuxerr.Equals(linuxerr.E2BIG, err) {
		overflow.Release(ctx)
		t.Fatalf("overflow SetIff at maxTapQueues = %v, want E2BIG", err)
	}
	// Closing the detached queue frees one slot and allows a new queue to attach.
	devs[0].Release(ctx)
	if err := overflow.SetIff(ctx, s, "tunmax0", mqFlags); err != nil {
		t.Fatalf("SetIff after releasing detached queue: %v", err)
	}
	overflow.Release(ctx)
	for i := 1; i < len(devs); i++ {
		devs[i].Release(ctx)
	}
	if s.GetLinkEndpointByName("tunmax0") != nil {
		t.Fatal("NIC tunmax0 still present after all queues released")
	}
}

func TestMultiQueueSaveRestoreWithDetachedQueue(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)

	mqFlags := Flags{TUN: true, NoPacketInfo: true, MultiQueue: true}
	var src1, src2 Device
	defer src1.Release(ctx)
	defer src2.Release(ctx)
	if err := src1.SetIff(ctx, s, "tunmqsave0", mqFlags); err != nil {
		t.Fatalf("src1.SetIff: %v", err)
	}
	if err := src2.SetIff(ctx, s, "tunmqsave0", mqFlags); err != nil {
		t.Fatalf("src2.SetIff: %v", err)
	}
	if err := src1.SetVnetHdrSize(12); err != nil {
		t.Fatalf("src1.SetVnetHdrSize(12): %v", err)
	}
	if err := src2.DetachQueue(); err != nil {
		t.Fatalf("src2.DetachQueue: %v", err)
	}

	// Save both devices in one state graph so they share the restored tunEndpoint.
	var buf bytes.Buffer
	pair := []*Device{&src1, &src2}
	if _, err := state.Save(ctx, &buf, &pair); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	var restored []*Device
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored[0].Release(ctx)
	defer restored[1].Release(ctx)

	if !restored[0].Attached() || !restored[0].Flags().MultiQueue {
		t.Fatalf("restored[0] = (attached=%v, mq=%v), want (true, true)", restored[0].Attached(), restored[0].Flags().MultiQueue)
	}
	if restored[1].Attached() {
		t.Fatal("restored[1].Attached() = true, want false (detached)")
	}
	if err := restored[1].AttachQueue(); err != nil {
		t.Fatalf("restored[1].AttachQueue: %v", err)
	}
	if sz, err := restored[1].VnetHdrSize(); err != nil || sz != 12 {
		t.Fatalf("restored[1].VnetHdrSize = (%d, %v), want (12, nil)", sz, err)
	}
	if name, _, err := restored[1].GetIff(); err != nil || name != "tunmqsave0" {
		t.Fatalf("re-attached restored[1].GetIff = (%q, %v), want (\"tunmqsave0\", nil)", name, err)
	}

	// Verify re-attached restored[1] reads a packet written to the shared endpoint.
	restored[0].mu.RLock()
	ep := restored[0].endpoint
	restored[0].mu.RUnlock()
	src := netip.MustParseAddr("10.3.0.2")
	dst := netip.MustParseAddr("10.3.0.1")
	pktBytes := buildTestIPv4Packet(src, dst, header.UDPProtocolNumber, make([]byte, header.UDPMinimumSize))
	outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pktBytes),
	})
	outPkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	var pkts stack.PacketBufferList
	pkts.PushBack(outPkt)
	if _, err := ep.WritePackets(pkts); err != nil {
		t.Fatalf("restored WritePackets: %v", err)
	}
	v, err := restored[1].ReadWithLimit(128)
	if err != nil {
		t.Fatalf("restored[1].ReadWithLimit: %v", err)
	}
	defer v.Release()
	if !bytes.Equal(v.AsSlice(), pktBytes) {
		t.Fatalf("restored[1] packet mismatch: got %x, want %x", v.AsSlice(), pktBytes)
	}
}

func TestMultiQueueConcurrentOperationsRace(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)

	mqFlags := Flags{TUN: true, NoPacketInfo: true, MultiQueue: true}
	var d1, d2 Device
	defer d1.Release(ctx)
	defer d2.Release(ctx)
	if err := d1.SetIff(ctx, s, "tunrace0", mqFlags); err != nil {
		t.Fatalf("d1.SetIff: %v", err)
	}
	if err := d2.SetIff(ctx, s, "tunrace0", mqFlags); err != nil {
		t.Fatalf("d2.SetIff: %v", err)
	}
	ep := s.GetLinkEndpointByName("tunrace0")
	pktBytes := buildTestIPv4Packet(netip.MustParseAddr("10.4.0.2"), netip.MustParseAddr("10.4.0.1"), header.UDPProtocolNumber, make([]byte, header.UDPMinimumSize))

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for range 100 {
			_ = d1.DetachQueue()
			_ = d1.AttachQueue()
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			if name, _, err := d1.GetIff(); err == nil && name == "" {
				t.Errorf("GetIff returned empty name with nil error")
				return
			}
			_ = d1.SetVnetHdrSize(12)
			_, _ = d1.VnetHdrSize()
			_ = d1.Readiness(waiter.ReadableEvents | waiter.WritableEvents)
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			if v, err := d1.ReadWithLimit(128); err == nil && v != nil {
				v.Release()
			}
			vw := buffer.NewViewWithData(pktBytes)
			_, _ = d2.Write(vw)
			vw.Release()
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(pktBytes),
			})
			outPkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
			var pkts stack.PacketBufferList
			pkts.PushBack(outPkt)
			_, _ = ep.WritePackets(pkts)
		}
	}()
	wg.Wait()
}
