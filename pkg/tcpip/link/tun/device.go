// Copyright 2020 The gVisor Authors.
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
	"fmt"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/packetsocket"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// drivers/net/tun.c:tun_net_init()
	defaultDevMtu = 1500

	// drivers/net/tun.c:MAX_MTU
	maxMTU = 65535

	// Queue length for outbound packet, arriving at fd side for read. Overflow
	// causes packet drops. gVisor implementation-specific.
	defaultDevOutQueueLen = 1024
)

var zeroMAC [6]byte

// Device is an opened /dev/net/tun device.
//
// File lifetime must exclude final Release from concurrent file operations.
// Capturing the endpoint under mu does not take an additional reference.
//
// +stateify savable
type Device struct {
	waiter.Queue

	mu deviceRWMutex `state:"nosave"`
	// +checklocks:mu
	endpoint *tunEndpoint
	// detached holds the endpoint while detached by TUNSETQUEUE(IFF_DETACH_QUEUE).
	//
	// +checklocks:mu
	detached *tunEndpoint
	// +checklocks:mu
	notifyHandle *channel.NotificationHandle

	// flags is set by SetIff and immutable for that association.
	//
	// +checklocks:mu
	flags Flags
}

// Flags set properties of a Device
//
// +stateify savable
type Flags struct {
	TUN          bool
	TAP          bool
	NoPacketInfo bool
	Exclusive    bool
	VnetHdr      bool
	MultiQueue   bool
}

// SetPersistent sets whether the attached interface persists without open files.
//
// +checklocksexclude:d.mu
// +checklocksexclude:d.endpoint.mu
func (d *Device) SetPersistent(v bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.endpoint == nil {
		return linuxerr.EBADFD
	}

	return d.endpoint.setPersistent(v)
}

// Release releases the device's reference to its attached endpoint.
//
// +checklocksexclude:d.mu
func (d *Device) Release(ctx context.Context) {
	d.releaseEndpoint(ctx)
}

// SetIff services TUNSETIFF ioctl(2) request.
//
// +checklocksexclude:d.mu
func (d *Device) SetIff(ctx context.Context, s *stack.Stack, name string, flags Flags) error {
	_, err := d.SetIffWithName(ctx, s, name, flags)
	return err
}

// +checklocksexclude:d.mu
func (d *Device) setIff(ctx context.Context, s *stack.Stack, name string, flags Flags) (string, error) {
	d.mu.Lock()

	if d.endpoint != nil || d.detached != nil {
		d.mu.Unlock()
		return "", linuxerr.EINVAL
	}

	// Input validation.
	if (flags.TAP && flags.TUN) || (!flags.TAP && !flags.TUN) {
		d.mu.Unlock()
		return "", linuxerr.EINVAL
	}

	prefix := "tun"
	if flags.TAP {
		prefix = "tap"
	}

	linkCaps := stack.CapabilitySaveRestore
	if flags.TAP {
		linkCaps |= stack.CapabilityResolutionRequired
	}

	endpoint, err := attachOrCreateNIC(ctx, s, name, prefix, linkCaps, flags, d)
	if err != nil {
		d.mu.Unlock()
		return "", err
	}

	d.endpoint = endpoint
	d.notifyHandle = d.endpoint.AddNotify(d)
	d.flags = flags
	assignedName := endpoint.name
	hasQueued := endpoint.NumQueued() > 0
	closed := endpoint.isClosed()
	d.mu.Unlock()

	if closed {
		d.Notify(waiter.EventErr | waiter.EventHUp)
	} else {
		events := waiter.WritableEvents
		if hasQueued {
			events |= waiter.ReadableEvents
		}
		d.Notify(events)
	}
	return assignedName, nil
}

func attachOrCreateNIC(ctx context.Context, s *stack.Stack, name, prefix string, linkCaps stack.LinkEndpointCapabilities, flags Flags, dev *Device) (*tunEndpoint, error) {
	for {
		// 1. Try to attach to an existing NIC.
		if name != "" && !flags.Exclusive {
			if linkEP := s.GetLinkEndpointByName(name); linkEP != nil {
				packetEndpoint, ok := linkEP.(*packetsocket.Endpoint)
				if !ok {
					// Not a NIC created by tun device.
					return nil, linuxerr.EOPNOTSUPP
				}
				endpoint, ok := packetEndpoint.Child().(*tunEndpoint)
				if !ok {
					// Not a NIC created by tun device.
					return nil, linuxerr.EOPNOTSUPP
				}
				attached, err := attachExistingNIC(endpoint, flags, dev)
				if err != nil {
					return nil, err
				}
				if !attached {
					// Race detected: NIC got deleted in between.
					yieldForNICRemoval()
					continue
				}
				return endpoint, nil
			}
		}

		// 2. Creating a new NIC.
		id := s.NextNICID()
		endpoint := &tunEndpoint{
			Endpoint:   channel.New(defaultDevOutQueueLen, defaultDevMtu, ""),
			name:       name,
			isTap:      prefix == "tap",
			multiQueue: flags.MultiQueue,
			devices:    []*Device{dev},
		}
		endpoint.numQueues.Store(1)
		endpoint.InitRefs()
		endpoint.Endpoint.LinkEPCapabilities = linkCaps
		if endpoint.name == "" {
			endpoint.name = fmt.Sprintf("%s%d", prefix, id)
		}
		// Linux's tun_net_initialize sets IFF_MULTICAST for TUN and uses
		// ether_setup for TAP.
		err := s.CreateNICWithOptions(id, packetsocket.New(endpoint), stack.NICOptions{
			Name:      endpoint.name,
			Kind:      "tun",
			Multicast: true,
			MinMTU:    header.IPv4MinimumMTU,
			// Linux drivers/net/tun.c:tun_net_initialize sets max_mtu to
			// MAX_MTU minus hard_header_len, excluding packet-info bytes.
			MaxMTU: maxMTU - uint32(endpoint.MaxHeaderLength()),
		})
		switch err.(type) {
		case nil:
			return endpoint, nil
		case *tcpip.ErrDuplicateNICID:
			endpoint.clearDevicesAndDecRef(ctx)
			if !flags.Exclusive {
				// Race detected: A NIC has been created in between.
				yieldForNICRemoval()
				continue
			}
			return nil, linuxerr.EEXIST
		default:
			endpoint.clearDevicesAndDecRef(ctx)
			return nil, linuxerr.EINVAL
		}
	}
}

// MTU returns the tun endpoint MTU (maximum transmission unit).
//
// +checklocksexclude:d.mu
func (d *Device) MTU() (uint32, error) {
	d.mu.RLock()
	endpoint := d.endpoint
	d.mu.RUnlock()
	if endpoint == nil || endpoint.isClosed() {
		return 0, linuxerr.EBADFD
	}
	if !endpoint.IsAttached() {
		if endpoint.isClosed() {
			return 0, linuxerr.EBADFD
		}
		return 0, linuxerr.EIO
	}
	return endpoint.MTU(), nil
}

// Write injects one inbound packet into the network interface.
//
// +checklocksexclude:d.mu
func (d *Device) Write(data *buffer.View) (int64, error) {
	d.mu.RLock()
	endpoint := d.endpoint
	flags := d.flags
	d.mu.RUnlock()
	if endpoint == nil || endpoint.isClosed() {
		return 0, linuxerr.EBADFD
	}
	vnetHdrSize := int(endpoint.effectiveVnetHdrSize())
	if !endpoint.IsAttached() {
		if endpoint.isClosed() {
			return 0, linuxerr.EBADFD
		}
		return 0, linuxerr.EIO
	}
	if flags.VnetHdr {
		return writeVnet(endpoint, flags, vnetHdrSize, data)
	}

	dataLen := int64(data.Size())

	// Packet information.
	var pktInfoHdr PacketInfoHeader
	if !flags.NoPacketInfo {
		if dataLen < PacketInfoHeaderSize {
			// Ignore bad packet.
			return dataLen, nil
		}
		pktInfoHdrView := data.Clone()
		defer pktInfoHdrView.Release()
		pktInfoHdrView.CapLength(PacketInfoHeaderSize)
		pktInfoHdr = PacketInfoHeader(pktInfoHdrView.AsSlice())
		data.TrimFront(PacketInfoHeaderSize)
	}

	// Ethernet header (TAP only).
	var ethHdr header.Ethernet
	if flags.TAP {
		if data.Size() < header.EthernetMinimumSize {
			// Ignore bad packet.
			return dataLen, nil
		}
		ethHdrView := data.Clone()
		defer ethHdrView.Release()
		ethHdrView.CapLength(header.EthernetMinimumSize)
		ethHdr = header.Ethernet(ethHdrView.AsSlice())
		data.TrimFront(header.EthernetMinimumSize)
	}

	// Try to determine network protocol number, default zero.
	var protocol tcpip.NetworkProtocolNumber
	switch {
	case pktInfoHdr != nil:
		protocol = pktInfoHdr.Protocol()
	case ethHdr != nil:
		protocol = ethHdr.Type()
	case flags.TUN:
		// TUN interface with IFF_NO_PI enabled, thus
		// we need to determine protocol from version field
		if data.Size() == 0 {
			// Ignore bad packet.
			return dataLen, nil
		}
		version := data.AsSlice()[0] >> 4
		switch version {
		case 4:
			protocol = header.IPv4ProtocolNumber
		case 6:
			protocol = header.IPv6ProtocolNumber
		}
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: len(ethHdr),
		Payload:            buffer.MakeWithView(data.Clone()),
	})
	defer pkt.DecRef()
	copy(pkt.LinkHeader().Push(len(ethHdr)), ethHdr)
	endpoint.InjectInbound(protocol, pkt)
	return dataLen, nil
}

// Read reads one outgoing packet from the network interface.
//
// +checklocksexclude:d.mu
func (d *Device) Read() (*buffer.View, error) {
	return d.readUnlimited()
}

// encodePkt encodes packet for fd side.
func encodePkt(pkt *stack.PacketBuffer, noPacketInfo bool) *buffer.View {
	var view *buffer.View

	// Packet information.
	if !noPacketInfo {
		view = buffer.NewView(PacketInfoHeaderSize + pkt.Size())
		view.Grow(PacketInfoHeaderSize)
		hdr := PacketInfoHeader(view.AsSlice())
		hdr.Encode(&PacketInfoFields{
			Protocol: pkt.NetworkProtocolNumber,
		})
		pktView := pkt.ToView()
		view.Write(pktView.AsSlice())
		pktView.Release()
	} else {
		view = pkt.ToView()
	}

	return view
}

// Name returns the name of the attached network interface. Empty string if
// unattached.
//
// +checklocksexclude:d.mu
func (d *Device) Name() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.endpoint != nil && !d.endpoint.isClosed() {
		return d.endpoint.name
	}
	return ""
}

// Flags returns the flags set for d. Zero value if unset.
//
// +checklocksexclude:d.mu
func (d *Device) Flags() Flags {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.flags
}

// Readiness implements waiter.Waitable.Readiness.
//
// +checklocksexclude:d.mu
func (d *Device) Readiness(mask waiter.EventMask) waiter.EventMask {
	return d.readiness(mask)
}

// WriteNotify implements channel.Notification.WriteNotify.
func (d *Device) WriteNotify() {
	d.Notify(waiter.ReadableEvents)
}

// tunEndpoint is the link endpoint for the NIC created by the tun device.
//
// It is ref-counted as multiple opening files can attach to the same NIC.
// The last owner is responsible for deleting the NIC.
//
// +stateify savable
type tunEndpoint struct {
	tunEndpointRefs
	*channel.Endpoint

	name       string
	isTap      bool
	multiQueue bool

	// vnetHdrSize is the shared virtio_net_hdr size configured by
	// TUNSETVNETHDRSZ (0 defaults to header.VirtioNetHeaderSize).
	vnetHdrSize atomicbitops.Int32
	// numQueues is the active attached queue count, mutated under mu and
	// read lock-free in WritePackets.
	numQueues atomicbitops.Int32
	// closed records whether Close has run, written under mu and read lock-free.
	closed atomicbitops.Bool

	mu endpointMutex `state:"nosave"`
	// +checklocks:mu
	onCloseAction func() `state:"nosave"`
	// +checklocks:mu
	devices []*Device
	// +checklocks:mu
	numDisabled int
	// The endpoint owns a reference while persistent is true.
	//
	// +checklocks:mu
	persistent bool
	// dying marks a non-persistent endpoint whose final file references have
	// been dropped so concurrent SetIff calls cannot resurrect it before Close.
	//
	// +checklocks:mu
	dying bool `state:"nosave"`
}

// +checklocksexclude:e.mu
func (e *tunEndpoint) setPersistent(v bool) error {
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return linuxerr.EBADFD
	}
	if e.persistent == v {
		e.mu.Unlock()
		return nil
	}
	if v {
		e.IncRef()
	}
	e.persistent = v
	e.mu.Unlock()
	if !v {
		e.DecRef(context.Background())
	}
	return nil
}

// +checklocksexclude:e.mu
func (e *tunEndpoint) Close() {
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return
	}
	e.closed.Store(true)
	devs := e.devices
	e.devices = nil
	decref := e.persistent
	e.persistent = false
	action := e.onCloseAction
	e.onCloseAction = nil
	e.mu.Unlock()
	if decref {
		e.DecRef(context.Background())
	}
	if action != nil {
		action()
	}
	e.Endpoint.Close()
	for _, dev := range devs {
		dev.Notify(waiter.EventErr | waiter.EventHUp)
	}
}

// SetOnCloseAction implements stack.LinkEndpoint.
//
// +checklocksexclude:e.mu
func (e *tunEndpoint) SetOnCloseAction(action func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCloseAction = action
}

// DecRef decrements refcount of e, removing NIC if it reaches 0.
//
// The final reference must be dropped without holding e.mu because
// destruction calls Close. checklocks cannot express a precondition that
// applies only to the final decrement.
func (e *tunEndpoint) DecRef(ctx context.Context) {
	e.tunEndpointRefs.DecRef(func() {
		e.Close()
	})
}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (e *tunEndpoint) ARPHardwareType() header.ARPHardwareType {
	if e.isTap {
		return header.ARPHardwareEther
	}
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.AddHeader.
func (e *tunEndpoint) AddHeader(pkt *stack.PacketBuffer) {
	if !e.isTap {
		return
	}
	eth := header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize))
	eth.Encode(&header.EthernetFields{
		SrcAddr: pkt.EgressRoute.LocalLinkAddress,
		DstAddr: pkt.EgressRoute.RemoteLinkAddress,
		Type:    pkt.NetworkProtocolNumber,
	})
}

// MaxHeaderLength returns the maximum size of the link layer header.
func (e *tunEndpoint) MaxHeaderLength() uint16 {
	if e.isTap {
		return header.EthernetMinimumSize
	}
	return 0
}
