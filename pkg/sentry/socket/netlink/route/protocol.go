// Copyright 2018 The gVisor Authors.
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

// Package route provides a NETLINK_ROUTE socket protocol.
package route

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

// commandKind describes the operational class of a message type.
//
// The route message types use the lower 2 bits of the type to describe class
// of command.
type commandKind int

const (
	kindNew commandKind = 0x0
	kindDel commandKind = 0x1
	kindGet commandKind = 0x2
	kindSet commandKind = 0x3
)

func typeKind(typ uint16) commandKind {
	return commandKind(typ & 0x3)
}

// Protocol implements netlink.Protocol.
//
// +stateify savable
type Protocol struct{}

var _ netlink.Protocol = (*Protocol)(nil)

// NewProtocol creates a NETLINK_ROUTE netlink.Protocol.
func NewProtocol(t *kernel.Task) (netlink.Protocol, *syserr.Error) {
	return &Protocol{}, nil
}

// Protocol implements netlink.Protocol.Protocol.
func (p *Protocol) Protocol() int {
	return linux.NETLINK_ROUTE
}

// CanSend implements netlink.Protocol.CanSend.
func (p *Protocol) CanSend() bool {
	return true
}

// Receive implements netlink.Protocol.Receive.
// From net/core/rtnetlink.c:rtnetlink_rcv.
func (p *Protocol) Receive(ctx context.Context, s *netlink.Socket, buf []byte) *syserr.Error {
	return s.ProcessMessages(ctx, buf)
}

// dumpLinks handles RTM_GETLINK dump requests.
func (p *Protocol) dumpLinks(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	return p.dumpLinksForStack(s.Stack(), msg, ms)
}

func (p *Protocol) dumpLinksForStack(stack inet.Stack, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	// NLM_F_DUMP + RTM_GETLINK messages are supposed to include an
	// ifinfomsg. However, Linux <3.9 only checked for rtgenmsg, and some
	// userspace applications (including glibc) still include rtgenmsg.
	// Linux has a workaround based on the total message length.
	//
	// We don't bother to check for either, since we don't support any
	// extra attributes that may be included anyways.
	//
	// The message may also contain netlink attribute IFLA_EXT_MASK, which
	// we don't support.

	// The RTM_GETLINK dump response is a set of messages each containing
	// an InterfaceInfoMessage followed by a set of netlink attributes.

	var family primitive.Uint8
	_, _ = msg.GetData(&family)

	var masterFilter uint32
	var ifi linux.InterfaceInfoMessage
	if attrs, ok := msg.GetData(&ifi); ok {
		for !attrs.Empty() {
			ahdr, value, rest, ok := attrs.ParseFirst()
			if !ok {
				return syserr.ErrInvalidArgument
			}
			attrs = rest
			if ahdr.Type == linux.IFLA_MASTER {
				val := nlmsg.BytesView(value)
				m, ok := val.Uint32()
				if !ok {
					return syserr.ErrInvalidArgument
				}
				masterFilter = m
			}
		}
	}

	// We always send back an NLMSG_DONE.
	ms.Multi = true

	if stack == nil {
		// No network devices.
		return nil
	}

	ifaces := stack.Interfaces()
	ids := slices.Sorted(maps.Keys(ifaces))
	if family == linux.AF_BRIDGE {
		for _, idx := range ids {
			iface := ifaces[idx]
			if masterFilter != 0 && iface.Master != masterFilter {
				continue
			}
			isolated, hairpin, isPort := bridgePortFlags(stack, idx)
			if !isPort {
				continue
			}
			addBridgePortLinkMessage(ms, idx, iface, isolated, hairpin)
		}
		return nil
	}

	for _, idx := range ids {
		iface := ifaces[idx]
		if masterFilter != 0 && iface.Master != masterFilter {
			continue
		}
		p.addNewLinkMessageWithStats(ms, stack, idx, iface)
	}

	return nil
}

// getLinks handles RTM_GETLINK requests.
func (p *Protocol) getLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	return p.getLinkForStack(s.Stack(), msg, ms)
}

func (p *Protocol) getLinkForStack(stack inet.Stack, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	if stack == nil {
		// No network devices.
		return nil
	}

	// Parse message.
	var ifi linux.InterfaceInfoMessage
	attrs, ok := msg.GetData(&ifi)
	if !ok {
		return syserr.ErrInvalidArgument
	}

	// Parse attributes.
	var byName []byte
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		attrs = rest

		switch ahdr.Type {
		case linux.IFLA_IFNAME:
			if len(value) < 1 {
				return syserr.ErrInvalidArgument
			}
			byName = value[:len(value)-1]

			// TODO(gvisor.dev/issue/578): Support IFLA_EXT_MASK.
		}
	}

	found := false
	for idx, i := range stack.Interfaces() {
		switch {
		case ifi.Index > 0:
			if idx != ifi.Index {
				continue
			}
		case byName != nil:
			if string(byName) != i.Name {
				continue
			}
		default:
			// Criteria not specified.
			return syserr.ErrInvalidArgument
		}

		if ifi.Family == linux.AF_BRIDGE {
			isolated, hairpin, isPort := bridgePortFlags(stack, idx)
			if !isPort {
				return syserr.ErrInvalidArgument
			}
			addBridgePortLinkMessage(ms, idx, i, isolated, hairpin)
		} else {
			p.addNewLinkMessageWithStats(ms, stack, idx, i)
		}
		found = true
		break
	}
	if !found {
		return syserr.ErrNoDevice
	}
	return nil
}

// newLink handles RTM_NEWLINK requests.
func (p *Protocol) newLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	return stack.SetInterface(ctx, msg)
}

// setLink handles RTM_SETLINK requests.
func (p *Protocol) setLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	if msg.Header().Flags&linux.NLM_F_CREATE == linux.NLM_F_CREATE {
		return syserr.ErrInvalidArgument
	}

	return stack.SetInterface(ctx, msg)
}

// delLink handles RTM_DELLINK requests.
func (p *Protocol) delLink(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	var ifinfomsg linux.InterfaceInfoMessage
	attrs, ok := msg.GetData(&ifinfomsg)
	if !ok {
		return syserr.ErrInvalidArgument
	}
	if ifinfomsg.Index == 0 {
		// The index is unspecified, search by the interface name.
		ahdr, value, _, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		switch ahdr.Type {
		case linux.IFLA_IFNAME:
			if len(value) < 1 {
				return syserr.ErrInvalidArgument
			}
			ifname := string(value[:len(value)-1])
			for idx, ifa := range stack.Interfaces() {
				if ifname == ifa.Name {
					ifinfomsg.Index = idx
					break
				}
			}
		default:
			return syserr.ErrInvalidArgument
		}
		if ifinfomsg.Index == 0 {
			return syserr.ErrNoDevice
		}
	}
	return syserr.FromError(stack.RemoveInterface(ctx, ifinfomsg.Index))
}

func writeLinkInfo(m *nlmsg.Message, idx int32, i inet.Interface) {
	m.Put(&linux.InterfaceInfoMessage{
		Family: linux.AF_UNSPEC,
		Type:   i.DeviceType,
		Index:  idx,
		Flags:  i.Flags,
	})

	m.PutAttrString(linux.IFLA_IFNAME, i.Name)
	m.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(i.MTU))

	// IFLA_OPERSTATE is RFC 2863. Report IF_OPER_UP when IFF_RUNNING is set,
	// otherwise IF_OPER_DOWN.
	operState := uint8(linux.IF_OPER_DOWN)
	if i.Flags&linux.IFF_RUNNING != 0 {
		operState = linux.IF_OPER_UP
	}
	m.PutAttr(linux.IFLA_OPERSTATE, primitive.AllocateUint8(linkOperState(i, operState)))

	if hasLinkLayerAddr(i) {
		mac := make([]byte, 6)
		brd := mac
		if len(i.Addr) > 0 {
			mac = i.Addr
			brd = bytes.Repeat([]byte{0xff}, len(i.Addr))
		}
		m.PutAttr(linux.IFLA_ADDRESS, primitive.AsByteSlice(mac))
		m.PutAttr(linux.IFLA_BROADCAST, primitive.AsByteSlice(brd))
	}
	if i.Master != 0 {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(i.Master))
	}

	if i.Kind != "" {
		var nestedAttrs nlmsg.NestedAttr
		nestedAttrs.PutAttrString(linux.IFLA_INFO_KIND, i.Kind)
		putLinkInfoData(&nestedAttrs, nil, idx, i)
		m.PutNestedAttr(linux.IFLA_LINKINFO, nestedAttrs)
	}

	// TODO(gvisor.dev/issue/578): There are many more attributes.
}

// AddNewLinkMessage appends an RTM_NEWLINK message for the given interface into
// the message set.
// AddNewLinkMessage implements netlink.RouteProtocol.AddNewLinkMessage.
func (p *Protocol) AddNewLinkMessage(ms *nlmsg.MessageSet, idx int32, i inet.Interface) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.RTM_NEWLINK,
	})
	writeLinkInfo(m, idx, i)
}

// AddDelLinkMessage appends an RTM_DELLINK message for the given interface into
// the message set.
// AddDelLinkMessage implements netlink.RouteProtocol.AddDelLinkMessage.
func (p *Protocol) AddDelLinkMessage(ms *nlmsg.MessageSet, idx int32, i inet.Interface) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: linux.RTM_DELLINK,
	})
	writeLinkInfo(m, idx, i)
}

// dumpAddrs handles RTM_GETADDR dump requests.
func (p *Protocol) dumpAddrs(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	// RTM_GETADDR dump requests need not contain anything more than the
	// netlink header and 1 byte protocol family common to all
	// NETLINK_ROUTE requests.
	family := dumpFamily(msg)

	// The RTM_GETADDR dump response is a set of RTM_NEWADDR messages each
	// containing an InterfaceAddrMessage followed by a set of netlink
	// attributes.

	// We always send back an NLMSG_DONE.
	ms.Multi = true

	stack := s.Stack()
	if stack == nil {
		// No network devices.
		return nil
	}

	ifAddrs := stack.InterfaceAddrs()
	interfaces := stack.Interfaces()
	for _, id := range stack.InterfaceIDs() {
		iface := interfaces[id]
		for _, a := range ifAddrs[id] {
			if family != linux.AF_UNSPEC && a.Family != family {
				continue
			}
			p.AddAddrMessage(ms, linux.RTM_NEWADDR, id, iface, a)
		}
	}

	return nil
}

// ifaFlagPermanent is IFA_F_PERMANENT. gvx has no address lifetimes, so every
// address is permanent.
const ifaFlagPermanent = 0x80

// ifaCacheInfoSize is the size of struct ifa_cacheinfo.
const ifaCacheInfoSize = 16

// ifaCacheInfo returns struct ifa_cacheinfo of an address without lifetimes.
// The preferred and the valid lifetime are infinite, and both time stamps are
// zero.
func ifaCacheInfo() []byte {
	b := make([]byte, ifaCacheInfoSize)
	binary.NativeEndian.PutUint32(b[0:], ^uint32(0)) // The preferred lifetime.
	binary.NativeEndian.PutUint32(b[4:], ^uint32(0)) // The valid lifetime.
	return b
}

// AddAddrMessage appends an RTM_NEWADDR or RTM_DELADDR (typ) message for the
// address a of interface i into the message set. It produces the same layout
// as the RTM_GETADDR dump.
// AddAddrMessage implements netlink.RouteProtocol.AddAddrMessage.
func (p *Protocol) AddAddrMessage(ms *nlmsg.MessageSet, typ uint16, idx int32, i inet.Interface, a inet.InterfaceAddr) {
	scope := linux.RT_SCOPE_UNIVERSE
	if (i.Flags & linux.IFF_LOOPBACK) != 0 {
		scope = linux.RT_SCOPE_HOST
	}
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type: typ,
	})

	flags := uint8(ifaFlagPermanent) | a.Flags
	m.Put(&linux.InterfaceAddrMessage{
		Family:    a.Family,
		PrefixLen: a.PrefixLen,
		Flags:     flags,
		Scope:     uint8(scope),
		Index:     uint32(idx),
	})

	addr := primitive.ByteSlice([]byte(a.Addr))
	m.PutAttr(linux.IFA_LOCAL, &addr)
	m.PutAttr(linux.IFA_ADDRESS, &addr)
	if i.Name != "" {
		m.PutAttrString(linux.IFA_LABEL, i.Name)
	}
	ifaFlags := primitive.Uint32(flags)
	m.PutAttr(linux.IFA_FLAGS, &ifaFlags)
	cacheInfo := primitive.ByteSlice(ifaCacheInfo())
	m.PutAttr(linux.IFA_CACHEINFO, &cacheInfo)

	// TODO(gvisor.dev/issue/578): There are many more attributes.
}

// commonPrefixLen reports the length of the longest IP address prefix.
// This is a simplified version from Golang's src/net/addrselect.go.
func commonPrefixLen(a, b []byte) (cpl int) {
	if len(a) != len(b) {
		return 0
	}

	for len(a) > 0 {
		if a[0] == b[0] {
			cpl += 8
			a = a[1:]
			b = b[1:]
			continue
		}
		bits := 8
		ab, bb := a[0], b[0]
		for {
			ab >>= 1
			bb >>= 1
			bits--
			if ab == bb {
				cpl += bits
				return
			}
		}
	}
	return
}

// fillRoute returns the Route using LPM algorithm. Refer to Linux's
// net/ipv4/route.c:rt_fill_info().
func fillRoute(routes []inet.Route, family uint8, addr []byte) (inet.Route, *syserr.Error) {
	idx := -1    // Index of the Route rule to be returned.
	idxDef := -1 // Index of the default route rule.
	prefix := 0  // Current longest prefix.
	for i, route := range routes {
		if route.Family != family {
			continue
		}

		if len(route.GatewayAddr) > 0 && route.DstLen == 0 {
			idxDef = i
			continue
		}

		cpl := commonPrefixLen(addr, route.DstAddr)
		if cpl < int(route.DstLen) {
			continue
		}
		cpl = int(route.DstLen)
		if cpl > prefix {
			idx = i
			prefix = cpl
		}
	}
	if idx == -1 {
		idx = idxDef
	}
	if idx == -1 {
		return inet.Route{}, syserr.ErrNetworkUnreachable
	}

	route := routes[idx]
	if family == linux.AF_INET {
		route.DstLen = 32
	} else {
		route.DstLen = 128
	}
	route.DstAddr = addr
	route.Flags |= linux.RTM_F_CLONED // This route is cloned.
	return route, nil
}

// parseForDestination parses a message as format of RouteMessage-RtAttr-dst.
func parseForDestination(msg *nlmsg.Message) (uint8, []byte, *syserr.Error) {
	var rtMsg linux.RouteMessage
	attrs, ok := msg.GetData(&rtMsg)
	if !ok {
		return 0, nil, syserr.ErrInvalidArgument
	}

	var addrSize int
	switch rtMsg.Family {
	case linux.AF_INET:
		addrSize = header.IPv4AddressSize
	case linux.AF_INET6:
		addrSize = header.IPv6AddressSize
	default:
		return 0, nil, syserr.ErrNotSupported
	}

	for !attrs.Empty() {
		hdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			break
		}
		attrs = rest
		if hdr.Type == linux.RTA_DST {
			if len(value) < addrSize {
				return 0, nil, syserr.ErrInvalidArgument
			}
			return rtMsg.Family, value[:addrSize], nil
		}
	}
	return 0, nil, syserr.ErrInvalidArgument
}

// newRoute handles RTM_NEWROUTE requests.
func (p *Protocol) newRoute(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network routes.
		return syserr.ErrProtocolNotSupported
	}

	if msg.Header().Flags&linux.NLM_F_REQUEST != linux.NLM_F_REQUEST {
		return syserr.ErrProtocolNotSupported
	}
	return stack.NewRoute(withOrigin(ctx, s, msg), msg)
}

// deleteRoute handles RTM_DELROUTE requests.
func (p *Protocol) deleteRoute(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		return syserr.ErrNoNet
	}
	if msg.Header().Flags&linux.NLM_F_REQUEST != linux.NLM_F_REQUEST {
		return syserr.ErrProtocolNotSupported
	}
	return stack.RemoveRoute(withOrigin(ctx, s, msg), msg)
}

// dumpRoutes handles RTM_GETROUTE requests.
func (p *Protocol) dumpRoutes(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	// RTM_GETROUTE dump requests need not contain anything more than the
	// netlink header and 1 byte protocol family common to all
	// NETLINK_ROUTE requests.

	stack := s.Stack()
	if stack == nil {
		// No network routes.
		return nil
	}

	hdr := msg.Header()
	routeTables := stack.RouteTable()

	if hdr.Flags&(linux.NLM_F_DUMP|linux.NLM_F_ROOT) != 0 {
		// We always send back an NLMSG_DONE.
		ms.Multi = true
		if family := dumpFamily(msg); family != linux.AF_UNSPEC {
			var familyRoutes []inet.Route
			for _, rt := range routeTables {
				if rt.Family == family {
					familyRoutes = append(familyRoutes, rt)
				}
			}
			routeTables = familyRoutes
		}
	} else if hdr.Flags&linux.NLM_F_REQUEST != 0 {
		route, err := getRoute(stack, routeTables, msg)
		if err != nil {
			return err
		}
		routeTables = append([]inet.Route{}, route)
	} else {
		// TODO(b/68878065): Only above cases are supported.
		return syserr.ErrNotSupported
	}

	for _, rt := range routeTables {
		var prefSrc []byte
		if rt.OutputInterface != 0 && (!ms.Multi || (rt.Flags&linux.RTM_F_CLONED) != 0) {
			for _, a := range stack.InterfaceAddrs()[rt.OutputInterface] {
				if a.Family == rt.Family {
					prefSrc = a.Addr
					break
				}
			}
		}
		p.AddRouteMessage(ms, linux.RTM_NEWROUTE, 0, rt, prefSrc)
	}

	return nil
}

// AddRouteMessage appends an RTM_NEWROUTE or RTM_DELROUTE (typ) message for rt
// into the message set. It produces the same layout as the
// RTM_GETROUTE dump. RTA_PREFSRC is added if prefSrc is non-empty.
// AddRouteMessage implements netlink.RouteProtocol.AddRouteMessage.
func (p *Protocol) AddRouteMessage(ms *nlmsg.MessageSet, typ uint16, nlFlags uint16, rt inet.Route, prefSrc []byte) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{
		Type:  typ,
		Flags: nlFlags,
	})

	m.Put(&linux.RouteMessage{
		Family: rt.Family,
		DstLen: rt.DstLen,
		SrcLen: rt.SrcLen,
		TOS:    rt.TOS,

		Table:    compatTable(rt.Table),
		Protocol: rt.Protocol,
		Scope:    rt.Scope,
		Type:     rt.Type,

		Flags: rt.Flags,
	})

	if rt.DstLen > 0 {
		m.PutAttr(linux.RTA_DST, primitive.AsByteSlice(rt.DstAddr))
	}
	if rt.SrcLen > 0 {
		m.PutAttr(linux.RTA_SRC, primitive.AsByteSlice(rt.SrcAddr))
	}
	putRouteAttrs(m, rt, prefSrc)

	// TODO(gvisor.dev/issue/578): There are many more attributes.
}

// withOrigin returns a context under which changes made while handling msg are
// announced to multicast groups with the requester's port ID and sequence
// number, like rtmsg_ifa() and rtnl_notify().
func withOrigin(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message) context.Context {
	return inet.WithNetlinkOrigin(ctx, inet.NetlinkOrigin{PortID: s.GetPortID(), Seq: msg.Header().Seq})
}

// newAddr handles RTM_NEWADDR requests.
func (p *Protocol) newAddr(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	var ifa linux.InterfaceAddrMessage
	attrs, ok := msg.GetData(&ifa)
	if !ok {
		return syserr.ErrInvalidArgument
	}

	// IFA_LOCAL is the local address of the interface. IFA_ADDRESS is the
	// prefix or peer address. If an IPv6 request has no IFA_LOCAL,
	// IFA_ADDRESS is the local address.
	var local, address, label []byte
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		attrs = rest

		switch ahdr.Type {
		case linux.IFA_UNSPEC:
		case linux.IFA_LOCAL:
			local = value
		case linux.IFA_ADDRESS:
			address = value
		case linux.IFA_LABEL:
			// Only IPv4 addresses have labels.
			if ifa.Family != linux.AF_INET {
				break
			}
			if len(value) == 0 || len(bytes.TrimSuffix(value, []byte{0})) >= linux.IFNAMSIZ {
				return syserr.ErrRange
			}
			label = value
		case linux.IFA_BROADCAST:
			// TODO(b/340929168): support IFA_BROADCAST. The standard
			// broadcast address (the last IP address of the subnet) is
			// used by default.
		default:
			ctx.Warningf("Unknown attribute: %v", ahdr.Type)
			return syserr.ErrNotSupported
		}
	}

	addr := local
	if addr == nil && ifa.Family == linux.AF_INET6 {
		addr = address
	}
	if addr == nil {
		return syserr.ErrInvalidArgument
	}

	// gVisor keeps no label for each address. The address dump reports the
	// interface name as the label.
	if label != nil {
		name, _, _ := bytes.Cut(label, []byte{0})
		if iface, ok := stack.Interfaces()[int32(ifa.Index)]; ok && string(name) != iface.Name {
			return syserr.ErrNotSupported
		}
	}

	err := stack.AddInterfaceAddr(withOrigin(ctx, s, msg), int32(ifa.Index), inet.InterfaceAddr{
		Family:    ifa.Family,
		PrefixLen: ifa.PrefixLen,
		Flags:     ifa.Flags,
		Addr:      addr,
	})
	if linuxerr.Equals(linuxerr.EEXIST, err) {
		flags := msg.Header().Flags
		if flags&linux.NLM_F_EXCL != 0 {
			return syserr.ErrExists
		}
	} else if err != nil {
		return syserr.ErrInvalidArgument
	}
	return nil
}

// delAddr handles RTM_DELADDR requests.
func (p *Protocol) delAddr(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	stack := s.Stack()
	if stack == nil {
		// No network stack.
		return syserr.ErrProtocolNotSupported
	}

	var ifa linux.InterfaceAddrMessage
	attrs, ok := msg.GetData(&ifa)
	if !ok {
		return syserr.ErrInvalidArgument
	}

	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		attrs = rest

		// NOTE: A netlink message will contain multiple header attributes.
		// Both the IFA_ADDRESS and IFA_LOCAL attributes are typically sent
		// with IFA_ADDRESS being a prefix address and IFA_LOCAL being the
		// local interface address. We use the local interface address to
		// remove the address and ignore the IFA_ADDRESS.
		switch ahdr.Type {
		case linux.IFA_LOCAL:
			err := stack.RemoveInterfaceAddr(withOrigin(ctx, s, msg), int32(ifa.Index), inet.InterfaceAddr{
				Family:    ifa.Family,
				PrefixLen: ifa.PrefixLen,
				Flags:     ifa.Flags,
				Addr:      value,
			})
			if err != nil {
				return syserr.ErrBadLocalAddress
			}
		case linux.IFA_ADDRESS:
		default:
			return syserr.ErrNotSupported
		}
	}

	return nil
}

// dumpFamily returns the address family that an RTM_GETADDR or RTM_GETROUTE
// dump is restricted to, or AF_UNSPEC if it covers all families. As in Linux,
// families without a dedicated dump handler fall back to the AF_UNSPEC one.
// See net/core/rtnetlink.c:rtnetlink_rcv_msg.
func dumpFamily(msg *nlmsg.Message) uint8 {
	var family primitive.Uint8
	if _, ok := msg.GetData(&family); !ok {
		return linux.AF_UNSPEC
	}
	switch uint8(family) {
	case linux.AF_INET, linux.AF_INET6:
		return uint8(family)
	default:
		return linux.AF_UNSPEC
	}
}

// ProcessMessage implements netlink.Protocol.ProcessMessage.
func (p *Protocol) ProcessMessage(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()

	// All messages start with a 1 byte protocol family.
	var family primitive.Uint8
	if _, ok := msg.GetData(&family); !ok {
		// Linux ignores messages missing the protocol family. See
		// net/core/rtnetlink.c:rtnetlink_rcv_msg.
		return nil
	}

	// Non-GET message types require CAP_NET_ADMIN.
	if typeKind(hdr.Type) != kindGet {
		if !s.NetworkNamespace().HasCapability(ctx, linux.CAP_NET_ADMIN) {
			return syserr.ErrNotPermittedNet
		}
	}

	if ok, err := p.processXplatMessage(ctx, s, msg, ms, hdr.Type); ok {
		return err
	}

	if typeKind(hdr.Type) == kindGet && hdr.Flags&(linux.NLM_F_DUMP|linux.NLM_F_ROOT) != 0 {
		// TODO(b/68878065): Only the dump variant of the types below are
		// supported.
		switch hdr.Type {
		case linux.RTM_GETLINK:
			return p.dumpLinks(ctx, s, msg, ms)
		case linux.RTM_GETADDR:
			return p.dumpAddrs(ctx, s, msg, ms)
		case linux.RTM_GETROUTE:
			return p.dumpRoutes(ctx, s, msg, ms)
		default:
			return syserr.ErrNotSupported
		}
	} else if hdr.Flags&linux.NLM_F_REQUEST != 0 {
		switch hdr.Type {
		case linux.RTM_NEWLINK:
			return p.newLink(ctx, s, msg, ms)
		case linux.RTM_GETLINK:
			return p.getLink(ctx, s, msg, ms)
		case linux.RTM_DELLINK:
			return p.delLink(ctx, s, msg, ms)
		case linux.RTM_SETLINK:
			// RTM_NEWLINK is backward compatible to RTM_SETLINK.
			return p.setLink(ctx, s, msg, ms)
		case linux.RTM_NEWROUTE:
			return p.newRoute(ctx, s, msg, ms)
		case linux.RTM_GETROUTE:
			return p.dumpRoutes(ctx, s, msg, ms)
		case linux.RTM_DELROUTE:
			return p.deleteRoute(ctx, s, msg, ms)
		case linux.RTM_GETADDR:
			return p.dumpAddrs(ctx, s, msg, ms)
		case linux.RTM_NEWADDR:
			return p.newAddr(ctx, s, msg, ms)
		case linux.RTM_DELADDR:
			return p.delAddr(ctx, s, msg, ms)
		default:
			return syserr.ErrNotSupported
		}
	}
	return syserr.ErrNotSupported
}

// init registers the NETLINK_ROUTE provider.
func init() {
	netlink.RegisterProvider(linux.NETLINK_ROUTE, NewProtocol)
}
