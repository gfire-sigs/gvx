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

package netstack

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/veth"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
)

// Stack implements inet.Stack for netstack/tcpip/stack.Stack.
//
// +stateify savable
type Stack struct {
	Stack *stack.Stack `state:".(*stack.Stack)"`

	eventSubscriber inet.InterfaceEventSubscriber

	// linkMu serializes link creation, modification and deletion.
	// It is a rough parallel to the per-netns rtnl_mutex in Linux.
	linkMu netstackLinkMutex `state:"nosave"`

	// id is a unique identifier for this stack, it is currently only
	// used for a deterministic lock ordering.
	id uint64

	// sysctls stores the /proc/sys/net values that the stack does not own. See
	// sysctl_store_xplat.go.
	sysctls sysctlValues

	// offloads keeps the ethtool features of the links. See ethtool_xplat.go.
	offloads ethtoolState

	// rpFilter keeps the rp_filter values. See rpfilter_xplat.go.
	rpFilter rpFilterState

	// linkConf keeps the conf and neigh values of the links. See
	// linkconf_values_xplat.go.
	linkConf linkConfState

	// ipv6KeepAddrOnDown backs /proc/sys/net/ipv6/conf/all/keep_addr_on_down.
	ipv6KeepAddrOnDown atomicbitops.Bool
}

// NewStack creates a new netstack.Stack which wraps the given tcpip.Stack.
func NewStack(s *stack.Stack, id uint64) *Stack {
	st := &Stack{
		Stack: s,
		id:    id,
	}
	s.SetSkipDanglingEndpoints(true)
	s.SetProxyARPPolicy(st.proxyARPEnabled)
	s.SetDropGratuitousARPPolicy(st.dropGratuitousARP)
	s.SetRPFilterPolicy(st.rpFilterPolicy)
	return st
}

// AddInterfaceEventSubscriber implements inet.InterfaceEventPublisher.AddInterfaceEventSubscriber.
func (s *Stack) AddInterfaceEventSubscriber(sub inet.InterfaceEventSubscriber) {
	if s.eventSubscriber != nil {
		panic("AddInterfaceEventSubscriber called twice: multiple subscribers yet to be supported")
	}
	s.eventSubscriber = sub
}

func makeInterfaceInfo(ni *stack.NICInfo) inet.Interface {
	return inet.Interface{
		Name:       ni.Name,
		Addr:       []byte(ni.LinkAddress),
		Flags:      linuxFlags(ni),
		DeviceType: toLinuxARPHardwareType(ni.ARPHardwareType),
		MTU:        ni.MTU,
		Master:     uint32(ni.Primary),
		Kind:       ni.Kind,
	}
}

// sendChangeEvent announces a change to interface id. flagChanges holds the
// interface flags that the change modified, like Linux's ifi_change.
func (s *Stack) sendChangeEvent(ctx context.Context, id tcpip.NICID, flagChanges uint32) {
	if s.eventSubscriber == nil {
		return
	}
	if nicInfo, ok := s.Stack.SingleNICInfo(id); ok {
		s.eventSubscriber.OnInterfaceChangeEvent(ctx, int32(id), makeInterfaceInfo(nicInfo), flagChanges)
	}
}

func (s *Stack) sendDeleteEvent(ctx context.Context, id tcpip.NICID, nicInfo *stack.NICInfo) {
	s.dropLinkState(id)
	if s.eventSubscriber == nil {
		return
	}
	s.eventSubscriber.OnInterfaceDeleteEvent(ctx, int32(id), makeInterfaceInfo(nicInfo))
}

func (s *Stack) sendAddressEvent(ctx context.Context, id tcpip.NICID, addr inet.InterfaceAddr, added bool) {
	if s.eventSubscriber == nil {
		return
	}
	if nicInfo, ok := s.Stack.SingleNICInfo(id); ok {
		s.eventSubscriber.OnAddressEvent(ctx, int32(id), makeInterfaceInfo(nicInfo), addr, added)
	}
}

func (s *Stack) sendRouteEvent(ctx context.Context, rt tcpip.Route, added bool, nlFlags uint16) {
	if s.eventSubscriber == nil {
		return
	}
	if r, ok := makeInetRoute(rt); ok {
		s.eventSubscriber.OnRouteEvent(ctx, r, added, nlFlags)
	}
}

// Destroy implements inet.Stack.Destroy.
func (s *Stack) Destroy() {
	if s.Stack != nil {
		RemoveRegisteredLinks(s.Stack)
		s.Stack.Close()
		refs.CleanupSync.Add(1)
		go func() {
			s.Stack.Wait()
			refs.CleanupSync.Done()
		}()
	}
}

// SupportsIPv6 implements Stack.SupportsIPv6.
func (s *Stack) SupportsIPv6() bool {
	return s.Stack.CheckNetworkProtocol(ipv6.ProtocolNumber)
}

// Converts Netstack's ARPHardwareType to equivalent linux constants.
func toLinuxARPHardwareType(t header.ARPHardwareType) uint16 {
	switch t {
	case header.ARPHardwareNone:
		return linux.ARPHRD_NONE
	case header.ARPHardwareLoopback:
		return linux.ARPHRD_LOOPBACK
	case header.ARPHardwareEther:
		return linux.ARPHRD_ETHER
	default:
		panic(fmt.Sprintf("unknown ARPHRD type: %d", t))
	}
}

// Interfaces implements inet.Stack.Interfaces.
func (s *Stack) Interfaces() map[int32]inet.Interface {
	is := make(map[int32]inet.Interface)
	for id, ni := range s.Stack.NICInfo() {
		is[int32(id)] = makeInterfaceInfo(&ni)
	}
	return is
}

// InterfaceIDs implements inet.Stack.InterfaceIDs.
func (s *Stack) InterfaceIDs() []int32 {
	// Since gVisor allocates NIC IDs monotonically (like Linux ifindex),
	// sorting by ID is equivalent to registration order.
	return slices.Sorted(maps.Keys(s.Interfaces()))
}

// RemoveInterface implements inet.Stack.RemoveInterface.
func (s *Stack) RemoveInterface(ctx context.Context, idx int32) error {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()

	nic := tcpip.NICID(idx)

	nicInfo, ok := s.Stack.SingleNICInfo(nic)
	if !ok {
		return syserr.ErrUnknownNICID.ToError()
	}

	// Don't allow removing the loopback interface.
	if nicInfo.Flags.Loopback {
		return syserr.ErrNotSupported.ToError()
	}

	if err := syserr.TranslateNetstackError(s.Stack.RemoveNIC(nic)); err != nil {
		return err.ToError()
	}
	s.sendDeleteEvent(ctx, nic, nicInfo)
	return nil

}

// SetInterface implements inet.Stack.SetInterface.
func (s *Stack) SetInterface(ctx context.Context, msg *nlmsg.Message) *syserr.Error {
	var ifinfomsg linux.InterfaceInfoMessage
	attrsView, ok := msg.GetData(&ifinfomsg)
	if !ok {
		return syserr.ErrInvalidArgument
	}
	attrs, ok := attrsView.Parse()
	if !ok {
		return syserr.ErrInvalidArgument
	}
	ifname := ""
	for attr := range attrs {
		value := attrs[attr]
		switch attr {
		case linux.IFLA_IFNAME:
			if len(value) < 1 {
				return syserr.ErrInvalidArgument
			}
			if ifinfomsg.Index == 0 {
				ifname = value.String()
				for idx, ifa := range s.Interfaces() {
					if ifname == ifa.Name {
						ifinfomsg.Index = idx
						break
					}
				}
			}
		case linux.IFLA_MASTER:
		case linux.IFLA_PROTINFO, linux.IFLA_PROTINFO | linux.NLA_F_NESTED:
		case linux.IFLA_LINKINFO, linux.IFLA_LINKINFO | linux.NLA_F_NESTED:
		case linux.IFLA_ADDRESS:
		case linux.IFLA_MTU:
		case linux.IFLA_NET_NS_FD:
		case linux.IFLA_TXQLEN:
		case linux.IFLA_NUM_TX_QUEUES, linux.IFLA_NUM_RX_QUEUES, linux.IFLA_GSO_MAX_SEGS, linux.IFLA_GSO_MAX_SIZE, linux.IFLA_GROUP:
			// A link has one queue here, and Linux accepts these values. The
			// Calico CNI plugin sends the queue counts when it creates a veth.
		default:
			ctx.Warningf("unexpected attribute: %x", attr)
			return syserr.ErrNotSupported
		}
	}
	flags := msg.Header().Flags
	if ifinfomsg.Index == 0 {
		if flags&linux.NLM_F_CREATE != 0 {
			return s.newInterface(ctx, msg, attrs)
		}
		return syserr.ErrNoDevice
	}

	if flags&(linux.NLM_F_EXCL|linux.NLM_F_REPLACE) != 0 {
		return syserr.ErrExists
	}
	dstNs, err := s.lockSrcAndDst(ctx, attrs)
	if err != nil {
		return err
	}
	defer s.unlockSrcAndDst(ctx, dstNs)
	_, _, err = s.setLinkLockedEx(ctx, tcpip.NICID(ifinfomsg.Index), attrs, ifinfomsg.Flags, ifinfomsg.Change, dstNs, false /* creating */, flags&linux.NLM_F_CREATE == 0)
	return err
}

// If the linkAttrs map contains IFLA_NET_NS_FD, locks the source and
// destination stacks and returns the destination netns, which must
// be passed into unlockSrcAndDst by the caller.
//
// If instead the linkAttrs map does not contain IFLA_NET_NS_FD, or if it
// points to the same netns as the source stack, only locks the source stack
// and returns nil.
//
// If the netns fd is invalid, or the calling context lacks CAP_NET_ADMIN,
// returns an error.
func (s *Stack) lockSrcAndDst(ctx context.Context, linkAttrs map[uint16]nlmsg.BytesView) (*inet.Namespace, *syserr.Error) {
	if linkAttrs == nil {
		s.linkMu.Lock()
		return nil, nil
	}
	v, ok := linkAttrs[linux.IFLA_NET_NS_FD]
	if !ok {
		s.linkMu.Lock()
		return nil, nil
	}

	fd, ok := v.Uint32()
	if !ok {
		return nil, syserr.ErrInvalidArgument
	}
	f := inet.NamespaceByFDFromContext(ctx)
	if f == nil {
		return nil, syserr.ErrInvalidArgument
	}
	ns, err := f(int32(fd))
	if err != nil {
		return nil, syserr.FromError(err)
	}
	if !auth.CredentialsFromContext(ctx).HasCapabilityIn(linux.CAP_NET_ADMIN, ns.UserNamespace()) {
		ns.DecRef(ctx)
		return nil, syserr.ErrNotPermittedNet
	}

	dst := ns.Stack().(*Stack)
	if s == dst {
		ns.DecRef(ctx)
		s.linkMu.Lock()
		return nil, nil
	}
	// No failures from this point on, ns.DecRef() is called in unlockSrcAndDst().

	if s.id < dst.id {
		s.linkMu.Lock()
		dst.linkMu.NestedLock(netstackLinkLockDeststack)
	} else {
		dst.linkMu.Lock()
		s.linkMu.NestedLock(netstackLinkLockDeststack)
	}
	return ns, nil
}

func (s *Stack) unlockSrcAndDst(ctx context.Context, ns *inet.Namespace) {
	if ns == nil {
		s.linkMu.Unlock()
		return
	}
	dst := ns.Stack().(*Stack)
	if s == dst {
		// This cannot happen because lockSrcAndDst() returns nil in this case.
		panic("unlockSrcAndDst called with dst == src")
	}

	if s.id < dst.id {
		dst.linkMu.NestedUnlock(netstackLinkLockDeststack)
		s.linkMu.Unlock()
	} else {
		s.linkMu.NestedUnlock(netstackLinkLockDeststack)
		dst.linkMu.Unlock()
	}
	ns.DecRef(ctx)
}

// precondition: s.linkLock is held. If dstNs is not nil, dstNs.Stack.linkMu is
// also held.
//
// flags and change are the ifi_flags and ifi_change fields of the request; see
// combineLinkFlags. Like Linux's do_setlink, setLinkLocked changes the
// interface flags only if one of them is nonzero.
//
// Like Linux's do_setlink, setLinkLocked does not roll back the changes that
// it made before an error, and it announces them even if a later step fails.
func (s *Stack) setLinkLocked(ctx context.Context, id tcpip.NICID, linkAttrs map[uint16]nlmsg.BytesView, flags, change uint32, dstNs *inet.Namespace) *syserr.Error {
	_, _, err := s.setLinkLockedEx(ctx, id, linkAttrs, flags, change, dstNs, false /* creating */, false /* applyInfoData */)
	return err
}

func (s *Stack) setLinkLockedEx(ctx context.Context, id tcpip.NICID, linkAttrs map[uint16]nlmsg.BytesView, flags, change uint32, dstNs *inet.Namespace, creating, applyInfoData bool) (curStack *Stack, curID tcpip.NICID, retErr *syserr.Error) {
	src := s
	changed := false
	var flagChanges uint32
	defer func() {
		curStack, curID = src, id
		// Emit RTM_NEWLINK whenever mutations occurred, except when a newly
		// created NIC failed setup and is about to be removed by the caller.
		if changed && (retErr == nil || !creating) {
			src.sendChangeEvent(ctx, id, flagChanges)
		}
	}()
	nicInfo, ok := src.Stack.SingleNICInfo(id)
	if !ok {
		return src, id, syserr.ErrUnknownNICID
	}
	// Reject an unsupported flag change before any other attribute is applied.
	setFlags := flags != 0 || change != 0
	var want uint32
	if setFlags {
		var err *syserr.Error
		if want, err = combineLinkFlags(linuxFlags(nicInfo), flags, change); err != nil {
			ctx.Warningf("Unsupported interface flag change: ifi_flags %#x, ifi_change %#x", flags, change)
			return src, id, err
		}
	}

	dst := src
	if dstNs != nil {
		dst = dstNs.Stack().(*Stack)
	}

	// Pre-validate name, address, MTU, link info, master, and bridge port
	// attributes before any NIC mutation (including cross-netns move) so invalid
	// requests fail atomically without partial state updates.
	targetName := nicInfo.Name
	if v, ok := linkAttrs[linux.IFLA_IFNAME]; ok {
		targetName = v.String()
		if targetName == "" {
			return src, id, syserr.ErrInvalidArgument
		}
	}
	if dst != src {
		if dst.Stack.HasNICName(targetName) {
			return src, id, syserr.ErrDuplicateNICID
		}
	} else if targetName != nicInfo.Name {
		if src.Stack.HasNICName(targetName) {
			return src, id, syserr.ErrDuplicateNICID
		}
	}
	if v, ok := linkAttrs[linux.IFLA_ADDRESS]; ok && len(v) != tcpip.LinkAddressSize {
		return src, id, syserr.ErrInvalidArgument
	}
	if v, ok := linkAttrs[linux.IFLA_MTU]; ok {
		mtu, ok := v.Uint32()
		if !ok {
			return src, id, syserr.ErrInvalidArgument
		}
		if err := src.Stack.ValidateNICMTU(id, mtu); err != nil {
			return src, id, syserr.TranslateNetstackError(err)
		}
	}
	var (
		protUpdate  bridgePortUpdate
		slaveUpdate bridgePortUpdate
		infoData    map[uint16]nlmsg.BytesView
	)
	if v, ok := lookupNestedAttr(linkAttrs, linux.IFLA_PROTINFO); ok {
		var err *syserr.Error
		if protUpdate, err = parseBridgePortInfo(v); err != nil {
			return src, id, err
		}
	}
	if v, ok := lookupNestedAttr(linkAttrs, linux.IFLA_LINKINFO); ok {
		parsed, err := parseLinkInfo(v)
		if err != nil {
			return src, id, err
		}
		slaveUpdate = parsed.portUpdate
		if applyInfoData && !creating && parsed.hasInfoData {
			var ok bool
			infoData, ok = nlmsg.AttrsView(parsed.infoData).Parse()
			if !ok {
				return src, id, syserr.ErrInvalidArgument
			}
			if err := src.ValidateRegisteredLinkChange(nicInfo.Kind); err != nil {
				return src, id, err
			}
		}
	}
	portUpdate := mergeBridgePortUpdate(protUpdate, slaveUpdate)

	var (
		hasMaster        bool
		master           uint32
		willBeBridgePort bool
	)
	if v, ok := linkAttrs[linux.IFLA_MASTER]; ok {
		m, ok := v.Uint32()
		if !ok {
			return src, id, syserr.ErrInvalidArgument
		}
		hasMaster, master = true, m
		if master != 0 {
			var err tcpip.Error
			if dst == src {
				willBeBridgePort, err = src.Stack.ValidateNICCoordinator(id, tcpip.NICID(master))
			} else if src.Stack.IsCoordinatorNIC(id) {
				err = &tcpip.ErrNoSuchFile{}
			} else {
				willBeBridgePort, err = dst.Stack.ValidateCoordinatorTarget(tcpip.NICID(master))
				if err == nil && willBeBridgePort && nicInfo.ARPHardwareType != header.ARPHardwareEther {
					return src, id, syserr.ErrInvalidArgument
				}
			}
			if err != nil {
				return src, id, syserr.TranslateNetstackError(err)
			}
		}
	} else if dst == src {
		_, _, willBeBridgePort = src.Stack.BridgePortFlags(id)
	}
	if portUpdate.present && !willBeBridgePort {
		return src, id, syserr.ErrNotSupported
	}

	if dst != src {
		var err tcpip.Error
		oldID := id
		// Linux closes a device before it moves the device to another network
		// namespace, so the link is down in the new namespace.
		if err := src.setLinkAdminState(ctx, id, false); err != nil {
			return src, id, err
		}
		id, err = src.Stack.SetNICStackWithName(id, dst.Stack, targetName)
		if err != nil {
			return src, id, syserr.TranslateNetstackError(err)
		}
		dst.disableMovedLink(id, nicInfo.Kind)

		src.moveLinkState(oldID, dst, id)
		if !creating {
			src.sendDeleteEvent(ctx, oldID, nicInfo) // inform about exit from old ns
		}
		changed = true // inform about entry into new ns
		src = dst

		nicInfo, ok = dst.Stack.SingleNICInfo(id)
		if !ok {
			// Because we hold dst.linkMu, this should never happen.
			ctx.Warningf("Newly rehomed NIC %d not found in new stack %p", id, dst.Stack)
			return dst, id, syserr.ErrUnknownNICID
		}
		if setFlags && change != 0 {
			want, _ = combineLinkFlags(linuxFlags(nicInfo), flags, change)
		}

		// TODO (b/465141970): Once we support IFLA_LINK_NETNSID, we need to call sendChangeEvent on
		// the peer interface if this interface is part of a veth pair.
	}

	for t, v := range linkAttrs {
		switch t {
		case linux.IFLA_MASTER:
			// Enslavement is applied after the interface flag changes below, to
			// match Linux's do_setlink, which calls do_set_master after
			// dev_change_flags.
		case linux.IFLA_ADDRESS:
			if len(v) != tcpip.LinkAddressSize {
				return src, id, syserr.ErrInvalidArgument
			}
			addr := tcpip.LinkAddress(v)
			if nicInfo.LinkAddress == addr {
				continue
			}
			if err := src.Stack.SetNICAddress(id, addr); err != nil {
				return src, id, syserr.TranslateNetstackError(err)
			}
			changed = true
		case linux.IFLA_IFNAME:
			if nicInfo.Name == v.String() {
				continue
			}
			if err := src.Stack.SetNICName(id, v.String()); err != nil {
				return src, id, syserr.TranslateNetstackError(err)
			}
			changed = true
		case linux.IFLA_MTU:
			mtu, ok := v.Uint32()
			if !ok {
				return src, id, syserr.ErrInvalidArgument
			}
			if nicInfo.MTU == mtu {
				continue
			}
			if err := src.Stack.SetNICMTU(id, mtu); err != nil {
				return src, id, syserr.TranslateNetstackError(err)
			}
			changed = true
		case linux.IFLA_TXQLEN:
			// TODO(b/340388892): support IFLA_TXQLEN.
		}
	}

	if infoData != nil {
		if applied, err := src.changeRegisteredLink(ctx, id, infoData); err != nil {
			return src, id, err
		} else if applied {
			changed = true
		}
	}

	// Apply the interface flag changes after the attribute changes above.
	if setFlags {
		var err *syserr.Error
		flagChanges, err = src.setLinkFlagsLocked(ctx, id, linuxFlags(nicInfo), want)
		changed = changed || flagChanges != 0
		if err != nil {
			return src, id, err
		}
	}

	// Apply enslavement (IFLA_MASTER) after the interface flag changes,
	// matching Linux's do_setlink ordering, and before bridge port attributes.
	if hasMaster {
		if master == 0 {
			detached, err := src.Stack.ClearNICCoordinator(id)
			if err != nil {
				return src, id, syserr.TranslateNetstackError(err)
			}
			if detached {
				changed = true
			}
		} else {
			attached, err := src.Stack.EnsureNICCoordinator(id, tcpip.NICID(master))
			if err != nil {
				return src, id, syserr.TranslateNetstackError(err)
			}
			if attached {
				changed = true
			}
		}
	}

	if portUpdate.present {
		portChanged, err := src.applyBridgePortUpdate(id, portUpdate)
		if err != nil {
			return src, id, err
		}
		if portChanged {
			changed = true
		}
	}

	return src, id, nil
}

// unmodeledLinkFlags are the interface flags that userspace can change on
// Linux (__dev_change_flags) but that netstack does not model. Of the flags
// that userspace can change, netstack only models IFF_UP and IFF_MULTICAST.
const unmodeledLinkFlags = linux.IFF_DEBUG | linux.IFF_NOTRAILERS | linux.IFF_NOARP |
	linux.IFF_DYNAMIC | linux.IFF_PORTSEL | linux.IFF_AUTOMEDIA |
	linux.IFF_PROMISC | linux.IFF_ALLMULTI

// combineLinkFlags returns the complete set of interface flags that a request
// asks for on a NIC whose current state is cur, like Linux's
// rtnl_dev_combine_flags. If change is zero, flags is the complete set.
// Otherwise, only the bits in change come from flags, and the other bits keep
// their current values. Like Linux's __dev_change_flags, callers ignore the
// flags that userspace cannot change, such as IFF_RUNNING and IFF_LOWER_UP.
//
// combineLinkFlags returns ErrNotSupported if the request changes a flag in
// unmodeledLinkFlags. A request that writes back the flags that it read
// changes no such flag.
func combineLinkFlags(curFlags, flags, change uint32) (uint32, *syserr.Error) {
	if change != 0 {
		flags = flags&change | curFlags&^change
	}
	if (flags^curFlags)&unmodeledLinkFlags != 0 {
		return 0, syserr.ErrNotSupported
	}
	return flags, nil
}

// SetInterfaceFlags sets the interface flags of interface id, like
// SIOCSIFFLAGS. flags is the complete set of interface flags. Flags that
// userspace cannot change, such as IFF_RUNNING and IFF_LOWER_UP, are ignored;
// see combineLinkFlags for the others.
func (s *Stack) SetInterfaceFlags(ctx context.Context, id tcpip.NICID, flags uint32) *syserr.Error {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()

	nicInfo, ok := s.Stack.SingleNICInfo(id)
	if !ok {
		return syserr.ErrNoDevice
	}
	curFlags := linuxFlags(nicInfo)
	want, err := combineLinkFlags(curFlags, flags, 0 /* change */)
	if err != nil {
		ctx.Debugf("Unsupported interface flag change: flags %#x", flags)
		return err
	}
	flagChanges, err := s.setLinkFlagsLocked(ctx, id, curFlags, want)
	if flagChanges != 0 {
		s.sendChangeEvent(ctx, id, flagChanges)
	}
	return err
}

// setLinkFlagsLocked applies the modeled flags in want, a result of
// combineLinkFlags, to interface id, whose current flags are curFlags. It
// returns the flags that it changed. A flag that is already in the requested
// state is skipped: Linux performs no work and sends no notification for a
// no-op flag change. Fallible IFF_UP changes run before SetNICMulticast so a
// failed LinkUp never leaves IFF_MULTICAST partially mutated.
//
// precondition: s.linkMu is held.
func (s *Stack) setLinkFlagsLocked(ctx context.Context, id tcpip.NICID, curFlags, want uint32) (uint32, *syserr.Error) {
	var changes uint32
	if up := want&linux.IFF_UP != 0; up != (curFlags&linux.IFF_UP != 0) {
		if err := s.setUpLocked(ctx, id, up); err != nil {
			return changes, err
		}
		changes |= linux.IFF_UP
	}
	if multicast := want&linux.IFF_MULTICAST != 0; multicast != (curFlags&linux.IFF_MULTICAST != 0) {
		if err := s.Stack.SetNICMulticast(id, multicast); err != nil {
			return changes, syserr.TranslateNetstackError(err)
		}
		changes |= linux.IFF_MULTICAST
	}
	return changes, nil
}

// setUpLocked brings interface id administratively up or down, like Linux's
// dev_open and dev_close.
//
// precondition: s.linkMu is held.
func (s *Stack) setUpLocked(ctx context.Context, id tcpip.NICID, up bool) *syserr.Error {
	if ok, err := s.setAdminKindUp(id, up); ok {
		return err
	}
	if !up {
		// Snapshot addresses before disabling the NIC, since IPv6 address
		// enumeration hides addresses while disabled.
		addrs := s.Stack.AllAddressInfo()[id]
		if err := s.Stack.DisableNIC(id); err != nil {
			return syserr.TranslateNetstackError(err)
		}
		s.removeIPv6Addrs(ctx, id, addrs)
		return nil
	}
	if err := s.Stack.EnableNIC(id); err != nil {
		return syserr.TranslateNetstackError(err)
	}
	// Restore the connected routes of IPv6 addresses that keep_addr_on_down
	// kept across the down.
	for _, addr := range s.Stack.AllAddressInfo()[id] {
		if addr.Protocol == ipv6.ProtocolNumber {
			s.addConnectedRoute(ctx, id, addr.AddressWithPrefix)
		}
	}
	// Like Linux, auto-configure the interface's addresses when it is brought
	// up.
	return s.addrconfInitAutoAddrs(ctx, id)
}

// addrconfInitAutoAddrs adds the addresses Linux auto-configures when an
// interface comes up (addrconf_init_auto_addrs): the loopback addresses for a
// loopback interface, an IPv6 link-local address for any other.
func (s *Stack) addrconfInitAutoAddrs(ctx context.Context, id tcpip.NICID) *syserr.Error {
	nicInfo, ok := s.Stack.SingleNICInfo(id)
	if !ok {
		return syserr.ErrUnknownNICID
	}
	if nicInfo.Flags.Loopback {
		return s.addLoopbackAddrs(ctx, id)
	}
	return s.addLinkLocalAddr(ctx, id, nicInfo.LinkAddress)
}

// loopbackAddrs are the addresses Linux automatically assigns to a loopback
// interface when it is brought up: 127.0.0.1/8 and ::1/128. They mirror
// boot.DefaultLoopbackLink, which configures the loopback interface of the
// initial network namespace.
var loopbackAddrs = []tcpip.ProtocolAddress{
	{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(header.IPv4Loopback, 8),
	},
	{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(header.IPv6Loopback, header.IPv6AddressSize*8),
	},
}

// addLoopbackAddrs assigns the default loopback addresses to the loopback
// interface id. Like the Linux kernel, netstack does this when the loopback
// interface is brought up rather than when it is created, so a freshly created
// network namespace starts with an unconfigured loopback interface. Each address
// is added through addInterfaceAddr, so its connected route is installed too,
// just as for any other address.
//
// An address that is already assigned (ErrDuplicateAddress) is left as it is.
func (s *Stack) addLoopbackAddrs(ctx context.Context, id tcpip.NICID) *syserr.Error {
	for _, pa := range loopbackAddrs {
		if pa.Protocol == ipv6.ProtocolNumber && !s.SupportsIPv6() {
			continue
		}
		if err := s.addInterfaceAddr(ctx, id, pa); err != nil && err != syserr.ErrDuplicateAddress {
			return err
		}
	}
	return nil
}

// addLinkLocalAddr adds the EUI-64 IPv6 link-local address of linkAddr and its
// fe80::/64 route, like Linux's addrconf_dev_config. It is a no-op when IPv6 is
// unsupported, linkAddr is not a unicast Ethernet address, or the address
// already exists.
func (s *Stack) addLinkLocalAddr(ctx context.Context, id tcpip.NICID, linkAddr tcpip.LinkAddress) *syserr.Error {
	if !s.SupportsIPv6() || !header.IsValidUnicastEthernetAddress(linkAddr) {
		return nil
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(header.LinkLocalAddr(linkAddr), header.IPv6LinkLocalPrefix.Bits()),
	}
	if err := s.addInterfaceAddr(ctx, id, pa); err != nil && err != syserr.ErrDuplicateAddress {
		return err
	}
	return nil
}

// removeIPv6Addrs handles IPv6 state when interface id is brought down, like
// Linux's addrconf_ifdown. Like rt6_disable_ip, which addrconf_ifdown calls
// first, it flushes every IPv6 route through the interface, whether or not the
// addresses are kept. Then it removes addresses as keep_addr_on_down dictates.
// It notifies netlink listeners of each removed route and address. When the
// interface comes back up, addrconfInitAutoAddrs assigns its auto-configured
// link-local or loopback addresses again.
func (s *Stack) removeIPv6Addrs(ctx context.Context, id tcpip.NICID, addrs []stack.ProtocolAddressInfo) {
	// The kernel, not the request, removes these routes and addresses, so
	// their notifications carry port ID 0 and sequence number 0.
	ctx = inet.WithNetlinkOrigin(ctx, inet.NetlinkOrigin{})

	var removed []tcpip.Route
	s.Stack.RemoveRoutes(func(rt tcpip.Route) bool {
		if rt.NIC != id || !rt.Destination.Addr().Is6() {
			return false
		}
		removed = append(removed, rt)
		return true
	})
	for _, rt := range removed {
		s.sendRouteEvent(ctx, rt, false /* added */, 0)
	}

	keepAddrOnDown := s.IPv6KeepAddrOnDown()
	for _, addr := range addrs {
		if !shouldRemoveIPv6AddrOnDown(addr, keepAddrOnDown) {
			continue
		}
		protocolAddress := tcpip.ProtocolAddress{
			Protocol:          addr.Protocol,
			AddressWithPrefix: addr.AddressWithPrefix,
		}
		if err := s.removeInterfaceAddr(ctx, id, protocolAddress); err != nil && err != syserr.ErrBadLocalAddress {
			log.Warningf("Failed to remove IPv6 address %s from NIC %d on interface down: %v", addr.AddressWithPrefix, id, err)
		}
	}
}

func shouldRemoveIPv6AddrOnDown(addr stack.ProtocolAddressInfo, keepAddrOnDown bool) bool {
	if addr.Protocol != ipv6.ProtocolNumber {
		return false
	}
	if !keepAddrOnDown {
		return true
	}
	return !addr.Permanent || ipv6AddrIsLocal(addr.AddressWithPrefix.Addr())
}

func ipv6AddrIsLocal(addr netip.Addr) bool {
	return header.IsV6LinkLocalUnicastAddress(addr) || header.IsV6LoopbackAddress(addr)
}

const defaultMTU = 1500

// allocDeviceName returns the first name of the form prefix+index, counting
// from zero, that no device in the stack has, the way Linux's dev_alloc_name
// names devices created without one. When the device is about to be moved to
// dstNs, the name has to be free there too.
func (s *Stack) allocDeviceName(prefix string, dstNs *inet.Namespace) string {
	taken := make(map[string]struct{})
	for _, nicInfo := range s.Stack.NICInfo() {
		taken[nicInfo.Name] = struct{}{}
	}
	if dstNs != nil {
		for _, nicInfo := range dstNs.Stack().(*Stack).Stack.NICInfo() {
			taken[nicInfo.Name] = struct{}{}
		}
	}
	for i := 0; ; i++ {
		name := fmt.Sprintf("%s%d", prefix, i)
		if _, ok := taken[name]; !ok {
			return name
		}
	}
}

func (s *Stack) newVeth(ctx context.Context, linkAttrs map[uint16]nlmsg.BytesView, linkInfoAttrs map[uint16]nlmsg.BytesView) *syserr.Error {
	var (
		linkInfoData  map[uint16]nlmsg.BytesView
		ifinfomsg     linux.InterfaceInfoMessage
		peerLinkAttrs map[uint16]nlmsg.BytesView
	)

	peerStack := s
	peerName := ""
	ifname := ""

	if v, ok := linkAttrs[linux.IFLA_IFNAME]; ok {
		ifname = v.String()
	}
	if value, ok := lookupNestedAttr(linkInfoAttrs, linux.IFLA_INFO_DATA); ok {
		linkInfoData, ok = nlmsg.AttrsView(value).Parse()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		if v, ok := lookupNestedAttr(linkInfoData, linux.VETH_INFO_PEER); ok {
			if len(v) < ifinfomsg.SizeBytes() {
				return syserr.ErrInvalidArgument
			}
			attrsView := nlmsg.AttrsView(v[ifinfomsg.SizeBytes():])
			peerLinkAttrs, ok = attrsView.Parse()
			if !ok {
				return syserr.ErrInvalidArgument
			}
			for attr := range peerLinkAttrs {
				switch attr {
				case linux.IFLA_IFNAME:
				case linux.IFLA_MASTER:
				case linux.IFLA_PROTINFO, linux.IFLA_PROTINFO | linux.NLA_F_NESTED:
				case linux.IFLA_LINKINFO, linux.IFLA_LINKINFO | linux.NLA_F_NESTED:
				case linux.IFLA_ADDRESS:
				case linux.IFLA_MTU:
				case linux.IFLA_NET_NS_FD:
				case linux.IFLA_TXQLEN:
				case linux.IFLA_NUM_TX_QUEUES, linux.IFLA_NUM_RX_QUEUES, linux.IFLA_GSO_MAX_SEGS, linux.IFLA_GSO_MAX_SIZE, linux.IFLA_GROUP:
					// Accepted for compatibility, as on the outer link.
				default:
					ctx.Debugf("unexpected peer attribute: %x", attr)
					return syserr.ErrNotSupported
				}
			}
			if v, ok = peerLinkAttrs[linux.IFLA_IFNAME]; ok {
				peerName = v.String()
			}
			if v, ok = peerLinkAttrs[linux.IFLA_NET_NS_FD]; ok {
				fd, ok := v.Uint32()
				if !ok {
					return syserr.ErrInvalidArgument
				}
				f := inet.NamespaceByFDFromContext(ctx)
				if f == nil {
					return syserr.ErrInvalidArgument
				}
				ns, err := f(int32(fd))
				if err != nil {
					return syserr.FromError(err)
				}
				defer ns.DecRef(ctx)
				if !ns.HasCapability(ctx, linux.CAP_NET_ADMIN) {
					return syserr.ErrNotPermittedNet
				}
				peerStack = ns.Stack().(*Stack)
				// Avoid re-resolving IFLA_NET_NS_FD a second time below.
				peerLinkAttrs = maps.Clone(peerLinkAttrs)
				delete(peerLinkAttrs, linux.IFLA_NET_NS_FD)
			}
		}
	}

	if err := peerStack.preValidateVethPeerAttrs(peerName, peerLinkAttrs); err != nil {
		return err
	}

	dstNs, sysErr := s.lockSrcAndDst(ctx, linkAttrs)
	if sysErr != nil {
		return sysErr
	}
	ep, peerEP := veth.NewPair(defaultMTU, veth.DefaultBacklogSize)
	id := s.Stack.NextNICID()
	peerID := peerStack.Stack.NextNICID()
	if ifname == "" {
		ifname = s.allocDeviceName("veth", dstNs)
	}
	// Linux's veth_setup uses ether_setup, which sets IFF_MULTICAST.
	err := s.Stack.CreateNICWithOptions(id, newVethNICEndpoint(ep), stack.NICOptions{
		Name:      ifname,
		Kind:      "veth",
		MinMTU:    ethernetMinMTU,
		MaxMTU:    ethernetMaxMTU,
		Multicast: true,
	})
	if err != nil {
		s.unlockSrcAndDst(ctx, dstNs)
		peerEP.Close()
		return syserr.TranslateNetstackError(err)
	}
	firstStack, firstID, setErr := s.setLinkLockedEx(ctx, id, linkAttrs, 0 /* flags */, 0 /* change */, dstNs, true /* creating */, false /* applyInfoData */)
	if setErr != nil {
		_ = firstStack.Stack.RemoveNIC(firstID)
		s.unlockSrcAndDst(ctx, dstNs)
		peerEP.Close()
		return setErr
	}
	// Pin dstNs (if any) until newVeth finishes so firstStack stays valid across
	// rollbackFirst after unlockSrcAndDst drops lockSrcAndDst's reference, and
	// snapshot firstInfo while firstStack.linkMu is held so rollback can still
	// emit RTM_DELLINK even after peerEP.Close() removes firstID via onCloseAction.
	firstInfo, haveFirst := firstStack.Stack.SingleNICInfo(firstID)
	if dstNs != nil {
		dstNs.IncRef()
		defer dstNs.DecRef(ctx)
	}
	s.unlockSrcAndDst(ctx, dstNs)

	rollbackFirst := func() {
		firstStack.linkMu.Lock()
		_ = firstStack.Stack.RemoveNIC(firstID)
		if haveFirst {
			firstStack.sendDeleteEvent(ctx, firstID, firstInfo)
		}
		firstStack.linkMu.Unlock()
		peerEP.Close()
	}

	peerDstNs, sysErr := peerStack.lockSrcAndDst(ctx, peerLinkAttrs)
	if sysErr != nil {
		rollbackFirst()
		return sysErr
	}

	if peerName == "" {
		peerName = peerStack.allocDeviceName("veth", peerDstNs)
	}

	err = peerStack.Stack.CreateNICWithOptions(peerID, newVethNICEndpoint(peerEP), stack.NICOptions{
		Name:      peerName,
		Kind:      "veth",
		MinMTU:    ethernetMinMTU,
		MaxMTU:    ethernetMaxMTU,
		Multicast: true,
	})
	if err != nil {
		peerStack.unlockSrcAndDst(ctx, peerDstNs)
		rollbackFirst()
		return syserr.TranslateNetstackError(err)
	}
	if peerLinkAttrs != nil {
		if curPeerStack, curPeerID, err := peerStack.setLinkLockedEx(ctx, peerID, peerLinkAttrs, 0 /* flags */, 0 /* change */, peerDstNs, true /* creating */, false /* applyInfoData */); err != nil {
			_ = curPeerStack.Stack.RemoveNIC(curPeerID)
			peerStack.unlockSrcAndDst(ctx, peerDstNs)
			rollbackFirst()
			return err
		}
	}
	peerStack.unlockSrcAndDst(ctx, peerDstNs)

	return nil
}

func (s *Stack) newBridge(ctx context.Context, linkAttrs map[uint16]nlmsg.BytesView, linkInfoAttrs map[uint16]nlmsg.BytesView) *syserr.Error {
	dstNs, sysErr := s.lockSrcAndDst(ctx, linkAttrs)
	if sysErr != nil {
		return sysErr
	}
	defer s.unlockSrcAndDst(ctx, dstNs)

	ifname := ""

	if v, ok := linkAttrs[linux.IFLA_IFNAME]; ok {
		ifname = v.String()
	}
	if ifname == "" {
		ifname = s.allocDeviceName("bridge", dstNs)
	}
	ep := stack.NewBridgeEndpoint(defaultMTU)
	id := s.Stack.NextNICID()
	// Linux's br_dev_setup also inherits IFF_MULTICAST from ether_setup.
	err := s.Stack.CreateNICWithOptions(id, ep, stack.NICOptions{
		Name:      ifname,
		Kind:      "bridge",
		MinMTU:    ethernetMinMTU,
		MaxMTU:    ethernetMaxMTU,
		Multicast: true,
	})
	if err != nil {
		return syserr.TranslateNetstackError(err)
	}
	if curStack, curID, err := s.setLinkLockedEx(ctx, id, linkAttrs, 0 /* flags */, 0 /* change */, dstNs, true /* creating */, false /* applyInfoData */); err != nil {
		_ = curStack.Stack.RemoveNIC(curID)
		return err
	}

	return nil
}

func (s *Stack) newInterface(ctx context.Context, msg *nlmsg.Message, linkAttrs map[uint16]nlmsg.BytesView) *syserr.Error {
	var (
		linkInfoAttrs map[uint16]nlmsg.BytesView
		kind          string
	)

	if v, ok := lookupNestedAttr(linkAttrs, linux.IFLA_LINKINFO); ok {
		linkInfoAttrs, ok = nlmsg.AttrsView(v).Parse()
		if !ok {
			return syserr.ErrInvalidArgument
		}

		for attr := range linkInfoAttrs {
			value := linkInfoAttrs[attr]
			switch attr {
			case linux.IFLA_INFO_KIND:
				kind = value.String()
			case linux.IFLA_INFO_DATA, linux.IFLA_INFO_DATA | linux.NLA_F_NESTED:
			case linux.IFLA_INFO_SLAVE_KIND, linux.IFLA_INFO_SLAVE_DATA, linux.IFLA_INFO_SLAVE_DATA | linux.NLA_F_NESTED:
			default:
				ctx.Warningf("unexpected link info attribute: %x", attr)
				return syserr.ErrNotSupported
			}
		}
	}
	// TODO(gvisor.dev/issue/16069): Like Linux, create interfaces down, and
	// bring them up only when the request sets IFF_UP.
	switch kind {
	case "":
		return syserr.ErrInvalidArgument
	case "bridge":
		return s.newBridge(ctx, linkAttrs, linkInfoAttrs)
	case "veth":
		return s.newVeth(ctx, linkAttrs, linkInfoAttrs)
	}
	var ifi linux.InterfaceInfoMessage
	if _, ok := msg.GetData(&ifi); !ok {
		return syserr.ErrInvalidArgument
	}
	up, _ := requestedUp(&ifi)
	return s.newRegisteredLink(ctx, kind, up, linkAttrs, linkInfoAttrs)
}

// InterfaceAddrs implements inet.Stack.InterfaceAddrs.
func (s *Stack) InterfaceAddrs() map[int32][]inet.InterfaceAddr {
	nicAddrs := make(map[int32][]inet.InterfaceAddr)
	for id, ni := range s.Stack.NICInfo() {
		var addrs []inet.InterfaceAddr
		for _, a := range ni.ProtocolAddresses {
			var family uint8
			switch a.Protocol {
			case ipv4.ProtocolNumber:
				family = linux.AF_INET
			case ipv6.ProtocolNumber:
				family = linux.AF_INET6
			default:
				log.Warningf("Unknown network protocol in %+v", a)
				continue
			}

			addrCopy := a.AddressWithPrefix.Addr()
			addrs = append(addrs, inet.InterfaceAddr{
				Family:    family,
				PrefixLen: uint8(a.AddressWithPrefix.Bits()),
				Addr:      addrCopy.AsSlice(),
				// TODO(b/68878065): Other fields.
			})
		}
		nicAddrs[int32(id)] = addrs
	}
	return nicAddrs
}

// convertAddr converts an InterfaceAddr to a ProtocolAddress.
func convertAddr(addr inet.InterfaceAddr) (tcpip.ProtocolAddress, error) {
	var (
		protocol tcpip.NetworkProtocolNumber
		bits     int
	)
	switch addr.Family {
	case linux.AF_INET:
		protocol = ipv4.ProtocolNumber
		bits = header.IPv4AddressSize * 8
	case linux.AF_INET6:
		protocol = ipv6.ProtocolNumber
		bits = header.IPv6AddressSize * 8
	default:
		return tcpip.ProtocolAddress{}, linuxerr.ENOTSUP
	}
	address, ok := netip.AddrFromSlice(addr.Addr)
	if !ok || address.BitLen() != bits || int(addr.PrefixLen) > bits {
		return tcpip.ProtocolAddress{}, linuxerr.EINVAL
	}
	return tcpip.ProtocolAddress{
		Protocol:          protocol,
		AddressWithPrefix: netip.PrefixFrom(address, int(addr.PrefixLen)),
	}, nil
}

// makeInterfaceAddr converts an IPv4 or IPv6 ProtocolAddress to an
// InterfaceAddr, the reverse of convertAddr.
func makeInterfaceAddr(protocolAddress tcpip.ProtocolAddress) inet.InterfaceAddr {
	family := uint8(linux.AF_INET)
	if protocolAddress.Protocol == ipv6.ProtocolNumber {
		family = linux.AF_INET6
	}
	addr := protocolAddress.AddressWithPrefix.Addr()
	return inet.InterfaceAddr{
		Family:    family,
		PrefixLen: uint8(protocolAddress.AddressWithPrefix.Bits()),
		Addr:      addr.AsSlice(),
	}
}

// AddInterfaceAddr implements inet.Stack.AddInterfaceAddr.
func (s *Stack) AddInterfaceAddr(ctx context.Context, idx int32, addr inet.InterfaceAddr) error {
	protocolAddress, err := convertAddr(addr)
	if err != nil {
		return err
	}
	if err := s.addInterfaceAddr(ctx, tcpip.NICID(idx), protocolAddress); err != nil {
		return err.ToError()
	}
	return nil
}

// addInterfaceAddr attaches protocolAddress to the NIC and, like the Linux
// kernel, adds the connected route for its subnet if it does not already exist.
func (s *Stack) addInterfaceAddr(ctx context.Context, nicID tcpip.NICID, protocolAddress tcpip.ProtocolAddress) *syserr.Error {
	if err := s.Stack.AddProtocolAddress(nicID, protocolAddress, stack.AddressProperties{}); err != nil {
		return syserr.TranslateNetstackError(err)
	}
	s.sendAddressEvent(ctx, nicID, makeInterfaceAddr(protocolAddress), true /* added */)

	s.addConnectedRoute(ctx, nicID, protocolAddress.AddressWithPrefix)
	return nil
}

// addConnectedRoute adds the connected route for addr's subnet on nicID, like
// Linux's addrconf_prefix_route, unless it already exists.
func (s *Stack) addConnectedRoute(ctx context.Context, nicID tcpip.NICID, addr netip.Prefix) {
	if useXplatRoutes {
		s.addPrefixRoute(ctx, addr, nicID)
		return
	}
	localRoute := tcpip.Route{
		Destination: addr.Masked(),
		Gateway:     netip.Addr{}, // No gateway for local network.
		NIC:         nicID,
	}

	sameDst := false
	for _, rt := range s.Stack.GetRouteTable() {
		if rt.Equal(localRoute) {
			return
		}
		if rt.Destination == localRoute.Destination {
			sameDst = true
		}
	}

	// Local route does not exist yet. Add it. Like the prefix route that
	// fib_magic() and addrconf_prefix_route() add on Linux, it is created by the
	// kernel rather than by the request, so its notification carries port ID 0
	// and sequence number 0. fib_magic() adds the IPv4 route with NLM_F_APPEND;
	// addrconf_prefix_route() requests no flags.
	s.Stack.AddRoute(localRoute)
	var reqFlags uint16
	if addr.Addr().Is4() {
		reqFlags = linux.NLM_F_APPEND
	}
	s.sendRouteEvent(inet.WithNetlinkOrigin(ctx, inet.NetlinkOrigin{}), localRoute, true /* added */, newRouteFlags(localRoute, sameDst, reqFlags))
}

// RemoveInterfaceAddr implements inet.Stack.RemoveInterfaceAddr.
func (s *Stack) RemoveInterfaceAddr(ctx context.Context, idx int32, addr inet.InterfaceAddr) error {
	protocolAddress, err := convertAddr(addr)
	if err != nil {
		return err
	}
	if err := s.removeInterfaceAddr(ctx, tcpip.NICID(idx), protocolAddress); err != nil {
		return err.ToError()
	}
	return nil
}

// removeInterfaceAddr removes protocolAddress from nicID and removes the
// connected route for its subnet.
func (s *Stack) removeInterfaceAddr(ctx context.Context, nicID tcpip.NICID, protocolAddress tcpip.ProtocolAddress) *syserr.Error {
	// Remove addresses matching the address and prefix.
	if err := s.Stack.RemoveAddress(nicID, protocolAddress.AddressWithPrefix.Addr()); err != nil {
		return syserr.TranslateNetstackError(err)
	}
	s.sendAddressEvent(ctx, nicID, makeInterfaceAddr(protocolAddress), false /* added */)

	if useXplatRoutes {
		s.removePrefixRoute(ctx, protocolAddress, nicID)
		return nil
	}
	// Remove the corresponding local network route if it exists.
	localRoute := tcpip.Route{
		Destination: protocolAddress.AddressWithPrefix.Masked(),
		Gateway:     netip.Addr{}, // No gateway for local network.
		NIC:         nicID,
	}
	var removed []tcpip.Route
	s.Stack.RemoveRoutes(func(rt tcpip.Route) bool {
		if !rt.Equal(localRoute) {
			return false
		}
		removed = append(removed, rt)
		return true
	})
	// As when it was added, the route's removal is not attributed to the
	// request.
	for _, rt := range removed {
		s.sendRouteEvent(inet.WithNetlinkOrigin(ctx, inet.NetlinkOrigin{}), rt, false /* added */, 0)
	}

	return nil
}

// IPv6KeepAddrOnDown implements inet.Stack.IPv6KeepAddrOnDown.
func (s *Stack) IPv6KeepAddrOnDown() bool {
	return s.ipv6KeepAddrOnDown.Load()
}

// SetIPv6KeepAddrOnDown implements inet.Stack.SetIPv6KeepAddrOnDown.
func (s *Stack) SetIPv6KeepAddrOnDown(enabled bool) error {
	s.ipv6KeepAddrOnDown.Store(enabled)
	return nil
}

// TCPReceiveBufferSize implements inet.Stack.TCPReceiveBufferSize.
func (s *Stack) TCPReceiveBufferSize() (inet.TCPBufferSize, error) {
	var rs tcpip.TCPReceiveBufferSizeRangeOption
	err := s.Stack.TransportProtocolOption(tcp.ProtocolNumber, &rs)
	return inet.TCPBufferSize{
		Min:     rs.Min,
		Default: rs.Default,
		Max:     rs.Max,
	}, syserr.TranslateNetstackError(err).ToError()
}

// SetTCPReceiveBufferSize implements inet.Stack.SetTCPReceiveBufferSize.
func (s *Stack) SetTCPReceiveBufferSize(size inet.TCPBufferSize) error {
	rs := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     size.Min,
		Default: size.Default,
		Max:     size.Max,
	}
	return syserr.TranslateNetstackError(s.Stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rs)).ToError()
}

// TCPSendBufferSize implements inet.Stack.TCPSendBufferSize.
func (s *Stack) TCPSendBufferSize() (inet.TCPBufferSize, error) {
	var ss tcpip.TCPSendBufferSizeRangeOption
	err := s.Stack.TransportProtocolOption(tcp.ProtocolNumber, &ss)
	return inet.TCPBufferSize{
		Min:     ss.Min,
		Default: ss.Default,
		Max:     ss.Max,
	}, syserr.TranslateNetstackError(err).ToError()
}

// SetTCPSendBufferSize implements inet.Stack.SetTCPSendBufferSize.
func (s *Stack) SetTCPSendBufferSize(size inet.TCPBufferSize) error {
	ss := tcpip.TCPSendBufferSizeRangeOption{
		Min:     size.Min,
		Default: size.Default,
		Max:     size.Max,
	}
	return syserr.TranslateNetstackError(s.Stack.SetTransportProtocolOption(tcp.ProtocolNumber, &ss)).ToError()
}

// TCPSACKEnabled implements inet.Stack.TCPSACKEnabled.
func (s *Stack) TCPSACKEnabled() (bool, error) {
	var sack tcpip.TCPSACKEnabled
	err := s.Stack.TransportProtocolOption(tcp.ProtocolNumber, &sack)
	return bool(sack), syserr.TranslateNetstackError(err).ToError()
}

// SetTCPSACKEnabled implements inet.Stack.SetTCPSACKEnabled.
func (s *Stack) SetTCPSACKEnabled(enabled bool) error {
	opt := tcpip.TCPSACKEnabled(enabled)
	return syserr.TranslateNetstackError(s.Stack.SetTransportProtocolOption(tcp.ProtocolNumber, &opt)).ToError()
}

// TCPRecovery implements inet.Stack.TCPRecovery.
func (s *Stack) TCPRecovery() (inet.TCPLossRecovery, error) {
	var recovery tcpip.TCPRecovery
	if err := s.Stack.TransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		return 0, syserr.TranslateNetstackError(err).ToError()
	}
	return inet.TCPLossRecovery(recovery), nil
}

// SetTCPRecovery implements inet.Stack.SetTCPRecovery.
func (s *Stack) SetTCPRecovery(recovery inet.TCPLossRecovery) error {
	opt := tcpip.TCPRecovery(recovery)
	return syserr.TranslateNetstackError(s.Stack.SetTransportProtocolOption(tcp.ProtocolNumber, &opt)).ToError()
}

// Statistics implements inet.Stack.Statistics.
func (s *Stack) Statistics(stat any, arg string) error {
	netStats := s.Stats()
	switch stats := stat.(type) {
	case *inet.StatDev:
		for _, ni := range s.Stack.NICInfo() {
			if ni.Name != arg {
				continue
			}
			// TODO(gvisor.dev/issue/2103) Support stubbed stats.
			*stats = inet.StatDev{
				// Receive section.
				ni.Stats.Rx.Bytes.Value(),   // bytes.
				ni.Stats.Rx.Packets.Value(), // packets.
				0,                           // errs.
				0,                           // drop.
				0,                           // fifo.
				0,                           // frame.
				0,                           // compressed.
				0,                           // multicast.
				// Transmit section.
				ni.Stats.Tx.Bytes.Value(),   // bytes.
				ni.Stats.Tx.Packets.Value(), // packets.
				0,                           // errs.
				0,                           // drop.
				0,                           // fifo.
				0,                           // colls.
				0,                           // carrier.
				0,                           // compressed.
			}
			break
		}
	case *inet.StatSNMPIP:
		ip := netStats.IP
		// TODO(gvisor.dev/issue/969) Support stubbed stats.
		*stats = inet.StatSNMPIP{
			0,                          // Ip/Forwarding.
			0,                          // Ip/DefaultTTL.
			ip.PacketsReceived.Value(), // InReceives.
			0,                          // Ip/InHdrErrors.
			ip.InvalidDestinationAddressesReceived.Value(), // InAddrErrors.
			0,                               // Ip/ForwDatagrams.
			0,                               // Ip/InUnknownProtos.
			0,                               // Ip/InDiscards.
			ip.PacketsDelivered.Value(),     // InDelivers.
			ip.PacketsSent.Value(),          // OutRequests.
			ip.OutgoingPacketErrors.Value(), // OutDiscards.
			0,                               // Ip/OutNoRoutes.
			0,                               // Support Ip/ReasmTimeout.
			0,                               // Support Ip/ReasmReqds.
			0,                               // Support Ip/ReasmOKs.
			0,                               // Support Ip/ReasmFails.
			0,                               // Support Ip/FragOKs.
			0,                               // Support Ip/FragFails.
			0,                               // Support Ip/FragCreates.
		}
	case *inet.StatSNMPICMP:
		in := netStats.ICMP.V4.PacketsReceived.ICMPv4PacketStats
		out := netStats.ICMP.V4.PacketsSent.ICMPv4PacketStats
		// TODO(gvisor.dev/issue/969) Support stubbed stats.
		*stats = inet.StatSNMPICMP{
			0, // Icmp/InMsgs.
			Metrics.ICMP.V4.PacketsSent.Dropped.Value(), // InErrors.
			0,                         // Icmp/InCsumErrors.
			in.DstUnreachable.Value(), // InDestUnreachs.
			in.TimeExceeded.Value(),   // InTimeExcds.
			in.ParamProblem.Value(),   // InParmProbs.
			in.SrcQuench.Value(),      // InSrcQuenchs.
			in.Redirect.Value(),       // InRedirects.
			in.EchoRequest.Value(),    // InEchos.
			in.EchoReply.Value(),      // InEchoReps.
			in.Timestamp.Value(),      // InTimestamps.
			in.TimestampReply.Value(), // InTimestampReps.
			in.InfoRequest.Value(),    // InAddrMasks.
			in.InfoReply.Value(),      // InAddrMaskReps.
			0,                         // Icmp/OutMsgs.
			Metrics.ICMP.V4.PacketsReceived.Invalid.Value(), // OutErrors.
			out.DstUnreachable.Value(),                      // OutDestUnreachs.
			out.TimeExceeded.Value(),                        // OutTimeExcds.
			out.ParamProblem.Value(),                        // OutParmProbs.
			out.SrcQuench.Value(),                           // OutSrcQuenchs.
			out.Redirect.Value(),                            // OutRedirects.
			out.EchoRequest.Value(),                         // OutEchos.
			out.EchoReply.Value(),                           // OutEchoReps.
			out.Timestamp.Value(),                           // OutTimestamps.
			out.TimestampReply.Value(),                      // OutTimestampReps.
			out.InfoRequest.Value(),                         // OutAddrMasks.
			out.InfoReply.Value(),                           // OutAddrMaskReps.
		}
	case *inet.StatSNMPTCP:
		tcp := netStats.TCP
		// RFC 2012 (updates 1213):  SNMPv2-MIB-TCP.
		*stats = inet.StatSNMPTCP{
			1,                                     // RtoAlgorithm.
			200,                                   // RtoMin.
			120000,                                // RtoMax.
			(1<<64 - 1),                           // MaxConn.
			tcp.ActiveConnectionOpenings.Value(),  // ActiveOpens.
			tcp.PassiveConnectionOpenings.Value(), // PassiveOpens.
			tcp.FailedConnectionAttempts.Value(),  // AttemptFails.
			tcp.EstablishedResets.Value(),         // EstabResets.
			tcp.CurrentEstablished.Value(),        // CurrEstab.
			tcp.ValidSegmentsReceived.Value(),     // InSegs.
			tcp.SegmentsSent.Value(),              // OutSegs.
			tcp.Retransmits.Value(),               // RetransSegs.
			tcp.InvalidSegmentsReceived.Value(),   // InErrs.
			tcp.ResetsSent.Value(),                // OutRsts.
			tcp.ChecksumErrors.Value(),            // InCsumErrors.
		}
	case *inet.StatSNMPUDP:
		udp := netStats.UDP
		// TODO(gvisor.dev/issue/969) Support stubbed stats.
		*stats = inet.StatSNMPUDP{
			udp.PacketsReceived.Value(),     // InDatagrams.
			udp.UnknownPortErrors.Value(),   // NoPorts.
			0,                               // Udp/InErrors.
			udp.PacketsSent.Value(),         // OutDatagrams.
			udp.ReceiveBufferErrors.Value(), // RcvbufErrors.
			0,                               // Udp/SndbufErrors.
			udp.ChecksumErrors.Value(),      // Udp/InCsumErrors.
			0,                               // Udp/IgnoredMulti.
		}
	default:
		return syserr.ErrEndpointOperation.ToError()
	}
	return nil
}

// Stats implements inet.Stack.Stats.
func (s *Stack) Stats() tcpip.Stats {
	return s.Stack.Stats()
}

// RouteTable implements inet.Stack.RouteTable.
func (s *Stack) RouteTable() []inet.Route {
	var routeTable []inet.Route

	for _, rt := range s.Stack.GetRouteTable() {
		if r, ok := makeInetRoute(rt); ok {
			routeTable = append(routeTable, r)
		}
	}

	// netstack keeps routes in longest-prefix-first lookup order, but
	// userspace (e.g. `ip route | awk`) relies on the order in which Linux
	// dumps its FIB. The sort is stable to preserve the relative order of
	// routes to the same destination.
	slices.SortStableFunc(routeTable, compareRouteDumpOrder)
	return routeTable
}

// MulticastGroups implements inet.Stack.MulticastGroups.
func (s *Stack) MulticastGroups(family int) map[int32][]inet.MulticastGroup {
	var protocol tcpip.NetworkProtocolNumber
	switch family {
	case linux.AF_INET:
		protocol = ipv4.ProtocolNumber
	case linux.AF_INET6:
		protocol = ipv6.ProtocolNumber
	default:
		return nil
	}
	groups := make(map[int32][]inet.MulticastGroup)
	for nicID, joined := range s.Stack.JoinedGroups(protocol) {
		for addr, users := range joined {
			groups[int32(nicID)] = append(groups[int32(nicID)], inet.MulticastGroup{
				Addr:  slices.Clone(addr.AsSlice()),
				Users: users,
			})
		}
	}
	return groups
}

// makeInetRoute converts a netstack route to the form reported by RTM_GETROUTE.
func makeInetRoute(rt tcpip.Route) (inet.Route, bool) {
	if useXplatRoutes {
		return makeInetRouteXplat(rt)
	}
	var family uint8
	switch rt.Destination.Addr().BitLen() {
	case header.IPv4AddressSizeBits:
		family = linux.AF_INET
	case header.IPv6AddressSizeBits:
		family = linux.AF_INET6
	default:
		log.Warningf("Unknown network protocol in route %+v", rt)
		return inet.Route{}, false
	}

	dstAddr := rt.Destination.Addr()
	return inet.Route{
		Family: family,
		DstLen: uint8(rt.Destination.Bits()), // The CIDR prefix for the destination.

		// Always return unspecified protocol since we have no notion of
		// protocol for routes.
		Protocol: linux.RTPROT_UNSPEC,
		// Set statically to LINK scope for now.
		//
		// TODO(gvisor.dev/issue/595): Set scope for routes.
		Scope: linux.RT_SCOPE_LINK,
		Type:  linux.RTN_UNICAST,

		DstAddr:         dstAddr.AsSlice(),
		OutputInterface: int32(rt.NIC),
		GatewayAddr:     rt.Gateway.AsSlice(),
	}, true
}

// compareRouteDumpOrder orders routes as Linux dumps them:
//   - IPv4 before IPv6 (net/core/rtnetlink.c:rtnl_dump_all).
//   - IPv4 routes by ascending destination, longer prefixes first for equal
//     destinations (net/ipv4/fib_trie.c:fib_table_dump).
//   - IPv6 routes in fib6 tree post-order, so a route precedes any route
//     whose prefix contains it (net/ipv6/ip6_fib.c:fib6_walk_continue).
func compareRouteDumpOrder(a, b inet.Route) int {
	if a.Family != b.Family {
		return cmp.Compare(a.Family, b.Family)
	}
	bits := header.IPv4AddressSizeBits
	if a.Family == linux.AF_INET6 {
		bits = int(min(a.DstLen, b.DstLen))
	}
	if c := comparePrefix(a.DstAddr, b.DstAddr, bits); c != 0 {
		return c
	}
	return cmp.Compare(b.DstLen, a.DstLen)
}

// comparePrefix compares the leading bits of a and b.
func comparePrefix(a, b []byte, bits int) int {
	n := bits / 8
	if c := bytes.Compare(a[:n], b[:n]); c != 0 {
		return c
	}
	if rem := bits % 8; rem != 0 {
		mask := byte(0xff) << (8 - rem)
		return cmp.Compare(a[n]&mask, b[n]&mask)
	}
	return 0
}

// localRoute constructs a local route from the netlink message.
func (s *Stack) localRoute(msg *nlmsg.Message) (tcpip.Route, *syserr.Error) {
	var rtMsg linux.RouteMessage
	attrs, ok := msg.GetData(&rtMsg)
	if !ok {
		return tcpip.Route{}, syserr.ErrInvalidArgument
	}

	var dst, src, gateway []byte
	var nic int32

	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return tcpip.Route{}, syserr.ErrInvalidArgument
		}
		attrs = rest

		switch ahdr.Type {
		case linux.RTA_DST:
			if len(value) < 1 {
				return tcpip.Route{}, syserr.ErrInvalidArgument
			}
			dst = value
		case linux.RTA_SRC:
			if len(value) < 1 {
				return tcpip.Route{}, syserr.ErrInvalidArgument
			}
			src = value
		case linux.RTA_OIF:
			oif := nlmsg.BytesView(value)
			outputInterface, ok := oif.Int32()
			if !ok {
				return tcpip.Route{}, syserr.ErrInvalidArgument
			}
			if _, exist := s.Interfaces()[outputInterface]; !exist {
				return tcpip.Route{}, syserr.ErrNoDevice
			}
			nic = outputInterface
		case linux.RTA_GATEWAY:
			if len(value) < 1 {
				return tcpip.Route{}, syserr.ErrInvalidArgument
			}
			gateway = value
		case linux.RTA_PRIORITY:
		default:
			log.Warningf("Unknown attribute: %v", ahdr.Type)
			return tcpip.Route{}, syserr.ErrNotSupported
		}
	}
	// When no destination address is provided, the new route might be the default route.
	var dest netip.Prefix
	switch rtMsg.Family {
	case linux.AF_INET:
		dest = header.IPv4EmptySubnet
	case linux.AF_INET6:
		dest = header.IPv6EmptySubnet
	default:
		return tcpip.Route{}, syserr.ErrNotSupported
	}
	if msg.Header().Type == linux.RTM_NEWROUTE {
		switch rtMsg.Type {
		case linux.RTN_UNICAST:
		case linux.RTN_UNSPEC:
			if rtMsg.Family == linux.AF_INET {
				return tcpip.Route{}, syserr.ErrInvalidArgument
			}
		case linux.RTN_BLACKHOLE, linux.RTN_UNREACHABLE, linux.RTN_PROHIBIT, linux.RTN_THROW, linux.RTN_NAT, linux.RTN_XRESOLVE:
			if rtMsg.Family == linux.AF_INET && (gateway != nil || nic != 0) {
				return tcpip.Route{}, syserr.ErrInvalidArgument
			}
			return tcpip.Route{}, syserr.ErrNotSupported
		case linux.RTN_LOCAL, linux.RTN_BROADCAST, linux.RTN_ANYCAST, linux.RTN_MULTICAST:
			return tcpip.Route{}, syserr.ErrNotSupported
		default:
			return tcpip.Route{}, syserr.ErrInvalidArgument
		}
	}
	addressSize := dest.Addr().BitLen() / 8
	if gateway != nil {
		if len(gateway) < addressSize {
			return tcpip.Route{}, syserr.ErrRange
		}
		gateway = gateway[:addressSize]
	} else if dst == nil && nic == 0 && msg.Header().Type == linux.RTM_NEWROUTE {
		return tcpip.Route{}, syserr.ErrNoDevice
	}
	if dst != nil {
		var padded [16]byte
		if copy(padded[:addressSize], dst)*8 < int(rtMsg.DstLen) {
			return tcpip.Route{}, syserr.ErrInvalidArgument
		}
		addr, ok := netip.AddrFromSlice(padded[:addressSize])
		if !ok {
			return tcpip.Route{}, syserr.ErrInvalidArgument
		}
		dest = netip.PrefixFrom(addr, int(rtMsg.DstLen)).Masked()
	}

	localRoute := tcpip.Route{
		Destination: dest,
		NIC:         tcpip.NICID(nic),
	}
	if addr, ok := netip.AddrFromSlice(gateway); ok {
		localRoute.Gateway = addr
	}

	if addr, ok := netip.AddrFromSlice(src); ok {
		localRoute.SourceHint = addr
	}

	return localRoute, nil
}

// RemoveRoute implements inte.Stack.RemoveRoute.
func (s *Stack) RemoveRoute(ctx context.Context, msg *nlmsg.Message) *syserr.Error {
	if useXplatRoutes {
		return s.removeRouteXplat(ctx, msg)
	}
	localRoute, err := s.localRoute(msg)
	if err != nil {
		return err
	}
	found := false
	var removedRoute tcpip.Route
	if removed := s.Stack.RemoveRoutes(func(rt tcpip.Route) bool {
		// Like Linux, remove only the first matching route.
		if found {
			return false
		}
		// Both gateway and NIC are compared with existing routes
		// only when they are present in the netlink message.
		if localRoute.Gateway.IsValid() && localRoute.Gateway != rt.Gateway {
			return false
		}
		if localRoute.NIC > 0 && localRoute.NIC != rt.NIC {
			return false
		}
		found = rt.Destination == localRoute.Destination
		if found {
			removedRoute = rt
		}
		return found
	}); removed == 0 {
		return syserr.ErrNoProcess
	}
	s.sendRouteEvent(ctx, removedRoute, false /* added */, 0)
	return nil
}

// NewRoute implements inet.Stack.NewRoute.
func (s *Stack) NewRoute(ctx context.Context, msg *nlmsg.Message) *syserr.Error {
	if useXplatRoutes {
		return s.newRouteXplat(ctx, msg)
	}
	localRoute, err := s.localRoute(msg)
	if err != nil {
		return err
	}
	if err := s.checkGateway(msg, &localRoute); err != nil {
		return err
	}
	found := false
	sameDst := false
	for _, rt := range s.Stack.GetRouteTable() {
		if rt.Destination == localRoute.Destination {
			sameDst = true
		}
		if localRoute.Equal(rt) {
			found = true
			break
		}
	}
	flags := msg.Header().Flags
	switch {
	case !found && flags&linux.NLM_F_CREATE == linux.NLM_F_CREATE:
		s.Stack.AddRoute(localRoute)
	case found && flags&linux.NLM_F_REPLACE != linux.NLM_F_REPLACE:
		return syserr.ErrExists
	}
	replace := flags&linux.NLM_F_REPLACE == linux.NLM_F_REPLACE
	if replace {
		s.Stack.ReplaceRoute(localRoute)
	}
	switch {
	case found && replace:
		s.sendRouteEvent(ctx, localRoute, true /* added */, linux.NLM_F_REPLACE)
	case !found && (replace || flags&linux.NLM_F_CREATE == linux.NLM_F_CREATE):
		s.sendRouteEvent(ctx, localRoute, true /* added */, newRouteFlags(localRoute, sameDst, flags))
	}
	return nil
}

// newRouteFlags returns the nlmsg_flags of the RTM_NEWROUTE notification for
// rt, which was just added. reqFlags are the flags of the request that added
// it. sameDst is whether another route to the same destination already
// existed.
//
// As in fib_table_insert() and fib6_add_rt2node(), NLM_F_EXCL is reported
// only if no other route to the destination existed. NLM_F_APPEND is reported
// if it was requested and, for IPv4, another route to the destination existed.
func newRouteFlags(rt tcpip.Route, sameDst bool, reqFlags uint16) uint16 {
	flags := uint16(linux.NLM_F_CREATE)
	if !sameDst {
		flags |= linux.NLM_F_EXCL
	}
	v4 := rt.Destination.Addr().Is4()
	if reqFlags&linux.NLM_F_APPEND != 0 && (sameDst || !v4) {
		flags |= linux.NLM_F_APPEND
	}
	return flags
}

func (s *Stack) checkGateway(msg *nlmsg.Message, route *tcpip.Route) *syserr.Error {
	if useXplatRoutes {
		return s.checkGatewayXplat(msg, route)
	}
	var rtMsg linux.RouteMessage
	if _, ok := msg.GetData(&rtMsg); !ok {
		return syserr.ErrInvalidArgument
	}
	gw := route.Gateway
	if !gw.IsValid() || gw.IsUnspecified() || header.IsV6LinkLocalUnicastAddress(gw) || rtMsg.Flags&linux.RTNH_F_ONLINK != 0 {
		return nil
	}
	for _, rt := range s.Stack.GetRouteTable() {
		if (!rt.Gateway.IsValid() || rt.Gateway.IsUnspecified()) && (route.NIC == 0 || rt.NIC == route.NIC) && rt.Destination.Contains(gw) {
			route.NIC = rt.NIC
			return nil
		}
	}
	nics := s.Stack.NICInfo()
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		if route.NIC != 0 && id != route.NIC {
			continue
		}
		for _, a := range nics[id].ProtocolAddresses {
			if subnet := a.AddressWithPrefix.Masked(); subnet.Contains(gw) {
				route.NIC = id
				return nil
			}
		}
	}
	if rtMsg.Family == linux.AF_INET6 {
		return syserr.ErrHostUnreachable
	}
	return syserr.ErrNetworkUnreachable
}

// IPTables returns the stack's iptables.
func (s *Stack) IPTables() (*stack.IPTables, error) {
	return s.Stack.IPTables(), nil
}

// Pause implements inet.Stack.Pause.
func (s *Stack) Pause() {
	s.Stack.Pause()
}

// Restore implements inet.Stack.Restore.
func (s *Stack) Restore() {
	s.Stack.Restore()
}

// ResetConfig implements inet.Stack.ResetConfig.
func (s *Stack) ResetConfig() {
	s.Stack.ResetConfig()
}

// ReplaceConfig replaces config in the loaded stack.
func (s *Stack) ReplaceConfig(st inet.Stack) {
	if _, ok := st.(*Stack); !ok {
		panic("netstack.Stack cannot be nil when netstack s/r is enabled")
	}
	s.Stack.ReplaceConfig(st.(*Stack).Stack)
}

// Resume implements inet.Stack.Resume.
func (s *Stack) Resume() {
	s.Stack.Resume()
}

// RegisteredEndpoints implements inet.Stack.RegisteredEndpoints.
func (s *Stack) RegisteredEndpoints() []stack.TransportEndpoint {
	return s.Stack.RegisteredEndpoints()
}

// CleanupEndpoints implements inet.Stack.CleanupEndpoints.
func (s *Stack) CleanupEndpoints() []stack.TransportEndpoint {
	return s.Stack.CleanupEndpoints()
}

// RestoreCleanupEndpoints implements inet.Stack.RestoreCleanupEndpoints.
func (s *Stack) RestoreCleanupEndpoints(es []stack.TransportEndpoint) {
	s.Stack.RestoreCleanupEndpoints(es)
}

// Forwarding implements inet.Stack.Forwarding.
func (s *Stack) Forwarding(protocol tcpip.NetworkProtocolNumber) bool {
	return s.Stack.ForwardingDefault(protocol)
}

// SetForwarding implements inet.Stack.SetForwarding.
func (s *Stack) SetForwarding(protocol tcpip.NetworkProtocolNumber, enable bool) error {
	if err := s.Stack.SetForwardingDefaultAndAllNICs(protocol, enable); err != nil {
		return fmt.Errorf("SetForwardingDefaultAndAllNICs(%d, %t): %s", protocol, enable, err)
	}
	return nil
}

// GetAllowExternalLoopbackTraffic implements inet.Stack.GetAllowExternalLoopbackTraffic.
func (s *Stack) GetAllowExternalLoopbackTraffic(protocol tcpip.NetworkProtocolNumber) (bool, error) {
	var opt tcpip.AllowExternalLoopbackTrafficOption
	if err := s.Stack.NetworkProtocolOption(protocol, &opt); err != nil {
		return false, fmt.Errorf("NetworkProtocolOption(%d, ...): %s", protocol, err)
	}
	return bool(opt), nil
}

// SetAllowExternalLoopbackTraffic implements inet.Stack.SetAllowExternalLoopbackTraffic.
func (s *Stack) SetAllowExternalLoopbackTraffic(protocol tcpip.NetworkProtocolNumber, enable bool) error {
	opt := tcpip.AllowExternalLoopbackTrafficOption(enable)
	if err := s.Stack.SetNetworkProtocolOption(protocol, &opt); err != nil {
		return fmt.Errorf("SetNetworkProtocolOption(%d, &%t): %s", protocol, enable, err)
	}
	return nil
}

// PortRange implements inet.Stack.PortRange.
func (s *Stack) PortRange() (uint16, uint16) {
	return s.Stack.PortRange()
}

// SetPortRange implements inet.Stack.SetPortRange.
func (s *Stack) SetPortRange(start uint16, end uint16) error {
	return syserr.TranslateNetstackError(s.Stack.SetPortRange(start, end)).ToError()
}

// SetRemoveConf implements inet.Stack.SetRemoveConf.
func (s *Stack) SetRemoveConf(removeConf bool) {
	s.Stack.SetRemoveConf(removeConf)
}

// GetRemoveConf implements inet.Stack.GetRemoveConf.
func (s *Stack) GetRemoveConf() bool {
	return s.Stack.GetRemoveConf()
}
