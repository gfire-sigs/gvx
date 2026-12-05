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

package netstack

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
)

// bridgePortUpdate holds validated bridge port attribute updates parsed from
// IFLA_PROTINFO or IFLA_INFO_SLAVE_DATA.
type bridgePortUpdate struct {
	present     bool
	setIsolated bool
	isolated    bool
	setHairpin  bool
	hairpin     bool
}

// lookupNestedAttr looks up typ with or without the NLA_F_NESTED bit.
func lookupNestedAttr(attrs map[uint16]nlmsg.BytesView, typ uint16) (nlmsg.BytesView, bool) {
	if v, ok := attrs[typ]; ok {
		return v, true
	}
	v, ok := attrs[typ|linux.NLA_F_NESTED]
	return v, ok
}

// parseBridgePortInfo validates the nested attributes of IFLA_PROTINFO or
// IFLA_INFO_SLAVE_DATA sequentially in wire order (last attribute wins,
// matching Linux nla_parse) without mutating stack state. As in Linux
// net/bridge/br_netlink.c:br_set_port_flag, any non-zero byte enables the flag.
func parseBridgePortInfo(protinfo nlmsg.BytesView) (bridgePortUpdate, *syserr.Error) {
	view := nlmsg.AttrsView(protinfo)
	u := bridgePortUpdate{present: true}
	for !view.Empty() {
		ahdr, val, rest, ok := view.ParseFirst()
		if !ok {
			return bridgePortUpdate{}, syserr.ErrInvalidArgument
		}
		view = rest
		switch ahdr.Type & linux.NLA_TYPE_MASK {
		case linux.IFLA_BRPORT_MODE:
			if len(val) != 1 {
				return bridgePortUpdate{}, syserr.ErrInvalidArgument
			}
			u.setHairpin = true
			u.hairpin = val[0] != 0
		case linux.IFLA_BRPORT_ISOLATED:
			if len(val) != 1 {
				return bridgePortUpdate{}, syserr.ErrInvalidArgument
			}
			u.setIsolated = true
			u.isolated = val[0] != 0
		default:
			return bridgePortUpdate{}, syserr.ErrNotSupported
		}
	}
	return u, nil
}

// parsedLinkInfo holds bridge slave updates and optional raw IFLA_INFO_DATA
// extracted sequentially from IFLA_LINKINFO.
type parsedLinkInfo struct {
	portUpdate  bridgePortUpdate
	hasInfoData bool
	infoData    nlmsg.BytesView
}

// parseLinkInfo validates IFLA_LINKINFO sequentially in wire order. It extracts
// bridge slave attributes (IFLA_INFO_SLAVE_KIND and IFLA_INFO_SLAVE_DATA) and
// optional IFLA_INFO_DATA while rejecting unknown IFLA_INFO_* attributes with
// EOPNOTSUPP.
func parseLinkInfo(linkInfo nlmsg.BytesView) (parsedLinkInfo, *syserr.Error) {
	view := nlmsg.AttrsView(linkInfo)
	var (
		hasSlaveKind bool
		slaveKind    string
		hasSlaveData bool
		slaveData    nlmsg.BytesView
		res          parsedLinkInfo
	)
	for !view.Empty() {
		ahdr, val, rest, ok := view.ParseFirst()
		if !ok {
			return parsedLinkInfo{}, syserr.ErrInvalidArgument
		}
		view = rest
		switch ahdr.Type {
		case linux.IFLA_INFO_KIND:
		case linux.IFLA_INFO_DATA, linux.IFLA_INFO_DATA | linux.NLA_F_NESTED:
			res.hasInfoData = true
			res.infoData = nlmsg.BytesView(val)
		case linux.IFLA_INFO_SLAVE_KIND:
			hasSlaveKind = true
			bv := nlmsg.BytesView(val)
			slaveKind = bv.String()
		case linux.IFLA_INFO_SLAVE_DATA, linux.IFLA_INFO_SLAVE_DATA | linux.NLA_F_NESTED:
			hasSlaveData = true
			slaveData = nlmsg.BytesView(val)
		default:
			return parsedLinkInfo{}, syserr.ErrNotSupported
		}
	}
	if !hasSlaveKind && !hasSlaveData {
		return res, nil
	}
	if hasSlaveKind && slaveKind != "bridge" {
		return parsedLinkInfo{}, syserr.ErrNotSupported
	}
	if hasSlaveData {
		u, err := parseBridgePortInfo(slaveData)
		if err != nil {
			return parsedLinkInfo{}, err
		}
		res.portUpdate = u
	} else {
		res.portUpdate = bridgePortUpdate{present: true}
	}
	return res, nil
}

// mergeBridgePortUpdate combines updates from IFLA_PROTINFO and
// IFLA_INFO_SLAVE_DATA in deterministic order (prot first, then slave).
func mergeBridgePortUpdate(prot, slave bridgePortUpdate) bridgePortUpdate {
	out := prot
	if slave.present {
		out.present = true
	}
	if slave.setIsolated {
		out.setIsolated = true
		out.isolated = slave.isolated
	}
	if slave.setHairpin {
		out.setHairpin = true
		out.hairpin = slave.hairpin
	}
	return out
}

// applyBridgePortUpdate applies validated bridge port flags to NIC id and
// reports whether any port flag changed.
func (s *Stack) applyBridgePortUpdate(id tcpip.NICID, u bridgePortUpdate) (bool, *syserr.Error) {
	changed, err := s.Stack.SetBridgePortFlags(id, u.setIsolated, u.isolated, u.setHairpin, u.hairpin)
	if err != nil {
		return false, syserr.TranslateNetstackError(err)
	}
	return changed, nil
}

// BridgePortFlags returns the isolated and hairpin flags for bridge port id.
// ok is false when id is not enslaved to a bridge.
func (s *Stack) BridgePortFlags(id int32) (isolated, hairpin, ok bool) {
	return s.Stack.BridgePortFlags(tcpip.NICID(id))
}

// preValidateVethPeerAttrs checks peer attributes for a new veth before the
// first veth end is created or announced so malformed peer specs fail cleanly.
func (s *Stack) preValidateVethPeerAttrs(peerName string, peerAttrs map[uint16]nlmsg.BytesView) *syserr.Error {
	if peerAttrs == nil {
		return nil
	}
	if v, ok := peerAttrs[linux.IFLA_IFNAME]; ok && v.String() == "" {
		return syserr.ErrInvalidArgument
	}
	if v, ok := peerAttrs[linux.IFLA_ADDRESS]; ok && len(v) != tcpip.LinkAddressSize {
		return syserr.ErrInvalidArgument
	}
	if v, ok := peerAttrs[linux.IFLA_MTU]; ok {
		mtu, ok := v.Uint32()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		if mtu < ethernetMinMTU || mtu > ethernetMaxMTU {
			return syserr.ErrInvalidOptionValue
		}
	}
	var protUpdate, slaveUpdate bridgePortUpdate
	if v, ok := lookupNestedAttr(peerAttrs, linux.IFLA_PROTINFO); ok {
		var err *syserr.Error
		if protUpdate, err = parseBridgePortInfo(v); err != nil {
			return err
		}
	}
	if v, ok := lookupNestedAttr(peerAttrs, linux.IFLA_LINKINFO); ok {
		parsed, err := parseLinkInfo(v)
		if err != nil {
			return err
		}
		slaveUpdate = parsed.portUpdate
	}
	portUpdate := mergeBridgePortUpdate(protUpdate, slaveUpdate)

	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	if peerName != "" && s.Stack.HasNICName(peerName) {
		return syserr.ErrDuplicateNICID
	}
	willBeBridgePort := false
	if v, ok := peerAttrs[linux.IFLA_MASTER]; ok {
		master, ok := v.Uint32()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		if master != 0 {
			var err tcpip.Error
			willBeBridgePort, err = s.Stack.ValidateCoordinatorTarget(tcpip.NICID(master))
			if err != nil {
				return syserr.TranslateNetstackError(err)
			}
		}
	}
	if portUpdate.present && !willBeBridgePort {
		return syserr.ErrNotSupported
	}
	return nil
}
