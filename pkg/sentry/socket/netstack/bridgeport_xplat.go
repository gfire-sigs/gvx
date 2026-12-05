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
// IFLA_INFO_SLAVE_DATA for a bridge port without mutating stack state. As in
// Linux net/bridge/br_netlink.c:br_set_port_flag, any non-zero byte turns the
// boolean flag on.
func parseBridgePortInfo(protinfo nlmsg.BytesView) (bridgePortUpdate, *syserr.Error) {
	attrs, ok := nlmsg.AttrsView(protinfo).Parse()
	if !ok {
		return bridgePortUpdate{}, syserr.ErrInvalidArgument
	}
	u := bridgePortUpdate{present: true}
	for t, v := range attrs {
		switch t & linux.NLA_TYPE_MASK {
		case linux.IFLA_BRPORT_MODE:
			if len(v) != 1 {
				return bridgePortUpdate{}, syserr.ErrInvalidArgument
			}
			u.setHairpin = true
			u.hairpin = v[0] != 0
		case linux.IFLA_BRPORT_ISOLATED:
			if len(v) != 1 {
				return bridgePortUpdate{}, syserr.ErrInvalidArgument
			}
			u.setIsolated = true
			u.isolated = v[0] != 0
		default:
			return bridgePortUpdate{}, syserr.ErrNotSupported
		}
	}
	return u, nil
}

// parseBridgeSlaveInfo validates IFLA_LINKINFO for bridge slave attributes
// (IFLA_INFO_SLAVE_KIND and IFLA_INFO_SLAVE_DATA). It ignores IFLA_INFO_KIND
// and IFLA_INFO_DATA so RTM_NEWLINK link creation paths that pass linkAttrs
// through setLinkLocked succeed unchanged, and rejects unknown IFLA_INFO_*
// attributes with EOPNOTSUPP.
func parseBridgeSlaveInfo(linkInfo nlmsg.BytesView) (bridgePortUpdate, *syserr.Error) {
	infoAttrs, ok := nlmsg.AttrsView(linkInfo).Parse()
	if !ok {
		return bridgePortUpdate{}, syserr.ErrInvalidArgument
	}
	var (
		hasSlaveKind bool
		slaveKind    string
		hasSlaveData bool
		slaveData    nlmsg.BytesView
	)
	for attr, val := range infoAttrs {
		switch attr {
		case linux.IFLA_INFO_KIND, linux.IFLA_INFO_DATA, linux.IFLA_INFO_DATA | linux.NLA_F_NESTED:
		case linux.IFLA_INFO_SLAVE_KIND:
			hasSlaveKind = true
			slaveKind = val.String()
		case linux.IFLA_INFO_SLAVE_DATA, linux.IFLA_INFO_SLAVE_DATA | linux.NLA_F_NESTED:
			hasSlaveData = true
			slaveData = val
		default:
			return bridgePortUpdate{}, syserr.ErrNotSupported
		}
	}
	if !hasSlaveKind && !hasSlaveData {
		return bridgePortUpdate{}, nil
	}
	if hasSlaveKind && slaveKind != "bridge" {
		return bridgePortUpdate{}, syserr.ErrNotSupported
	}
	if hasSlaveData {
		return parseBridgePortInfo(slaveData)
	}
	return bridgePortUpdate{present: true}, nil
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
