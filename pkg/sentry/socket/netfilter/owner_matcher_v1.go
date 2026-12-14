// Copyright 2023 The gVisor Authors.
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

package netfilter

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() {
	registerMatchMaker(ownerMarshalerV1{})
}

// ownerMarshalerV1 implements matchMaker for owner matching.
type ownerMarshalerV1 struct{}

// name implements matchMaker.name.
func (ownerMarshalerV1) name() string {
	return matcherNameOwner
}

func (ownerMarshalerV1) revision() uint8 {
	return 1
}

// marshal implements matchMaker.marshal.
func (ownerMarshalerV1) marshal(mr matcher) []byte {
	matcher := mr.(*OwnerMatcherV1)
	ownerInfo := linux.XTOwnerMatchInfo{
		UIDMin: uint32(matcher.uid),
		UIDMax: uint32(matcher.uid),
		GIDMin: uint32(matcher.gid),
		GIDMax: uint32(matcher.gid),
		Match:  matcher.match,
		Invert: matcher.invert,
	}
	buf := marshal.Marshal(&ownerInfo)
	return marshalEntryMatch(matcherNameOwner, buf)
}

// unmarshal implements matchMaker.unmarshal.
func (ownerMarshalerV1) unmarshal(mapper IDMapper, _ *stack.Stack, buf []byte, filter stack.IPHeaderFilter) (stack.Matcher, error) {
	if len(buf) < linux.SizeOfXTOwnerMatchInfo {
		return nil, fmt.Errorf("buf has insufficient size for owner match: %d", len(buf))
	}

	// For alignment reasons, the match's total size may
	// exceed what's strictly necessary to hold matchData.
	var matchData linux.XTOwnerMatchInfo
	matchData.UnmarshalUnsafe(buf)
	nflog("parsed XTOwnerMatchInfo: %+v", matchData)

	if matchData.Match&^linux.XT_OWNER_MASK != 0 {
		return nil, fmt.Errorf("unknown owner match flags: %#x", matchData.Match)
	}
	if matchData.Match&linux.XT_OWNER_SUPPL_GROUPS != 0 {
		return nil, fmt.Errorf("owner match doesn't support --suppl-groups")
	}

	if matchData.UIDMin != matchData.UIDMax {
		nflog("owner v1 doesn't support differing UID min/max")
	}
	if matchData.GIDMin != matchData.GIDMax {
		nflog("owner v1 doesn't support differing GID min/max")
	}
	owner := OwnerMatcherV1{
		uid:    mapper.MapToKUID(auth.UID(matchData.UIDMin)),
		gid:    mapper.MapToKGID(auth.GID(matchData.GIDMin)),
		match:  matchData.Match,
		invert: matchData.Invert,
	}
	return &owner, nil
}

// OwnerMatcherV1 matches against a UID, a GID and whether the packet has a
// socket.
type OwnerMatcherV1 struct {
	uid    auth.KUID
	gid    auth.KGID
	match  uint8
	invert uint8
}

// name implements matcher.name.
func (*OwnerMatcherV1) name() string {
	return matcherNameOwner
}

func (*OwnerMatcherV1) revision() uint8 {
	return 1
}

// Match implements Matcher.Match.
func (om *OwnerMatcherV1) Match(hook stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	if !ownerSupportsHook(hook) {
		return false, true
	}
	if pkt.NetworkPacketInfo.IsForwardedPacket {
		return om.match^om.invert == 0, false
	}
	if om.match&om.invert&linux.XT_OWNER_SOCKET != 0 {
		return false, false
	}
	// Treat a local packet with no owner, like a RST that the stack sends
	// for a closed port, as having a socket with no UID or GID. Linux does
	// the same for an IPv4 RST.
	if pkt.Owner == nil {
		return (om.match^om.invert)&(linux.XT_OWNER_UID|linux.XT_OWNER_GID) == 0, false
	}
	if om.match&linux.XT_OWNER_UID != 0 {
		matches := auth.KUID(pkt.Owner.KUID()) == om.uid
		if matches == (om.invert&linux.XT_OWNER_UID != 0) {
			return false, false
		}
	}
	if om.match&linux.XT_OWNER_GID != 0 {
		matches := auth.KGID(pkt.Owner.KGID()) == om.gid
		if matches == (om.invert&linux.XT_OWNER_GID != 0) {
			return false, false
		}
	}
	return true, false
}
