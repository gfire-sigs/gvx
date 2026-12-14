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

package netbackend

import (
	"fmt"
	"net/netip"
	"slices"
)

// isolateLANRanges are the blocks that hold every IsolateLANAllow prefix: the
// ranges that netip.Addr.IsPrivate reports, from RFC 1918 and RFC 4193.
var isolateLANRanges = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// ValidateIsolateLANAllow reports why prefixes cannot be NATConfig.IsolateLANAllow.
// Each prefix must be valid and canonical, with no host bits set. An IPv4
// prefix must not use the IPv4-mapped IPv6 form. Each prefix must lie wholly
// inside one private range. No prefix may overlap the guest network
// 10.0.2.0/24, which holds the host gateway, the virtual resolver, and the guest.
func ValidateIsolateLANAllow(prefixes []netip.Prefix) error {
	guestNetwork := defaultNATGuestIPv4.Masked()
	for _, p := range prefixes {
		var reason string
		switch {
		case !p.IsValid():
			reason = "is not a valid prefix"
		case p.Addr().Is4In6():
			reason = "is an IPv4 prefix written as IPv6; write it as IPv4"
		case p != p.Masked():
			reason = "has host bits set; write it as " + p.Masked().String()
		case !slices.ContainsFunc(isolateLANRanges[:], func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) }):
			reason = "is not inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, or fc00::/7"
		case p.Overlaps(guestNetwork):
			reason = "overlaps the guest network " + guestNetwork.String() + ", which holds the host gateway and the virtual resolver"
		default:
			continue
		}
		return fmt.Errorf("netbackend: IsolateLANAllow prefix %s %s", p, reason)
	}
	return nil
}

// isolateLANAllows reports whether prefixes list addr. The caller passes an
// unmapped address without a zone.
func isolateLANAllows(prefixes []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}
