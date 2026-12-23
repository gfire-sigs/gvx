//go:build linux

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

// Package egressfilter validates outbound traffic destinations for netgofer,
// enforcing invariants such as loopback, multicast, link-local, broadcast,
// and host network interface protection.
package egressfilter

import (
	"fmt"
	"net"
	"net/netip"
)

var (
	ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	// ipv4CurrentNetwork is 0.0.0.0/8, the "this network" block.
	ipv4CurrentNetwork = netip.PrefixFrom(netip.IPv4Unspecified(), 8)
)

// Options configures an egress Filter.
type Options struct {
	// AllowLoopback determines whether destinations on loopback addresses
	// (127.0.0.0/8 and ::1) are permitted.
	AllowLoopback bool

	// LocalAddrs overrides the set of host interface addresses rejected by the
	// filter. If nil, New queries the host network interfaces using
	// net.InterfaceAddrs(). This query must be performed before seccomp filters
	// are installed.
	LocalAddrs []netip.Addr
}

// Filter validates whether a destination is permitted for outbound traffic.
type Filter struct {
	allowLoopback bool
	localAddrs    map[netip.Addr]struct{}
}

// New creates a new Filter with the given options.
func New(opts Options) (*Filter, error) {
	localAddrs := make(map[netip.Addr]struct{})
	if opts.LocalAddrs != nil {
		for _, ip := range opts.LocalAddrs {
			recordLocalIP(localAddrs, ip)
		}
	} else {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return nil, fmt.Errorf("querying interface addresses: %w", err)
		}
		for _, a := range addrs {
			var raw []byte
			switch v := a.(type) {
			case *net.IPNet:
				raw = v.IP
			case *net.IPAddr:
				raw = v.IP
			default:
				return nil, fmt.Errorf("unexpected interface address type %T", a)
			}
			ip, ok := netip.AddrFromSlice(raw)
			if !ok {
				return nil, fmt.Errorf("invalid interface address %v", a)
			}
			recordLocalIP(localAddrs, ip)
		}
	}
	return &Filter{
		allowLoopback: opts.AllowLoopback,
		localAddrs:    localAddrs,
	}, nil
}

// addressKey compares host addresses independent of IPv6 interface zones or
// IPv4-mapped encoding. The filter denies a local address on every interface.
func addressKey(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}

func recordLocalIP(m map[netip.Addr]struct{}, addr netip.Addr) {
	addr = addressKey(addr)
	if addr.IsValid() && !addr.IsLoopback() {
		m[addr] = struct{}{}
	}
}

// Allows reports whether the destination (addr, port) is permitted.
func (f *Filter) Allows(addr netip.Addr, port uint16) bool {
	if port == 0 {
		return false
	}
	return f.AllowsAddr(addr)
}

// AllowsAddr reports whether the destination address is permitted. It applies
// the same address rules as Allows, but no port rule. Use it for traffic that
// has no port, for example ICMP or IP fragments after the first.
func (f *Filter) AllowsAddr(addr netip.Addr) bool {
	if f == nil || !addr.IsValid() {
		return false
	}
	addr = addressKey(addr)
	if _, isLocal := f.localAddrs[addr]; isLocal {
		return false
	}
	if addr.IsLoopback() {
		return f.allowLoopback
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr == ipv4Broadcast || ipv4CurrentNetwork.Contains(addr) {
		return false
	}
	return true
}

// AllowsLoopback reports whether loopback destinations are permitted.
func (f *Filter) AllowsLoopback() bool {
	if f == nil {
		return false
	}
	return f.allowLoopback
}
