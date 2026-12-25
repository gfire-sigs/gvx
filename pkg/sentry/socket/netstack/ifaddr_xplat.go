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
	"encoding/binary"
	"math/bits"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/syserr"
)

const (
	// siocSetIfAddr is SIOCSIFADDR. It sets the IPv4 address of a link.
	siocSetIfAddr = 0x8916
	// siocSetIfNetmask is SIOCSIFNETMASK. It sets the prefix length of the
	// IPv4 address of a link.
	siocSetIfNetmask = 0x891c
)

// setInterfaceAddrIoctl implements the SIOCSIFADDR and SIOCSIFNETMASK ioctls
// for the link that ifr names. The ioctls set IPv4 addresses only. An IPv6
// address uses struct in6_ifreq on an AF_INET6 socket, which this function does
// not implement. The caller passes admin, which reports whether the caller has
// CAP_NET_ADMIN in the user namespace of its network namespace. The rules
// follow netdevice(7).
//
// The function holds s.linkMu for the whole change. The invariant is that one
// ioctl change of the IPv4 address of a link runs at a time. A request then
// reads the address that the previous request set. The stack methods that the
// function calls do not take s.linkMu.
func setInterfaceAddrIoctl(ctx context.Context, admin bool, cmd int, ifr *linux.IFReq) *syserr.Error {
	if !admin {
		return syserr.ErrNotPermittedNet
	}
	s, ok := inet.StackFromContext(ctx).(*Stack)
	if !ok {
		return syserr.ErrNoDevice
	}
	s.linkMu.Lock()
	defer s.linkMu.Unlock()

	idx, ok := linkIndexByName(s, ifr.Name())
	if !ok {
		return syserr.ErrNoDevice
	}
	// The family is in host byte order, as sa_family is.
	if hostarch.ByteOrder.Uint16(ifr.Data[0:]) != linux.AF_INET {
		return syserr.ErrInvalidArgument
	}
	cur, hasCur := firstIPv4Addr(s.InterfaceAddrs()[idx])
	switch cmd {
	case siocSetIfAddr:
		return setIPv4Addr(ctx, s, idx, cur, hasCur, ifr.Data[4:8])
	case siocSetIfNetmask:
		if !hasCur {
			return syserr.ErrAddressNotAvailable
		}
		prefix, ok := maskPrefixLen(binary.BigEndian.Uint32(ifr.Data[4:8]))
		if !ok {
			return syserr.ErrInvalidArgument
		}
		if prefix == cur.PrefixLen {
			return nil
		}
		next := cur
		next.PrefixLen = prefix
		return replaceIPv4Addr(ctx, s, idx, cur, true, next)
	}
	return syserr.ErrInvalidArgument
}

// setIPv4Addr sets the IPv4 address of a link to addr. The address 0.0.0.0
// removes the address of the link. Any other address must be in class A, B, or
// C, so a class D or class E address gives EINVAL, also when it is the present
// address. The new address replaces cur and keeps its prefix length. A link
// without an address gets the prefix length of the class of addr.
func setIPv4Addr(ctx context.Context, s *Stack, idx int32, cur inet.InterfaceAddr, hasCur bool, addr []byte) *syserr.Error {
	if isZeroAddr(addr) {
		if !hasCur {
			return nil
		}
		return syserr.FromError(s.RemoveInterfaceAddr(ctx, idx, cur))
	}
	class, ok := classPrefixLen(addr)
	if !ok {
		return syserr.ErrInvalidArgument
	}
	if hasCur && slices.Equal(cur.Addr, addr) {
		return nil
	}
	next := inet.InterfaceAddr{Family: linux.AF_INET, PrefixLen: class, Addr: slices.Clone(addr)}
	if hasCur {
		next.PrefixLen = cur.PrefixLen
	}
	return replaceIPv4Addr(ctx, s, idx, cur, hasCur, next)
}

// replaceIPv4Addr replaces the address cur of a link with next. It removes cur
// first. Removing cur also removes the connected route of its subnet, and the
// add of next creates that route again. If the stack refuses next, the function
// adds cur again and returns the error of next.
func replaceIPv4Addr(ctx context.Context, s *Stack, idx int32, cur inet.InterfaceAddr, hasCur bool, next inet.InterfaceAddr) *syserr.Error {
	if hasCur {
		if err := s.RemoveInterfaceAddr(ctx, idx, cur); err != nil {
			return syserr.FromError(err)
		}
	}
	err := s.AddInterfaceAddr(ctx, idx, next)
	if err == nil {
		return nil
	}
	if hasCur {
		// The stack accepted cur a moment ago, so this add should succeed.
		// If it fails, the link keeps no IPv4 address, so the log names both errors.
		if restoreErr := s.AddInterfaceAddr(ctx, idx, cur); restoreErr != nil {
			ctx.Warningf("setInterfaceAddrIoctl: link %d: restore of the old IPv4 address failed after %v: %v", idx, err, restoreErr)
		}
	}
	return syserr.FromError(err)
}

// linkIndexByName returns the index of the link with the name. It reports
// false if no link has the name.
func linkIndexByName(s *Stack, name string) (int32, bool) {
	for idx, iface := range s.Interfaces() {
		if iface.Name == name {
			return idx, true
		}
	}
	return 0, false
}

// firstIPv4Addr returns the first IPv4 address of a link. It reports false if
// the link has no IPv4 address.
func firstIPv4Addr(addrs []inet.InterfaceAddr) (inet.InterfaceAddr, bool) {
	for _, a := range addrs {
		if a.Family == linux.AF_INET {
			return a, true
		}
	}
	return inet.InterfaceAddr{}, false
}

// isZeroAddr reports whether the IPv4 address addr is 0.0.0.0.
func isZeroAddr(addr []byte) bool {
	return slices.Equal(addr, []byte{0, 0, 0, 0})
}

// classPrefixLen returns the prefix length of the class of the IPv4 address
// addr. Class A gives 8, class B gives 16, and class C gives 24. It reports
// false for class D and class E, which have no class prefix.
func classPrefixLen(addr []byte) (uint8, bool) {
	switch {
	case addr[0] < 0x80:
		return 8, true
	case addr[0] < 0xc0:
		return 16, true
	case addr[0] < 0xe0:
		return 24, true
	}
	return 0, false
}

// maskPrefixLen returns the prefix length of the IPv4 mask. It reports false
// if the one bits of the mask are not contiguous from the top.
func maskPrefixLen(mask uint32) (uint8, bool) {
	ones := bits.OnesCount32(mask)
	if mask != ^uint32(0)<<(32-ones) {
		return 0, false
	}
	return uint8(ones), true
}
