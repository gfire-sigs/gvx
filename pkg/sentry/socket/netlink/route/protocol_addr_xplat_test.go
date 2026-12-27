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

package route

import (
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
)

// TestAddAddrMessageCarriesPermanentFlagsAndCacheInfo builds the address
// message of AddAddrMessage, parses the bytes back, and verifies the header
// flags and the attributes that the Android IpClient reads.
func TestAddAddrMessageCarriesPermanentFlagsAndCacheInfo(t *testing.T) {
	iface := inet.Interface{Name: "eth0"}
	addr := []byte{10, 0, 2, 15}
	for _, tc := range []struct {
		name      string
		typ       uint16
		flags     uint8
		wantFlags uint8
	}{
		{"new address", linux.RTM_NEWADDR, 0, 0x80},
		{"new address with a flag of the address", linux.RTM_NEWADDR, 0x01, 0x81},
		{"deleted address", linux.RTM_DELADDR, 0, 0x80},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := nlmsg.NewMessageSet(1, 1)
			(&Protocol{}).AddAddrMessage(ms, tc.typ, 3, iface, inet.InterfaceAddr{
				Family:    linux.AF_INET,
				PrefixLen: 24,
				Flags:     tc.flags,
				Addr:      addr,
			})
			if len(ms.Messages) != 1 {
				t.Fatalf("messages = %d, want 1", len(ms.Messages))
			}
			msg, _, ok := nlmsg.ParseMessage(ms.Messages[0].Finalize())
			if !ok {
				t.Fatal("ParseMessage failed")
			}
			if got := msg.Header().Type; got != tc.typ {
				t.Errorf("message type = %d, want %d", got, tc.typ)
			}
			var ifa linux.InterfaceAddrMessage
			view, ok := msg.GetData(&ifa)
			if !ok {
				t.Fatal("the message has no ifaddrmsg")
			}
			if ifa.Flags != tc.wantFlags {
				t.Errorf("ifa_flags = %#x, want %#x", ifa.Flags, tc.wantFlags)
			}
			attrs, ok := view.Parse()
			if !ok {
				t.Fatal("the attributes do not parse")
			}
			for _, typ := range []uint16{linux.IFA_LOCAL, linux.IFA_ADDRESS} {
				if got, ok := attrs[typ]; !ok || !bytes.Equal(got, addr) {
					t.Errorf("attribute %d = %x, want %x", typ, []byte(got), addr)
				}
			}
			flags, ok := attrs[linux.IFA_FLAGS]
			if !ok {
				t.Fatal("IFA_FLAGS is missing")
			}
			if got, ok := flags.Uint32(); !ok || got != uint32(tc.wantFlags) {
				t.Errorf("IFA_FLAGS = %#x, want %#x", got, tc.wantFlags)
			}
			verifyInfiniteLifetimes(t, attrs)
		})
	}
}

// verifyInfiniteLifetimes verifies that the cache info in attrs is that of an
// address without lifetimes.
func verifyInfiniteLifetimes(t *testing.T, attrs map[uint16]nlmsg.BytesView) {
	t.Helper()
	cache, ok := attrs[linux.IFA_CACHEINFO]
	if !ok || len(cache) != 16 {
		t.Fatalf("IFA_CACHEINFO = %x, want 16 bytes", []byte(cache))
	}
	// struct ifa_cacheinfo: preferred, valid, cstamp, and tstamp.
	// An address without lifetimes has infinite lifetimes and no stamps.
	for i, want := range []uint32{0xffffffff, 0xffffffff, 0, 0} {
		if got := binary.NativeEndian.Uint32(cache[4*i:]); got != want {
			t.Errorf("ifa_cacheinfo field %d = %#x, want %#x", i, got, want)
		}
	}
}
