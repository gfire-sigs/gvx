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

package stack_test

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func TestNICLinkInfo(t *testing.T) {
	s := stack.New(stack.Options{})
	t.Cleanup(s.Close)

	const (
		loID   tcpip.NICID = 1
		ethID  tcpip.NICID = 2
		noneID tcpip.NICID = 3
	)
	mac := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	if err := s.CreateNIC(loID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(lo): %s", err)
	}
	if err := s.CreateNIC(ethID, ethernet.New(channel.New(4, 1500, mac))); err != nil {
		t.Fatalf("CreateNIC(eth): %s", err)
	}
	if err := s.CreateNIC(noneID, channel.New(4, 1500, "")); err != nil {
		t.Fatalf("CreateNIC(none): %s", err)
	}

	if typ, addr, ok := s.NICLinkInfo(loID); !ok || typ != header.ARPHardwareLoopback || addr != "" {
		t.Fatalf("NICLinkInfo(lo) = (%v, %q, %v), want (ARPHardwareLoopback, \"\", true)", typ, addr, ok)
	}
	if typ, addr, ok := s.NICLinkInfo(ethID); !ok || typ != header.ARPHardwareEther || addr != mac {
		t.Fatalf("NICLinkInfo(eth) = (%v, %q, %v), want (ARPHardwareEther, %q, true)", typ, addr, ok, mac)
	}
	if typ, addr, ok := s.NICLinkInfo(noneID); !ok || typ != header.ARPHardwareNone || addr != "" {
		t.Fatalf("NICLinkInfo(none) = (%v, %q, %v), want (ARPHardwareNone, \"\", true)", typ, addr, ok)
	}
	if _, _, ok := s.NICLinkInfo(99); ok {
		t.Fatalf("NICLinkInfo(99) = true, want false")
	}

	allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = s.NICLinkInfo(ethID)
	})
	if allocs != 0 {
		t.Fatalf("NICLinkInfo allocated %v times per call, want 0", allocs)
	}
}
