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

func TestNICLinkInfoAndARPHardwareType(t *testing.T) {
	var nilStack *stack.Stack
	if _, _, ok := nilStack.NICLinkInfo(1); ok {
		t.Fatalf("nil.NICLinkInfo = true, want false")
	}
	if _, ok := nilStack.NICARPHardwareType(1); ok {
		t.Fatalf("nil.NICARPHardwareType = true, want false")
	}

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

	cases := []struct {
		id       tcpip.NICID
		wantType header.ARPHardwareType
		wantAddr tcpip.LinkAddress
		wantOK   bool
	}{
		{loID, header.ARPHardwareLoopback, "", true},
		{ethID, header.ARPHardwareEther, mac, true},
		{noneID, header.ARPHardwareNone, "", true},
		{99, header.ARPHardwareNone, "", false},
	}
	for _, tc := range cases {
		typ, addr, ok := s.NICLinkInfo(tc.id)
		if ok != tc.wantOK || typ != tc.wantType || addr != tc.wantAddr {
			t.Fatalf("NICLinkInfo(%d) = (%v, %q, %v), want (%v, %q, %v)", tc.id, typ, addr, ok, tc.wantType, tc.wantAddr, tc.wantOK)
		}
		aTyp, aOK := s.NICARPHardwareType(tc.id)
		if aOK != tc.wantOK || aTyp != tc.wantType {
			t.Fatalf("NICARPHardwareType(%d) = (%v, %v), want (%v, %v)", tc.id, aTyp, aOK, tc.wantType, tc.wantOK)
		}
	}

	if allocs := testing.AllocsPerRun(100, func() { _, _, _ = s.NICLinkInfo(ethID) }); allocs != 0 {
		t.Fatalf("NICLinkInfo allocated %v times per call, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = s.NICARPHardwareType(ethID) }); allocs != 0 {
		t.Fatalf("NICARPHardwareType allocated %v times per call, want 0", allocs)
	}

	if err := s.RemoveNIC(ethID); err != nil {
		t.Fatalf("RemoveNIC(eth): %s", err)
	}
	if _, ok := s.NICARPHardwareType(ethID); ok {
		t.Fatalf("NICARPHardwareType(eth) after RemoveNIC = true, want false")
	}

	s.ResetConfig()
	if _, ok := s.NICARPHardwareType(loID); ok {
		t.Fatalf("NICARPHardwareType(lo) after ResetConfig = true, want false")
	}

	repl := stack.New(stack.Options{})
	t.Cleanup(repl.Close)
	if err := repl.CreateNIC(ethID, ethernet.New(channel.New(4, 1500, mac))); err != nil {
		t.Fatalf("repl.CreateNIC: %s", err)
	}
	s.ReplaceConfig(repl)
	if typ, ok := s.NICARPHardwareType(ethID); !ok || typ != header.ARPHardwareEther {
		t.Fatalf("NICARPHardwareType(eth) after ReplaceConfig = (%v, %v), want (ARPHardwareEther, true)", typ, ok)
	}
}
