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

func mustCreateNIC(t *testing.T, s *stack.Stack, id tcpip.NICID, ep stack.LinkEndpoint) {
	t.Helper()
	if err := s.CreateNIC(id, ep); err != nil {
		t.Fatalf("CreateNIC(%d): %s", id, err)
	}
}

func assertNICLinkMeta(t *testing.T, s *stack.Stack, id tcpip.NICID, wantType header.ARPHardwareType, wantAddr tcpip.LinkAddress, wantOK bool) {
	t.Helper()
	typ, addr, ok := s.NICLinkInfo(id)
	if ok != wantOK || typ != wantType || addr != wantAddr {
		t.Fatalf("NICLinkInfo(%d) = (%v, %q, %v), want (%v, %q, %v)", id, typ, addr, ok, wantType, wantAddr, wantOK)
	}
	aTyp, aOK := s.NICARPHardwareType(id)
	if aOK != wantOK || aTyp != wantType {
		t.Fatalf("NICARPHardwareType(%d) = (%v, %v), want (%v, %v)", id, aTyp, aOK, wantType, wantOK)
	}
}

func TestNICLinkInfoAndARPHardwareType(t *testing.T) {
	var nilStack *stack.Stack
	assertNICLinkMeta(t, nilStack, 1, header.ARPHardwareNone, "", false)

	s := stack.New(stack.Options{})
	t.Cleanup(s.Close)

	const (
		loID   tcpip.NICID = 1
		ethID  tcpip.NICID = 2
		noneID tcpip.NICID = 3
	)
	mac := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	mustCreateNIC(t, s, loID, loopback.New())
	mustCreateNIC(t, s, ethID, ethernet.New(channel.New(4, 1500, mac)))
	mustCreateNIC(t, s, noneID, channel.New(4, 1500, ""))

	assertNICLinkMeta(t, s, loID, header.ARPHardwareLoopback, "", true)
	assertNICLinkMeta(t, s, ethID, header.ARPHardwareEther, mac, true)
	assertNICLinkMeta(t, s, noneID, header.ARPHardwareNone, "", true)
	assertNICLinkMeta(t, s, 99, header.ARPHardwareNone, "", false)

	if allocs := testing.AllocsPerRun(100, func() { _, _, _ = s.NICLinkInfo(ethID) }); allocs != 0 {
		t.Fatalf("NICLinkInfo allocated %v times per call, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = s.NICARPHardwareType(ethID) }); allocs != 0 {
		t.Fatalf("NICARPHardwareType allocated %v times per call, want 0", allocs)
	}
}

func TestNICARPHardwareTypeLifecycle(t *testing.T) {
	s := stack.New(stack.Options{})
	t.Cleanup(s.Close)

	const (
		loID  tcpip.NICID = 1
		ethID tcpip.NICID = 2
	)
	mac := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	mustCreateNIC(t, s, loID, loopback.New())
	mustCreateNIC(t, s, ethID, ethernet.New(channel.New(4, 1500, mac)))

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
	mustCreateNIC(t, repl, ethID, ethernet.New(channel.New(4, 1500, mac)))
	s.ReplaceConfig(repl)
	if typ, ok := s.NICARPHardwareType(ethID); !ok || typ != header.ARPHardwareEther {
		t.Fatalf("NICARPHardwareType(eth) after ReplaceConfig = (%v, %v), want (ARPHardwareEther, true)", typ, ok)
	}
}
