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
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/veth"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// linkAttrs returns the attributes of the RTM_NEWLINK message that
// writeLinkInfo writes for i.
func linkAttrs(t *testing.T, i inet.Interface) map[uint16]nlmsg.BytesView {
	t.Helper()
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{})
	writeLinkInfo(m, 3, i, 0 /* change */)
	var ifi linux.InterfaceInfoMessage
	view, ok := m.GetData(&ifi)
	if !ok {
		t.Fatal("the message has no ifinfomsg")
	}
	attrs, ok := view.Parse()
	if !ok {
		t.Fatal("the attributes do not parse")
	}
	return attrs
}

func TestLinkWithoutLinkLayerHasNoAddressAttributes(t *testing.T) {
	registerNoLayerKind()
	none := linkAttrs(t, inet.Interface{Name: "wg0", Kind: noLayerKind, DeviceType: linux.ARPHRD_NONE})
	for _, typ := range []uint16{linux.IFLA_ADDRESS, linux.IFLA_BROADCAST} {
		if v, ok := none[typ]; ok {
			t.Errorf("a link of type ARPHRD_NONE has attribute %d = %x, want it absent, as on Linux", typ, []byte(v))
		}
	}
	// A link of type ARPHRD_NONE without such a kind, as eth0 of the NAT link,
	// keeps its zero address.
	if v, ok := linkAttrs(t, inet.Interface{Name: "eth0", DeviceType: linux.ARPHRD_NONE})[linux.IFLA_ADDRESS]; !ok || len(v) != 6 {
		t.Errorf("IFLA_ADDRESS of eth0 = %x, want 6 zero bytes", []byte(v))
	}
	lo := linkAttrs(t, inet.Interface{Name: "lo", DeviceType: linux.ARPHRD_LOOPBACK})
	if v, ok := lo[linux.IFLA_ADDRESS]; !ok || len(v) != 6 {
		t.Errorf("the loopback IFLA_ADDRESS = %x, want 6 zero bytes", []byte(v))
	}
	eth := linkAttrs(t, inet.Interface{Name: "eth0", DeviceType: linux.ARPHRD_ETHER, Addr: []byte{2, 0, 0, 0, 0, 1}})
	if v := eth[linux.IFLA_ADDRESS]; len(v) != 6 || v[5] != 1 {
		t.Errorf("the Ethernet IFLA_ADDRESS = %x, want the link address", []byte(v))
	}
}

var registerKind sync.Once

const noLayerKind = "test-no-layer"

var registerNoLayer sync.Once

func registerNoLayerKind() {
	registerNoLayer.Do(func() {
		netstack.RegisterLinkKind(noLayerKind, netstack.LinkKind{
			NamePrefix: "tn",
			New: func(context.Context, *netstack.NewLinkRequest) (stack.LinkEndpoint, *syserr.Error) {
				return nil, syserr.ErrNotSupported
			},
			NoLinkLayer: true,
		})
	})
}

func TestOperStateOfAKindWithoutCarrierIsUnknownWhileUp(t *testing.T) {
	const kind = "test-oper-unknown"
	// The registry has no removal, and -count=2 runs the test twice in one
	// process.
	registerKind.Do(func() {
		netstack.RegisterLinkKind(kind, netstack.LinkKind{
			NamePrefix: "to",
			New: func(context.Context, *netstack.NewLinkRequest) (stack.LinkEndpoint, *syserr.Error) {
				return nil, syserr.ErrNotSupported
			},
			OperStateUnknown: true,
		})
	})
	oper := func(kind string, flags uint32) uint8 {
		attrs := linkAttrs(t, inet.Interface{Name: "x0", Kind: kind, Flags: flags})
		v := attrs[linux.IFLA_OPERSTATE]
		b, _ := v.Uint8()
		return b
	}
	operWithStack := func(kind string, flags uint32) uint8 {
		m := nlmsg.NewMessage(linux.NetlinkMessageHeader{})
		writeLinkInfoWithStack(m, 3, inet.Interface{Name: "x0", Kind: kind, Flags: flags}, 0 /* change */, nil)
		var ifi linux.InterfaceInfoMessage
		view, ok := m.GetData(&ifi)
		if !ok {
			t.Fatal("writeLinkInfoWithStack message has no ifinfomsg")
		}
		attrs, ok := view.Parse()
		if !ok {
			t.Fatal("writeLinkInfoWithStack attributes do not parse")
		}
		v := attrs[linux.IFLA_OPERSTATE]
		b, _ := v.Uint8()
		return b
	}
	if got := oper(kind, linux.IFF_UP); got != linux.IF_OPER_UNKNOWN {
		t.Errorf("operstate of the up link of the kind = %d, want IF_OPER_UNKNOWN", got)
	}
	if got := oper(kind, 0); got != linux.IF_OPER_DOWN {
		t.Errorf("operstate of the down link of the kind = %d, want IF_OPER_DOWN", got)
	}
	if got := oper("veth", linux.IFF_UP); got != linux.IF_OPER_DOWN {
		t.Errorf("operstate of an administratively up but non-running veth = %d, want IF_OPER_DOWN", got)
	}
	if got := oper("veth", linux.IFF_UP|linux.IFF_RUNNING); got != linux.IF_OPER_UP {
		t.Errorf("operstate of a running veth = %d, want IF_OPER_UP", got)
	}
	if got := operWithStack("veth", linux.IFF_UP); got != linux.IF_OPER_DOWN {
		t.Errorf("writeLinkInfoWithStack operstate of a non-running veth = %d, want IF_OPER_DOWN", got)
	}
	if got := operWithStack("veth", linux.IFF_UP|linux.IFF_RUNNING); got != linux.IF_OPER_UP {
		t.Errorf("writeLinkInfoWithStack operstate of a running veth = %d, want IF_OPER_UP", got)
	}
}

// Property: For a bridge port with isolated=true and hairpin=true:
//  1. AF_BRIDGE RTM_NEWLINK (addBridgePortLinkMessage) emits Family=AF_BRIDGE,
//     IFLA_IFNAME, IFLA_MTU, IFLA_OPERSTATE, IFLA_ADDRESS, IFLA_MASTER, and
//     IFLA_PROTINFO|NLA_F_NESTED with STATE=3, MODE=1, ISOLATED=1.
//  2. AF_UNSPEC RTM_NEWLINK (writeLinkInfoWithStack) emits IFLA_INFO_KIND="veth",
//     IFLA_INFO_SLAVE_KIND="bridge", and IFLA_INFO_SLAVE_DATA WITHOUT NLA_F_NESTED
//     (matching Linux rtnl_link_slave_info_fill nla_nest_start_noflag).
//
// Distinct fault: omitting IFLA_PROTINFO/br_fill_ifinfo attrs or erroneously
// setting NLA_F_NESTED on IFLA_INFO_SLAVE_DATA.
func TestBridgePortNetlinkWireSerialization(t *testing.T) {
	inner := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	defer inner.Close()
	ns := netstack.NewStack(inner, 1)

	brID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(brID, stack.NewBridgeEndpoint(1500), stack.NICOptions{Name: "br0", Kind: "bridge"}); err != nil {
		t.Fatalf("CreateNIC(br0): %s", err)
	}
	a, b := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer b.Close()
	portID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(portID, ethernet.New(a), stack.NICOptions{Name: "veth0", Kind: "veth"}); err != nil {
		t.Fatalf("CreateNIC(veth0): %s", err)
	}
	if err := inner.SetNICCoordinator(portID, brID); err != nil {
		t.Fatalf("SetNICCoordinator: %s", err)
	}
	if _, err := inner.SetBridgePortFlags(portID, true, true, true, true); err != nil {
		t.Fatalf("SetBridgePortFlags: %s", err)
	}
	iface := ns.Interfaces()[int32(portID)]

	// 1. AF_BRIDGE message wire layout.
	ms := nlmsg.NewMessageSet(1, 1)
	iso, hp, ok := bridgePortFlags(ns, int32(portID))
	if !ok || !iso || !hp {
		t.Fatalf("bridgePortFlags = (%t, %t, %t), want (true, true, true)", iso, hp, ok)
	}
	addBridgePortLinkMessage(ms, int32(portID), iface, iso, hp)
	parsed, _, ok := nlmsg.ParseMessage(ms.Messages[0].Finalize())
	if !ok {
		t.Fatal("ParseMessage(AF_BRIDGE) failed")
	}
	var ifi linux.InterfaceInfoMessage
	view, ok := parsed.GetData(&ifi)
	if !ok || ifi.Family != linux.AF_BRIDGE || ifi.Index != int32(portID) {
		t.Fatalf("AF_BRIDGE ifi = %+v, ok=%t", ifi, ok)
	}
	attrs, ok := view.Parse()
	if !ok {
		t.Fatal("AF_BRIDGE attrs failed to parse")
	}
	ifname := attrs[linux.IFLA_IFNAME]
	if ifname.String() != "veth0" {
		t.Errorf("IFLA_IFNAME = %q, want veth0", ifname.String())
	}
	masterView := attrs[linux.IFLA_MASTER]
	if master, ok := masterView.Uint32(); !ok || master != uint32(brID) {
		t.Errorf("IFLA_MASTER = (%d, %t), want (%d, true)", master, ok, brID)
	}
	for _, required := range []uint16{linux.IFLA_MTU, linux.IFLA_OPERSTATE, linux.IFLA_ADDRESS} {
		if _, ok := attrs[required]; !ok {
			t.Errorf("AF_BRIDGE message missing required attr %d", required)
		}
	}
	protRaw, ok := attrs[linux.IFLA_PROTINFO|linux.NLA_F_NESTED]
	if !ok {
		t.Fatalf("AF_BRIDGE message missing IFLA_PROTINFO|NLA_F_NESTED; keys=%v", attrs)
	}
	protAttrs, ok := nlmsg.AttrsView(protRaw).Parse()
	if !ok {
		t.Fatal("IFLA_PROTINFO failed to parse")
	}
	checkU8 := func(m map[uint16]nlmsg.BytesView, k uint16, want uint8) {
		t.Helper()
		v, ok := m[k]
		if !ok {
			t.Errorf("missing sub-attr %d", k)
			return
		}
		got, ok := v.Uint8()
		if !ok || got != want {
			t.Errorf("sub-attr %d = (%d, %t), want (%d, true)", k, got, ok, want)
		}
	}
	checkU8(protAttrs, linux.IFLA_BRPORT_STATE, linux.BR_STATE_FORWARDING)
	checkU8(protAttrs, linux.IFLA_BRPORT_MODE, 1)
	checkU8(protAttrs, linux.IFLA_BRPORT_ISOLATED, 1)

	// Administratively down bridge port reports BR_STATE_DISABLED (0).
	downIface := iface
	downIface.Flags &^= linux.IFF_UP
	downMS := nlmsg.NewMessageSet(1, 1)
	addBridgePortLinkMessage(downMS, int32(portID), downIface, iso, hp)
	parsedDown, _, ok := nlmsg.ParseMessage(downMS.Messages[0].Finalize())
	if !ok {
		t.Fatal("ParseMessage(down AF_BRIDGE) failed")
	}
	var downIFI linux.InterfaceInfoMessage
	downView, _ := parsedDown.GetData(&downIFI)
	downAttrs, _ := downView.Parse()
	downProt, _ := nlmsg.AttrsView(downAttrs[linux.IFLA_PROTINFO|linux.NLA_F_NESTED]).Parse()
	checkU8(downProt, linux.IFLA_BRPORT_STATE, 0)

	// 2. AF_UNSPEC message wire layout: IFLA_INFO_SLAVE_DATA MUST omit NLA_F_NESTED.
	unspec := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWLINK})
	writeLinkInfoWithStack(unspec, int32(portID), iface, 0 /* change */, ns)
	parsedUnspec, _, ok := nlmsg.ParseMessage(unspec.Finalize())
	if !ok {
		t.Fatal("ParseMessage(AF_UNSPEC) failed")
	}
	view, ok = parsedUnspec.GetData(&ifi)
	if !ok || ifi.Family != linux.AF_UNSPEC {
		t.Fatalf("AF_UNSPEC ifi = %+v, ok=%t", ifi, ok)
	}
	attrs, ok = view.Parse()
	if !ok {
		t.Fatal("AF_UNSPEC attrs failed to parse")
	}
	liAttrs, ok := nlmsg.AttrsView(attrs[linux.IFLA_LINKINFO]).Parse()
	if !ok {
		t.Fatal("IFLA_LINKINFO failed to parse")
	}
	kindView := liAttrs[linux.IFLA_INFO_KIND]
	if kindView.String() != "veth" {
		t.Errorf("IFLA_INFO_KIND = %q, want veth", kindView.String())
	}
	slaveKindView := liAttrs[linux.IFLA_INFO_SLAVE_KIND]
	if slaveKindView.String() != "bridge" {
		t.Errorf("IFLA_INFO_SLAVE_KIND = %q, want bridge", slaveKindView.String())
	}
	if _, badFlag := liAttrs[linux.IFLA_INFO_SLAVE_DATA|linux.NLA_F_NESTED]; badFlag {
		t.Fatal("IFLA_INFO_SLAVE_DATA erroneously set NLA_F_NESTED")
	}
	slaveRaw, ok := liAttrs[linux.IFLA_INFO_SLAVE_DATA]
	if !ok {
		t.Fatal("missing unflagged IFLA_INFO_SLAVE_DATA")
	}
	slaveAttrs, ok := nlmsg.AttrsView(slaveRaw).Parse()
	if !ok {
		t.Fatal("IFLA_INFO_SLAVE_DATA failed to parse")
	}
	checkU8(slaveAttrs, linux.IFLA_BRPORT_STATE, linux.BR_STATE_FORWARDING)
	checkU8(slaveAttrs, linux.IFLA_BRPORT_MODE, 1)
	checkU8(slaveAttrs, linux.IFLA_BRPORT_ISOLATED, 1)

	// 3. Verify dumpLinksForStack malformed filter fails before setting ms.Multi = true.
	badDump := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP})
	badDump.Put(&linux.InterfaceInfoMessage{Family: linux.AF_BRIDGE})
	badDump.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint8(1)) // invalid: must be uint32
	badParsed, _, ok := nlmsg.ParseMessage(badDump.Finalize())
	if !ok {
		t.Fatal("ParseMessage(badDump) failed")
	}
	badMS := nlmsg.NewMessageSet(1, 1)
	p := &Protocol{}
	if err := p.dumpLinksForStack(ns, badParsed, badMS); err != syserr.ErrInvalidArgument {
		t.Fatalf("dumpLinksForStack(bad IFLA_MASTER) = %v, want EINVAL", err)
	}
	if badMS.Multi {
		t.Fatal("dumpLinksForStack set ms.Multi = true despite rejecting malformed IFLA_MASTER")
	}

	// 4. Verify dumpLinksForStack with AF_BRIDGE returns ONLY bridge ports and honors IFLA_MASTER filter.
	br2ID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(br2ID, stack.NewBridgeEndpoint(1500), stack.NICOptions{Name: "br1", Kind: "bridge"}); err != nil {
		t.Fatalf("CreateNIC(br1): %s", err)
	}
	a2, b2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer b2.Close()
	port2ID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(port2ID, ethernet.New(a2), stack.NICOptions{Name: "veth1", Kind: "veth"}); err != nil {
		t.Fatalf("CreateNIC(veth1): %s", err)
	}
	if err := inner.SetNICCoordinator(port2ID, br2ID); err != nil {
		t.Fatalf("SetNICCoordinator(veth1->br1): %s", err)
	}

	dumpAll := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP})
	dumpAll.Put(&linux.InterfaceInfoMessage{Family: linux.AF_BRIDGE})
	parsedAll, _, _ := nlmsg.ParseMessage(dumpAll.Finalize())
	allMS := nlmsg.NewMessageSet(1, 1)
	if err := p.dumpLinksForStack(ns, parsedAll, allMS); err != nil {
		t.Fatalf("dumpLinksForStack(AF_BRIDGE all): %v", err)
	}
	if !allMS.Multi || len(allMS.Messages) != 2 {
		t.Fatalf("AF_BRIDGE dump all = (multi=%t, count=%d), want (true, 2)", allMS.Multi, len(allMS.Messages))
	}

	dumpFiltered := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP})
	dumpFiltered.Put(&linux.InterfaceInfoMessage{Family: linux.AF_BRIDGE})
	dumpFiltered.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(uint32(brID)))
	parsedFiltered, _, _ := nlmsg.ParseMessage(dumpFiltered.Finalize())
	filtMS := nlmsg.NewMessageSet(1, 1)
	if err := p.dumpLinksForStack(ns, parsedFiltered, filtMS); err != nil {
		t.Fatalf("dumpLinksForStack(AF_BRIDGE filtered): %v", err)
	}
	if len(filtMS.Messages) != 1 {
		t.Fatalf("AF_BRIDGE filtered dump count = %d, want 1", len(filtMS.Messages))
	}

	// 5. Verify getLinkForStack(AF_BRIDGE): succeeds for bridge port, returns EINVAL for non-bridge port, ENODEV for unknown.
	getPort := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST})
	getPort.Put(&linux.InterfaceInfoMessage{Family: linux.AF_BRIDGE, Index: int32(portID)})
	parsedGetPort, _, _ := nlmsg.ParseMessage(getPort.Finalize())
	getMS := nlmsg.NewMessageSet(1, 1)
	if err := p.getLinkForStack(ns, parsedGetPort, getMS); err != nil {
		t.Fatalf("getLinkForStack(AF_BRIDGE, port): %v", err)
	}
	if len(getMS.Messages) != 1 {
		t.Fatalf("getLinkForStack(AF_BRIDGE, port) messages = %d, want 1", len(getMS.Messages))
	}

	getNonPort := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST})
	getNonPort.Put(&linux.InterfaceInfoMessage{Family: linux.AF_BRIDGE, Index: int32(brID)})
	parsedGetNonPort, _, _ := nlmsg.ParseMessage(getNonPort.Finalize())
	if err := p.getLinkForStack(ns, parsedGetNonPort, nlmsg.NewMessageSet(1, 1)); err != syserr.ErrInvalidArgument {
		t.Fatalf("getLinkForStack(AF_BRIDGE, bridge itself) = %v, want EINVAL", err)
	}

	getMissing := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST})
	getMissing.Put(&linux.InterfaceInfoMessage{Family: linux.AF_BRIDGE, Index: 9999})
	parsedGetMissing, _, _ := nlmsg.ParseMessage(getMissing.Finalize())
	if err := p.getLinkForStack(ns, parsedGetMissing, nlmsg.NewMessageSet(1, 1)); err != syserr.ErrNoDevice {
		t.Fatalf("getLinkForStack(AF_BRIDGE, missing) = %v, want ENODEV", err)
	}
}
