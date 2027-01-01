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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/nsfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/veth"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// nestedAttr returns one netlink attribute.
func nestedAttr(typ uint16, data ...byte) nlmsg.BytesView {
	n := 4 + len(data)
	b := []byte{byte(n), byte(n >> 8), byte(typ), byte(typ >> 8)}
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestParseBridgePortInfo(t *testing.T) {
	tests := []struct {
		name    string
		attr    nlmsg.BytesView
		want    bridgePortUpdate
		wantErr *syserr.Error
	}{
		{
			name: "hairpin on",
			attr: nestedAttr(linux.IFLA_BRPORT_MODE, 1),
			want: bridgePortUpdate{present: true, setHairpin: true, hairpin: true},
		},
		{
			name: "hairpin off",
			attr: nestedAttr(linux.IFLA_BRPORT_MODE, 0),
			want: bridgePortUpdate{present: true, setHairpin: true, hairpin: false},
		},
		{
			name: "any non-zero byte turns hairpin on",
			attr: nestedAttr(linux.IFLA_BRPORT_MODE, 2),
			want: bridgePortUpdate{present: true, setHairpin: true, hairpin: true},
		},
		{
			name:    "mode of two bytes",
			attr:    nestedAttr(linux.IFLA_BRPORT_MODE, 1, 1),
			wantErr: syserr.ErrInvalidArgument,
		},
		{
			name: "isolated off",
			attr: nestedAttr(linux.IFLA_BRPORT_ISOLATED, 0),
			want: bridgePortUpdate{present: true, setIsolated: true, isolated: false},
		},
		{
			name: "isolated on",
			attr: nestedAttr(linux.IFLA_BRPORT_ISOLATED, 1),
			want: bridgePortUpdate{present: true, setIsolated: true, isolated: true},
		},
		{
			name: "any non-zero byte turns isolated on",
			attr: nestedAttr(linux.IFLA_BRPORT_ISOLATED, 7),
			want: bridgePortUpdate{present: true, setIsolated: true, isolated: true},
		},
		{
			name:    "isolated of zero bytes",
			attr:    nestedAttr(linux.IFLA_BRPORT_ISOLATED),
			wantErr: syserr.ErrInvalidArgument,
		},
		{
			name:    "isolated of two bytes",
			attr:    nestedAttr(linux.IFLA_BRPORT_ISOLATED, 0, 1),
			wantErr: syserr.ErrInvalidArgument,
		},
		{
			name: "combined hairpin and isolated",
			attr: append(nestedAttr(linux.IFLA_BRPORT_MODE, 1), nestedAttr(linux.IFLA_BRPORT_ISOLATED, 1)...),
			want: bridgePortUpdate{present: true, setHairpin: true, hairpin: true, setIsolated: true, isolated: true},
		},
		{
			name:    "unmodeled bridge port attribute alongside valid isolated",
			attr:    append(nestedAttr(linux.IFLA_BRPORT_ISOLATED, 1), nestedAttr(linux.IFLA_BRPORT_MODE+1, 1)...),
			wantErr: syserr.ErrNotSupported,
		},
		{
			name:    "truncated attribute",
			attr:    nlmsg.BytesView{8, 0, 4},
			wantErr: syserr.ErrInvalidArgument,
		},
	}
	for _, tc := range tests {
		got, err := parseBridgePortInfo(tc.attr)
		if err != tc.wantErr {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: update = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func buildSetLinkMsg(typ, flags uint16, family uint8, idx int32, build func(m *nlmsg.Message)) *nlmsg.Message {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: typ, Flags: flags})
	m.Put(&linux.InterfaceInfoMessage{Family: family, Index: idx})
	if build != nil {
		build(m)
	}
	parsed, _, ok := nlmsg.ParseMessage(m.Finalize())
	if !ok {
		panic("malformed test message")
	}
	return parsed
}

func newTestNetstackForBridge(t *testing.T) (*Stack, int32, int32, int32) {
	t.Helper()
	inner := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	t.Cleanup(inner.Destroy)
	s := NewStack(inner, 1)

	brID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(brID, stack.NewBridgeEndpoint(defaultMTU), stack.NICOptions{
		Name: "br0", Kind: "bridge", MinMTU: ethernetMinMTU, MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNIC(br0): %s", err)
	}
	br2ID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(br2ID, stack.NewBridgeEndpoint(defaultMTU), stack.NICOptions{
		Name: "br1", Kind: "bridge", MinMTU: ethernetMinMTU, MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNIC(br1): %s", err)
	}
	a, b := veth.NewPair(defaultMTU, veth.DefaultBacklogSize)
	t.Cleanup(func() { b.Close() })
	portID := inner.NextNICID()
	if err := inner.CreateNICWithOptions(portID, newVethNICEndpoint(a), stack.NICOptions{
		Name: "veth0", Kind: "veth", MinMTU: ethernetMinMTU, MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNIC(veth0): %s", err)
	}
	return s, int32(brID), int32(br2ID), int32(portID)
}

// Property: SetInterface applies IFLA_MASTER + IFLA_PROTINFO and
// IFLA_INFO_SLAVE_DATA in one request, supports IFLA_MASTER=0 detachment,
// rejects conflicting re-enslave with EBUSY and self-enslave with EINVAL,
// and pre-validates semantically so failed requests cause zero partial
// mutations or leaked NICs.
// Distinct fault: applying IFLA_PROTINFO before IFLA_MASTER, ignoring
// IFLA_MASTER=0, mutating MTU before failing on IFLA_PROTINFO, or leaking NICs
// on failed RTM_NEWLINK.
func TestSetInterfaceBridgePortIsolationMasterAndAtomicity(t *testing.T) {
	ctx := context.Background()
	s, brID, br2ID, portID := newTestNetstackForBridge(t)

	// Setting IFLA_PROTINFO on a non-bridge port alongside IFLA_MTU must fail
	// with EOPNOTSUPP without mutating MTU.
	origMTU := s.Stack.NICInfo()[tcpip.NICID(portID)].MTU
	msg := buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, portID, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(1400))
		var prot nlmsg.NestedAttr
		prot.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(1))
		m.PutNestedAttr(linux.IFLA_PROTINFO|linux.NLA_F_NESTED, prot)
	})
	if err := s.SetInterface(ctx, msg); err != syserr.ErrNotSupported {
		t.Fatalf("SetInterface(non-bridge port with IFLA_PROTINFO) = %v, want EOPNOTSUPP", err)
	}
	if got := s.Stack.NICInfo()[tcpip.NICID(portID)].MTU; got != origMTU {
		t.Fatalf("failed SetInterface mutated MTU from %d to %d", origMTU, got)
	}

	// Single RTM_SETLINK carrying BOTH IFLA_MASTER and IFLA_PROTINFO (isolated=1)
	// must enslave and apply isolation atomically.
	msg = buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, portID, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(uint32(brID)))
		var prot nlmsg.NestedAttr
		prot.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(1))
		prot.PutAttr(linux.IFLA_BRPORT_MODE, primitive.AllocateUint8(1))
		m.PutNestedAttr(linux.IFLA_PROTINFO|linux.NLA_F_NESTED, prot)
	})
	if err := s.SetInterface(ctx, msg); err != nil {
		t.Fatalf("SetInterface(IFLA_MASTER + IFLA_PROTINFO): %v", err)
	}
	if iso, hp, ok := s.BridgePortFlags(portID); !ok || !iso || !hp {
		t.Fatalf("BridgePortFlags = (%t, %t, %t), want (true, true, true)", iso, hp, ok)
	}

	// IFLA_LINKINFO | NLA_F_NESTED with IFLA_INFO_SLAVE_KIND="bridge" and
	// IFLA_INFO_SLAVE_DATA | NLA_F_NESTED updates isolation via bridge_slave path.
	msg = buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, portID, func(m *nlmsg.Message) {
		var slaveData nlmsg.NestedAttr
		slaveData.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(0))
		var li nlmsg.NestedAttr
		li.PutAttrString(linux.IFLA_INFO_SLAVE_KIND, "bridge")
		li.PutAttr(linux.IFLA_INFO_SLAVE_DATA|linux.NLA_F_NESTED, primitive.AsByteSlice(slaveData))
		m.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, li)
	})
	if err := s.SetInterface(ctx, msg); err != nil {
		t.Fatalf("SetInterface(bridge_slave isolated=0): %v", err)
	}
	if iso, hp, ok := s.BridgePortFlags(portID); !ok || iso || !hp {
		t.Fatalf("after bridge_slave isolated=0: (%t, %t, %t), want (false, true, true)", iso, hp, ok)
	}

	// Re-enslave to a second bridge fails with EBUSY without changing master.
	msg = buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, portID, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(uint32(br2ID)))
	})
	if err := s.SetInterface(ctx, msg); err != syserr.ErrEndpointBusy {
		t.Fatalf("SetInterface(re-enslave to br1) = %v, want EBUSY", err)
	}
	if mid, ok := s.Stack.GetNICCoordinatorID(tcpip.NICID(portID)); !ok || int32(mid) != brID {
		t.Fatalf("master after failed re-enslave = (%d, %t), want (%d, true)", mid, ok, brID)
	}

	// IFLA_MASTER=0 + IFLA_PROTINFO in one request must fail EOPNOTSUPP BEFORE
	// detaching the port from br0.
	msg = buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, portID, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(0))
		var prot nlmsg.NestedAttr
		prot.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(1))
		m.PutNestedAttr(linux.IFLA_PROTINFO|linux.NLA_F_NESTED, prot)
	})
	if err := s.SetInterface(ctx, msg); err != syserr.ErrNotSupported {
		t.Fatalf("SetInterface(IFLA_MASTER=0 + IFLA_PROTINFO) = %v, want EOPNOTSUPP", err)
	}
	if mid, ok := s.Stack.GetNICCoordinatorID(tcpip.NICID(portID)); !ok || int32(mid) != brID {
		t.Fatalf("IFLA_MASTER=0+IFLA_PROTINFO detached port on failure: master=(%d, %t)", mid, ok)
	}

	// Self-enslaving br0 to br0 fails with EINVAL.
	msg = buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, brID, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(uint32(brID)))
	})
	if err := s.SetInterface(ctx, msg); err != syserr.ErrInvalidEndpointState {
		t.Fatalf("SetInterface(br0 master br0) = %v, want EINVAL", err)
	}

	// IFLA_MASTER=0 detaches veth0 cleanly.
	msg = buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, portID, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(0))
	})
	if err := s.SetInterface(ctx, msg); err != nil {
		t.Fatalf("SetInterface(IFLA_MASTER=0): %v", err)
	}
	if _, ok := s.Stack.GetNICCoordinatorID(tcpip.NICID(portID)); ok {
		t.Fatal("veth0 still enslaved after IFLA_MASTER=0")
	}

	// RTM_NEWLINK creating a veth with NLA_F_NESTED on IFLA_LINKINFO,
	// IFLA_INFO_DATA, and VETH_INFO_PEER plus an invalid IFLA_PROTINFO must fail
	// cleanly with ZERO leaked NICs.
	beforeCount := len(s.Stack.NICInfo())
	badNew := buildSetLinkMsg(linux.RTM_NEWLINK, linux.NLM_F_REQUEST|linux.NLM_F_CREATE|linux.NLM_F_EXCL, linux.AF_UNSPEC, 0, func(m *nlmsg.Message) {
		m.PutAttrString(linux.IFLA_IFNAME, "leak0")
		var peer nlmsg.NestedAttr
		peer = append(peer, make([]byte, (*linux.InterfaceInfoMessage)(nil).SizeBytes())...)
		peer.PutAttrString(linux.IFLA_IFNAME, "leak1")
		var infoData nlmsg.NestedAttr
		infoData.PutAttr(linux.VETH_INFO_PEER|linux.NLA_F_NESTED, primitive.AsByteSlice(peer))
		var li nlmsg.NestedAttr
		li.PutAttrString(linux.IFLA_INFO_KIND, "veth")
		li.PutAttr(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, primitive.AsByteSlice(infoData))
		m.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, li)
		var prot nlmsg.NestedAttr
		prot.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(1))
		m.PutNestedAttr(linux.IFLA_PROTINFO|linux.NLA_F_NESTED, prot)
	})
	if err := s.SetInterface(ctx, badNew); err != syserr.ErrNotSupported {
		t.Fatalf("RTM_NEWLINK(veth with IFLA_PROTINFO without master) = %v, want EOPNOTSUPP", err)
	}
	if afterCount := len(s.Stack.NICInfo()); afterCount != beforeCount {
		t.Fatalf("failed RTM_NEWLINK leaked NICs: before=%d after=%d", beforeCount, afterCount)
	}

	// Out-of-range MTU in RTM_NEWLINK(bridge) must fail without leaking a NIC.
	badBr := buildSetLinkMsg(linux.RTM_NEWLINK, linux.NLM_F_REQUEST|linux.NLM_F_CREATE|linux.NLM_F_EXCL, linux.AF_UNSPEC, 0, func(m *nlmsg.Message) {
		m.PutAttrString(linux.IFLA_IFNAME, "leakbr")
		m.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(10))
		var li nlmsg.NestedAttr
		li.PutAttrString(linux.IFLA_INFO_KIND, "bridge")
		m.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, li)
	})
	if err := s.SetInterface(ctx, badBr); err != syserr.ErrInvalidOptionValue {
		t.Fatalf("RTM_NEWLINK(bridge MTU=10) = %v, want EINVAL", err)
	}
	if afterCount := len(s.Stack.NICInfo()); afterCount != beforeCount {
		t.Fatalf("failed RTM_NEWLINK(bridge) leaked NICs: before=%d after=%d", beforeCount, afterCount)
	}
}

func buildVethPeerNewLinkMsg(name, peerName string, buildPeer func(peer *nlmsg.NestedAttr)) *nlmsg.Message {
	return buildSetLinkMsg(linux.RTM_NEWLINK, linux.NLM_F_REQUEST|linux.NLM_F_CREATE|linux.NLM_F_EXCL, linux.AF_UNSPEC, 0, func(m *nlmsg.Message) {
		m.PutAttrString(linux.IFLA_IFNAME, name)
		peer := make(nlmsg.NestedAttr, (*linux.InterfaceInfoMessage)(nil).SizeBytes())
		peer.PutAttrString(linux.IFLA_IFNAME, peerName)
		buildPeer(&peer)
		var data nlmsg.NestedAttr
		data.PutAttr(linux.VETH_INFO_PEER|linux.NLA_F_NESTED, primitive.AsByteSlice(peer))
		var li nlmsg.NestedAttr
		li.PutAttrString(linux.IFLA_INFO_KIND, "veth")
		li.PutAttr(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, primitive.AsByteSlice(data))
		m.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, li)
	})
}

func checkVethBridgePeer(t *testing.T, s *Stack, name string, brID int32) {
	t.Helper()
	for id, ifa := range s.Interfaces() {
		if ifa.Name != name {
			continue
		}
		if ifa.Master != uint32(brID) {
			t.Errorf("%s master = %d, want %d", name, ifa.Master, brID)
		}
		if iso, hp, ok := s.BridgePortFlags(id); !ok || !iso || !hp {
			t.Errorf("%s BridgePortFlags = (%t, %t, %t), want (true, true, true)", name, iso, hp, ok)
		}
		return
	}
	t.Fatalf("veth peer %q missing", name)
}

func TestNewVethPeerBridgePortAttrs(t *testing.T) {
	for _, tc := range []struct {
		name       string
		nestedFlag uint16
	}{
		{name: "unflagged"},
		{name: "nested", nestedFlag: linux.NLA_F_NESTED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, brID, _, _ := newTestNetstackForBridge(t)
			msg := buildVethPeerNewLinkMsg("new0", "new1", func(peer *nlmsg.NestedAttr) {
				peer.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(uint32(brID)))
				var prot nlmsg.NestedAttr
				prot.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(1))
				peer.PutAttr(linux.IFLA_PROTINFO|tc.nestedFlag, primitive.AsByteSlice(prot))
				var slave, li nlmsg.NestedAttr
				slave.PutAttr(linux.IFLA_BRPORT_MODE, primitive.AllocateUint8(1))
				li.PutAttrString(linux.IFLA_INFO_SLAVE_KIND, "bridge")
				li.PutAttr(linux.IFLA_INFO_SLAVE_DATA|tc.nestedFlag, primitive.AsByteSlice(slave))
				peer.PutAttr(linux.IFLA_LINKINFO|tc.nestedFlag, primitive.AsByteSlice(li))
			})
			if err := s.SetInterface(context.Background(), msg); err != nil {
				t.Fatalf("RTM_NEWLINK(veth bridge peer): %v", err)
			}
			checkVethBridgePeer(t, s, "new1", brID)
		})
	}
}

func TestNewVethPeerBridgePortInNamespace(t *testing.T) {
	userNS := auth.NewRootUserNamespace()
	ctx := auth.ContextWithCredentials(context.Background(), auth.NewRootCredentials(userNS))
	ctx = context.WithValue(ctx, ktime.CtxRealtimeClock, &ktime.SyntheticClock{})
	src := newTestRootNetstack(t)
	rootNS := inet.NewRootNamespace(src, NewStackCreator(src), userNS)
	defer rootNS.Destroy(ctx)
	peerNS := inet.NewNamespace(rootNS, userNS)
	dst := peerNS.Stack().(*Stack)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		peerNS.Destroy(ctx)
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	defer vfsObj.Release(ctx)
	fs, err := nsfs.NewFilesystem(&vfsObj)
	if err != nil {
		peerNS.Destroy(ctx)
		t.Fatalf("nsfs.NewFilesystem: %v", err)
	}
	defer fs.DecRef(ctx)
	mnt := vfsObj.NewDisconnectedMount(fs, nil, &vfs.MountOptions{})
	defer mnt.DecRef(ctx)
	peerNS.SetInode(nsfs.NewInode(ctx, mnt, peerNS))
	defer peerNS.DecRef(ctx)

	brID := dst.Stack.NextNICID()
	if err := dst.Stack.CreateNICWithOptions(brID, stack.NewBridgeEndpoint(defaultMTU), stack.NICOptions{
		Name: "br0", Kind: "bridge", MinMTU: ethernetMinMTU, MaxMTU: ethernetMaxMTU,
	}); err != nil {
		t.Fatalf("CreateNIC(br0): %v", err)
	}

	const fd = 7
	ctx = context.WithValue(ctx, inet.CtxNamespaceByFD, func(got int32) (*inet.Namespace, error) {
		if got != fd {
			return nil, syserr.ErrBadFD.ToError()
		}
		peerNS.IncRef()
		return peerNS, nil
	})
	msg := buildVethPeerNewLinkMsg("new0", "new1", func(peer *nlmsg.NestedAttr) {
		peer.PutAttr(linux.IFLA_NET_NS_FD, primitive.AllocateUint32(fd))
		peer.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(uint32(brID)))
		var prot nlmsg.NestedAttr
		prot.PutAttr(linux.IFLA_BRPORT_ISOLATED, primitive.AllocateUint8(1))
		prot.PutAttr(linux.IFLA_BRPORT_MODE, primitive.AllocateUint8(1))
		peer.PutAttr(linux.IFLA_PROTINFO|linux.NLA_F_NESTED, primitive.AsByteSlice(prot))
	})
	if err := src.SetInterface(ctx, msg); err != nil {
		t.Fatalf("RTM_NEWLINK(veth bridge peer in another namespace): %v", err)
	}
	checkVethBridgePeer(t, dst, "new1", int32(brID))
	if !src.Stack.HasNICName("new0") || src.Stack.HasNICName("new1") || dst.Stack.HasNICName("new0") {
		t.Errorf("veth ends are not split between source (new0) and destination (new1) namespaces")
	}
}

func TestNewVethPeerQueueGSOAndGroupAttrs(t *testing.T) {
	s, _, _, _ := newTestNetstackForBridge(t)
	msg := buildVethPeerNewLinkMsg("new0", "new1", func(peer *nlmsg.NestedAttr) {
		peer.PutAttr(linux.IFLA_NUM_TX_QUEUES, primitive.AllocateUint32(1))
		peer.PutAttr(linux.IFLA_NUM_RX_QUEUES, primitive.AllocateUint32(1))
		peer.PutAttr(linux.IFLA_GSO_MAX_SEGS, primitive.AllocateUint32(64))
		peer.PutAttr(linux.IFLA_GSO_MAX_SIZE, primitive.AllocateUint32(65536))
		peer.PutAttr(linux.IFLA_GROUP, primitive.AllocateUint32(7))
	})
	// These attributes are accepted for compatibility, not applied to the NIC.
	if err := s.SetInterface(context.Background(), msg); err != nil {
		t.Fatalf("RTM_NEWLINK(veth peer with queues, GSO and group): %v", err)
	}
	if !s.Stack.HasNICName("new0") || !s.Stack.HasNICName("new1") {
		t.Error("RTM_NEWLINK did not create both veth ends")
	}
}

type vethPeerLinkEvents struct {
	addrEventLog
	links []string
}

func (l *vethPeerLinkEvents) OnInterfaceChangeEvent(_ context.Context, _ int32, ifa inet.Interface, _ uint32) {
	l.links = append(l.links, "change "+ifa.Name)
}

func (l *vethPeerLinkEvents) OnInterfaceDeleteEvent(_ context.Context, _ int32, ifa inet.Interface) {
	l.links = append(l.links, "delete "+ifa.Name)
}

func TestNewVethPeerRejectsUnknownAttrsAtomically(t *testing.T) {
	for _, tc := range []struct {
		name     string
		putAttrs func(*nlmsg.NestedAttr)
	}{
		{
			name: "peer attribute",
			putAttrs: func(peer *nlmsg.NestedAttr) {
				peer.PutAttr(0x3fff, primitive.AllocateUint32(1))
			},
		},
		{
			name: "nested link info attribute",
			putAttrs: func(peer *nlmsg.NestedAttr) {
				var li nlmsg.NestedAttr
				li.PutAttr(0x3fff, primitive.AllocateUint32(1))
				peer.PutAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, primitive.AsByteSlice(li))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _, _ := newTestNetstackForBridge(t)
			events := &vethPeerLinkEvents{}
			s.AddInterfaceEventSubscriber(events)
			msg := buildVethPeerNewLinkMsg("new0", "new1", tc.putAttrs)
			if err := s.SetInterface(context.Background(), msg); err != syserr.ErrNotSupported {
				t.Fatalf("RTM_NEWLINK = %v, want EOPNOTSUPP", err)
			}
			if s.Stack.HasNICName("new0") || s.Stack.HasNICName("new1") {
				t.Error("failed RTM_NEWLINK leaked a veth end")
			}
			if len(events.links) != 0 {
				t.Errorf("failed RTM_NEWLINK published link events: %v", events.links)
			}
		})
	}
}

// Property: parseRouteRequest accepts RTA_METRICS with NLA_F_NESTED and
// extracts RTAX_MTU identically to unflagged RTA_METRICS.
// Distinct fault: silently ignoring RTA_METRICS | NLA_F_NESTED.
func TestParseRouteMetricsWithNestedFlag(t *testing.T) {
	s, _, _, portID := newTestNetstackForBridge(t)
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWROUTE, Flags: linux.NLM_F_REQUEST})
	m.Put(&linux.RouteMessage{
		Family: linux.AF_INET,
		DstLen: 24,
		Table:  linux.RT_TABLE_MAIN,
		Type:   linux.RTN_UNICAST,
	})
	m.PutAttr(linux.RTA_DST, primitive.AsByteSlice([]byte{10, 42, 0, 0}))
	m.PutAttr(linux.RTA_OIF, primitive.AllocateInt32(portID))
	var metrics nlmsg.NestedAttr
	metrics.PutAttr(rtaxMTU, primitive.AllocateUint32(1420))
	m.PutNestedAttr(linux.RTA_METRICS|linux.NLA_F_NESTED, metrics)
	parsed, _, ok := nlmsg.ParseMessage(m.Finalize())
	if !ok {
		t.Fatal("ParseMessage failed")
	}
	req, err := s.parseRouteRequest(parsed)
	if err != nil {
		t.Fatalf("parseRouteRequest: %v", err)
	}
	if req.route.MTU != 1420 {
		t.Fatalf("route MTU = %d, want 1420", req.route.MTU)
	}

	// RTA_ENCAP | NLA_F_NESTED and RTA_MULTIPATH | NLA_F_NESTED must both be
	// rejected with EOPNOTSUPP rather than silently ignored.
	for _, attrType := range []uint16{linux.RTA_ENCAP | linux.NLA_F_NESTED, linux.RTA_MULTIPATH | linux.NLA_F_NESTED} {
		bad := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWROUTE, Flags: linux.NLM_F_REQUEST})
		bad.Put(&linux.RouteMessage{
			Family: linux.AF_INET,
			DstLen: 24,
			Table:  linux.RT_TABLE_MAIN,
			Type:   linux.RTN_UNICAST,
		})
		bad.PutAttr(linux.RTA_DST, primitive.AsByteSlice([]byte{10, 43, 0, 0}))
		var nested nlmsg.NestedAttr
		nested.PutAttr(1, primitive.AllocateUint32(1))
		bad.PutNestedAttr(attrType, nested)
		parsedBad, _, ok := nlmsg.ParseMessage(bad.Finalize())
		if !ok {
			t.Fatal("ParseMessage(bad route) failed")
		}
		if _, err := s.parseRouteRequest(parsedBad); err != syserr.ErrNotSupported {
			t.Errorf("parseRouteRequest(attr=%#x) = %v, want EOPNOTSUPP", attrType, err)
		}
	}
}

// Property: SetInterface validates all attributes before invoking a registered
// link kind's Change callback, and newRegisteredLink with up=true validates
// attributes before calling SetUp.
// Distinct fault: mutating registered link via Change or calling SetUp before
// rejecting invalid MTU/PROTINFO attributes.
func TestRegisteredLinkChangeAndCreateAtomicity(t *testing.T) {
	ctx := context.Background()
	var changeCalls int
	var upCalls int
	const kind = "test-atomic-kind"
	RegisterLinkKind(kind, LinkKind{
		NamePrefix: "ta",
		AdminState: true,
		MTURange:   func(stack.LinkEndpoint) (uint32, uint32) { return 68, 1500 },
		New: func(context.Context, *NewLinkRequest) (stack.LinkEndpoint, *syserr.Error) {
			return &countingAdminEP{onUp: func() { upCalls++ }}, nil
		},
		Change: func(context.Context, stack.LinkEndpoint, map[uint16]nlmsg.BytesView) *syserr.Error {
			changeCalls++
			return nil
		},
	})
	t.Cleanup(func() { delete(linkKinds, kind) })

	inner := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	t.Cleanup(inner.Close)
	s := NewStack(inner, 1)

	// 1. newRegisteredLink with up=true and out-of-range MTU=10 must fail without
	// calling SetUp or leaking a NIC.
	badAttrs := map[uint16]nlmsg.BytesView{
		linux.IFLA_IFNAME: nlmsg.BytesView("ta0\x00"),
		linux.IFLA_MTU:    nlmsg.BytesView{10, 0, 0, 0},
	}
	if err := s.newRegisteredLink(ctx, kind, true, badAttrs, map[uint16]nlmsg.BytesView{}); err != syserr.ErrInvalidOptionValue {
		t.Fatalf("newRegisteredLink(MTU=10, up=true) = %v, want ErrInvalidOptionValue", err)
	}
	if upCalls != 0 {
		t.Fatalf("failed newRegisteredLink called SetUp %d times, want 0", upCalls)
	}
	if len(inner.NICInfo()) != 0 {
		t.Fatalf("failed newRegisteredLink leaked %d NICs", len(inner.NICInfo()))
	}

	// 2. Create a valid link with up=true: LinkUp MUST be invoked once.
	goodAttrs := map[uint16]nlmsg.BytesView{linux.IFLA_IFNAME: nlmsg.BytesView("ta0\x00")}
	if err := s.newRegisteredLink(ctx, kind, true, goodAttrs, map[uint16]nlmsg.BytesView{}); err != nil {
		t.Fatalf("newRegisteredLink(valid, up=true): %v", err)
	}
	if upCalls != 1 {
		t.Fatalf("valid newRegisteredLink(up=true) called LinkUp %d times, want 1", upCalls)
	}
	var id int32
	for nicID := range s.Interfaces() {
		id = nicID
	}
	// 3. Send SetInterface with IFLA_INFO_DATA AND an invalid MTU=10: Change must NOT run.
	badSet := buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, id, func(m *nlmsg.Message) {
		m.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(10))
		var infoData nlmsg.NestedAttr
		infoData.PutAttr(1, primitive.AllocateUint32(42))
		var li nlmsg.NestedAttr
		li.PutAttrString(linux.IFLA_INFO_KIND, kind)
		li.PutAttr(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, primitive.AsByteSlice(infoData))
		m.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, li)
	})
	if err := s.SetInterface(ctx, badSet); err != syserr.ErrInvalidOptionValue {
		t.Fatalf("SetInterface(IFLA_INFO_DATA + bad MTU) = %v, want ErrInvalidOptionValue", err)
	}
	if changeCalls != 0 {
		t.Fatalf("failed SetInterface invoked Change %d times, want 0", changeCalls)
	}

	// 4. Send valid SetInterface with IFLA_INFO_DATA: Change MUST run once.
	goodSet := buildSetLinkMsg(linux.RTM_SETLINK, linux.NLM_F_REQUEST, linux.AF_UNSPEC, id, func(m *nlmsg.Message) {
		var infoData nlmsg.NestedAttr
		infoData.PutAttr(1, primitive.AllocateUint32(42))
		var li nlmsg.NestedAttr
		li.PutAttrString(linux.IFLA_INFO_KIND, kind)
		li.PutAttr(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, primitive.AsByteSlice(infoData))
		m.PutNestedAttr(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, li)
	})
	if err := s.SetInterface(ctx, goodSet); err != nil {
		t.Fatalf("SetInterface(valid IFLA_INFO_DATA): %v", err)
	}
	if changeCalls != 1 {
		t.Fatalf("valid SetInterface invoked Change %d times, want 1", changeCalls)
	}
}

type countingAdminEP struct {
	stack.LinkEndpoint
	onUp func()
}

var _ LinkStateListener = (*countingAdminEP)(nil)

func (e *countingAdminEP) LinkUp() tcpip.Error                                  { e.onUp(); return nil }
func (*countingAdminEP) LinkDown()                                              {}
func (*countingAdminEP) MTU() uint32                                            { return 1500 }
func (*countingAdminEP) SetMTU(uint32)                                          {}
func (*countingAdminEP) MaxHeaderLength() uint16                                { return 0 }
func (*countingAdminEP) LinkAddress() tcpip.LinkAddress                         { return "" }
func (*countingAdminEP) SetLinkAddress(tcpip.LinkAddress)                       {}
func (*countingAdminEP) Capabilities() stack.LinkEndpointCapabilities           { return 0 }
func (*countingAdminEP) Attach(stack.NetworkDispatcher)                         {}
func (*countingAdminEP) IsAttached() bool                                       { return false }
func (*countingAdminEP) Wait()                                                  {}
func (*countingAdminEP) ARPHardwareType() header.ARPHardwareType                { return header.ARPHardwareNone }
func (*countingAdminEP) AddHeader(*stack.PacketBuffer)                          {}
func (*countingAdminEP) ParseHeader(*stack.PacketBuffer) bool                   { return true }
func (*countingAdminEP) Close()                                                 {}
func (*countingAdminEP) SetOnCloseAction(func())                                {}
func (*countingAdminEP) WritePackets(stack.PacketBufferList) (int, tcpip.Error) { return 0, nil }
