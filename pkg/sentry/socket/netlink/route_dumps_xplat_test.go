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

package netlink_test

import (
	"bytes"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestRouteSocketReplies(t *testing.T) {
	st, run := netlink.NewRouteSocketTestFixture(t)
	const count = 128 // Each of the three dumps must exceed 4096 bytes.
	for i := int32(1); i <= count; i++ {
		st.InterfacesMap[i] = inet.Interface{
			DeviceType: linux.ARPHRD_ETHER,
			Name:       fmt.Sprintf("veth%03d", i),
			Addr:       []byte{2, 0, 0, 0, 0, byte(i)},
			MTU:        1450,
		}
		st.InterfaceAddrsMap[i] = []inet.InterfaceAddr{
			{Family: linux.AF_INET, PrefixLen: 24, Addr: []byte{10, 99, byte(i), 1}},
			{Family: linux.AF_INET6, PrefixLen: 64, Addr: []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i)}},
		}
	}
	// Routes are dumped in table order, which need not match link order.
	for i := int32(count); i >= 1; i-- {
		st.RouteList = append(st.RouteList,
			inet.Route{Family: linux.AF_INET, DstLen: 24, DstAddr: []byte{10, 99, byte(i), 0}, OutputInterface: i},
			inet.Route{Family: linux.AF_INET6, DstLen: 64, DstAddr: []byte{0xfd, byte(i), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, OutputInterface: i},
		)
	}

	const portID = 40321
	var s *netlink.Socket
	var sockErr *syserr.Error
	run(func(task *kernel.Task) { s, sockErr = netlink.New(task, linux.SOCK_RAW, &route.Protocol{}) })
	if sockErr != nil {
		t.Fatalf("netlink.New: %v", sockErr)
	}
	t.Cleanup(func() { run(func(task *kernel.Task) { s.Release(task) }) })
	sa := linux.SockAddrNetlink{Family: linux.AF_NETLINK, PortID: portID}
	run(func(task *kernel.Task) { sockErr = s.Bind(task, marshal.Marshal(&sa)) })
	if sockErr != nil {
		t.Fatalf("Bind: %v", sockErr)
	}

	seq := uint32(100)
	for _, tc := range []struct {
		name          string
		request       uint16
		flags         uint16
		body          marshal.Marshallable
		attr          uint16
		attrValue     marshal.Marshallable
		reply         uint16
		wantCount     int
		wantMultipart bool
	}{
		{name: "large links", request: linux.RTM_GETLINK, flags: linux.NLM_F_DUMP | linux.NLM_F_ACK, body: primitive.AllocateUint8(linux.AF_UNSPEC), reply: linux.RTM_NEWLINK, wantCount: count, wantMultipart: true},
		{name: "large IPv4 addresses", request: linux.RTM_GETADDR, flags: linux.NLM_F_DUMP, body: primitive.AllocateUint8(linux.AF_INET), reply: linux.RTM_NEWADDR, wantCount: count, wantMultipart: true},
		{name: "large IPv4 routes with ROOT", request: linux.RTM_GETROUTE, flags: linux.NLM_F_ROOT, body: primitive.AllocateUint8(linux.AF_INET), reply: linux.RTM_NEWROUTE, wantCount: count, wantMultipart: true},
		{name: "single link", request: linux.RTM_GETLINK, body: &linux.InterfaceInfoMessage{Index: 1}, reply: linux.RTM_NEWLINK, wantCount: 1},
		{name: "single route", request: linux.RTM_GETROUTE, body: &linux.RouteMessage{Family: linux.AF_INET, DstLen: 32}, attr: linux.RTA_DST, attrValue: primitive.AsByteSlice([]byte{10, 99, count, 42}), reply: linux.RTM_NEWROUTE, wantCount: 1},
		{name: "empty dump", request: linux.RTM_GETLINK, flags: linux.NLM_F_DUMP, body: &linux.InterfaceInfoMessage{}, attr: linux.IFLA_MASTER, attrValue: primitive.AllocateUint32(900), wantMultipart: true},
		{name: "malformed dump", request: linux.RTM_GETLINK, flags: linux.NLM_F_DUMP, body: &linux.InterfaceInfoMessage{}, attr: linux.IFLA_MASTER, attrValue: primitive.AllocateUint8(1), reply: linux.NLMSG_ERROR, wantCount: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seq++
			req := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: tc.request, Flags: linux.NLM_F_REQUEST | tc.flags, Seq: seq, PortID: 1})
			req.Put(tc.body)
			if tc.attrValue != nil {
				req.PutAttr(tc.attr, tc.attrValue)
			}
			payload := req.Finalize()
			var written int
			run(func(task *kernel.Task) {
				written, sockErr = s.SendMsg(task, usermem.BytesIOSequence(payload), nil, 0, false, ktime.Time{}, socket.ControlMessages{})
			})
			if sockErr != nil || written != len(payload) {
				t.Fatalf("SendMsg = (%d, %v), want (%d, nil)", written, sockErr, len(payload))
			}

			items, dataDatagrams := 0, 0
			done := false
			for {
				datagram := recvRouteDatagram(t, s, run)
				if datagram == nil {
					break
				}
				if done {
					t.Fatal("received another datagram after NLMSG_DONE")
				}
				items, done = checkRouteDatagram(t, datagram, items, routeExpectation{
					seq: seq, port: portID, reply: tc.reply, multipart: tc.wantMultipart,
					total: tc.wantCount, firstRoute: count,
				})
				if !done {
					dataDatagrams++
				}
			}
			if items != tc.wantCount || done != tc.wantMultipart {
				t.Fatalf("got %d replies and NLMSG_DONE=%t, want %d replies and NLMSG_DONE=%t", items, done, tc.wantCount, tc.wantMultipart)
			}
			if tc.wantCount == count && dataDatagrams < 2 {
				t.Fatal("large dump did not span multiple data datagrams")
			}
		})
	}
}

type routeExpectation struct {
	seq, port         uint32
	reply             uint16
	multipart         bool
	total, firstRoute int
}

func checkRouteDatagram(t *testing.T, datagram []byte, items int, want routeExpectation) (int, bool) {
	t.Helper()
	for rest := datagram; len(rest) > 0; {
		msg, next, ok := nlmsg.ParseMessage(rest)
		if !ok {
			t.Fatal("malformed netlink datagram")
		}
		hdr := msg.Header()
		if hdr.Seq != want.seq || hdr.PortID != want.port || (hdr.Flags&linux.NLM_F_MULTI != 0) != want.multipart {
			t.Fatalf("reply header = %+v, want seq %d, port %d, multipart %t", hdr, want.seq, want.port, want.multipart)
		}
		if hdr.Type == linux.NLMSG_DONE {
			var status primitive.Int32
			if _, ok := msg.GetData(&status); !ok || status != 0 || len(rest) != len(datagram) || len(next) != 0 {
				t.Fatalf("expected a standalone NLMSG_DONE with success status, got %x", datagram)
			}
			return items, true
		}
		if hdr.Type != want.reply || items >= want.total {
			t.Fatalf("unexpected reply type %d at item %d", hdr.Type, items)
		}
		checkRouteReply(t, msg, items+1, want.firstRoute-items, want.multipart)
		items++
		rest = next
	}
	return items, false
}

func recvRouteDatagram(t *testing.T, s *netlink.Socket, run func(func(*kernel.Task))) []byte {
	t.Helper()
	// Go's syscall.NetlinkRIB uses a one-page receive buffer on Linux.
	var data [4096]byte
	var n, flags int
	var err *syserr.Error
	run(func(task *kernel.Task) {
		n, flags, _, _, _, err = s.RecvMsg(task, usermem.BytesIOSequence(data[:]), linux.MSG_DONTWAIT, false, ktime.Time{}, false, 0)
	})
	if err != nil && err.ToLinux() == errno.EAGAIN {
		return nil
	}
	if err != nil || flags&linux.MSG_TRUNC != 0 || n == 0 {
		t.Fatalf("RecvMsg = (%d, flags %#x, %v), want a complete datagram", n, flags, err)
	}
	return data[:n]
}

func checkRouteReply(t *testing.T, msg *nlmsg.Message, linkIndex, routeIndex int, multipart bool) {
	t.Helper()
	switch msg.Header().Type {
	case linux.RTM_NEWLINK:
		var ifi linux.InterfaceInfoMessage
		if _, ok := msg.GetData(&ifi); !ok || ifi.Index != int32(linkIndex) {
			t.Fatalf("link reply = %+v, want index %d", ifi, linkIndex)
		}
	case linux.RTM_NEWADDR:
		var ifa linux.InterfaceAddrMessage
		if _, ok := msg.GetData(&ifa); !ok || ifa.Family != linux.AF_INET || ifa.Index != uint32(linkIndex) {
			t.Fatalf("address reply = %+v, want IPv4 and index %d", ifa, linkIndex)
		}
	case linux.RTM_NEWROUTE:
		checkRouteDestination(t, msg, routeIndex, multipart)
	case linux.NLMSG_ERROR:
		var nlErr linux.NetlinkErrorMessage
		if _, ok := msg.GetData(&nlErr); !ok || nlErr.Error != -int32(errno.EINVAL) {
			t.Fatalf("error reply = %+v, want -EINVAL", nlErr)
		}
	}
}

func checkRouteDestination(t *testing.T, msg *nlmsg.Message, routeIndex int, multipart bool) {
	t.Helper()
	var rt linux.RouteMessage
	attrs, ok := msg.GetData(&rt)
	if !ok || rt.Family != linux.AF_INET {
		t.Fatalf("route reply = %+v, want IPv4", rt)
	}
	wantDst := []byte{10, 99, byte(routeIndex), 0}
	if !multipart {
		wantDst[3] = 42
		if rt.DstLen != 32 || rt.Flags&linux.RTM_F_CLONED == 0 {
			t.Fatalf("single route reply = %+v, want a cloned /32", rt)
		}
	}
	kv, ok := attrs.Parse()
	if !ok || !bytes.Equal(kv[linux.RTA_DST], wantDst) {
		t.Fatalf("route destination = %v, want %v", []byte(kv[linux.RTA_DST]), wantDst)
	}
}
