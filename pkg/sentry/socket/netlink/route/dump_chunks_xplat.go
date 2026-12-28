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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// This file sends the link, address, and route dumps of NETLINK_ROUTE in
// chunks, one datagram for each read, as netlink_dump does in Linux. The
// upstream handlers put the whole answer in one datagram. A reader with a
// one-page buffer then gets a truncated message: Go's syscall.NetlinkRIB, and
// so net.Interfaces, fails with EINVAL once the links take more than a page.
// A k3s node with about 60 veth links takes about 19 KiB.
//
// Ref: net/netlink/af_netlink.c (netlink_dump).

// isChunkedRouteDump reports whether msg asks for a dump that this file sends in
// chunks: RTM_GETLINK, RTM_GETADDR, or RTM_GETROUTE with NLM_F_DUMP.
func isChunkedRouteDump(msg *nlmsg.Message) bool {
	hdr := msg.Header()
	if hdr.Flags&(linux.NLM_F_DUMP|linux.NLM_F_ROOT) == 0 {
		return false
	}
	switch hdr.Type {
	case linux.RTM_GETLINK, linux.RTM_GETADDR, linux.RTM_GETROUTE:
		return true
	}
	return false
}

// dumpRouteInChunks builds the answer with the upstream handler, then hands its
// messages to the socket as a chunked dump.
func (p *Protocol) dumpRouteInChunks(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	answer := nlmsg.NewMessageSet(ms.PortID, ms.Seq)
	answer.Multi = true
	var err *syserr.Error
	switch msg.Header().Type {
	case linux.RTM_GETLINK:
		err = p.dumpLinks(ctx, s, msg, answer)
	case linux.RTM_GETADDR:
		err = p.dumpAddrs(ctx, s, msg, answer)
	case linux.RTM_GETROUTE:
		err = p.dumpRoutes(ctx, s, msg, answer)
	}
	if err != nil {
		return err
	}
	return s.StartDump(&neighDump{items: replayItems(answer)})
}

// replayItems returns one item for each message of answer. An item adds a copy
// of its message to a chunk, which sets the sequence number, the port, and
// NLM_F_MULTI again.
func replayItems(answer *nlmsg.MessageSet) []func(*nlmsg.MessageSet) {
	items := make([]func(*nlmsg.MessageSet), 0, len(answer.Messages))
	for _, m := range answer.Messages {
		hdr := m.Header()
		body := m.Buffer()[linux.NetlinkMessageHeaderSize:]
		items = append(items, func(chunk *nlmsg.MessageSet) {
			c := chunk.AddMessage(linux.NetlinkMessageHeader{Type: hdr.Type, Flags: hdr.Flags})
			c.Put(primitive.AsByteSlice(body))
		})
	}
	return items
}
