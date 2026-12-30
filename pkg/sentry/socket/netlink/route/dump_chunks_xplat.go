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
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// processRouteDump splits link, address and route listings at message boundaries.
func (p *Protocol) processRouteDump(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) (bool, *syserr.Error) {
	hdr := msg.Header()
	if hdr.Flags&(linux.NLM_F_DUMP|linux.NLM_F_ROOT) == 0 {
		return false, nil
	}

	var build func(*Protocol, context.Context, *netlink.Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error
	switch hdr.Type {
	case linux.RTM_GETLINK:
		build = (*Protocol).dumpLinks
	case linux.RTM_GETADDR:
		build = (*Protocol).dumpAddrs
	case linux.RTM_GETROUTE:
		build = (*Protocol).dumpRoutes
	default:
		return false, nil
	}

	// Keep the synchronous response empty. The socket sends each chunk on
	// demand and supplies NLMSG_DONE once all the messages have been sent.
	answer := nlmsg.MessageSet{PortID: ms.PortID, Seq: ms.Seq, Multi: true}
	if err := build(p, ctx, s, msg, &answer); err != nil {
		return true, err
	}
	return true, s.StartDump(&routeDump{pending: answer.Messages})
}

// routeDump sends an already-built multipart answer without rebuilding or
// copying its messages.
type routeDump struct {
	pending []*nlmsg.Message
	sent    []*nlmsg.Message
}

func (d *routeDump) DumpChunk(_ context.Context, chunk *nlmsg.MessageSet, limit int) (bool, *syserr.Error) {
	// The socket has serialized the previous chunk and no longer needs its
	// Message pointers. Don't retain them for the rest of the dump.
	clear(d.sent)
	n, size := 0, 0
	// Include at least one message so an oversized message can't stall the
	// dump.
	for _, m := range d.pending {
		size += netlink.MessageSize(m)
		if n > 0 && size > limit {
			break
		}
		n++
		if size >= limit {
			break
		}
	}
	d.sent = d.pending[:n:n]
	chunk.Messages = d.sent
	d.pending = d.pending[n:]
	return len(d.pending) > 0, nil
}

func (d *routeDump) DumpDone() {
	d.pending = nil
	d.sent = nil
}
