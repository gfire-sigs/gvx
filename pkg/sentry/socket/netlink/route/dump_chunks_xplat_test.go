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
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
)

// linkDumpRequest is the request that Go's syscall.NetlinkRIB sends: the
// header and struct rtgenmsg, one byte of family.
func linkDumpRequest() *nlmsg.Message {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  linux.RTM_GETLINK,
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP,
	})
	m.Put(primitive.AllocateUint8(linux.AF_UNSPEC))
	return m
}

// TestLinkDumpOfManyLinksFitsAOnePageReader dumps 70 links, about as many as a
// k3s node with its veth links has. The answer is about 20 KiB. Each chunk
// must fit the 4,096-byte buffer of syscall.NetlinkRIB, and the chunks must
// carry the same bytes as the one-datagram answer, in the same order.
func TestLinkDumpOfManyLinksFitsAOnePageReader(t *testing.T) {
	st := inet.NewTestStack()
	for i := int32(1); i <= 70; i++ {
		st.InterfacesMap[i] = inet.Interface{
			DeviceType: linux.ARPHRD_ETHER,
			Name:       fmt.Sprintf("veth%08x", i),
			Addr:       []byte{2, 0, 0, 0, 0, byte(i)},
			MTU:        1450,
		}
	}
	var p Protocol
	answer := nlmsg.NewMessageSet(1, 7)
	answer.Multi = true
	if err := p.dumpLinksForStack(st, linkDumpRequest(), answer); err != nil {
		t.Fatal(err)
	}
	whole := 0
	for _, m := range answer.Messages {
		whole += netlink.MessageSize(m)
	}
	if whole <= 4096 {
		t.Fatalf("the answer takes %d bytes; the test needs more than a page", whole)
	}

	d := &neighDump{items: replayItems(answer)}
	const limit = 3776 // the first chunk of netlink.Socket, NLMSG_GOODSIZE
	var got []*nlmsg.Message
	for chunks := 0; ; chunks++ {
		chunk := nlmsg.NewMessageSet(1, 7)
		chunk.Multi = true
		more, err := d.DumpChunk(context.Background(), chunk, limit)
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for _, m := range chunk.Messages {
			size += netlink.MessageSize(m)
		}
		if size > 4096 {
			t.Fatalf("chunk %d takes %d bytes, more than a one-page reader can take", chunks, size)
		}
		got = append(got, chunk.Messages...)
		if !more {
			break
		}
	}
	d.DumpDone()

	if len(got) != len(answer.Messages) {
		t.Fatalf("the chunks hold %d messages, want %d", len(got), len(answer.Messages))
	}
	for i, m := range got {
		if !bytes.Equal(m.Finalize(), answer.Messages[i].Finalize()) {
			t.Fatalf("message %d differs from the one-datagram answer", i)
		}
	}
}

func TestIsChunkedRouteDump(t *testing.T) {
	for _, tc := range []struct {
		typ   uint16
		flags uint16
		want  bool
	}{
		{linux.RTM_GETLINK, linux.NLM_F_REQUEST | linux.NLM_F_DUMP, true},
		{linux.RTM_GETADDR, linux.NLM_F_REQUEST | linux.NLM_F_DUMP, true},
		{linux.RTM_GETROUTE, linux.NLM_F_REQUEST | linux.NLM_F_DUMP, true},
		{linux.RTM_GETLINK, linux.NLM_F_REQUEST, false}, // one link, not a dump
		{linux.RTM_GETNEIGH, linux.NLM_F_REQUEST | linux.NLM_F_DUMP, false},
		{linux.RTM_NEWLINK, linux.NLM_F_REQUEST | linux.NLM_F_DUMP, false},
	} {
		m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: tc.typ, Flags: tc.flags})
		if got := isChunkedRouteDump(m); got != tc.want {
			t.Errorf("isChunkedRouteDump(type %d, flags %#x) = %v, want %v", tc.typ, tc.flags, got, tc.want)
		}
	}
}
