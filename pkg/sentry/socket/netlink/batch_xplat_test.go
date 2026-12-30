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
	"encoding/binary"
	"os"
	"os/exec"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/netfilter"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestNetfilterBatchAckDatagrams(t *testing.T) {
	// The nftables switch is process-wide and cannot be reset.
	const child = "GVX_TEST_NETFILTER_BATCH_ACKS_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNetfilterBatchAckDatagrams$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("netfilter batch test: %v\n%s", err, out)
		}
		return
	}

	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	run := netlink.NewNetfilterSocketTestFixture(t, netstack.NewStack(st, 1))
	const portID = 40322
	var s *netlink.Socket
	var sockErr *syserr.Error
	run(func(task *kernel.Task) { s, sockErr = netlink.New(task, linux.SOCK_RAW, &netfilter.Protocol{}) })
	if sockErr != nil {
		t.Fatalf("netlink.New: %v", sockErr)
	}
	t.Cleanup(func() { run(func(task *kernel.Task) { s.Release(task) }) })
	sa := linux.SockAddrNetlink{Family: linux.AF_NETLINK, PortID: portID}
	run(func(task *kernel.Task) { sockErr = s.Bind(task, marshal.Marshal(&sa)) })
	if sockErr != nil {
		t.Fatalf("Bind: %v", sockErr)
	}

	recv := func(t *testing.T) ([]byte, *syserr.Error) {
		t.Helper()
		var buf [4096]byte
		var n, flags int
		var from linux.SockAddr
		var err *syserr.Error
		run(func(task *kernel.Task) {
			n, flags, from, _, _, err = s.RecvMsg(task, usermem.BytesIOSequence(buf[:]), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 0)
		})
		if err == nil && (flags != 0 || from.(*linux.SockAddrNetlink).PortID != 0) {
			t.Fatalf("RecvMsg flags = %#x, sender = %+v; want an untruncated kernel datagram", flags, from)
		}
		return buf[:n], err
	}

	type reply struct {
		request []byte
		errno   errno.Errno
	}
	checkReply := func(t *testing.T, w reply) {
		t.Helper()
		req, _ := nlmsg.PeekHeader(w.request)
		b, err := recv(t)
		if err != nil {
			t.Fatalf("RecvMsg for sequence %d: %v", req.Seq, err)
		}
		msg, rest, ok := nlmsg.ParseMessage(b)
		if !ok || len(rest) != 0 {
			t.Fatalf("sequence %d: want exactly one reply in datagram, got %x", req.Seq, b)
		}
		echo := w.request
		var flags uint16
		if w.errno == 0 {
			flags = linux.NLM_F_CAPPED
			echo = echo[:linux.NetlinkMessageHeaderSize]
		}
		hdr := msg.Header()
		if hdr.Type != linux.NLMSG_ERROR || hdr.Seq != req.Seq || hdr.PortID != portID || hdr.Flags != flags {
			t.Fatalf("reply header = %+v, want NLMSG_ERROR, seq %d, port %d, flags %#x", hdr, req.Seq, portID, flags)
		}
		data := msg.Buffer()[linux.NetlinkMessageHeaderSize:]
		if len(data) < 4 || int32(binary.NativeEndian.Uint32(data[:4])) != -int32(w.errno) || !bytes.Equal(data[4:], echo) {
			t.Fatalf("sequence %d: reply payload = %x, want errno %d and echo %x", req.Seq, data, -int32(w.errno), echo)
		}
	}
	exchange := func(t *testing.T, batch []byte, want ...reply) {
		t.Helper()
		var n int
		run(func(task *kernel.Task) {
			n, sockErr = s.SendMsg(task, usermem.BytesIOSequence(batch), nil, 0, false, ktime.Time{}, socket.ControlMessages{})
		})
		if sockErr != nil || n != len(batch) {
			t.Fatalf("SendMsg = (%d, %v), want (%d, nil)", n, sockErr, len(batch))
		}
		for _, w := range want {
			checkReply(t, w)
		}
		if b, err := recv(t); err == nil || err.ToLinux() != errno.EAGAIN {
			t.Fatalf("RecvMsg after final reply = (%x, %v), want EAGAIN", b, err)
		}
	}

	const newTable = linux.NFNL_SUBSYS_NFTABLES<<8 | uint16(linux.NFT_MSG_NEWTABLE)
	begin := nftBatchRequest(linux.NFNL_MSG_BATCH_BEGIN, linux.NLM_F_ACK, 10, "")
	end := nftBatchRequest(linux.NFNL_MSG_BATCH_END, linux.NLM_F_ACK, 50, "")
	acked := nftBatchRequest(newTable, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, 20, "acked")
	unacked := nftBatchRequest(newTable, linux.NLM_F_CREATE|linux.NLM_F_EXCL, 30, "unacked")
	invalid := nftBatchRequest(newTable, linux.NLM_F_CREATE, 40, "") // Missing table name, with no ACK requested.

	t.Run("disabled", func(t *testing.T) {
		exchange(t, bytes.Join([][]byte{begin, acked, end}, nil), reply{begin, errno.EOPNOTSUPP})
	})

	nftables.EnableNFTables()
	st.SetNFTables(nftables.NewNFTables(st, st.Clock(), st.SecureRNG()))
	t.Run("rollback", func(t *testing.T) {
		exchange(t, bytes.Join([][]byte{begin, acked, unacked, invalid, end}, nil), reply{begin, 0}, reply{acked, 0}, reply{invalid, errno.EINVAL})
	})
	t.Run("commit", func(t *testing.T) {
		// Exclusive creates also verify neither table survived the failed batch.
		exchange(t, bytes.Join([][]byte{begin, acked, unacked, end}, nil), reply{begin, 0}, reply{acked, 0}, reply{end, 0})
	})
	t.Run("no acknowledgements", func(t *testing.T) {
		exchange(t, bytes.Join([][]byte{
			nftBatchRequest(linux.NFNL_MSG_BATCH_BEGIN, 0, 60, ""),
			nftBatchRequest(newTable, linux.NLM_F_CREATE|linux.NLM_F_EXCL, 70, "silent"),
			nftBatchRequest(linux.NFNL_MSG_BATCH_END, 0, 80, ""),
		}, nil))
	})
	nft := st.NFTables().(*nftables.NFTables)
	for _, name := range []string{"acked", "unacked", "silent"} {
		if _, err := nft.GetTable(stack.IP, name, portID); err != nil {
			t.Errorf("committed table %q: %v", name, err)
		}
	}
}

func nftBatchRequest(typ, flags uint16, seq uint32, name string) []byte {
	msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: typ, Flags: flags | linux.NLM_F_REQUEST, Seq: seq})
	gen := linux.NetFilterGenMsg{Family: linux.AF_INET, Version: linux.NFNETLINK_V0}
	if typ == linux.NFNL_MSG_BATCH_BEGIN || typ == linux.NFNL_MSG_BATCH_END {
		gen.Family = linux.AF_UNSPEC
		gen.ResourceID = nlmsg.HostToNetU16(linux.NFNL_SUBSYS_NFTABLES)
	}
	msg.Put(&gen)
	if name != "" {
		msg.PutAttrString(linux.NFTA_TABLE_NAME, name)
	}
	return msg.Finalize()
}
