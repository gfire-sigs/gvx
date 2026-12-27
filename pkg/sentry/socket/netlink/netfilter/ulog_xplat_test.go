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

package netfilter

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// kernelContext is a context that carries one kernel. Every other key reaches
// the embedded context.
type kernelContext struct {
	context.Context
	k *kernel.Kernel
}

// Value implements context.Context.Value.
func (c kernelContext) Value(key any) any {
	if key == kernel.CtxKernel {
		return c.k
	}
	return c.Context.Value(key)
}

// ulogMessage encodes a message of the subsystem NFNL_SUBSYS_ULOG and parses
// it again, as the socket does. The payload is a netfilter generic header. A
// short message has a payload of 3 bytes instead.
func ulogMessage(t *testing.T, msgType uint8, short bool) *nlmsg.Message {
	t.Helper()
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  uint16(linux.NFNL_SUBSYS_ULOG)<<8 | uint16(msgType),
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_ACK,
		Seq:   7,
	})
	if short {
		m.Put(primitive.AsByteSlice([]byte{1, 2, 3}))
	} else {
		m.Put(&linux.NetFilterGenMsg{Family: afUnspec, Version: linux.NFNETLINK_V0})
	}
	parsed, _, ok := nlmsg.ParseMessage(m.Finalize())
	if !ok {
		t.Fatal("the message does not parse")
	}
	return parsed
}

// TestNFULNLProcessXplat checks the subsystem NFNL_SUBSYS_ULOG. An Android
// guest accepts the configuration message, which has type 1. It rejects every
// other type. Another guest, and a context without a kernel, keep EINVAL.
func TestNFULNLProcessXplat(t *testing.T) {
	android := &kernel.Kernel{}
	android.SetAndroidGuest()
	other := &kernel.Kernel{}

	tests := []struct {
		name    string
		ctx     context.Context
		msgType uint8
		short   bool
		want    *syserr.Error
	}{
		// Type 1 is NFULNL_MSG_CONFIG.
		{"android config message succeeds", kernelContext{Context: context.Background(), k: android}, 1, false, nil},
		// Type 0 is NFULNL_MSG_PACKET. gvx never logs a packet.
		{"android packet message is invalid", kernelContext{Context: context.Background(), k: android}, 0, false, syserr.ErrInvalidArgument},
		{"android message of type 2 is invalid", kernelContext{Context: context.Background(), k: android}, 2, false, syserr.ErrInvalidArgument},
		// A payload below the generic header size is ignored before the switch.
		// These cases use a type that fails after the switch, so a missing rule fails them.
		{"android short packet payload is ignored", kernelContext{Context: context.Background(), k: android}, 0, true, nil},
		{"other guest short config payload is ignored", kernelContext{Context: context.Background(), k: other}, 1, true, nil},
		{"other guest config message is invalid", kernelContext{Context: context.Background(), k: other}, 1, false, syserr.ErrInvalidArgument},
		{"context without kernel config message is invalid", context.Background(), 1, false, syserr.ErrInvalidArgument},
	}

	p := &Protocol{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := ulogMessage(t, tc.msgType, tc.short)
			ms := nlmsg.NewMessageSet(1, 7)
			got, handled := p.processXplat(tc.ctx, nil, msg, ms)
			if !handled {
				t.Errorf("processXplat did not handle the message, want it handled")
			}
			if got != tc.want {
				t.Errorf("processXplat returned %v, want %v", got, tc.want)
			}
		})
	}
}
