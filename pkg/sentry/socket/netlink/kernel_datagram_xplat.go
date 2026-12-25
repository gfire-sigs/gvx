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

package netlink

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/syserr"
)

// SendKernelDatagram queues payload for the reader of s as one datagram from
// the kernel. The datagram has no netlink header. Its source port is 0, and its
// credentials are those of the kernel. A full receive queue drops the datagram,
// and the call returns nil. The call never blocks. A payload above the queue
// limit gives ErrMessageTooLong, and Broadcast drops it.
//
// The caller may hold the netlink multicast table lock, as the route event
// handlers do. The call does not take that lock.
func (s *Socket) SendKernelDatagram(ctx context.Context, payload []byte) *syserr.Error {
	return s.sendBufs(ctx, [][]byte{payload}, transport.ControlMessages{Credentials: kernelCreds}, 0)
}

// recvGroupsXplat returns the multicast group that RecvMsg reports in the
// source address of s, on the guest of t. On an Android guest, every datagram
// of NETLINK_KOBJECT_UEVENT reports group 1. Linux reports group 0 for a
// unicast reply such as an acknowledgement. ueventd sends no messages, so this
// difference has no effect. Android ueventd drops a datagram whose source has
// no group. Other guests and other protocols report group 0.
func (s *Socket) recvGroupsXplat(t *kernel.Task) uint32 {
	if androidGuest(t) && s.Protocol() == linux.NETLINK_KOBJECT_UEVENT {
		return 1
	}
	return 0
}
