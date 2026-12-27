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

package uevent

import (
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/syserr"
)

// ueventGroup is the multicast group of the kernel events of NETLINK_KOBJECT_UEVENT.
const ueventGroup = 1

// readWaitLimit is the longest time that Delivery.Wait blocks.
const readWaitLimit = 500 * time.Millisecond

// Delivery lists the uevent sockets whose receive queue took the datagram of
// one Broadcast. The zero value lists no socket.
type Delivery struct {
	marks []netlink.DatagramMark
}

// Wait blocks the task of ctx until the reader of each socket of d took the
// datagram and came back for more (netlink.WaitRead). The wait ends after
// readWaitLimit, or earlier when the task is interrupted. A caller without a
// task and a guest that is not Android do not wait. The caller must not hold a
// lock that a reader can need.
func (d Delivery) Wait(ctx context.Context) {
	netlink.WaitRead(ctx, d.marks, readWaitLimit)
}

// Broadcast sends payload as one kernel datagram to each uevent socket of ns
// that is bound to group 1. A full receive queue drops the datagram for that
// socket. gvx drops the datagram and does not report ENOBUFS to the reader, as
// Linux does unless NETLINK_NO_ENOBUFS is set. A payload above the queue limit
// is dropped too. The error of one socket does not stop the other sockets.
// Broadcast never blocks. A nil ns or an empty payload does nothing. The result
// lists each socket that queued the datagram, so that the caller can wait for
// the readers.
//
// The caller must not hold the multicast table lock or the mutex of a netlink
// socket. The caller must not call Broadcast from a callback of ForEachMcastSock
// or WithTableLocked.
func Broadcast(ctx context.Context, ns *inet.Namespace, payload []byte) Delivery {
	return broadcast(ctx, ns, payload, (*netlink.Socket).QueueKernelDatagram)
}

// sendFunc sends one kernel datagram to a socket. Broadcast passes
// QueueKernelDatagram. A test passes a function that returns an error, because
// no socket of this package can fail on its own.
type sendFunc func(*netlink.Socket, context.Context, []byte) (netlink.DatagramMark, *syserr.Error)

// broadcast implements Broadcast with the send function of each socket as a
// parameter. See Broadcast.
func broadcast(ctx context.Context, ns *inet.Namespace, payload []byte, send sendFunc) Delivery {
	var d Delivery
	if ns == nil || len(payload) == 0 {
		return d
	}
	ns.NetlinkMcastTable().ForEachMcastSock(linux.NETLINK_KOBJECT_UEVENT, ueventGroup, func(s inet.NetlinkSocket) {
		sock, ok := s.(*netlink.Socket)
		if !ok {
			return
		}
		// The error of one socket does not stop the loop. A dropped datagram
		// gives the zero mark, and the delivery omits its socket.
		if mark, _ := send(sock, ctx, payload); mark != (netlink.DatagramMark{}) {
			d.marks = append(d.marks, mark)
		}
	})
	return d
}
