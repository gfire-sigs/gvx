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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/waiter"
)

// This file records how far the reader of a uevent socket has read, so that a
// kernel sender can wait for the reader.
//
// A datagram counts as read when the reader comes back to an empty receive
// queue. The reader comes back when RecvMsg starts, or when a poll, select, or
// level-triggered epoll asks for readable events.
//
// The wait assumes a reader that reads one datagram and acts on it before its
// next call. Other readers can end the wait early: a recvmmsg call with more
// slots than datagrams, or a reader that reads until EAGAIN before it acts. A
// thread that polls while another thread acts also ends the wait early. The
// sender then continues before the reader acts, as it did before the wait. A
// reader that blocks only in read(2), or a socket that closes, never ends a
// wait, so that wait runs to its limit.

// readProgress records the kernel datagrams that the receive queue of a uevent
// socket took, and how many of them the reader read. The zero value has no
// datagram.
type readProgress struct {
	mu sync.Mutex

	// queued counts the kernel datagrams that the receive queue took.
	// +checklocks:mu
	queued uint64

	// read is the value of queued when the reader last came back to an
	// empty receive queue.
	// +checklocks:mu
	read uint64

	// advanced closes when read increases. A waiter makes it, so it is nil
	// while no waiter waits.
	// +checklocks:mu
	advanced chan struct{}
}

// queue runs send with the mutex of p held. When send reports that the receive
// queue took the datagram, queue counts the datagram and returns its number.
// Otherwise it returns 0. The count increases after the enqueue and under the
// mutex that readerBack holds, so a reader never counts a datagram that it did
// not take.
func (p *readProgress) queue(send func() bool) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !send() {
		return 0
	}
	p.queued++
	return p.queued
}

// readerBack records that the reader came back. When empty reports an empty
// receive queue, the reader took each counted datagram, and readerBack wakes the
// waiters.
func (p *readProgress) readerBack(empty func() bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.read == p.queued || !empty() {
		return
	}
	p.read = p.queued
	if p.advanced != nil {
		close(p.advanced)
		p.advanced = nil
	}
}

// waitChan returns nil when the reader read the datagram with the number n.
// Otherwise it returns a channel that closes when the reader reads more.
func (p *readProgress) waitChan(n uint64) chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.read >= n {
		return nil
	}
	if p.advanced == nil {
		p.advanced = make(chan struct{})
	}
	return p.advanced
}

// DatagramMark names one kernel datagram that the receive queue of a uevent
// socket took. The zero value names no datagram.
type DatagramMark struct {
	s *Socket
	n uint64
}

// QueueKernelDatagram queues payload as SendKernelDatagram does. For a uevent
// socket whose receive queue takes the datagram, it also returns the mark of
// the datagram. A dropped datagram and a socket of another protocol give the
// zero mark.
//
// The caller may hold the netlink multicast table lock. In lock order, the
// mutex of the progress of s follows that lock, and the locks of the receive
// queue follow the mutex.
func (s *Socket) QueueKernelDatagram(ctx context.Context, payload []byte) (DatagramMark, *syserr.Error) {
	cms := transport.ControlMessages{Credentials: kernelCreds}
	if s.Protocol() != linux.NETLINK_KOBJECT_UEVENT {
		return DatagramMark{}, s.sendBufs(ctx, [][]byte{payload}, cms, 0 /* srcPort */)
	}
	var notify bool
	var err *syserr.Error
	n := s.progress.queue(func() bool {
		_, notify, err = s.connection.Send(ctx, [][]byte{payload}, cms, transport.Address{Addr: "0"})
		return err == nil
	})
	if notify {
		s.connection.NotifyDataReady()
	}
	// A full receive queue drops the datagram, as sendBufs does.
	if err != nil && err != syserr.ErrWouldBlock {
		return DatagramMark{}, err
	}
	if n == 0 {
		return DatagramMark{}, nil
	}
	return DatagramMark{s: s, n: n}, nil
}

// noteReaderBack records that the reader of a uevent socket came back for more
// data. The waiter never calls it. Each Readiness query for readable events
// calls it. Such a query can also come from epoll_ctl or from another thread,
// and it can then end a wait early.
func (s *Socket) noteReaderBack() {
	if s.Protocol() != linux.NETLINK_KOBJECT_UEVENT {
		return
	}
	s.progress.readerBack(func() bool {
		return s.ep.Readiness(waiter.ReadableEvents)&waiter.ReadableEvents == 0
	})
}

// recvStartXplat runs at the start of RecvMsg. It records that the reader of s
// came back, and it returns the multicast group that RecvMsg reports in the
// source address (recvGroupsXplat).
func (s *Socket) recvStartXplat(t *kernel.Task) uint32 {
	s.noteReaderBack()
	return s.recvGroupsXplat(t)
}

// readinessXplat runs at the start of Readiness. A query for readable events
// shows that the reader came back: poll, select, and level-triggered epoll
// query the socket when the reader waits again.
func (s *Socket) readinessXplat(mask waiter.EventMask) {
	if mask&waiter.ReadableEvents != 0 {
		s.noteReaderBack()
	}
}

// WaitRead blocks the task of ctx until the reader of each marked socket took
// its datagram and came back for more. The wait ends earlier when limit passes
// or when the task is interrupted. A zero mark needs no wait. A caller without
// a task and a guest that is not Android do not wait.
//
// The caller must not hold a lock that a reader of the sockets can need.
func WaitRead(ctx context.Context, marks []DatagramMark, limit time.Duration) {
	t := kernel.TaskFromContext(ctx)
	if t == nil || !androidGuest(t) {
		return
	}
	left := limit
	for _, m := range marks {
		if m.s == nil {
			continue
		}
		for {
			ch := m.s.progress.waitChan(m.n)
			if ch == nil {
				break
			}
			var err error
			// A time limit or an interrupt ends the whole wait.
			if left, err = t.BlockWithTimeout(ch, true, left); err != nil {
				return
			}
		}
	}
}
