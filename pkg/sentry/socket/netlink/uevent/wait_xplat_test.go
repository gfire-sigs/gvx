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
	"bytes"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// ueLongLimit is the limit of a wait that must end for another reason. It
	// is far above the time of a test, so the limit never ends such a wait.
	ueLongLimit = time.Minute
	// ueQuiet is the time for which a test verifies that a wait goes on.
	ueQuiet = 100 * time.Millisecond
	// ueEnd is the longest time that a test gives a wait to end after its cause.
	ueEnd = 10 * time.Second
)

// The two events of an input device, in the order of the create call.
var (
	ueInputAdd = []byte("add@/devices/virtual/input/input0\x00ACTION=add\x00")
	ueEventAdd = []byte("add@/devices/virtual/input/input0/event0\x00ACTION=add\x00")
)

// ueStartWait broadcasts each payload in the root namespace on the task of w.
// It then waits for the delivery of the last payload with limit. A limit of 0
// selects Delivery.Wait and its own limit. sent is closed after the last
// broadcast. done receives the time of the wait when the wait ends.
func ueStartWait(f *ueFixture, w *ueWorker, payloads [][]byte, limit time.Duration) (sent chan struct{}, done chan time.Duration) {
	sent = make(chan struct{})
	done = make(chan time.Duration, 1)
	go w.run(func(task *kernel.Task) {
		var d Delivery
		for _, p := range payloads {
			d = Broadcast(task, f.k.RootNetworkNamespace(), p)
		}
		close(sent)
		start := time.Now()
		if limit == 0 {
			d.Wait(task)
		} else {
			netlink.WaitRead(task, d.marks, limit)
		}
		done <- time.Since(start)
	})
	return sent, done
}

// ueNotDone verifies that the wait of done goes on for ueQuiet.
func ueNotDone(t *testing.T, done chan time.Duration, when string) {
	t.Helper()
	select {
	case took := <-done:
		t.Fatalf("the wait ended %s, after %v; want it to go on", when, took)
	case <-time.After(ueQuiet):
	}
}

// ueDoneWithin verifies that the wait of done ends within ueEnd, and it returns
// the time of the wait.
func ueDoneWithin(t *testing.T, done chan time.Duration, when string) time.Duration {
	t.Helper()
	select {
	case took := <-done:
		return took
	case <-time.After(ueEnd):
		t.Fatalf("the wait did not end within %v %s", ueEnd, when)
		return 0
	}
}

// ueMustRead reads the next datagram of s on the task of w. It must equal want.
func ueMustRead(t *testing.T, w *ueWorker, s *netlink.Socket, want []byte) {
	t.Helper()
	got, err := ueRecv(t, w, s)
	if err != nil {
		t.Fatalf("RecvMsg = %v, want the datagram %q", err, want)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("RecvMsg data = %q, want %q", got, want)
	}
}

// ueMustComeBack reads s on the task of w when its queue is empty. The read
// must give EAGAIN.
func ueMustComeBack(t *testing.T, w *ueWorker, s *netlink.Socket) {
	t.Helper()
	if !ueIsEmpty(t, w, s) {
		t.Fatalf("RecvMsg of the empty queue did not give EAGAIN")
	}
}

// TestUeventWaitEndsWhenTheReaderComesBack sends the two events of a create call
// and waits for the second one. The wait goes on while the reader reads the two
// datagrams. It ends when the reader starts the next RecvMsg with an empty
// queue: the reader then took both datagrams and came back for more.
func TestUeventWaitEndsWhenTheReaderComesBack(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.b)
	ueBind(t, f.b, s, 1)

	sent, done := ueStartWait(f, f.a, [][]byte{ueInputAdd, ueEventAdd}, ueLongLimit)
	<-sent
	ueNotDone(t, done, "before the reader read")
	ueMustRead(t, f.b, s, ueInputAdd)
	ueNotDone(t, done, "after the reader read the first datagram")
	ueMustRead(t, f.b, s, ueEventAdd)
	ueNotDone(t, done, "after the read of the second datagram, before the reader came back")
	ueMustComeBack(t, f.b, s)
	ueDoneWithin(t, done, "after the reader came back")
}

// TestUeventWaitEndsWhenTheReaderPollsAnEmptyQueue lets the reader poll its
// socket, as poll, select, and level-triggered epoll do when the reader waits
// again. A poll of a queue that holds the datagram does not end the wait. A poll
// of the empty queue after the read ends it.
func TestUeventWaitEndsWhenTheReaderPollsAnEmptyQueue(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.b)
	ueBind(t, f.b, s, 1)

	sent, done := ueStartWait(f, f.a, [][]byte{ueEventAdd}, ueLongLimit)
	<-sent
	if got := s.Readiness(waiter.ReadableEvents); got&waiter.ReadableEvents == 0 {
		t.Fatalf("Readiness = %#x with a queued datagram, want readable", got)
	}
	ueNotDone(t, done, "after a poll of the queue with the datagram")
	ueMustRead(t, f.b, s, ueEventAdd)
	ueNotDone(t, done, "after the read, before the next poll")
	if got := s.Readiness(waiter.ReadableEvents); got&waiter.ReadableEvents != 0 {
		t.Fatalf("Readiness = %#x with an empty queue, want not readable", got)
	}
	ueDoneWithin(t, done, "after the poll of the empty queue")
}

// TestUeventWaitEndsAtTheLimit waits on a socket that no reader reads.
// Delivery.Wait ends at its limit, and the datagram stays in the queue.
func TestUeventWaitEndsAtTheLimit(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.b)
	ueBind(t, f.b, s, 1)

	sent, done := ueStartWait(f, f.a, [][]byte{ueEventAdd}, 0)
	<-sent
	took := ueDoneWithin(t, done, "at the limit")
	// The clock of the kernel and the clock of the test differ a little.
	if low := readWaitLimit * 4 / 5; took < low {
		t.Errorf("the wait took %v, want at least %v (the limit is %v)", took, low, readWaitLimit)
	}
	ueMustRead(t, f.b, s, ueEventAdd)
}

// TestUeventWaitEndsWhenTheTaskIsInterrupted interrupts the task of the wait,
// as a signal does. The wait ends before the reader reads.
func TestUeventWaitEndsWhenTheTaskIsInterrupted(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.b)
	ueBind(t, f.b, s, 1)

	sent, done := ueStartWait(f, f.a, [][]byte{ueEventAdd}, ueLongLimit)
	<-sent
	ueNotDone(t, done, "before the interrupt")
	f.a.task.Interrupt()
	ueDoneWithin(t, done, "after the interrupt")
	ueMustRead(t, f.b, s, ueEventAdd)
}

// TestUeventWaitSkipsASocketWithAFullQueue fills the queue of one of two
// sockets, so that the socket drops the datagram. The wait then depends on the
// reader of the other socket only.
func TestUeventWaitSkipsASocketWithAFullQueue(t *testing.T) {
	// maxFill is far above the count of add events that the 208 KiB queue of
	// one socket holds.
	const maxFill = 1 << 20
	f := newUeFixture(t, true)
	full := ueSocket(t, f.b)
	ueBind(t, f.b, full, 1)
	reader := ueSocket(t, f.b)
	ueBind(t, f.b, reader, 1)
	// Queue the add event until the queue drops one. Nothing reads that queue,
	// so it also drops the add event of the wait. The limit and the size of the
	// queue do not change the result.
	f.b.run(func(task *kernel.Task) {
		for i := 0; ; i++ {
			if i == maxFill {
				t.Errorf("the queue took %d add events and dropped none", maxFill)
				return
			}
			m, err := full.QueueKernelDatagram(task, ueEventAdd)
			if err != nil {
				t.Errorf("QueueKernelDatagram %d = %v, want success", i, err)
				return
			}
			if m == (netlink.DatagramMark{}) {
				return
			}
		}
	})

	sent, done := ueStartWait(f, f.a, [][]byte{ueEventAdd}, ueLongLimit)
	<-sent
	ueNotDone(t, done, "before the reader read")
	ueMustRead(t, f.b, reader, ueEventAdd)
	ueMustComeBack(t, f.b, reader)
	ueDoneWithin(t, done, "after the reader of the other socket came back")
}

// TestUeventWaitAfterTheReaderCameBack lets the reader take the datagram and come
// back before the wait starts. The wait then ends at once, because the progress
// of the reader stays recorded.
func TestUeventWaitAfterTheReaderCameBack(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.b)
	ueBind(t, f.b, s, 1)

	var d Delivery
	f.a.run(func(task *kernel.Task) {
		d = Broadcast(task, f.k.RootNetworkNamespace(), ueEventAdd)
	})
	ueMustRead(t, f.b, s, ueEventAdd)
	ueMustComeBack(t, f.b, s)

	done := make(chan time.Duration, 1)
	go f.a.run(func(task *kernel.Task) {
		start := time.Now()
		netlink.WaitRead(task, d.marks, ueLongLimit)
		done <- time.Since(start)
	})
	ueDoneWithin(t, done, "after a reader that came back before the wait")
}

// TestUeventWaitKeepsOtherCallersUnchanged verifies the callers that do not
// wait. A guest that is not Android and a caller without a task get no wait,
// although no reader reads. The datagram still reaches the reader.
func TestUeventWaitKeepsOtherCallersUnchanged(t *testing.T) {
	t.Run("guest that is not Android", func(t *testing.T) {
		// Such a guest refuses the bind of a uevent socket to group 1, so the
		// test queues the datagram directly.
		f := newUeFixture(t, false)
		s := ueSocket(t, f.b)
		done := make(chan time.Duration, 1)
		go f.a.run(func(task *kernel.Task) {
			mark, err := s.QueueKernelDatagram(task, ueEventAdd)
			if err != nil {
				t.Errorf("QueueKernelDatagram = %v, want success", err)
			}
			start := time.Now()
			netlink.WaitRead(task, []netlink.DatagramMark{mark}, ueLongLimit)
			done <- time.Since(start)
		})
		ueDoneWithin(t, done, "on a guest that is not Android")
		ueMustRead(t, f.b, s, ueEventAdd)
	})
	t.Run("caller without a task", func(t *testing.T) {
		f := newUeFixture(t, true)
		s := ueSocket(t, f.b)
		ueBind(t, f.b, s, 1)
		ctx := context.Background()
		d := Broadcast(ctx, f.k.RootNetworkNamespace(), ueEventAdd)
		done := make(chan time.Duration, 1)
		go func() {
			start := time.Now()
			netlink.WaitRead(ctx, d.marks, ueLongLimit)
			done <- time.Since(start)
		}()
		ueDoneWithin(t, done, "for a caller without a task")
		ueMustRead(t, f.b, s, ueEventAdd)
	})
}

// TestUeventBroadcastMarksEachSocketThatQueued verifies that a Broadcast
// returns one mark for each of the two sockets of group 1 that queued the
// datagram.
func TestUeventBroadcastMarksEachSocketThatQueued(t *testing.T) {
	f := newUeFixture(t, true)
	for range 2 {
		s := ueSocket(t, f.b)
		ueBind(t, f.b, s, 1)
	}
	var d Delivery
	f.a.run(func(task *kernel.Task) {
		d = Broadcast(task, f.k.RootNetworkNamespace(), ueEventAdd)
	})
	marked := 0
	for _, m := range d.marks {
		if m != (netlink.DatagramMark{}) {
			marked++
		}
	}
	if marked != 2 {
		t.Errorf("Broadcast marked %d sockets, want 2", marked)
	}
}
