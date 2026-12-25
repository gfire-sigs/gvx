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
	"bytes"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/syserr"
)

// TestQueueKernelDatagramMarksOnlyUeventSockets queues one kernel datagram on a
// uevent socket and one on a route socket. Only the uevent socket gives a mark.
// A wait on the mark of the route socket ends at once, although no reader reads,
// and the route socket still reads its datagram.
func TestQueueKernelDatagramMarksOnlyUeventSockets(t *testing.T) {
	f := newNlFixture(t, true)
	ue := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	route := nlSocketOf(t, f.a, linux.NETLINK_ROUTE)
	payload := []byte(ueEventPayload)

	var ueMark, routeMark DatagramMark
	var ueErr, routeErr *syserr.Error
	f.a.run(func(task *kernel.Task) {
		ueMark, ueErr = ue.QueueKernelDatagram(task, payload)
		routeMark, routeErr = route.QueueKernelDatagram(task, payload)
	})
	if ueErr != nil || routeErr != nil {
		t.Fatalf("QueueKernelDatagram = %v (uevent), %v (route), want success", ueErr, routeErr)
	}
	if ueMark == (DatagramMark{}) {
		t.Errorf("the uevent socket gave no mark for a queued datagram")
	}
	if routeMark != (DatagramMark{}) {
		t.Errorf("the route socket gave the mark %+v, want none", routeMark)
	}

	done := make(chan struct{})
	go f.a.run(func(task *kernel.Task) {
		WaitRead(task, []DatagramMark{routeMark}, time.Minute)
		close(done)
	})
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the wait on the route socket did not end within 10 s")
	}

	for _, s := range []*Socket{ue, route} {
		got, _, _, err := ueRecv(t, f.a, s, 4096)
		if err != nil {
			t.Fatalf("RecvMsg = %v, want the datagram", err)
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("RecvMsg data = %q, want %q", got, payload)
		}
	}
}
