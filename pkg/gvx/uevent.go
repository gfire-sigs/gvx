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

package gvx

import (
	"strconv"
	"sync"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/uevent"
)

// ueventSeqnumBase is the sequence number before the first kernel event of a
// sandbox. The sender adds one before each event, so the first event has 1001.
const ueventSeqnumBase = 1000

// ueventSender sends the kernel events of the named disks and of the input
// devices of one sandbox. The sequence counter belongs to the sandbox, so each
// sandbox counts its events on its own, and the disks and the input devices
// share one sequence.
//
// The mutex mu holds the sequence number and the delivery of one event. So the
// sockets receive the events in the order of their sequence numbers. The lock
// order is the event-order mutex of loopdev, then mu, then the multicast table
// lock of the namespace, which uevent.Broadcast takes. A Resend of an input
// device holds Handle.sendMu for reading while it calls the sender. So for the
// input devices the order is Handle.sendMu (read), then mu, then the multicast
// table lock. The create and remove calls of an input device hold no such lock.
//
// sendFields returns the wait function of its event. The caller runs it after
// sendFields returns, so the wait holds no lock of the sender.
type ueventSender struct {
	// mu orders the events of the sandbox.
	mu sync.Mutex
	// seqnum is the sequence number of the last event. mu guards it.
	seqnum uint64
	// emit delivers one payload, and it returns the wait function of the
	// payload, or nil. The production sender broadcasts the payload in the
	// network namespace of the sandbox. Its wait function blocks until each
	// reader that got the payload took it (uevent.Delivery.Wait).
	emit func(ctx context.Context, payload []byte) (wait func(context.Context))
}

// newUeventSender returns a sender for the events of ns. Its first event has
// the sequence number 1001.
func newUeventSender(ns *inet.Namespace) *ueventSender {
	return newUeventSenderEmit(func(ctx context.Context, payload []byte) func(context.Context) {
		return uevent.Broadcast(ctx, ns, payload).Wait
	})
}

// newUeventSenderEmit returns a sender that gives each payload to emit. Its
// first event has the sequence number 1001.
func newUeventSenderEmit(emit func(ctx context.Context, payload []byte) func(context.Context)) *ueventSender {
	return &ueventSender{seqnum: ueventSeqnumBase, emit: emit}
}

// nextSeqnum returns the sequence number of the next event.
func (s *ueventSender) nextSeqnum() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seqnum++
	return s.seqnum
}

// send sends the event of action for the disk d. It is the event sender of
// blockdev.Registry.SetEventSender. The mutex covers the sequence number and the
// delivery.
func (s *ueventSender) send(ctx context.Context, d *blockdev.Device, action string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seqnum++
	s.emit(ctx, buildBlockUevent(action, d.Name, d.Major, d.Minor, s.seqnum))
}

// sendFields sends the event that has the given fields, and it appends the field
// SEQNUM. It is the event sender of input.Registry.SetEventSender. The mutex
// covers the sequence number and the delivery, as in send. It does not change fields.
// It returns the wait function of emit for the event, or nil.
func (s *ueventSender) sendFields(ctx context.Context, fields []string) (wait func(context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seqnum++
	return s.emit(ctx, buildUevent(fields, s.seqnum))
}

// buildBlockUevent returns the kernel event of the block disk name with the
// device numbers major and minor. The first field is ACTION@DEVPATH. Each
// variable follows it as KEY=VALUE. Every field ends with a zero byte.
func buildBlockUevent(action, name string, major, minor uint32, seqnum uint64) []byte {
	devpath := "/devices/virtual/block/" + name
	fields := []string{
		action + "@" + devpath,
		"ACTION=" + action,
		"DEVPATH=" + devpath,
		"SUBSYSTEM=block",
		"MAJOR=" + strconv.FormatUint(uint64(major), 10),
		"MINOR=" + strconv.FormatUint(uint64(minor), 10),
		"DEVNAME=" + name,
		"DEVTYPE=disk",
	}
	return buildUevent(fields, seqnum)
}

// buildUevent returns the payload of the kernel event with the given fields. The
// last field is SEQNUM with seqnum. Every field ends with a zero byte.
func buildUevent(fields []string, seqnum uint64) []byte {
	var payload []byte
	for _, f := range fields {
		payload = append(payload, f...)
		payload = append(payload, 0)
	}
	payload = append(payload, "SEQNUM="...)
	payload = strconv.AppendUint(payload, seqnum, 10)
	return append(payload, 0)
}
