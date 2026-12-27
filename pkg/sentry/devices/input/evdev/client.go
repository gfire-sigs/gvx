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

package evdev

import (
	"slices"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sync"
)

// The queue uses the low bits of its indexes, so QueueLen must be a power of 2.
// The array has the length 0 for a power of 2, and the build fails otherwise.
var _ [QueueLen & (QueueLen - 1)]struct{}

// queue is the ring buffer of the records of one client. Its head is the next
// slot to write, and its tail is the next slot to read. The queue is empty when
// the two are equal, so it holds at most QueueLen-1 records.
type queue struct {
	buf        [QueueLen]Record
	head, tail int
}

func (q *queue) len() int { return (q.head - q.tail) & (QueueLen - 1) }

// put stores r in the head slot.
func (q *queue) put(r Record) {
	q.buf[q.head] = r
	q.head = (q.head + 1) & (QueueLen - 1)
}

// push adds r. A full queue drops its records, stores one SYN_DROPPED record
// with the time of r, and then stores r.
func (q *queue) push(r Record) {
	if q.len() == QueueLen-1 {
		q.head, q.tail = 0, 0
		q.put(Record{Sec: r.Sec, Usec: r.Usec, Type: EvSyn, Code: SynDropped})
	}
	q.put(r)
}

// pop removes and returns the oldest record. The queue must not be empty.
func (q *queue) pop() Record {
	r := q.buf[q.tail]
	q.tail = (q.tail + 1) & (QueueLen - 1)
	return r
}

// Client is one open file of a device. It has its own queue and its own clock.
type Client struct {
	dev *Device
	// notify tells the owner of the client that it got an event, or that the device is gone.
	notify func()

	mu sync.Mutex
	// clock is the clock id of the record times. The default is 0, CLOCK_REALTIME.
	clock int32 // +checklocks:mu
	// closed is set by Close.
	closed bool // +checklocks:mu
	// q holds the records that the client has not read.
	q queue // +checklocks:mu
}

// Open returns a client of d. The device calls notify, without a lock, when the
// client gets an event and when the device is destroyed. A nil notify is allowed.
// Open returns ENODEV after Destroy and ENOSPC when MaxClients clients are open.
//
// The client is in the list of the device before Open returns. A notify can
// therefore run before Open returns to its caller, and the caller has no client
// pointer at that time. The notify function must not need the result of Open.
func (d *Device) Open(notify func()) (*Client, error) {
	if notify == nil {
		notify = func() {}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed.Load() {
		return nil, linuxerr.ENODEV
	}
	if len(d.clients) >= MaxClients {
		return nil, linuxerr.ENOSPC
	}
	c := &Client{dev: d, notify: notify}
	d.clients = append(d.clients, c)
	return c, nil
}

// HasClients reports whether a client has the device open. A client that Close
// removed does not count. A destroyed device has no clients, also when a client
// has not called Close yet, because every call of that client gives ENODEV.
func (d *Device) HasClients() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.destroyed.Load() && len(d.clients) > 0
}

// Read returns whole records, at most maxBytes/RecordSize of them. It returns
// EINVAL for maxBytes below RecordSize, ErrWouldBlock for an empty queue, and
// ENODEV after Destroy. A closed client gives EBADF.
func (c *Client) Read(maxBytes int) ([]byte, error) {
	if maxBytes < RecordSize {
		return nil, linuxerr.EINVAL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, linuxerr.EBADF
	}
	if c.dev.destroyed.Load() {
		return nil, linuxerr.ENODEV
	}
	n := min(c.q.len(), maxBytes/RecordSize)
	if n == 0 {
		return nil, linuxerr.ErrWouldBlock
	}
	out := make([]byte, n*RecordSize)
	for i := range n {
		c.q.pop().Marshal(out[i*RecordSize:])
	}
	return out, nil
}

// Readiness reports whether a read can finish now, and whether the device is
// gone. After Destroy both are true, because a read gives ENODEV at once. This
// is the EPOLLIN, EPOLLERR, and EPOLLHUP that a Linux kernel gives.
//
// Readiness is per event: a client is readable as soon as one record is queued,
// also when the record is not the end of a SYN_REPORT frame. No Linux probe
// measured this, so it is a choice of gvx.
func (c *Client) Readiness() (readable, hangup bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false, false
	}
	if c.dev.destroyed.Load() {
		return true, true
	}
	return c.q.len() > 0, false
}

// Close removes the client from its device and releases its grab. A second
// Close does nothing.
//
// Close sets the closed flag while it holds the lock of the device. A racing
// Ioctl therefore cannot grab the device for a client that Close has removed.
// A notify can still run after Close returns: Inject and Destroy collect the
// notify functions of the clients before they release the lock. The owner of a
// client must accept a notify after Close.
func (c *Client) Close() {
	d := c.dev
	d.mu.Lock()
	defer d.mu.Unlock()
	if i := slices.Index(d.clients, c); i >= 0 {
		d.clients = slices.Delete(d.clients, i, i+1)
	}
	if d.grabber == c {
		d.grabber = nil
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
}
