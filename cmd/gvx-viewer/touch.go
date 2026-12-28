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

package main

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// The limits of the touch sender.
const (
	// touchInterval is the shortest time between two sends: at most 200 lists
	// each second. The sandbox accepts 240 lists each second.
	touchInterval = 5 * time.Millisecond
	// busyRetry is the wait before the next send of a list that got BUSY.
	busyRetry = 100 * time.Millisecond
	// limitRetry is the wait before the next send of a list that got LIMIT_EXCEEDED.
	limitRetry = 50 * time.Millisecond
	// retryLimit is the longest time that the sender sends one list again after
	// BUSY or LIMIT_EXCEEDED. Then it drops the list.
	retryLimit = 10 * time.Second
	// closeWait is the longest time that close waits for the queued lists.
	closeWait = 2 * time.Second
	// maxQueued is the largest number of lists that wait for a send.
	maxQueued = 32
)

// touchState maps each touch of the window that is down to a contact of the
// sandbox. Each new touch gets a new contact ID. So a lift and a new touch never
// look like a move to the sandbox, also when the sender drops the lists between
// them. The zero value is ready to use.
type touchState struct {
	down map[ggwd.TouchID]ctrl.Contact
	next uint32 // the contact ID of the next touch
}

// begin adds a contact for the new touch id at x, y. It reports whether the list
// changed. A touch that is down already, and a touch above ctrl.MaxContacts, add
// no contact.
func (s *touchState) begin(id ggwd.TouchID, x, y int32) bool {
	if _, ok := s.down[id]; ok || len(s.down) >= ctrl.MaxContacts {
		return false
	}
	if s.down == nil {
		s.down = make(map[ggwd.TouchID]ctrl.Contact)
	}
	s.down[id] = ctrl.Contact{ID: s.newID(), X: x, Y: y}
	return true
}

// move moves the contact of the touch id to x, y. It reports whether the list changed.
func (s *touchState) move(id ggwd.TouchID, x, y int32) bool {
	c, ok := s.down[id]
	if !ok || (c.X == x && c.Y == y) {
		return false
	}
	c.X, c.Y = x, y
	s.down[id] = c
	return true
}

// end lifts the contact of the touch id. It reports whether the list changed.
func (s *touchState) end(id ggwd.TouchID) bool {
	if _, ok := s.down[id]; !ok {
		return false
	}
	delete(s.down, id)
	return true
}

// clear lifts every contact. It reports whether the list changed.
func (s *touchState) clear() bool {
	if len(s.down) == 0 {
		return false
	}
	clear(s.down)
	return true
}

// list returns the contacts that are down in the order of their IDs. It returns
// an empty list, not nil, when no contact is down.
func (s *touchState) list() []ctrl.Contact {
	out := make([]ctrl.Contact, 0, len(s.down))
	for _, c := range s.down {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b ctrl.Contact) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// newID returns the next contact ID that no contact that is down uses.
func (s *touchState) newID() uint32 {
	for s.held(s.next) {
		s.next++
	}
	id := s.next
	s.next++
	return id
}

// held reports whether a contact that is down has the contact ID cid.
func (s *touchState) held(cid uint32) bool {
	for _, c := range s.down {
		if c.ID == cid {
			return true
		}
	}
	return false
}

// touchCoord maps the pixel p of a frame side of n pixels to the touch screen. The
// first pixel gives 0, and the last pixel gives ctrl.MaxCoordinate. The value is
// round(p * MaxCoordinate / (n - 1)), with a half rounded up. A side of one pixel
// gives 0. The caller passes a pixel from 0 to n - 1.
func touchCoord(p, n int) int32 {
	if n <= 1 {
		return 0
	}
	p = min(max(p, 0), n-1)
	return int32((2*p*ctrl.MaxCoordinate + n - 1) / (2 * (n - 1)))
}

// toucher sends one touch list to the sandbox. *ctrl.Client satisfies it.
type toucher interface {
	Touch(contacts []ctrl.Contact) error
	Close() error
}

var _ toucher = (*ctrl.Client)(nil)

// errClosing tells that close cut a wait for the guest.
var errClosing = errors.New("the viewer closes")

// touchSender sends the touch lists of the app on its own goroutine, in order and
// one at a time. A new list with the same contact IDs as the newest queued list
// takes the place of that list. A new list with other IDs waits behind it, so a
// short tap is not lost. The first list on the connection is the empty list, so
// no contact of an earlier viewer stays down in the guest.
type touchSender struct {
	conn    toucher
	log     func(line string) // writes one line of the touch input
	wake    chan struct{}     // holds a signal when a list is queued
	quit    chan struct{}     // closed by close
	done    chan struct{}     // closed when the goroutine returns
	closing atomic.Bool       // close closed the connection

	// Only the goroutine of the sender uses these fields.
	last     time.Time      // the time of the last send
	accepted []ctrl.Contact // the last list that the sandbox accepted

	mu      sync.Mutex
	queue   [][]ctrl.Contact // the lists that wait for a send, the oldest first
	full    bool             // the queue was full once, and push logged it
	stopped bool             // the touch input stopped after an error
}

// newTouchSender starts the goroutine of a sender on conn and queues the empty
// list. The sender owns conn.
func newTouchSender(conn toucher, log func(line string)) *touchSender {
	s := &touchSender{
		conn:  conn,
		log:   log,
		wake:  make(chan struct{}, 1),
		quit:  make(chan struct{}),
		done:  make(chan struct{}),
		queue: [][]ctrl.Contact{{}},
	}
	go s.run()
	return s
}

// push queues the full list of contacts. When the newest queued list has the
// same contact IDs, list takes its place. Else list waits behind it. When
// maxQueued lists wait, list takes the place of the newest list, and push logs
// one line the first time. push never waits, and it does nothing after the
// touch input stopped.
func (s *touchSender) push(list []ctrl.Contact) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	first := false
	switch n := len(s.queue); {
	case n > 0 && sameContacts(s.queue[n-1], list):
		s.queue[n-1] = list
	case n < maxQueued:
		s.queue = append(s.queue, list)
	default:
		s.queue[n-1] = list
		first = !s.full
		s.full = true
	}
	s.mu.Unlock()
	if first {
		s.log(fmt.Sprintf("%d touch lists wait for the sandbox; each new list now takes the place of the newest waiting list", maxQueued))
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// sameContacts reports whether a and b hold the same contact IDs.
func sameContacts(a, b []ctrl.Contact) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y ctrl.Contact) bool { return y.ID == x.ID }) {
			return false
		}
	}
	return true
}

// take removes the oldest queued list and returns it. After close starts, take
// returns the newest list and drops the older lists, so the last list of the
// window reaches the sandbox within closeWait. The first list on the connection
// always goes first. take reports false when no list is queued. Only the
// goroutine of the sender calls take.
func (s *touchSender) take() ([]ctrl.Contact, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return nil, false
	}
	i := 0
	if s.quitting() && !s.last.IsZero() {
		i = len(s.queue) - 1
	}
	list := s.queue[i]
	n := copy(s.queue, s.queue[i+1:])
	clear(s.queue[n:])
	s.queue = s.queue[:n]
	return list, true
}

// queued reports whether a list waits for a send.
func (s *touchSender) queued() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue) > 0
}

// quitting reports whether close has started.
func (s *touchSender) quitting() bool {
	select {
	case <-s.quit:
		return true
	default:
		return false
	}
}

// close sends the newest queued list, then closes the connection. It waits at
// most closeWait for the send, so a sandbox that does not reply cannot hold the
// exit.
func (s *touchSender) close() {
	close(s.quit)
	timer := time.NewTimer(closeWait)
	defer timer.Stop()
	select {
	case <-s.done:
	case <-timer.C:
	}
	s.closing.Store(true)
	s.conn.Close()
	<-s.done
}

// run sends the queued lists until close. After close, it sends the newest list
// that is still queued, then it returns.
func (s *touchSender) run() {
	defer close(s.done)
	for {
		list, ok := s.next()
		if !ok {
			return
		}
		if err := s.deliver(list); err != nil {
			s.fail(err)
			return
		}
	}
}

// next waits for a queued list and returns it. It returns the list no earlier
// than touchInterval after the last send, so the lists of that time can merge.
// It reports false after close when no list is queued.
func (s *touchSender) next() ([]ctrl.Contact, bool) {
	for {
		if !s.queued() {
			select {
			case <-s.wake:
			case <-s.quit:
			}
		}
		if d := touchInterval - time.Since(s.last); d > 0 {
			time.Sleep(d)
		}
		if list, ok := s.take(); ok {
			return list, true
		}
		if s.quitting() {
			// The window may have queued its final release between take
			// and close. No more lists can arrive after quit closes.
			return s.take()
		}
	}
}

// deliver sends list until the sandbox takes it. After BUSY, it sends the same
// list again after busyRetry. After LIMIT_EXCEEDED, it sends it again after
// limitRetry. After retryLimit of these refusals, it logs one line, drops the
// list, and returns nil. It returns errClosing when close cuts a wait after BUSY,
// and any other error of the request.
func (s *touchSender) deliver(list []ctrl.Contact) error {
	var since time.Time // the time of the first refusal of list
	for {
		err := s.conn.Touch(list)
		now := time.Now()
		s.last = now
		if err == nil {
			s.accepted = list
			return nil
		}
		var e *ctrl.Error
		if !errors.As(err, &e) || (e.Code != ctrl.CodeBusy && e.Code != ctrl.CodeLimitExceeded) {
			return err
		}
		if since.IsZero() {
			since = now
		}
		if now.Sub(since) >= retryLimit {
			s.log(fmt.Sprintf("the sandbox refused one touch list for %v: %v; the viewer drops the list", retryLimit, err))
			return nil
		}
		if e.Code == ctrl.CodeLimitExceeded {
			// Close does not cut this wait. The sandbox takes a list again within
			// a few milliseconds, and the last list of a close must reach the guest.
			time.Sleep(limitRetry)
			continue
		}
		// The guest has not opened the touch screen, so a list that waits cannot
		// reach it. Close cuts the wait.
		if !s.wait(busyRetry) {
			return errClosing
		}
	}
}

// wait waits d and reports true. It returns false at once when close has
// started or starts during the wait.
func (s *touchSender) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return !s.quitting()
	case <-s.quit:
		return false
	}
}

// fail stops the touch input after err, for the rest of the session. After a
// refusal of the sandbox, the connection stays usable long enough to send the
// empty list once when the last accepted list holds a contact, and then fail
// closes the connection. After any other error, such as a timeout, the state of
// the connection is unknown, so fail closes the connection without sending. fail
// logs one line, unless close caused err.
func (s *touchSender) fail(err error) {
	s.mu.Lock()
	s.stopped = true
	s.queue = nil
	s.mu.Unlock()
	if errors.Is(err, errClosing) || s.closing.Load() {
		return
	}
	if _, ok := errors.AsType[*ctrl.Error](err); ok && len(s.accepted) > 0 {
		if s.conn.Touch([]ctrl.Contact{}) == nil {
			s.accepted = []ctrl.Contact{}
		}
	}
	s.conn.Close()
	s.log(fmt.Sprintf("%v; the touch input stops for the rest of the session", err))
}
