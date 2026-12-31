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

//go:build darwin

// Package fdnotifier translates native I/O events into waiter notifications.
// Darwin uses kqueue with EV_CLEAR to deliver readiness changes.
package fdnotifier

import (
	"fmt"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

// kqueueEvent mirrors unix.Kevent_t, but stores udata as an integer because
// the kernel returns it verbatim. Keeping the backing storage pointer-free
// prevents the GC from interpreting a registration ID as a Go pointer.
type kqueueEvent struct {
	ident  uint64
	filter int16
	flags  uint16
	fflags uint32
	data   int64
	id     uint64
}

var (
	_ [unsafe.Sizeof(unix.Kevent_t{})]byte         = [unsafe.Sizeof(kqueueEvent{})]byte{}
	_ [unsafe.Alignof(unix.Kevent_t{})]byte        = [unsafe.Alignof(kqueueEvent{})]byte{}
	_ [unsafe.Offsetof(unix.Kevent_t{}.Udata)]byte = [unsafe.Offsetof(kqueueEvent{}.id)]byte{}
)

func kevent(kq int, changes, events []kqueueEvent, timeout *unix.Timespec) (int, error) {
	return unix.Kevent(kq,
		unsafe.Slice((*unix.Kevent_t)(unsafe.Pointer(unsafe.SliceData(changes))), len(changes)),
		unsafe.Slice((*unix.Kevent_t)(unsafe.Pointer(unsafe.SliceData(events))), len(events)),
		timeout)
}

const (
	readFilter = iota
	writeFilter
	filterCount
)

var filters = [filterCount]int16{unix.EVFILT_READ, unix.EVFILT_WRITE}

type fdInfo struct {
	queue *waiter.Queue
	mask  waiter.EventMask
	// One ID per installed filter, not per FD. Events from a removed filter
	// are stale even if its FD and the other filter are still registered.
	ids [filterCount]uint64

	access      int
	accessKnown bool
}

type notifier struct {
	// The first AddFD creates kq before starting waitAndNotify.
	kq int

	// Dispatch takes pauseMu before mu. Registration only takes mu, so
	// restore may change registrations while callbacks are paused.
	pauseMu sync.Mutex
	mu      sync.Mutex

	// +checklocks:mu
	fdMap map[int32]*fdInfo

	// +checklocks:mu
	lastID uint64
}

// setFilter changes one installed filter. Failed changes leave its ID intact.
//
// +checklocks:n.mu
func (n *notifier) setFilter(fd int32, fi *fdInfo, index int, enable bool) error {
	change := [1]kqueueEvent{{ident: uint64(fd), filter: filters[index]}}
	if enable {
		if n.lastID == ^uint64(0) {
			return unix.EOVERFLOW
		}
		n.lastID++
		change[0].id = n.lastID
		change[0].flags = unix.EV_ADD | unix.EV_CLEAR
	} else {
		change[0].flags = unix.EV_DELETE
	}
	for {
		_, err := kevent(n.kq, change[:], nil, nil)
		if err == unix.EINTR {
			continue
		}
		// Closing an FD removes its filters from kqueue automatically.
		if err != nil && (enable || (err != unix.ENOENT && err != unix.EBADF)) {
			return err
		}
		fi.ids[index] = change[0].id
		return nil
	}
}

// +checklocks:n.mu
func (n *notifier) waitFD(fd int32, fi *fdInfo, mask waiter.EventMask) error {
	var next [filterCount]bool
	if mask&(waiter.ReadableEvents|waiter.WritableEvents|waiter.EventHUp|waiter.EventErr) != 0 {
		if !fi.accessKnown {
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil {
				return err
			}
			fi.access = flags & unix.O_ACCMODE
			fi.accessKnown = true
		}
		next[readFilter] = mask&waiter.ReadableEvents != 0 && fi.access != unix.O_WRONLY
		next[writeFilter] = mask&waiter.WritableEvents != 0 && fi.access != unix.O_RDONLY
		// kqueue reports EOF and errors through an I/O filter. If the
		// waiter only wants status, use a filter for an accessible direction.
		if !next[readFilter] && !next[writeFilter] && mask&(waiter.EventHUp|waiter.EventErr) != 0 {
			if fi.access == unix.O_WRONLY {
				next[writeFilter] = true
			} else {
				next[readFilter] = true
			}
		}
	}
	prev := fi.ids
	// Add before deleting so a failed addition leaves the old filters live.
	// Do not re-add an unchanged filter: even a redundant EV_ADD can deliver
	// another edge while a descriptor remains ready.
	for _, enable := range [...]bool{true, false} {
		for index, want := range next {
			if want != enable || (fi.ids[index] != 0) == want {
				continue
			}
			if err := n.setFilter(fd, fi, index, want); err != nil {
				for i, id := range prev {
					if (fi.ids[i] != 0) != (id != 0) {
						_ = n.setFilter(fd, fi, i, id != 0)
					}
				}
				return err
			}
		}
	}
	fi.mask = mask
	return nil
}

// +checklocksexclude:n.mu
// +checklocksexclude:queue.mu
func (n *notifier) addFD(fd int32, queue *waiter.Queue) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fdMap == nil {
		kq, err := unix.Kqueue()
		if err != nil {
			return err
		}
		n.kq = kq
		n.fdMap = make(map[int32]*fdInfo)
		go n.waitAndNotify() // S/R-SAFE: pauseMu excludes callbacks during save/restore.
	}
	if _, ok := n.fdMap[fd]; ok {
		panic(fmt.Sprintf("File descriptor %v added twice", fd))
	}
	fi := &fdInfo{queue: queue}
	if queue != nil {
		if err := n.waitFD(fd, fi, queue.Events()); err != nil {
			return err
		}
	}
	n.fdMap[fd] = fi
	return nil
}

// +checklocksexclude:n.mu
func (n *notifier) updateFD(fd int32) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if fi := n.fdMap[fd]; fi != nil && fi.queue != nil {
		return n.waitFD(fd, fi, fi.queue.Events())
	}
	return nil
}

// +checklocksexclude:n.mu
func (n *notifier) removeFD(fd int32) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if fi := n.fdMap[fd]; fi != nil {
		delete(n.fdMap, fd)
		for index, id := range fi.ids {
			if id != 0 {
				_ = n.setFilter(fd, fi, index, false)
			}
		}
	}
}

// +checklocksexclude:n.mu
func (n *notifier) hasFD(fd int32) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.fdMap[fd] != nil
}

func (n *notifier) waitAndNotify() {
	var events [64]kqueueEvent
	for {
		count, err := kevent(n.kq, nil, events[:], nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return
		}
		if n.notify(events[:count]) {
			sync.Goyield()
		}
	}
}

func (n *notifier) notify(events []kqueueEvent) bool {
	n.pauseMu.Lock()
	defer n.pauseMu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	notified := false
	for _, event := range events {
		fi := n.fdMap[int32(event.ident)]
		if fi == nil || event.id == 0 {
			continue
		}
		var mask waiter.EventMask
		switch event.filter {
		case unix.EVFILT_READ:
			if fi.ids[readFilter] != event.id {
				continue
			}
			mask = fi.mask & waiter.ReadableEvents
		case unix.EVFILT_WRITE:
			if fi.ids[writeFilter] != event.id {
				continue
			}
			mask = fi.mask & waiter.WritableEvents
		default:
			continue
		}
		switch {
		case event.flags&unix.EV_ERROR != 0:
			mask = waiter.EventErr
		case event.flags&unix.EV_EOF != 0:
			mask = kqueueEOFMask(&event, fi.access, mask)
		}
		if mask&fi.mask != 0 {
			fi.queue.Notify(mask)
			notified = true
		}
	}
	return notified
}

func kqueueEOFMask(event *kqueueEvent, access int, mask waiter.EventMask) waiter.EventMask {
	fd := int(event.ident)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFIFO {
		if access == unix.O_WRONLY {
			if mask&waiter.WritableEvents != 0 && pipeWriteSpaceAtEOF(fd, &stat, event) < darwinPIPEBUF {
				mask &^= waiter.WritableEvents
			}
			return mask | waiter.EventErr
		}
		if event.filter == unix.EVFILT_READ && event.data == 0 {
			mask &^= waiter.ReadableEvents
		}
	}
	mask |= waiter.EventHUp
	if event.fflags != 0 {
		mask |= waiter.EventErr
	}
	return mask
}

// Public FD helpers acquire the shared notifier's mu themselves. Callbacks
// must not reenter these helpers or Pause/Resume on the same notifier.
var shared notifier

// AddFD adds an FD to the list of observed FDs.
//
// +checklocksexclude:queue.mu
func AddFD(fd int32, queue *waiter.Queue) error {
	return shared.addFD(fd, queue)
}

// UpdateFD updates the set of events the fd needs to be notified on.
func UpdateFD(fd int32) error {
	return shared.updateFD(fd)
}

// RemoveFD removes an FD from the list of observed FDs.
func RemoveFD(fd int32) {
	shared.removeFD(fd)
}

// HasFD reports whether the FD is observed. It is only for tests.
func HasFD(fd int32) bool {
	return shared.hasFD(fd)
}

// Pause suspends notifications until Resume is called.
//
// +checklocksacquire:shared.pauseMu
func Pause() {
	shared.pauseMu.Lock()
}

// Resume ends the effect of a previous call to Pause.
//
// +checklocksrelease:shared.pauseMu
func Resume() {
	shared.pauseMu.Unlock()
}
