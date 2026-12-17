//go:build linux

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

package boot

import (
	"os"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sync"
)

// parkedFDs accumulates host FDs that are slow to release, or that must stay
// open while the sandbox runs but that should stay out of the Sentry's FD
// table. These FDs are sent to the FD parking sidecar.
// See `//runsc/fdparking`.
type parkedFDs struct {
	mu sync.Mutex

	// fds are `dup`licates of the FDs to park.
	// +checklocks:mu
	fds []int

	// socket leads to the sidecar. `nil` if there is no sidecar.
	// +checklocks:mu
	socket *fd.FD

	// sent is true once `send` ran.
	// +checklocks:mu
	sent bool
}

// add records `hostFD`. It duplicates `hostFD`, so no ownership transfer.
// Must not be called after `send`.
func (p *parkedFDs) add(hostFD int) {
	dup, err := unix.FcntlInt(uintptr(hostFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		log.Warningf("PERF: FD parking: cannot dup FD %d: %v. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", hostFD, err)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sent {
		panic("tried to park an FD after sending the parked FDs")
	}
	p.fds = append(p.fds, dup)
}

// setSocket sets the socket that leads to the sidecar.
// Keeps a duplicate of `socket`, then closes `socket`.
// Only the first socket counts, and only before `send`.
func (p *parkedFDs) setSocket(socket *os.File) {
	defer socket.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sent || p.socket != nil {
		return
	}
	dup, err := unix.FcntlInt(socket.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		log.Warningf("PERF: FD parking: cannot dup the socket: %v. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", err)
		return
	}
	p.socket = fd.New(dup)
}

// send sends the recorded FDs to the sidecar.
// Closes them and the socket, so nothing of this remains under seccomp.
func (p *parkedFDs) send() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sent = true
	if len(p.fds) > 0 {
		if p.socket == nil {
			log.Warningf("PERF: FD parking: no sidecar to hold %d FDs. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", len(p.fds))
		} else if err := unix.Sendmsg(p.socket.FD(), []byte{0}, unix.UnixRights(p.fds...), nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL); err != nil {
			log.Warningf("PERF: FD parking: cannot send %d FDs to the sidecar: %v. This slows down gVisor sandbox teardown, and ends the host CPU idle state cap if there is one.", len(p.fds), err)
		} else {
			log.Debugf("FD parking: sent %d FDs", len(p.fds))
		}
	}
	for _, dup := range p.fds {
		_ = unix.Close(dup)
	}
	p.fds = nil
	if p.socket != nil {
		_ = p.socket.Close()
		p.socket = nil
	}
}
