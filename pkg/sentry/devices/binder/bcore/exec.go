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

package bcore

import (
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// SetContextManager makes the node at ptr the context manager. It returns
// EBUSY when a manager exists, and EPERM when kuid differs from the UID of the
// earlier manager. On an error, nothing changes.
func (p *Proc) SetContextManager(kuid uint32, ptr, cookie uint64, flags uint32) error {
	d := p.d
	d.lock()
	defer d.unlock()
	if d.mgr != nil {
		return linuxerr.EBUSY
	}
	if d.mgrUIDSet && d.mgrUID != kuid {
		return linuxerr.EPERM
	}
	// An existing node keeps its cookie and flags.
	n := p.nodes[ptr]
	if n == nil {
		if len(p.nodes) >= maxProcNodes {
			return linuxerr.ENOMEM
		}
		n = newNodeLocked(p, ptr, cookie, flags)
	}
	n.localStrong++
	n.localWeak++
	n.hasStrong = true
	n.hasWeak = true
	d.mgr = n
	d.mgrUID = kuid
	d.mgrUIDSet = true
	return nil
}

// Exec runs one command of the thread. It returns EINVAL for a command that
// this step does not run, such as a transaction.
func (t *Thread) Exec(c Command) error {
	p := t.p
	d := p.d
	d.lock()
	defer d.unlock()
	switch c.Code {
	case uint32(linux.BC_INCREFS):
		return p.incRefsLocked(c.Handle, false)
	case uint32(linux.BC_ACQUIRE):
		return p.incRefsLocked(c.Handle, true)
	case uint32(linux.BC_RELEASE):
		p.decRefLocked(c.Handle, true)
	case uint32(linux.BC_DECREFS):
		p.decRefLocked(c.Handle, false)
	case uint32(linux.BC_INCREFS_DONE):
		p.ackLocked(c.Ptr, c.Cookie, false)
	case uint32(linux.BC_ACQUIRE_DONE):
		p.ackLocked(c.Ptr, c.Cookie, true)
	case uint32(linux.BC_REGISTER_LOOPER):
		t.registerLooperLocked()
	case uint32(linux.BC_ENTER_LOOPER):
		t.enterLooperLocked()
	case uint32(linux.BC_EXIT_LOOPER):
		// The looper has no exit state, so the thread keeps its flags.
	case uint32(linux.BC_REQUEST_DEATH_NOTIFICATION):
		return t.requestDeathLocked(c.Handle, c.Cookie)
	case uint32(linux.BC_CLEAR_DEATH_NOTIFICATION):
		t.clearDeathLocked(c.Handle, c.Cookie)
	case uint32(linux.BC_DEAD_BINDER_DONE):
		// The cookie of this command is in Ptr.
		t.deathDoneLocked(c.Ptr)
	default:
		return linuxerr.EINVAL
	}
	return nil
}

// incRefsLocked adds one count of the kind to the reference of handle. Handle 0
// names the context manager. It returns EINVAL when p is the manager itself.
// A missing reference and any other error change nothing and return nil. It
// expects the lock.
func (p *Proc) incRefsLocked(handle uint32, strong bool) error {
	if handle == 0 {
		if mgr := p.d.mgr; mgr != nil {
			if mgr.p == p {
				return linuxerr.EINVAL
			}
			if _, err := p.incRefForNodeLocked(mgr, strong, nil); err == nil {
				return nil
			}
		}
		// A stale reference of a dead manager can have handle 0. Use it below.
	}
	if r, ok := p.refs[handle]; ok {
		// An error here means that the node has no count to give. Nothing changes.
		_ = p.incRefLocked(r, strong)
	}
	return nil
}

// ackLocked finishes one pending count of the node at ptr of p. It ignores a
// missing node, a wrong cookie, and a count that is not pending. It expects the
// lock.
func (p *Proc) ackLocked(ptr, cookie uint64, strong bool) {
	n, ok := p.nodes[ptr]
	if !ok || n.cookie != cookie {
		return
	}
	if strong {
		if !n.pendingStrong {
			return
		}
		n.pendingStrong = false
		n.dec(true, false)
		return
	}
	if !n.pendingWeak {
		return
	}
	n.pendingWeak = false
	n.dec(false, false)
}

// registerLooperLocked runs BC_REGISTER_LOOPER. A thread that already entered
// as a looper, or a process without a request, does not change the counts. Any
// other thread takes one request and starts a looper. The thread always gets
// the registered flag. It expects the lock.
func (t *Thread) registerLooperLocked() {
	p := t.p
	if t.looper&looperEntered == 0 && p.requested > 0 {
		p.requested--
		p.requestedStarted++
	}
	t.looper |= looperRegistered
}

// enterLooperLocked runs BC_ENTER_LOOPER. The thread gets the entered flag. It
// expects the lock.
func (t *Thread) enterLooperLocked() {
	t.looper |= looperEntered
}

// requestDeathLocked adds a death notice to the reference of handle. It ignores
// a missing reference and a reference that already has a death. A notice for a
// dead node is queued at once. It expects the lock.
func (t *Thread) requestDeathLocked(handle uint32, cookie uint64) error {
	r, ok := t.p.refs[handle]
	if !ok || r.death != nil {
		return nil
	}
	if t.p.todo.l.Len()+t.todo.l.Len()+len(t.p.delivered) >= maxProcDeathWorks {
		return linuxerr.ENOMEM
	}
	dt := &death{cookie: cookie, kind: deathNotify}
	r.death = dt
	if r.n.p == nil {
		t.queueDeathLocked(dt)
	}
	return nil
}

// clearDeathLocked removes the death notice of the reference of handle. It
// ignores a missing reference, a missing death, and a wrong cookie. A death that
// is not queued and not delivered is cleared and queued at once. Otherwise
// BC_DEAD_BINDER_DONE clears it later. It expects the lock.
func (t *Thread) clearDeathLocked(handle uint32, cookie uint64) {
	p := t.p
	r, ok := p.refs[handle]
	if !ok || r.death == nil || r.death.cookie != cookie {
		return
	}
	dt := r.death
	r.death = nil
	if dt.q == nil && !slices.Contains(p.delivered, dt) {
		dt.kind = deathCleared
		t.queueDeathLocked(dt)
		return
	}
	dt.kind = deathNotifyAndClear
}

// deathDoneLocked runs BC_DEAD_BINDER_DONE. It removes the first delivered
// death with the cookie. A death that must also clear is cleared and queued.
// It ignores an unknown cookie. It expects the lock.
func (t *Thread) deathDoneLocked(cookie uint64) {
	p := t.p
	i := slices.IndexFunc(p.delivered, func(dt *death) bool {
		return dt.cookie == cookie
	})
	if i < 0 {
		return
	}
	dt := p.delivered[i]
	p.delivered = slices.Delete(p.delivered, i, i+1)
	if dt.kind == deathNotifyAndClear {
		dt.kind = deathCleared
		t.queueDeathLocked(dt)
	}
}

// queueDeathLocked queues a death work item. The thread gets it when it is a
// looper. Otherwise the process gets it. It expects the lock.
func (t *Thread) queueDeathLocked(dt *death) {
	w := work{kind: workDeath, death: dt}
	if t.looper&(looperRegistered|looperEntered) != 0 {
		t.enqueue(w)
		return
	}
	t.p.enqueue(w)
}
