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
	"sort"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// NodeDebug describes one node of a process. It is the result of NodeDebugInfo.
type NodeDebug struct {
	Ptr, Cookie        uint64
	HasStrong, HasWeak bool
}

// Freeze sets or clears the frozen state of each process with the PID. When
// enable is true, it also clears the refusal flags, and it returns the number
// of pending transactions and replies of those processes. It returns EINVAL
// when no process has the PID.
func (d *Domain) Freeze(pid int32, enable bool) (pending int, err error) {
	d.lock()
	defer d.unlock()
	found := false
	for p := range d.procs {
		if p.opt.PID != pid {
			continue
		}
		found = true
		if !enable {
			p.frozen, p.syncRecv, p.asyncRecv = false, false, false
			continue
		}
		p.frozen = true
		p.syncRecv = false
		p.asyncRecv = false
		pending += p.pendingLocked()
	}
	if !found {
		return 0, linuxerr.EINVAL
	}
	return pending, nil
}

// FrozenInfo reports the refusal state of the processes with the PID. The sync
// value has bit 0 when a sync call was refused, and bit 1 when a process still
// has pending work. The async value is 1 when a one-way call was refused. It
// returns EINVAL when no process has the PID.
func (d *Domain) FrozenInfo(pid int32) (sync, async uint32, err error) {
	d.lock()
	defer d.unlock()
	found := false
	for p := range d.procs {
		if p.opt.PID != pid {
			continue
		}
		found = true
		if p.syncRecv {
			sync |= 1
		}
		if p.pendingLocked() > 0 {
			sync |= 2
		}
		if p.asyncRecv {
			async = 1
		}
	}
	if !found {
		return 0, 0, linuxerr.EINVAL
	}
	return sync, async, nil
}

// pendingLocked returns the number of queued transactions of p, plus the number
// of threads of p that wait for a reply. It expects the lock.
func (p *Proc) pendingLocked() int {
	n := p.outstanding
	for _, t := range p.threads {
		if t.stack != nil {
			n++
		}
	}
	return n
}

// NodeDebugInfo returns the node of p with the lowest pointer above after. It
// returns the zero value when no such node exists. A walk passes the Ptr of
// each result as after.
func (p *Proc) NodeDebugInfo(after uint64) NodeDebug {
	d := p.d
	d.lock()
	defer d.unlock()
	// nodePtrs is sorted, so the lowest pointer above after is a binary search away.
	i := sort.Search(len(p.nodePtrs), func(i int) bool { return p.nodePtrs[i] > after })
	if i == len(p.nodePtrs) {
		return NodeDebug{}
	}
	best := p.nodes[p.nodePtrs[i]]
	return NodeDebug{
		Ptr:       best.ptr,
		Cookie:    best.cookie,
		HasStrong: best.hasStrong,
		HasWeak:   best.hasWeak,
	}
}

// NodeInfoForRef returns the strong and weak counts of the node of the reference
// handle. Only the context manager can read them. The weak count is the local
// weak count of the owner. It returns EPERM for any other process. It returns
// EINVAL for a missing reference, and for a reference without a strong count.
func (p *Proc) NodeInfoForRef(handle uint32) (strong, weak uint32, err error) {
	d := p.d
	d.lock()
	defer d.unlock()
	if d.mgr == nil || d.mgr.p != p {
		return 0, 0, linuxerr.EPERM
	}
	r, ok := p.refs[handle]
	if !ok || r.strong == 0 {
		return 0, 0, linuxerr.EINVAL
	}
	n := r.n
	strong = uint32(n.localStrong + n.internalStrong)
	weak = uint32(n.localWeak)
	return strong, weak, nil
}

// TakeExtendedError returns the extended error of t and clears it. An unset
// value has the command BR_OK. Command 0 is not a return code, so it marks an
// unset value.
func (t *Thread) TakeExtendedError() ExtendedError {
	d := t.p.d
	d.lock()
	defer d.unlock()
	e := t.extErr
	if e.Command == 0 {
		e.Command = linux.BR_OK
	}
	t.extErr = ExtendedError{Command: linux.BR_OK}
	return e
}

// SetSpamDetection sets whether the one-way calls that p sends can get the spam
// code.
func (p *Proc) SetSpamDetection(on bool) {
	d := p.d
	d.lock()
	defer d.unlock()
	p.spamOn = on
}

// spamLocked runs the spam rule for a one-way call from the sender with pid. Call
// it after the buffer of the call is added with addBufferLocked. The rule clears
// spamSeen when the free async quota is at least size/10. Otherwise it reads the
// async count of pid. It returns true, and sets spamSeen, when more than 50
// buffers or more than size/4 bytes are counted, and spamSeen is false. It takes
// constant time. It expects the lock.
func (p *Proc) spamLocked(pid int32) bool {
	size := p.space.Size()
	if p.space.FreeAsync() >= size/10 {
		p.spamSeen = false
		return false
	}
	if p.spamSeen {
		return false
	}
	t := p.asyncBy[pid]
	if t.count > 50 || t.bytes > size/4 {
		p.spamSeen = true
		return true
	}
	return false
}
