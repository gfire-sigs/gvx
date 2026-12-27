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

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// NewDomain returns an empty Domain.
func NewDomain() *Domain {
	return &Domain{procs: make(map[*Proc]struct{})}
}

// lock takes the mutex of the domain. Each exported function calls it first.
func (d *Domain) lock() {
	d.mu.Lock()
}

// unlock releases the mutex first. Then it runs the collected notifications
// and the file releases, so that no callback runs under the lock.
func (d *Domain) unlock() {
	notify := d.notify
	release := d.release
	d.notify = nil
	d.release = nil
	d.mu.Unlock()

	// Each process is notified once, in the order of its first signal.
	seen := make(map[*Proc]struct{}, len(notify))
	for _, p := range notify {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		if p.opt.Notify != nil {
			p.opt.Notify()
		}
	}
	for _, f := range release {
		f.Release()
	}
}

// OpenProc adds a new process to the domain.
func (d *Domain) OpenProc(o ProcOptions) *Proc {
	d.lock()
	defer d.unlock()
	p := &Proc{
		d:         d,
		opt:       o,
		threads:   make(map[int32]*Thread),
		nodes:     make(map[uint64]*node),
		refs:      make(map[uint32]*ref),
		refByNode: make(map[*node]*ref),
		buffers:   make(map[uint64]*buffer),
		asyncBy:   make(map[int32]asyncTally),
	}
	d.procs[p] = struct{}{}
	return p
}

// SetBuffer sets the buffer of the process. It returns EBUSY when a buffer
// is already set.
func (p *Proc) SetBuffer(size uint64, mem Memory) error {
	d := p.d
	d.lock()
	defer d.unlock()
	if p.mem != nil {
		return linuxerr.EBUSY
	}
	p.mem = mem
	p.space = NewSpace(size)
	return nil
}

// SetBase sets the user address of offset 0 of the buffer.
func (p *Proc) SetBase(base uint64) {
	d := p.d
	d.lock()
	defer d.unlock()
	p.base = base
	p.baseSet = true
}

// ClearBase marks the user address of the buffer as unset.
func (p *Proc) ClearBase() {
	d := p.d
	d.lock()
	defer d.unlock()
	p.baseSet = false
}

// SetMaxThreads sets the maximum number of looper threads of the process.
func (p *Proc) SetMaxThreads(n uint32) {
	d := p.d
	d.lock()
	defer d.unlock()
	p.maxThreads = n
}

// SetKUID sets the KUID that the next transactions of the process carry. A
// transaction keeps the KUID that it had when it was sent.
func (p *Proc) SetKUID(kuid uint32) {
	d := p.d
	d.lock()
	defer d.unlock()
	p.opt.KUID = kuid
}

// Thread returns the thread with the given tid. It creates the thread when
// it does not exist.
func (p *Proc) Thread(tid int32) *Thread {
	return p.thread(tid, false)
}

// EnterThread returns the thread with the given tid for the start of an ioctl.
// It creates the thread when it does not exist. A thread that this call creates
// has a return request, so its first read does not wait for work. Call
// EndIoctl when the ioctl ends.
func (p *Proc) EnterThread(tid int32) *Thread {
	return p.thread(tid, true)
}

// EnterThreadChecked behaves like EnterThread but enforces maxProcThreads so a
// process cannot grow p.threads without bound by spawning threads without
// BINDER_THREAD_EXIT.
func (p *Proc) EnterThreadChecked(tid int32) (*Thread, error) {
	d := p.d
	d.lock()
	defer d.unlock()
	if t, ok := p.threads[tid]; ok {
		return t, nil
	}
	if len(p.threads) >= maxProcThreads {
		return nil, linuxerr.ENOMEM
	}
	t := &Thread{p: p, tid: tid, wake: make(chan struct{}, 1), needReturn: true}
	p.threads[tid] = t
	return t, nil
}

// thread returns the thread with the given tid. It creates the thread when it
// does not exist, and then needReturn is set to mark.
func (p *Proc) thread(tid int32, mark bool) *Thread {
	d := p.d
	d.lock()
	defer d.unlock()
	if t, ok := p.threads[tid]; ok {
		return t
	}
	t := &Thread{p: p, tid: tid, wake: make(chan struct{}, 1), needReturn: mark}
	p.threads[tid] = t
	return t
}

// EndIoctl clears the return request of the thread. The glue calls it at the
// end of each ioctl, except BINDER_THREAD_EXIT.
func (t *Thread) EndIoctl() {
	d := t.p.d
	d.lock()
	defer d.unlock()
	t.needReturn = false
}

// PollReady reports whether a read of the process can make progress.
func (p *Proc) PollReady() bool {
	d := p.d
	d.lock()
	defer d.unlock()
	if !p.todo.empty() {
		return true
	}
	for _, t := range p.threads {
		if t.looper&looperEntered != 0 && !t.blocked && t.processTodo {
			return true
		}
	}
	return false
}

// Flush asks each thread of the process to return to user space.
func (p *Proc) Flush() {
	d := p.d
	d.lock()
	defer d.unlock()
	for _, t := range p.threads {
		t.needReturn = true
		t.signal()
	}
}

// setProcWorkLocked sets whether the thread takes process work. A thread takes
// it when no call waits for its reply and it has no work of its own. It expects
// the lock.
func (t *Thread) setProcWorkLocked() {
	t.procWork = t.stack == nil && t.todo.empty()
}

// BeginRead sets whether the thread takes process work in this read.
func (t *Thread) BeginRead() {
	d := t.p.d
	d.lock()
	defer d.unlock()
	t.setProcWorkLocked()
}

// HasWork reports whether the thread has work to return now. It sets the
// process-work flag as BeginRead does. Unlike PrepareWait, it never adds the
// thread to the waiting list, so a nonblocking read can use it.
func (t *Thread) HasWork() bool {
	d := t.p.d
	d.lock()
	defer d.unlock()
	t.setProcWorkLocked()
	return t.hasWorkLocked()
}

// PrepareWait returns the wake channel of the thread. It returns nil when the
// thread already has work, so that the read does not wait.
func (t *Thread) PrepareWait() <-chan struct{} {
	d := t.p.d
	d.lock()
	defer d.unlock()
	// Next can empty t.todo without a result, so the thread takes process
	// work again, as BeginRead does.
	t.setProcWorkLocked()
	if t.hasWorkLocked() {
		return nil
	}
	// Every send happens under the lock, so this drain removes only old tokens.
	select {
	case <-t.wake:
	default:
	}
	t.blocked = true
	if t.procWork && !slices.Contains(t.p.waiting, t) {
		t.p.waiting = append(t.p.waiting, t)
	}
	return t.wake
}

// EndWait ends the wait of the thread. It removes the thread from the
// waiting list of the process.
func (t *Thread) EndWait() {
	d := t.p.d
	d.lock()
	defer d.unlock()
	t.blocked = false
	t.p.removeWaiting(t)
}

// FinishRead clears the return request of the thread. It reports whether the
// process needs one more looper thread. The spawn check runs before the wake,
// because the wake can remove a thread from p.waiting.
func (t *Thread) FinishRead(allowSpawn bool) bool {
	d := t.p.d
	d.lock()
	defer d.unlock()
	p := t.p
	t.needReturn = false
	spawn := allowSpawn && p.requested == 0 && len(p.waiting) == 0 &&
		p.requestedStarted < p.maxThreads &&
		t.looper&(looperRegistered|looperEntered) != 0
	if spawn {
		p.requested++
	}
	t.spawnReq = spawn
	t.spawnMark = p.requestedStarted
	if !p.todo.empty() {
		p.wakeOne()
	}
	return spawn
}

// CancelSpawn undoes the spawn request of the last FinishRead of the thread. The
// glue calls it when the spawn code does not reach the guest. A registration that
// took the request since then leaves the count alone. Such a registration moves
// requestedStarted past spawnMark, and only one request is pending at a time.
func (t *Thread) CancelSpawn() {
	d := t.p.d
	d.lock()
	defer d.unlock()
	p := t.p
	if !t.spawnReq {
		return
	}
	t.spawnReq = false
	if p.requestedStarted == t.spawnMark && p.requested > 0 {
		p.requested--
	}
}

// AbortRead ends a read that returns EINTR or EAGAIN. Use it only for such a read.
// selectThread may have removed this thread from p.waiting, so the process work
// could wait without a reader. AbortRead passes the work to another waiter.
func (t *Thread) AbortRead() {
	d := t.p.d
	d.lock()
	defer d.unlock()
	p := t.p
	t.needReturn = false
	if !p.todo.empty() {
		p.wakeOne()
	}
}

// NeedReturn reports whether the thread must return to user space.
func (t *Thread) NeedReturn() bool {
	d := t.p.d
	d.lock()
	defer d.unlock()
	return t.needReturn
}

// WriteStopped reports whether the thread has a pending return error.
func (t *Thread) WriteStopped() bool {
	d := t.p.d
	d.lock()
	defer d.unlock()
	return t.returnErr != 0
}

// signal wakes the thread, and it asks the glue to notify the process.
// It expects the lock.
func (t *Thread) signal() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
	t.p.d.notify = append(t.p.d.notify, t.p)
}

// enqueue adds work to the thread and makes the thread ready. It expects the lock.
func (t *Thread) enqueue(w work) {
	t.todo.push(w)
	t.processTodo = true
	t.signal()
}

// enqueueDeferred adds work to the thread without making it ready. It expects the lock.
func (t *Thread) enqueueDeferred(w work) {
	t.todo.push(w)
}

// selectThread removes and returns the first waiting thread. It expects the lock.
func (p *Proc) selectThread() *Thread {
	if len(p.waiting) == 0 {
		return nil
	}
	t := p.waiting[0]
	p.waiting = p.waiting[1:]
	return t
}

// enqueue adds process work and wakes one thread. It expects the lock.
func (p *Proc) enqueue(w work) {
	p.todo.push(w)
	p.wakeOne()
}

// wakeOne wakes the oldest waiting thread. When no thread waits, it notifies
// the process instead. It expects the lock.
func (p *Proc) wakeOne() {
	if t := p.selectThread(); t != nil {
		t.signal()
		return
	}
	p.d.notify = append(p.d.notify, p)
}

// hasWorkLocked reports whether the thread has work to return. It expects the lock.
func (t *Thread) hasWorkLocked() bool {
	return t.processTodo || t.needReturn || (t.procWork && !t.p.todo.empty())
}

// removeWaiting removes the thread from the waiting list. It does nothing when
// the thread is not in the list. It expects the lock.
func (p *Proc) removeWaiting(t *Thread) {
	i := slices.Index(p.waiting, t)
	if i < 0 {
		return
	}
	p.waiting = slices.Delete(p.waiting, i, i+1)
}
