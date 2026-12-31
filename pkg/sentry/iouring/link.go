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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/goid"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() {
	AdvertiseFeatures(linux.IORING_FEAT_CQE_SKIP | linux.IORING_FEAT_LINKED_FILE)
}

// droppedRefs holds external kernel references detached from a cancelled
// request so callers can release them after Ring.inflightWG.Done (B2).
type droppedRefs struct {
	args          OpArgs
	file          *vfs.FileDescription
	extraFiles    []*vfs.FileDescription
	extraMMs      []*mm.MemoryManager
	extraFDTables []*kernel.FDTable
	id            capturedIdentity
	// regular reports that file is the file of a regular-file request.
	// Files appended to extraFiles later, such as registered-file nodes,
	// may be of any type (workerInline).
	regular bool
}

// workerInline reports whether a workerPool worker may run Pass 3 of d
// inline: d holds no file other than the file of a regular-file request.
func (d *droppedRefs) workerInline() bool {
	if !d.regular || len(d.extraFiles) != 0 {
		return false
	}
	if a, ok := d.args.(FileHoldingArgs); ok && a.HoldsFile() {
		return false
	}
	return true
}

// Reference drops run in four passes. Pass 1 drops memory manager user
// references and Pass 2 drops descriptor table references; neither waits on
// a guest file. Pass 3 drops files, arguments, and file system and namespace
// references, and can block, for example in a SO_LINGER wait. Pass 4 drops
// the ring reference that the caller holds. On a task goroutine all passes
// run inline under the task. On a workerPool worker, Pass 1 and Pass 2 run
// inline under a drop context, and so does Pass 3 of a regular-file
// request; any other Pass 3 goes to laneDrop. Elsewhere Pass 1 and Pass 2
// go to lanePin and Pass 3 goes to laneDrop (or runs inline on a laneDrop
// worker), so one request's lingering socket never delays another request's
// memory manager or descriptor table (LC-7).

// takeMMs moves d's memory manager user references to pins.
func (d *droppedRefs) takeMMs(pins *refPins) {
	d.forEachMM(pins.addMM)
}

// takeFDTables moves d's descriptor table references to pins.
func (d *droppedRefs) takeFDTables(pins *refPins) {
	d.forEachFDTable(pins.addFDT)
}

// forEachMM detaches each memory manager user reference of d and passes it
// to fn.
func (d *droppedRefs) forEachMM(fn func(*mm.MemoryManager)) {
	for i, m := range d.extraMMs {
		if m != nil {
			fn(m)
			d.extraMMs[i] = nil
		}
	}
	d.extraMMs = nil
	if d.id.hasMM && d.id.mm != nil {
		fn(d.id.mm)
	}
	d.id.mm = nil
	d.id.hasMM = false
}

// forEachFDTable detaches each descriptor table reference of d and passes it
// to fn.
func (d *droppedRefs) forEachFDTable(fn func(*kernel.FDTable)) {
	for i, fdt := range d.extraFDTables {
		if fdt != nil {
			fn(fdt)
			d.extraFDTables[i] = nil
		}
	}
	d.extraFDTables = nil
	if d.id.hasFD && d.id.fdTable != nil {
		fn(d.id.fdTable)
	}
	d.id.fdTable = nil
	d.id.hasFD = false
}

// releaseRest runs Pass 3 under ctx. Call it after takeMMs and takeFDTables.
func (d *droppedRefs) releaseRest(ctx context.Context) {
	if d.args != nil {
		d.args.Release(ctx)
		d.args = nil
	}
	if d.file != nil {
		d.file.DecRef(ctx)
		d.file = nil
	}
	for i, f := range d.extraFiles {
		if f != nil {
			f.DecRef(ctx)
			d.extraFiles[i] = nil
		}
	}
	d.extraFiles = nil
	d.id.release(ctx)
	d.id = capturedIdentity{}
}

// refPins counts the memory manager and descriptor table references of one
// drop batch, one entry per distinct object. The first entries of each list
// live in the struct, so a typical batch allocates nothing.
type refPins struct {
	mms  pinList[*mm.MemoryManager]
	fdts pinList[*kernel.FDTable]
}

type pinCount[T comparable] struct {
	obj T
	n   int
}

// pinList is a list of pinCount entries with inline storage for the first
// two.
type pinList[T comparable] struct {
	inline [2]pinCount[T]
	more   []pinCount[T]
	n      int
}

func (l *pinList[T]) at(i int) *pinCount[T] {
	if i < len(l.inline) {
		return &l.inline[i]
	}
	return &l.more[i-len(l.inline)]
}

func (l *pinList[T]) add(obj T) {
	for i := range l.n {
		if pc := l.at(i); pc.obj == obj {
			pc.n++
			return
		}
	}
	if l.n < len(l.inline) {
		l.inline[l.n] = pinCount[T]{obj: obj, n: 1}
	} else {
		l.more = append(l.more, pinCount[T]{obj: obj, n: 1})
	}
	l.n++
}

func (p *refPins) addMM(m *mm.MemoryManager)  { p.mms.add(m) }
func (p *refPins) addFDT(fdt *kernel.FDTable) { p.fdts.add(fdt) }
func (p *refPins) empty() bool                { return p.mms.n == 0 && p.fdts.n == 0 }

// releaseInline runs Pass 1 and Pass 2 under ctx.
func (p *refPins) releaseInline(ctx context.Context) {
	for i := range p.mms.n {
		pc := p.mms.at(i)
		for range pc.n {
			pc.obj.DecUsers(ctx)
		}
	}
	for i := range p.fdts.n {
		pc := p.fdts.at(i)
		for range pc.n {
			pc.obj.DecRef(ctx)
		}
	}
}

// submit queues Pass 1 and Pass 2 on reg's lanePin, one job per object.
// Without a Registry (package tests only) it releases inline under base.
func (p *refPins) submit(reg *Registry, base context.Context) {
	if reg == nil {
		p.releaseInline(base)
		return
	}
	for i := range p.mms.n {
		pc := p.mms.at(i)
		reg.pool.submitMMRelease(base, pc.obj, pc.n)
	}
	for i := range p.fdts.n {
		pc := p.fdts.at(i)
		reg.pool.submitFDTableRelease(base, pc.obj, pc.n)
	}
}

// releasePinsInline runs Pass 1 and Pass 2 of ds inline under ctx: every
// memory manager first, then every descriptor table.
func releasePinsInline(ctx context.Context, ds []droppedRefs) {
	for i := range ds {
		ds[i].forEachMM(func(m *mm.MemoryManager) { m.DecUsers(ctx) })
	}
	for i := range ds {
		ds[i].forEachFDTable(func(fdt *kernel.FDTable) { fdt.DecRef(ctx) })
	}
}

// releasePinsNotLast runs Pass 1 and Pass 2 of ds on a workerPool worker.
// It drops inline each memory manager and descriptor table reference that
// is not the last, and sends each last one to lanePin in pass order. A last
// reference can close the files of an exited process, among them a
// lingering socket, which must not hold the worker slot that
// IORING_REGISTER_IOWQ_MAX_WORKERS may have limited to one.
func releasePinsNotLast(reg *Registry, pb poolBase, ds []droppedRefs) {
	var pins refPins
	for i := range ds {
		ds[i].forEachMM(func(m *mm.MemoryManager) {
			if !m.TryDecUsersNotLast() {
				pins.addMM(m)
			}
		})
	}
	for i := range ds {
		ds[i].forEachFDTable(func(fdt *kernel.FDTable) {
			if !fdt.TryDecRefNotLast() {
				pins.addFDT(fdt)
			}
		})
	}
	if !pins.empty() {
		pins.submit(reg, pb.context())
	}
}

// poolBase supplies the supervisor context of pool jobs. Kernel.
// SupervisorContext allocates, so a drop takes one only when it queues a
// job. sctx, if set, is a supervisor context that the caller already holds.
type poolBase struct {
	k    *kernel.Kernel
	sctx context.Context
}

func (b poolBase) context() context.Context {
	if b.sctx != nil {
		return b.sctx
	}
	return supervisorContext(b.k)
}

// releaseDropped drops the references of ds as the capability of the
// calling goroutine allows (execcap.go). ctx is the caller's context, and
// pb supplies the supervisor context of pool jobs. releaseDropped takes
// ownership of ds: a laneDrop job may keep its backing array. ds is left
// empty.
func releaseDropped(ctx context.Context, reg *Registry, pb poolBase, ds []droppedRefs) {
	if len(ds) == 0 {
		return
	}
	releaseByCap(callerCap(ctx), reg, pb, ds, true)
}

// releaseDroppedOne is releaseDropped for the references of one request. It
// allocates only when it queues a laneDrop job.
func releaseDroppedOne(ctx context.Context, reg *Registry, pb poolBase, d droppedRefs) {
	if d.isEmpty() {
		return
	}
	one := [1]droppedRefs{d}
	releaseByCap(callerCap(ctx), reg, pb, one[:], false)
}

// releaseByCap implements releaseDropped for capability c. owned reports
// whether a laneDrop job may keep ds; otherwise a job gets a copy.
func releaseByCap(c execCap, reg *Registry, pb poolBase, ds []droppedRefs, owned bool) {
	switch c.kind {
	case capTask:
		releasePinsInline(c.t, ds)
		for i := range ds {
			ds[i].releaseRest(c.t)
		}
		return
	case capWorker:
		dctx := c.w.dropCtx(reg)
		releasePinsNotLast(reg, pb, ds)
		for i := range ds {
			if ds[i].workerInline() {
				ds[i].releaseRest(dctx)
			} else {
				ds[i].dropNotLast(nil)
			}
		}
		queueRest(reg, pb, ds, owned)
		return
	}
	var pins refPins
	for i := range ds {
		ds[i].dropNotLast(nil)
		ds[i].takeMMs(&pins)
	}
	for i := range ds {
		ds[i].takeFDTables(&pins)
	}
	if !pins.empty() {
		pins.submit(reg, pb.context())
	}
	if c.kind == capDrop {
		for i := range ds {
			ds[i].releaseRest(c.dctx)
		}
		return
	}
	queueRest(reg, pb, ds, owned)
}

// nsWitness names namespaces that a live owner pins with its own reference
// while the caller drops references, so a request reference on one of them
// is never the last. sqPollBatch.releaseAll passes the creator namespaces of
// its sqPoll, which Ring.Release drops only after the batch drops its ring
// reference.
type nsWitness struct {
	mnt    *vfs.MountNamespace
	uts    *kernel.UTSNamespace
	ipc    *kernel.IPCNamespace
	net    *inet.Namespace
	cgroup *kernel.CgroupNamespace
}

// dropNotLast drops inline each reference of d that cannot be the last, as
// Linux fput from a kernel thread drops a reference that is not the last
// and defers only the final one. A compare and swap that would take the
// last reference fails and leaves it in d, so dropNotLast never runs a
// Release or a teardown, and any goroutine may call it.
//
// It covers files, memory managers, and descriptor tables, and namespace
// references that w or the kernel pins. The kernel holds its root
// namespaces until Kernel.Destroy, which runs after Shutdown joins the
// engine. Root and working directory references stay in d: a chroot or
// chdir can make them the last. w may be nil.
func (d *droppedRefs) dropNotLast(w *nsWitness) {
	if d.file != nil && d.file.TryDecRefNotLast() {
		d.file = nil
	}
	d.extraFiles = dropFilesNotLast(d.extraFiles)
	if len(d.extraMMs) != 0 {
		left := 0
		for i, m := range d.extraMMs {
			if m == nil || m.TryDecUsersNotLast() {
				d.extraMMs[i] = nil
				continue
			}
			left++
		}
		if left == 0 {
			d.extraMMs = nil
		}
	}
	if len(d.extraFDTables) != 0 {
		left := 0
		for i, fdt := range d.extraFDTables {
			if fdt == nil || fdt.TryDecRefNotLast() {
				d.extraFDTables[i] = nil
				continue
			}
			left++
		}
		if left == 0 {
			d.extraFDTables = nil
		}
	}
	id := &d.id
	if id.hasMM && id.mm != nil && id.mm.TryDecUsersNotLast() {
		id.mm, id.hasMM = nil, false
	}
	if id.hasFD && id.fdTable != nil && id.fdTable.TryDecRefNotLast() {
		id.fdTable, id.hasFD = nil, false
	}
	if !id.hasMntNS && !id.hasUTSNS && !id.hasIPCNS && !id.hasNetNS && !id.hasCgroupNS {
		return
	}
	var root nsWitness
	if id.k != nil {
		root = nsWitness{uts: id.k.RootUTSNamespace(), ipc: id.k.RootIPCNamespace(), net: id.k.RootNetworkNamespace(), cgroup: id.k.RootCgroupNamespace()}
	}
	if w == nil {
		w = &nsWitness{}
	}
	// A namespace reference that is not the last never uses ctx.
	ctx := context.Background()
	if id.hasMntNS && id.mntns != nil && id.mntns == w.mnt {
		id.mntns.DecRef(ctx)
		id.mntns, id.hasMntNS = nil, false
	}
	if id.hasUTSNS && id.utsns != nil && (id.utsns == w.uts || id.utsns == root.uts) {
		id.utsns.DecRef(ctx)
		id.utsns, id.hasUTSNS = nil, false
	}
	if id.hasIPCNS && id.ipcns != nil && (id.ipcns == w.ipc || id.ipcns == root.ipc) {
		id.ipcns.DecRef(ctx)
		id.ipcns, id.hasIPCNS = nil, false
	}
	if id.hasNetNS && id.netns != nil && (id.netns == w.net || id.netns == root.net) {
		id.netns.DecRef(ctx)
		id.netns, id.hasNetNS = nil, false
	}
	if id.hasCgroupNS && id.cgroupns != nil && (id.cgroupns == w.cgroup || id.cgroupns == root.cgroup) {
		id.cgroupns.DecRef(ctx)
		id.cgroupns, id.hasCgroupNS = nil, false
	}
}

// dropFilesNotLast drops each file of fs whose reference is not the last,
// clears its slot, and returns nil once no file is left.
func dropFilesNotLast(fs []*vfs.FileDescription) []*vfs.FileDescription {
	if len(fs) == 0 {
		return fs
	}
	left := 0
	for i, f := range fs {
		if f == nil || f.TryDecRefNotLast() {
			fs[i] = nil
			continue
		}
		left++
	}
	if left == 0 {
		return nil
	}
	return fs
}

// queueRest sends the remaining Pass 3 references of ds to laneDrop, as one
// job. owned reports whether the job may keep ds.
func queueRest(reg *Registry, pb poolBase, ds []droppedRefs, owned bool) {
	n := 0
	for i := range ds {
		if !ds[i].isEmpty() {
			n++
		}
	}
	if n == 0 {
		return
	}
	base := pb.context()
	if reg == nil {
		for i := range ds {
			ds[i].releaseRest(base)
		}
		return
	}
	rest := ds[:0]
	if !owned {
		rest = make([]droppedRefs, 0, n)
	}
	for i := range ds {
		if ds[i].isEmpty() {
			continue
		}
		rest = append(rest, ds[i])
		if owned && len(rest)-1 != i {
			ds[i] = droppedRefs{}
		}
	}
	if !owned {
		for i := range ds {
			ds[i] = droppedRefs{}
		}
	}
	reg.pool.submitRefs(base, rest)
}

// supervisorContext returns k's supervisor context, or a background context
// for a Ring without a kernel (package tests only).
func supervisorContext(k *kernel.Kernel) context.Context {
	if k != nil {
		return k.SupervisorContext()
	}
	return context.Background()
}

func (d *droppedRefs) isEmpty() bool {
	return d.args == nil && d.file == nil && len(d.extraFiles) == 0 && len(d.extraMMs) == 0 && len(d.extraFDTables) == 0 &&
		!d.id.hasRefs()
}

// followUpQueue collects requests activated by a completion and detached
// external references so runFollowUpsAndDrop drains every follow-up before
// releasing external refs or the Ring file reference (Invariant B-1 / B2).
type postFinishItem struct {
	req *Request
	res Result
}

type followUpQueue struct {
	firedTimeouts []*Request
	postFinishes  []postFinishItem
	deferred      []*Request
	dropped       []droppedRefs
}

func (q *followUpQueue) empty() bool {
	return len(q.firedTimeouts) == 0 && len(q.postFinishes) == 0 && len(q.deferred) == 0
}

func (q *followUpQueue) hasDrops() bool {
	return len(q.dropped) > 0
}

func (q *followUpQueue) appendDropped(d droppedRefs) {
	if !d.isEmpty() {
		q.dropped = append(q.dropped, d)
	}
}

func (q *followUpQueue) appendDroppedSlice(ds []droppedRefs) {
	for i := range ds {
		if !ds[i].isEmpty() {
			q.dropped = append(q.dropped, ds[i])
		}
	}
}

// releaseDrops drops the collected references of q on behalf of r
// (releaseDropped).
func (q *followUpQueue) releaseDrops(ctx context.Context, r *Ring) {
	releaseDropped(ctx, r.registry, poolBase{k: r.k}, q.dropped)
	q.dropped = nil
}

func (q *followUpQueue) appendFrom(firedTimeouts, readyDrain []*Request, activeNext *Request) {
	if len(firedTimeouts) > 0 {
		q.firedTimeouts = append(q.firedTimeouts, firedTimeouts...)
	}
	if activeNext != nil {
		q.deferred = append(q.deferred, activeNext)
	}
	if len(readyDrain) > 0 {
		q.deferred = append(q.deferred, readyDrain...)
	}
}

// assignChainSeqsLocked allocates contiguous submission sequence numbers for a
// chain of n SQEs and records drain barrier targets under r.mu.
//
// +checklocks:r.mu
func (r *Ring) assignChainSeqsLocked(n int, hasDrain bool) (baseSeq uint64, needDrain bool, drainTarget uint64) {
	baseSeq = r.nextSubmitSeq
	r.nextSubmitSeq += uint64(n)
	if hasDrain {
		// Wait for all earlier submissions before baseSeq, and force later
		// submissions to wait behind this entire chain.
		if r.seqLowWater < baseSeq {
			needDrain = true
			drainTarget = baseSeq
		}
		chainEnd := baseSeq + uint64(n)
		if chainEnd > r.drainUntilSeq {
			r.drainUntilSeq = chainEnd
		}
		return baseSeq, needDrain, drainTarget
	}
	if r.seqLowWater < r.drainUntilSeq || len(r.drainQueue) > 0 {
		needDrain = true
		drainTarget = min(r.drainUntilSeq, baseSeq)
	}
	return baseSeq, needDrain, drainTarget
}

// completeSeqLocked marks submitSeq completed and advances r.seqLowWater over
// all contiguous completed sequence numbers.
//
// +checklocks:r.mu
func (r *Ring) completeSeqLocked(seq uint64) {
	if seq < r.seqLowWater {
		return
	}
	if seq == r.seqLowWater {
		r.seqLowWater++
		for len(r.seqCompletedAhead) > 0 {
			if _, ok := r.seqCompletedAhead[r.seqLowWater]; !ok {
				break
			}
			delete(r.seqCompletedAhead, r.seqLowWater)
			r.seqLowWater++
		}
		if len(r.seqCompletedAhead) == 0 {
			r.seqCompletedAhead = nil
		}
		return
	}
	if r.seqCompletedAhead == nil {
		r.seqCompletedAhead = make(map[uint64]struct{})
	}
	r.seqCompletedAhead[seq] = struct{}{}
}

// drainHeapLess compares two drainQueue requests by ascending submitSeq.
func drainHeapLess(a, b *Request) bool {
	return a.submitSeq < b.submitSeq
}

// +checklocks:r.mu
func (r *Ring) drainHeapSiftUpLocked(idx int) {
	for idx > 0 {
		parent := (idx - 1) / 2
		if !drainHeapLess(r.drainQueue[idx], r.drainQueue[parent]) {
			break
		}
		r.drainQueue[idx], r.drainQueue[parent] = r.drainQueue[parent], r.drainQueue[idx]
		r.drainQueue[idx].drainSlot = idx + 1
		r.drainQueue[parent].drainSlot = parent + 1
		idx = parent
	}
}

// +checklocks:r.mu
func (r *Ring) drainHeapSiftDownLocked(idx int) {
	n := len(r.drainQueue)
	for {
		left := 2*idx + 1
		if left >= n {
			break
		}
		smallest := left
		right := left + 1
		if right < n && drainHeapLess(r.drainQueue[right], r.drainQueue[left]) {
			smallest = right
		}
		if !drainHeapLess(r.drainQueue[smallest], r.drainQueue[idx]) {
			break
		}
		r.drainQueue[idx], r.drainQueue[smallest] = r.drainQueue[smallest], r.drainQueue[idx]
		r.drainQueue[idx].drainSlot = idx + 1
		r.drainQueue[smallest].drainSlot = smallest + 1
		idx = smallest
	}
}

// popReadyDrainLocked pops all leading drainQueue requests whose barrier
// target has been reached by r.seqLowWater in O(log n) per popped request.
//
// +checklocks:r.mu
func (r *Ring) popReadyDrainLocked() []*Request {
	if len(r.drainQueue) == 0 || r.closed {
		return nil
	}
	var ready []*Request
	for len(r.drainQueue) > 0 {
		head := r.drainQueue[0]
		if r.seqLowWater < head.drainTargetSeq {
			break
		}
		r.removeDrainAtLocked(0)
		ready = append(ready, head)
		// If head itself carried IOSQE_IO_DRAIN, subsequent items wait behind
		// head's drainUntilSeq until head completes.
		if head.drainWait {
			break
		}
	}
	return ready
}

// insertDrainLocked inserts req into the r.drainQueue min-heap ordered by
// ascending submitSeq in O(log n).
//
// +checklocks:r.mu
func (r *Ring) insertDrainLocked(req *Request) {
	r.drainQueue = append(r.drainQueue, req)
	req.drainSlot = len(r.drainQueue)
	r.drainHeapSiftUpLocked(len(r.drainQueue) - 1)
}

// removeDrainLocked removes req from r.drainQueue in O(log n) when cancelled
// while deferred.
//
// +checklocks:r.mu
func (r *Ring) removeDrainLocked(req *Request) {
	slot := req.drainSlot
	if slot <= 0 {
		return
	}
	idx := slot - 1
	if idx >= len(r.drainQueue) || r.drainQueue[idx] != req {
		req.drainSlot = 0
		return
	}
	r.removeDrainAtLocked(idx)
}

// +checklocks:r.mu
func (r *Ring) removeDrainAtLocked(idx int) {
	req := r.drainQueue[idx]
	req.drainSlot = 0
	last := len(r.drainQueue) - 1
	if idx != last {
		moved := r.drainQueue[last]
		r.drainQueue[idx] = moved
		moved.drainSlot = idx + 1
	}
	r.drainQueue[last] = nil
	r.drainQueue = r.drainQueue[:last]
	if len(r.drainQueue) == 0 {
		r.drainQueue = nil
		return
	}
	if idx < len(r.drainQueue) {
		r.drainHeapSiftUpLocked(idx)
		r.drainHeapSiftDownLocked(idx)
	}
}

func isLinkBreak(res Result, cqe linux.IOUringCqe) bool {
	if res.EtimeSuccess && linuxerr.Equals(linuxerr.ETIME, res.Err) {
		return false
	}
	if cqe.Flags&linux.IORING_CQE_F_NOTIF != 0 {
		return res.Err != nil || res.ShortIO || res.LinkFail
	}
	return res.Err != nil || cqe.Res < 0 || res.ShortIO
}

func shouldSkipCQE(req *Request, res Result, cqe linux.IOUringCqe) bool {
	if !req.skipSuccess {
		return false
	}
	// Linux v6.12 io_uring/timeout.c:199,208,314-319 completes disarmed and
	// expired LINK_TIMEOUT requests without req_set_fail, so REQ_F_CQE_SKIP
	// suppresses the CQE in both paths.
	if req.SQE.Opcode == linux.IORING_OP_LINK_TIMEOUT {
		return true
	}
	if res.LinkFail {
		return false
	}
	if !res.EtimeSuccess || !linuxerr.Equals(linuxerr.ETIME, res.Err) {
		if res.Err != nil || cqe.Res < 0 {
			return false
		}
	}
	// Short I/O that breaks a non-hard link posts its CQE as Linux does.
	if res.ShortIO && req.linkNext != nil && !req.linkHard {
		return false
	}
	return true
}

// dispatchChain validates, prepares, wires, and issues a chain of one or more
// linked SQEs with zero engine locks held.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) dispatchChain(ctx context.Context, t *kernel.Task, sub *sqPollBatch, sqes []copiedSQE, baseSeq uint64, needDrain bool, drainTarget uint64) (wroteToCQ bool, failed bool) {
	k := len(sqes)
	reqs := make([]*Request, k)

	for i := range k {
		csqe := sqes[i]
		req, prepErr := r.prepareChainMember(ctx, t, sub, csqe, baseSeq+uint64(i), i, reqs)
		if prepErr != nil {
			wrote := r.failChainPrep(ctx, sub, sqes, reqs, i, prepErr, baseSeq)
			return wrote, true
		}
		reqs[i] = req
	}

	// Wire linkNext and linkTimeout edges. A LINK_TIMEOUT attaches to its
	// immediate predecessor as linkTimeout rather than sitting on linkNext so
	// a chain of A, LINK_TIMEOUT, and B passes A's result directly to B.
	var head *Request
	var lastRegular *Request
	for i := range k {
		req := reqs[i]
		if req.SQE.Opcode == linux.IORING_OP_LINK_TIMEOUT {
			lastRegular.linkTimeout = req
			req.linkMaster = lastRegular
			continue
		}
		if head == nil {
			head = req
		} else {
			// Hardness of A -> B comes from A's own IOSQE_IO_HARDLINK flag,
			// not from an intervening LINK_TIMEOUT's flags (Linux io_uring.c).
			lastRegular.linkNext = req
			lastRegular.linkHard = lastRegular.SQE.Flags&linux.IOSQE_IO_HARDLINK != 0
		}
		lastRegular = req
	}

	if head == nil {
		return false, false
	}

	// Propagate IOSQE_IO_DRAIN from any chain member to the chain head.
	for _, req := range reqs {
		if req.SQE.Flags&linux.IOSQE_IO_DRAIN != 0 {
			head.drainWait = true
			break
		}
	}

	// Capture identity for deferred chain members (every member after head,
	// plus head if deferred behind a drain) while t is active.
	for _, req := range reqs {
		if req == head && !needDrain {
			continue
		}
		req.state.Store(reqDeferred)
		if err := r.captureDeferredIdentity(ctx, t, sub, req); err != nil {
			req.setIssueErr(err)
		}
	}

	if needDrain {
		// Leave head.file unresolved. Linux v6.18 io_init_req sets req->file to
		// NULL and io_issue_sqe assigns it after the drain barrier, so
		// IORING_ASYNC_CANCEL_FD never matches a drained request.
		head.drainTargetSeq = drainTarget
		r.mu.Lock()
		if r.revokedLocked(head) {
			r.mu.Unlock()
			dropped, readyDrain, firedTimeouts, wrote := r.cancelDeferredChain(head, false)
			var fq followUpQueue
			fq.appendFrom(firedTimeouts, readyDrain, nil)
			if sub != nil {
				for i := range dropped {
					sub.deferDrop(dropped[i])
				}
			} else {
				fq.appendDroppedSlice(dropped)
			}
			// Follow-ups run on laneCont, never behind laneDrop (F-1).
			if !fq.empty() || fq.hasDrops() {
				r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), sub != nil, fq)
			}
			return wrote, false
		}
		if r.seqLowWater < drainTarget {
			r.insertInflightLocked(head)
			r.insertDrainLocked(head)
			r.mu.Unlock()
			return false, false
		}
		r.mu.Unlock()
		// All prior work completed before we acquired r.mu; issue head now.
	}

	// Execute synchronously from the submitter, looping across inline linked
	// successors without recursion.
	return r.issueChainFromSubmitterBatch(ctx, t, sub, head), false
}

// prepareChainMember validates and prepares one SQE in a chain. Descriptor
// lookup failures (EBADF, ring-fd EINVAL) are recorded as req.issueErr so
// HARDLINK chains still execute successors and standalone bad-fd batches keep
// submitting without SUBMIT_ALL.
func (r *Ring) prepareChainMember(ctx context.Context, t *kernel.Task, sub *sqPollBatch, csqe copiedSQE, seq uint64, idx int, prev []*Request) (*Request, error) {
	sqe := csqe.sqe
	if sqe.Flags&^supportedSQEFlags != 0 {
		return nil, linuxerr.EINVAL
	}
	if uint32(sqe.Opcode) >= linux.IORING_OP_LAST {
		return nil, linuxerr.EINVAL
	}
	if err := r.enforceSQERestriction(sqe.Opcode, sqe.Flags); err != nil {
		return nil, err
	}
	desc, ok := lookupOp(sqe.Opcode)
	if !ok {
		return nil, linuxerr.EINVAL
	}
	if sqe.IoPrio != 0 && desc.Caps&OpCapIOPrio == 0 {
		return nil, linuxerr.EINVAL
	}
	if sqe.Flags&linux.IOSQE_BUFFER_SELECT != 0 && desc.Caps&OpCapBufferSelect == 0 {
		return nil, linuxerr.EOPNOTSUPP
	}
	reqCreds, err := r.resolveRequestCreds(ctx, t, sqe.Personality())
	if err != nil {
		return nil, err
	}
	if sqe.Opcode == linux.IORING_OP_LINK_TIMEOUT {
		if idx == 0 {
			return nil, linuxerr.EINVAL
		}
		if prev[idx-1].SQE.Opcode == linux.IORING_OP_LINK_TIMEOUT {
			return nil, linuxerr.EINVAL
		}
	}

	req := &Request{
		SQE:         sqe,
		sqePad2:     csqe.pad2,
		ring:        r,
		desc:        desc,
		id:          capturedIdentity{creds: reqCreds},
		submitSeq:   seq,
		skipSuccess: sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0,
	}
	req.state.Store(reqPrepared)
	req.seqAccounted.Store(1)

	if desc.Prep != nil {
		var pc PrepContext
		if sub != nil {
			pc = sub.prepContextWithCreds(reqCreds)
		} else {
			pc = taskPrepContext{
				Context: contextWithCreds(ctx, reqCreds),
				task:    t,
				creds:   reqCreds,
			}
		}
		if err := desc.Prep(pc, &req.SQE, req); err != nil {
			if sub != nil {
				d, nodes := req.detachExternalRefs()
				for _, node := range nodes {
					nodeFile, _ := r.detachRsrcNode(node)
					if nodeFile != nil {
						d.extraFiles = append(d.extraFiles, nodeFile)
					}
				}
				sub.deferDrop(d)
			} else {
				req.releaseOwnedRefs(ctx)
			}
			return nil, err
		}
	}

	return req, nil
}

// resolveRequestResources resolves sqe.Fd into req.file (and req.rsrcNode for
// fixed descriptors), and then the registered buffer of an OpCapFixedBuffer
// opcode into req.bufNode. It runs at issue time according to the following
// rules, which apply to the buffer as to a fixed descriptor:
//
//   - Standalone non-drained requests call resolveRequestResources inside
//     issueChainFromSubmitterBatch before executing or parking. For fixed files
//     this pins req.rsrcNode immediately, so any subsequent FILES_UPDATE or
//     UNREGISTER_FILES keeps the old file alive and delays its release tag CQE
//     until req finishes (Linux rsrc_node lifetime).
//   - Linked successors and drained requests capture req.id.fdTable at submit
//     time in captureDeferredIdentity and defer resolveRequestResources until issue
//     (issueChainFromSubmitterBatch for inline successors or
//     issueDeferredFollowUp for async successors and drain-woken heads). They
//     therefore observe descriptors installed, replaced, or closed by earlier
//     chain members (IORING_FEAT_LINKED_FILE).
//   - Once req.idCaptured is set, regular descriptors resolve strictly through
//     req.id.fdTable and never fall back to the executing task's current table:
//     a foreign task cannot inject descriptors (MJ-1), and a same-process
//     unshare(CLONE_FILES) keeps pending requests resolving against their
//     captured submit-time table (N-3b).
//   - Under SQPOLL, non-deferred requests resolve through sub.fdTable
//     (creatorFDTable) because t is nil.
//   - When inInflight is true, req.rsrcNode and req.file are published under
//     r.mu to synchronize with concurrent cancelCriteria.matches.
//
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) resolveRequestResources(ctx context.Context, t *kernel.Task, sub *sqPollBatch, req *Request, inInflight bool) error {
	if err := r.resolveRequestFile(ctx, t, sub, req, inInflight); err != nil {
		return err
	}
	if req.desc.Caps&OpCapFixedBuffer == 0 {
		return nil
	}
	_, err := req.ResolveFixedBuffer(ctx, req.SQE.BufIndexOrGroup)
	return err
}

// resolveRequestFile implements the descriptor half of
// resolveRequestResources.
//
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) resolveRequestFile(ctx context.Context, t *kernel.Task, sub *sqPollBatch, req *Request, inInflight bool) error {
	if req.desc.Caps&OpCapNeedFile == 0 || req.file != nil {
		return nil
	}
	if req.SQE.Flags&linux.IOSQE_FIXED_FILE != 0 {
		node, err := r.getFixedFile(req.SQE.Fd)
		if err != nil {
			return err
		}
		if inInflight {
			r.mu.Lock()
			req.rsrcNode = node
			req.file = node.file
			r.mu.Unlock()
		} else {
			req.rsrcNode = node
			req.file = node.file
		}
		return nil
	}

	var file *vfs.FileDescription
	switch {
	case req.id.fdTable != nil:
		file, _ = req.id.fdTable.Get(req.SQE.Fd)
	case req.idCaptured:
		// Deferred request captured identity at submit time without a live
		// FDTable (for example, an exiting SQPOLL creator); never fall back
		// to the executing task's descriptor table (MJ-1).
	case t != nil:
		file = t.GetFile(req.SQE.Fd)
	case sub != nil && sub.fdTable != nil:
		file, _ = sub.fdTable.Get(req.SQE.Fd)
	}
	if file == nil {
		return linuxerr.EBADF
	}
	_, isRing := FromFile(file)
	if err := requestFileError(file, isRing, req.desc); err != nil {
		if sub != nil {
			sub.deferDrop(droppedRefs{file: file})
		} else if inInflight || t == nil {
			req.DeferFileDrop(file)
		} else {
			file.DecRef(ctx)
		}
		return err
	}
	if inInflight {
		r.mu.Lock()
		req.file = file
		if isRing {
			req.trackInflight = true
		}
		r.mu.Unlock()
	} else {
		req.file = file
		if isRing {
			req.trackInflight = true
		}
	}
	return nil
}

// requestFileError reports why desc cannot use file from a descriptor table.
// Linux v6.18 io_file_get_normal calls fget, which refuses an O_PATH file. A
// file in a fixed table does not pass through this check.
func requestFileError(file *vfs.FileDescription, isRing bool, desc OpDesc) error {
	if file.StatusFlags()&linux.O_PATH != 0 {
		return linuxerr.EBADF
	}
	if isRing && desc.Caps&OpCapAllowRingFD == 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// captureDeferredIdentity snapshots submitter credentials, memory manager,
// file table, FSContext, and taskCtx for a request that may execute outside
// Submit (linked successor, drain-queued request, or attached link timeout).
func (r *Ring) captureDeferredIdentity(ctx context.Context, t *kernel.Task, sub *sqPollBatch, req *Request) error {
	if req.idCaptured {
		return nil
	}
	asyncFlag := req.SQE.Flags&linux.IOSQE_ASYNC != 0
	site, isRegular := classify(ctx, req.file, req.desc, asyncFlag)
	req.isRegular = isRegular
	needMM := req.desc.Caps&OpCapNeedDataIO != 0
	needFS := req.desc.Caps&OpCapNeedPath != 0
	needFD := site == siteWorker || req.desc.Caps&OpCapNeedFDTable != 0 ||
		(req.desc.Caps&OpCapNeedFile != 0 && req.SQE.Flags&linux.IOSQE_FIXED_FILE == 0)

	if sub != nil {
		return r.captureSQPollIdentity(sub, req, needMM, needFD, needFS)
	}

	id, err := captureIdentityWithCreds(ctx, t, req.id.creds, needMM, needFD, needFS)
	if err != nil {
		return err
	}
	req.id = id
	req.idCaptured = true
	if t != nil {
		req.ownerTask = t
		req.bindOwnerTaskCtx(r.registry.acquireTaskCtx(t))
	}
	return nil
}

// failChainPrep handles a validation or Prep error on sqes[failIdx]: the
// failing SQE posts prepErr and every other SQE in the chain posts ECANCELED.
//
// +checklocksexclude:r.mu
func (r *Ring) failChainPrep(ctx context.Context, sub *sqPollBatch, sqes []copiedSQE, reqs []*Request, failIdx int, prepErr error, baseSeq uint64) bool {
	var wroteAny bool
	// Release resources of earlier prepared members.
	for i := range failIdx {
		req := reqs[i]
		if req == nil {
			continue
		}
		if sub != nil {
			d, nodes := req.detachExternalRefs()
			for _, node := range nodes {
				nodeFile, posted := r.detachRsrcNode(node)
				if posted {
					wroteAny = true
				}
				if nodeFile != nil {
					d.extraFiles = append(d.extraFiles, nodeFile)
				}
			}
			sub.deferDrop(d)
			continue
		}
		if req.releaseOwnedRefs(ctx) {
			wroteAny = true
		}
	}

	var totalReleased int
	var firedTimeouts []*Request
	var readyDrain []*Request

	skipAfterFail := sqes[failIdx].sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0
	r.mu.Lock()
	for i, csqe := range sqes {
		sqe := csqe.sqe
		if i > failIdx && skipAfterFail {
			totalReleased++
			r.completeSeqLocked(baseSeq + uint64(i))
			continue
		}
		var cqe linux.IOUringCqe
		if i == failIdx {
			cqe = errorCQE(sqe.UserData, prepErr)
		} else {
			cqe = errorCQE(sqe.UserData, linuxerr.ECANCELED)
		}
		wrote, rel := r.postCQELocked(cqe)
		if wrote {
			wroteAny = true
		}
		totalReleased += rel
		if sqe.Opcode != linux.IORING_OP_TIMEOUT {
			r.cqEventSeq++
			firedTimeouts = append(firedTimeouts, r.collectExpiredCountTimeoutsLocked()...)
		}
		r.completeSeqLocked(baseSeq + uint64(i))
	}
	readyDrain = r.popReadyDrainLocked()
	r.mu.Unlock()

	r.registry.releaseInflight(totalReleased)
	// Follow-ups run on laneCont, never behind laneDrop (F-1).
	if len(firedTimeouts) > 0 || len(readyDrain) > 0 {
		var fq followUpQueue
		fq.appendFrom(firedTimeouts, readyDrain, nil)
		r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), sub != nil, fq)
	}
	return wroteAny
}

// issueChainFromSubmitter runs head and any synchronously completing linked
// successors on the submitting goroutine without recursion.
//
// +checklocksexclude:r.mu
func (r *Ring) issueChainFromSubmitter(ctx context.Context, t *kernel.Task, head *Request) bool {
	return r.issueChainFromSubmitterBatch(ctx, t, nil, head)
}

// +checklocksexclude:r.mu
func (r *Ring) issueChainFromSubmitterBatch(ctx context.Context, t *kernel.Task, sub *sqPollBatch, head *Request) bool {
	wroteAny := false
	cur := head
	for cur != nil {
		if !cur.tryEnterIssuingFromPrepared() && !cur.tryEnterIssuingFromDeferred() {
			break
		}

		// Descriptor lookup failure (EBADF / ring-fd EINVAL) or deferred
		// identity capture failure recorded before issue.
		if issueErr := cur.getIssueErr(); issueErr != nil {
			failRes := cur.failedResult(ctx, issueErr, sub != nil)
			next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
			if wrote {
				wroteAny = true
			}
			cur = next
			continue
		}
		if err := r.resolveRequestResources(ctx, t, sub, cur, false); err != nil {
			failRes := cur.failedResult(ctx, err, sub != nil)
			next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
			if wrote {
				wroteAny = true
			}
			cur = next
			continue
		}

		asyncFlag := cur.SQE.Flags&linux.IOSQE_ASYNC != 0
		site, isRegular, isSocket := classifyRequest(ctx, cur.file, cur.desc, &cur.SQE)
		if site == siteInline && cur.inlineMayBlock(t, sub) {
			site = siteWorker
		}
		cur.isRegular = isRegular
		cur.dispatchedSite = site
		if site == sitePoll {
			cur.multishotStart = asyncMultishotStart(ctx, &cur.SQE, cur.file)
		}
		needMM := cur.desc.Caps&OpCapNeedDataIO != 0
		needFS := cur.desc.Caps&OpCapNeedPath != 0

		issueCtx := contextWithCreds(ctx, cur.id.creds)

		// Task-bound opcodes and pollable socket I/O under SQPOLL never run
		// with a nil task (netlink.Socket.Write dereferences TaskFromContext);
		// route them to the creator task via task work.
		if (cur.desc.NeedsTask || (site == sitePoll && isSocket)) && t == nil {
			if sub == nil {
				failRes := cur.failedResult(ctx, linuxerr.EINVAL, false)
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
				if wrote {
					wroteAny = true
				}
				cur = next
				continue
			}
			if !cur.idCaptured {
				needFD := cur.desc.Caps&OpCapNeedFDTable != 0
				if err := r.captureSQPollIdentity(sub, cur, needMM, needFD, needFS); err != nil {
					failRes := cur.failedResult(ctx, err, true)
					next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
					if wrote {
						wroteAny = true
					}
					cur = next
					continue
				}
			}
			if !r.registerInflight(cur) {
				failRes := cur.failedResult(ctx, linuxerr.ECANCELED, true)
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
				if wrote {
					wroteAny = true
				}
				cur = next
				continue
			}
			if lt := cur.linkTimeout; lt != nil {
				if expired, ltRes := r.armLinkTimeout(ctx, lt); expired {
					var q followUpQueue
					cur.finishFromIssuingCollect(ctx, cur.canceledResult(ctx, false), &q)
					lt.finishFromIssuingCollect(ctx, ltRes, &q)
					if !q.empty() || q.hasDrops() {
						r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), true, q)
					}
					wroteAny = true
					break
				}
			}
			sub.sp.enqueueTaskBound(cur)
			break
		}

		// Fast inline path: run directly on the submitter without registering
		// on Ring.inflight.
		if site == siteInline {
			if r.sqPollInlineRevoked(sub, cur, needMM) {
				failRes := cur.failedResult(ctx, linuxerr.ECANCELED, true)
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
				if wrote {
					wroteAny = true
				}
				cur = next
				continue
			}
			if !cur.idCaptured {
				if needMM {
					if t != nil {
						cur.id.mm = t.MemoryManager()
					} else if sub != nil {
						cur.id.mm = sub.mm
					}
				}
				if t != nil {
					cur.id.futexMgr = t.Futex()
					cur.id.tg = t.ThreadGroup()
				} else if sub != nil {
					cur.id.futexMgr = sub.sp.creatorFutex
					cur.id.tg = sub.sp.creatorTG
				}
				if sub != nil && cur.desc.Caps&OpCapNeedFDTable != 0 {
					cur.id.fdTable = sub.fdTable
				}
			}
			ic := &IssueContext{
				Ctx:        issueCtx,
				Task:       t,
				Ring:       r,
				IsRegular:  isRegular,
				FromSQPoll: sub != nil,
			}
			res := cur.desc.Issue(ic, cur)
			if !cur.idCaptured {
				cur.id.mm = nil
				cur.id.fdTable = nil
				cur.id.futexMgr = nil
				cur.id.tg = nil
			}
			if ic.WroteToCQ {
				wroteAny = true
			}
			parked := res.partner != nil
			res, owned := cur.resolveIssue(ctx, t, res, true)
			switch {
			case !owned:
				cur = nil
			case parked && cur.linkTimeout != nil:
				// resolveIssue armed the LINK_TIMEOUT; finalizeCollect
				// disarms it and activates the successor as a follow-up.
				if sub != nil {
					cur.finishFromIssuingTimer(ctx, res)
				} else if cur.finishFromIssuing(ctx, res, false) {
					wroteAny = true
				}
				cur = nil
			default:
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, res)
				if wrote {
					wroteAny = true
				}
				cur = next
			}
			continue
		}

		// Non-blocking inline probe for pollable files when IOSQE_ASYNC is off.
		var (
			pollFile *vfs.FileDescription
			pollMask waiter.EventMask
		)
		if site == sitePoll && !asyncFlag {
			if r.sqPollInlineRevoked(sub, cur, needMM) {
				failRes := cur.failedResult(ctx, linuxerr.ECANCELED, true)
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
				if wrote {
					wroteAny = true
				}
				cur = next
				continue
			}
			if !cur.idCaptured {
				if needMM {
					if t != nil {
						cur.id.mm = t.MemoryManager()
					} else if sub != nil {
						cur.id.mm = sub.mm
					}
				}
				if sub != nil && cur.desc.Caps&OpCapNeedFDTable != 0 {
					cur.id.fdTable = sub.fdTable
				}
			}
			ic := &IssueContext{
				Ctx:        issueCtx,
				Task:       t,
				Ring:       r,
				IsRegular:  isRegular,
				FromSQPoll: sub != nil,
			}
			res := cur.desc.Issue(ic, cur)
			if !cur.idCaptured {
				cur.id.mm = nil
				cur.id.fdTable = nil
			}
			if ic.WroteToCQ {
				wroteAny = true
			}
			if res.Offload {
				site = siteWorker
				cur.dispatchedSite = site
			} else if !linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, res)
				if wrote {
					wroteAny = true
				}
				cur = next
				continue
			}
			pollFile = res.PollFile
			pollMask = res.PollMask
		}

		// Async path (sitePoll armed, siteWorker, or siteWait timeout): capture
		// identity if not already captured and register on Ring.inflight.
		if !cur.idCaptured {
			needFD := site == siteWorker || cur.desc.Caps&OpCapNeedFDTable != 0
			var err error
			if sub != nil {
				err = r.captureSQPollIdentity(sub, cur, needMM, needFD, needFS)
			} else {
				var id capturedIdentity
				id, err = captureIdentityWithCreds(ctx, t, cur.id.creds, needMM, needFD, needFS)
				if err == nil {
					cur.id = id
					cur.idCaptured = true
					if t != nil {
						cur.ownerTask = t
						cur.bindOwnerTaskCtx(r.registry.acquireTaskCtx(t))
					}
				}
			}
			if err != nil {
				failRes := cur.failedResult(ctx, err, sub != nil)
				next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
				if wrote {
					wroteAny = true
				}
				cur = next
				continue
			}
		}

		if !r.registerInflight(cur) {
			failRes := cur.failedResult(ctx, linuxerr.ECANCELED, sub != nil)
			next, wrote := r.completeInlineSubmitterBatch(ctx, t, sub, cur, failRes)
			if wrote {
				wroteAny = true
			}
			cur = next
			continue
		}

		// Arm any attached LINK_TIMEOUT before cur becomes visible to wakes or
		// workers so cur.finalize always sees lt in reqWaiting or done.
		if lt := cur.linkTimeout; lt != nil {
			if expired, ltRes := r.armLinkTimeout(ctx, lt); expired {
				var q followUpQueue
				cur.finishFromIssuingCollect(ctx, cur.canceledResult(ctx, false), &q)
				lt.finishFromIssuingCollect(ctx, ltRes, &q)
				if !q.empty() || q.hasDrops() {
					r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), sub != nil, q)
				}
				wroteAny = true
				break
			}
		}

		switch site {
		case siteWait:
			if cur.SQE.Opcode == linux.IORING_OP_TIMEOUT {
				cur.armTimeout(ctx)
			} else {
				ic := &IssueContext{
					Ctx:        issueCtx,
					Task:       t,
					Ring:       r,
					IsRegular:  isRegular,
					FromSQPoll: sub != nil,
				}
				res := cur.desc.Issue(ic, cur)
				if !res.Parked {
					if sub != nil {
						// Offload any external ref drops (such as a ring-target
						// POLL_ADD completing inline) off the SQPOLL busy section.
						cur.finishFromIssuingTimer(ctx, res)
					} else if cur.finishFromIssuing(ctx, res, false) {
						wroteAny = true
					}
				} else if ic.WroteToCQ {
					wroteAny = true
				}
			}
		case sitePoll:
			start := cur.multishotStart
			switch {
			case start == startBadFD:
				if sub != nil {
					cur.finishFromIssuingTimer(ctx, Result{Err: linuxerr.EBADFD})
				} else {
					cur.finishFromIssuing(ctx, Result{Err: linuxerr.EBADFD}, true)
				}
			case start == startArm:
				cur.armPollFirst(ctx)
			case !asyncFlag:
				cur.armPollTarget(ctx, pollFile, pollMask)
			case cur.ownerTaskCtx == nil:
				if sub != nil {
					cur.finishFromIssuingTimer(ctx, Result{Err: linuxerr.EAGAIN})
				} else {
					cur.finishFromIssuing(ctx, Result{Err: linuxerr.EAGAIN}, true)
				}
			default:
				// Attempt once from task work, as Linux io_wq_submit_work
				// does. runQueuedTaskWork arms readiness only on
				// ErrWouldBlock, so a terminal opcode error wins over an
				// EventRegister failure.
				if cur.tryEnqueueFromIssuing() {
					cur.ownerTaskCtx.enqueue(cur, t != nil)
				}
			}
		default:
			cur.dispatchWorker(ctx)
		}
		break
	}
	return wroteAny
}

// sqPollInlineRevoked reports whether the SQPOLL batch sub must refuse cur
// before an inline issue (LC-6). An inline issue never joins Ring.inflight,
// so admission cannot refuse it. Classification can block in Stat after the
// batch started, while the creator thread group execs or exits. Once SQPOLL
// admission is closed, cur is refused if it would borrow the batch's creator
// memory manager or descriptor table, if it holds a transient pin such as the
// fixed-buffer bufMM, or if revokedLocked refuses it. A
// request without such needs, such as a NOP, still issues.
//
// +checklocksexclude:r.mu
func (r *Ring) sqPollInlineRevoked(sub *sqPollBatch, cur *Request, needMM bool) bool {
	if sub == nil || r.sqPollAdmissionClosed.Load() == 0 {
		return false
	}
	if !cur.idCaptured && (needMM || cur.desc.Caps&OpCapNeedFDTable != 0 || cur.pinsProcess()) {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revokedLocked(cur)
}

// completeInlineSubmitter finishes a request that completed synchronously on
// the submitting goroutine without entering Ring.inflight, cancelling its
// unused linkTimeout and returning the next linked request to run (if any).
//
// +checklocksexclude:r.mu
func (r *Ring) completeInlineSubmitter(ctx context.Context, t *kernel.Task, req *Request, res Result) (*Request, bool) {
	return r.completeInlineSubmitterBatch(ctx, t, nil, req, res)
}

// +checklocksexclude:r.mu
func (r *Ring) completeInlineSubmitterBatch(ctx context.Context, _ *kernel.Task, sub *sqPollBatch, req *Request, res Result) (*Request, bool) {
	// An attached LINK_TIMEOUT never armed because req finished synchronously.
	lt := req.linkTimeout
	if req.pbuf.active {
		r.RecycleBuffer(req)
	}

	cqe := resultToCQE(req.SQE.UserData, res)
	linkBreak := isLinkBreak(res, cqe)
	skipCQE := shouldSkipCQE(req, res, cqe)

	var (
		wroteToCQ     bool
		released      int
		firedTimeouts []*Request
		readyDrain    []*Request
		nextLink      = req.linkNext
		cancelChain   bool
	)

	if res.HasAuxCQE {
		r.registry.addInflight(1)
	}
	r.mu.Lock()
	req.linkNext = nil
	req.linkTimeout = nil
	wroteToCQ, released, firedTimeouts = r.postResultLocked(req, res, cqe, skipCQE)
	if req.seqAccounted.Swap(0) == 1 {
		r.completeSeqLocked(req.submitSeq)
	}
	if lt != nil {
		if lt.skipSuccess || (req.skipSuccess && linkBreak) {
			released++
		} else {
			ltCQE := errorCQE(lt.SQE.UserData, linuxerr.ECANCELED)
			w, rel := r.postCQELocked(ltCQE)
			if w {
				wroteToCQ = true
			}
			released += rel
			r.cqEventSeq++
			firedTimeouts = append(firedTimeouts, r.collectExpiredCountTimeoutsLocked()...)
		}
		if lt.seqAccounted.Swap(0) == 1 {
			r.completeSeqLocked(lt.submitSeq)
		}
	}
	if nextLink != nil {
		// A hard link continues past a refused or revoked req, but a
		// successor that admission would refuse must not issue inline
		// either (LC-6).
		cancelChain = r.closed || (linkBreak && !req.linkHard) || r.revokedLocked(nextLink)
	}
	readyDrain = r.popReadyDrainLocked()
	r.mu.Unlock()

	r.registry.releaseInflight(released)

	// Detach req and unused linkTimeout resources, deferring external ref drops
	// until after any follow-ups drain (Invariant B-1 / B2) and off the SQPOLL
	// busy section when sub != nil.
	var q followUpQueue
	detachInline := func(target *Request) {
		d, nodes := target.detachExternalRefs()
		for _, node := range nodes {
			nodeFile, posted := r.detachRsrcNode(node)
			if posted {
				wroteToCQ = true
			}
			if nodeFile != nil {
				d.extraFiles = append(d.extraFiles, nodeFile)
			}
		}
		if tc := target.ownerTaskCtx; tc != nil {
			tc.release(r.registry)
		}
		if sub != nil {
			sub.deferDrop(d)
		} else {
			q.appendDropped(d)
		}
		target.state.Store(reqDone)
	}
	detachInline(req)
	if lt != nil {
		detachInline(lt)
	}

	if nextLink != nil && cancelChain {
		skipLinkCQEs := req.skipSuccess && linkBreak
		dropped, extraDrain, extraTimeouts, extraWrote := r.cancelDeferredChain(nextLink, skipLinkCQEs)
		if extraWrote {
			wroteToCQ = true
		}
		readyDrain = append(readyDrain, extraDrain...)
		firedTimeouts = append(firedTimeouts, extraTimeouts...)
		if sub != nil {
			for i := range dropped {
				sub.deferDrop(dropped[i])
			}
		} else {
			q.appendDroppedSlice(dropped)
		}
		nextLink = nil
	}

	q.appendFrom(firedTimeouts, readyDrain, nil)
	if res.postFinish != nil {
		q.postFinishes = append(q.postFinishes, postFinishItem{req: res.postFinish, res: Result{Err: res.postFinishErr}})
	}
	if !q.empty() || q.hasDrops() {
		r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), sub != nil, q)
	}
	return nextLink, wroteToCQ
}

// cancelDeferredChain completes an unactivated chain starting at head (and any
// attached LINK_TIMEOUTs) with ECANCELED, returning detached external
// references for the caller to drop after Ring.inflightWG.Done (B2).
// When skipCQEs is true (Linux REQ_F_SKIP_LINK_CQES in io_uring/io_uring.c:
// io_fail_links), cancelled successors suppress their CQEs while still
// releasing inflight reservations and completing sequence numbers.
//
// +checklocksexclude:r.mu
func (r *Ring) cancelDeferredChain(head *Request, skipCQEs bool) (dropped []droppedRefs, readyDrain []*Request, firedTimeouts []*Request, wroteAny bool) {
	var totalReleased int
	var tcs []*taskCtx
	var nodes []*rsrcNode

	r.mu.Lock()
	for cur := head; cur != nil; {
		next := cur.linkNext
		cur.linkNext = nil
		lt := cur.linkTimeout
		cur.linkTimeout = nil

		if skipCQEs {
			totalReleased++
		} else {
			cqe := errorCQE(cur.SQE.UserData, linuxerr.ECANCELED)
			w, rel := r.postCQELocked(cqe)
			if w {
				wroteAny = true
			}
			totalReleased += rel
			if cur.SQE.Opcode != linux.IORING_OP_TIMEOUT {
				r.cqEventSeq++
				firedTimeouts = append(firedTimeouts, r.collectExpiredCountTimeoutsLocked()...)
			}
		}
		if cur.seqAccounted.Swap(0) == 1 {
			r.completeSeqLocked(cur.submitSeq)
		}
		curDrop, curNodes := cur.detachExternalRefs()
		dropped = append(dropped, curDrop)
		if len(curNodes) > 0 {
			nodes = append(nodes, curNodes...)
		}
		if cur.ownerTaskCtx != nil {
			tcs = append(tcs, cur.ownerTaskCtx)
		}
		cur.state.Store(reqDone)

		if lt != nil {
			if skipCQEs {
				totalReleased++
			} else {
				ltCQE := errorCQE(lt.SQE.UserData, linuxerr.ECANCELED)
				lw, lrel := r.postCQELocked(ltCQE)
				if lw {
					wroteAny = true
				}
				totalReleased += lrel
				r.cqEventSeq++
				firedTimeouts = append(firedTimeouts, r.collectExpiredCountTimeoutsLocked()...)
			}
			if lt.seqAccounted.Swap(0) == 1 {
				r.completeSeqLocked(lt.submitSeq)
			}
			ltDrop, ltNodes := lt.detachExternalRefs()
			dropped = append(dropped, ltDrop)
			if len(ltNodes) > 0 {
				nodes = append(nodes, ltNodes...)
			}
			if lt.ownerTaskCtx != nil {
				tcs = append(tcs, lt.ownerTaskCtx)
			}
			lt.state.Store(reqDone)
		}
		cur = next
	}
	readyDrain = r.popReadyDrainLocked()
	r.mu.Unlock()

	r.registry.releaseInflight(totalReleased)
	for _, node := range nodes {
		nodeFile, postedTag := r.detachRsrcNode(node)
		if postedTag {
			wroteAny = true
		}
		if nodeFile != nil {
			dropped = append(dropped, droppedRefs{file: nodeFile})
		}
	}
	for _, tc := range tcs {
		tc.release(r.registry)
	}
	return dropped, readyDrain, firedTimeouts, wroteAny
}

// runFollowUps processes count timeouts, drain-woken requests, and active
// linked successors iteratively so deeply linked chains never overflow the
// stack, pinning r until the queue and all accumulated external drops finish.
//
// +checklocksexclude:r.mu
func (r *Ring) runFollowUps(ctx context.Context, firedTimeouts, readyDrain []*Request, activeNext *Request) {
	var q followUpQueue
	q.appendFrom(firedTimeouts, readyDrain, activeNext)
	if q.empty() {
		return
	}
	hasRef := r.vfsfd.TryIncRef()
	r.runFollowUpsAndDrop(ctx, hasRef, q)
}

// runFollowUpsAndDrop drains q iteratively, drops all accumulated external
// references only after q is empty, and finally releases the Ring file
// reference acquired by the caller (Invariant B-1 / B2).
//
// +checklocksexclude:r.mu
func (r *Ring) runFollowUpsAndDrop(ctx context.Context, hasRef bool, q followUpQueue) {
	if ctx == nil && r.k != nil {
		ctx = r.k.SupervisorContext()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if hasRef {
		sctx := ctx
		if r.k != nil {
			sctx = r.k.SupervisorContext()
		}
		defer r.vfsfd.DecRef(sctx)
	}

	for !q.empty() {
		for len(q.firedTimeouts) > 0 {
			treq := q.firedTimeouts[0]
			q.firedTimeouts[0] = nil
			q.firedTimeouts = q.firedTimeouts[1:]
			treq.finishFromIssuingCollect(ctx, Result{Res: 0}, &q)
		}
		for len(q.postFinishes) > 0 {
			pf := q.postFinishes[0]
			q.postFinishes[0] = postFinishItem{}
			q.postFinishes = q.postFinishes[1:]
			pf.req.finishFromIssuingCollect(ctx, pf.res, &q)
		}
		if len(q.deferred) > 0 {
			req := q.deferred[0]
			q.deferred[0] = nil
			q.deferred = q.deferred[1:]
			r.issueDeferredFollowUp(ctx, req, &q)
		}
	}
	q.releaseDrops(ctx, r)
}

// dispatchFollowUps runs the follow-ups of q, releases its drops, and then
// drops the Ring reference that hasRef reports (Section 2.3 Phase 5). A
// follow-up may block in an opcode body. A capNoBlock caller, or a caller
// that holds a lock such as timer.mu (offload), therefore submits pending
// follow-ups to laneCont. capTask, capWorker, capDrop, and capCont callers
// run them inline.
//
// +checklocksexclude:r.mu
func (r *Ring) dispatchFollowUps(ctx context.Context, hasRef, offload bool, q followUpQueue) {
	if q.empty() {
		if !offload {
			r.runFollowUpsAndDrop(ctx, hasRef, q)
		} else if q.hasDrops() || hasRef {
			// The last Ring reference must not drop under timer.mu (B-1).
			r.registry.submitDrop(supervisorContext(r.k), func(dctx context.Context) {
				r.runFollowUpsAndDrop(dctx, hasRef, q)
			})
		}
		return
	}
	if !offload && callerCap(ctx).kind != capNoBlock {
		r.runFollowUpsAndDrop(ctx, hasRef, q)
		return
	}
	r.registry.submitContCtx(supervisorContext(r.k), func(cctx context.Context) {
		r.runFollowUpsAndDrop(cctx, false, q)
		if hasRef {
			r.decRefNoRelease()
		}
	})
}

// queueFiredTimeouts submits count timeouts that a CQE outside a request
// completion fired to laneCont, with a pinned Ring reference.
//
// +checklocksexclude:r.mu
func (r *Ring) queueFiredTimeouts(fired []*Request) {
	var q followUpQueue
	q.appendFrom(fired, nil, nil)
	r.dispatchFollowUps(nil, r.vfsfd.TryIncRef(), true, q)
}

// decRefNoRelease drops one Ring file reference on a goroutine that must
// not block. Ring.Release may wait for inflight requests, so the last
// reference drops on laneDrop, under the supervisor context: a laneCont
// job must not hand its reusable contContext to another job.
//
// +checklocksexclude:r.mu
func (r *Ring) decRefNoRelease() {
	if r.vfsfd.TryDecRefNotLast() {
		return
	}
	r.registry.submitDrop(supervisorContext(r.k), func(dctx context.Context) {
		r.vfsfd.DecRef(dctx)
	})
}

// issueDeferredFollowUp transitions one already-inflight deferred request
// (from drainQueue or linkNext) to reqIssuing and runs or arms it.
//
// +checklocksexclude:r.mu
func (r *Ring) issueDeferredFollowUp(ctx context.Context, req *Request, q *followUpQueue) {
	if !req.tryEnterIssuingFromDeferred() {
		return
	}
	if req.cancelled.Load() != 0 || req.ownerTaskCtx.isExited() {
		req.finishFromIssuingCollect(ctx, req.canceledResult(ctx, true), q)
		return
	}
	if issueErr := req.getIssueErr(); issueErr != nil {
		failRes := req.failedResult(ctx, issueErr, true)
		req.finishFromIssuingCollect(ctx, failRes, q)
		return
	}

	// Determine whether we are executing on the request's owner task goroutine.
	// Unwrap via kernel.TaskFromContext so credContext (nonzero personality)
	// still recognizes on-task execution.
	var ownerTask *kernel.Task
	if t := kernel.TaskFromContext(ctx); t != nil && t == req.ownerTask && goid.Get() == t.GoroutineID() {
		ownerTask = t
	}

	if err := r.resolveRequestResources(ctx, ownerTask, nil, req, true); err != nil {
		failRes := req.failedResult(ctx, err, true)
		req.finishFromIssuingCollect(ctx, failRes, q)
		return
	}
	// Close the race with onTaskExit: if the owner exited after line 1852 and
	// before resolveRequestFile set req.trackInflight under r.mu, cancel now.
	if req.cancelled.Load() != 0 || (req.trackInflight && req.ownerTaskCtx.isExited()) {
		req.finishFromIssuingCollect(ctx, req.canceledResult(ctx, true), q)
		return
	}

	var issueCtx context.Context
	if ownerTask != nil {
		issueCtx = contextWithCreds(ownerTask, req.id.creds)
	} else {
		issueCtx = newWorkerContext(&req.id)
	}

	asyncFlag := req.SQE.Flags&linux.IOSQE_ASYNC != 0
	site, isRegular, isSocket := classifyRequest(issueCtx, req.file, req.desc, &req.SQE)
	if site == siteInline && req.inlineMayBlock(ownerTask, nil) {
		site = siteWorker
	}
	var start multishotStart
	if site == sitePoll {
		start = asyncMultishotStart(issueCtx, &req.SQE, req.file)
	}
	r.mu.Lock()
	req.isRegular = isRegular
	req.dispatchedSite = site
	req.multishotStart = start
	r.mu.Unlock()

	// Task-bound opcodes, pollable socket I/O, and non-SQPOLL non-IOSQE_ASYNC
	// linked regular-file writes at RLIMIT_FSIZE run on their owner task
	// goroutine (matching Linux task-work linked continuation so SIGXFSZ reaches
	// the submitting task).
	needsFSizeTask := r.sqPoll == nil && !asyncFlag && isRegular && req.ownerTaskCtx != nil &&
		isRegularWriteAtFSizeLimit(issueCtx, req.file, &req.SQE)
	if (req.desc.NeedsTask || (site == sitePoll && isSocket) || needsFSizeTask) && ownerTask == nil {
		if lt := req.linkTimeout; lt != nil {
			if expired, ltRes := r.armLinkTimeout(ctx, lt); expired {
				req.finishFromIssuingCollect(ctx, req.canceledResult(ctx, false), q)
				lt.finishFromIssuingCollect(ctx, ltRes, q)
				return
			}
		}
		if req.ownerTaskCtx != nil {
			if req.tryEnqueueFromIssuing() {
				req.ownerTaskCtx.enqueue(req, false)
			}
			return
		}
		if r.sqPoll != nil {
			r.sqPoll.enqueueTaskBound(req)
			return
		}
		req.finishFromIssuingCollect(ctx, req.canceledResult(ctx, true), q)
		return
	}

	if site == siteInline {
		ic := &IssueContext{
			Ctx:       issueCtx,
			Task:      ownerTask,
			Ring:      r,
			IsRegular: isRegular,
		}
		res := req.desc.Issue(ic, req)
		if ic.WroteToCQ {
			r.wakeCQWaiters()
			r.flushEventFDSignal(ctx, true)
		}
		if res, owned := req.resolveIssue(ctx, ownerTask, res, true); owned {
			req.finishFromIssuingCollect(ctx, res, q)
		}
		return
	}

	var (
		pollFile *vfs.FileDescription
		pollMask waiter.EventMask
	)
	if site == sitePoll && !asyncFlag {
		ic := &IssueContext{
			Ctx:       issueCtx,
			Task:      ownerTask,
			Ring:      r,
			IsRegular: isRegular,
		}
		res := req.desc.Issue(ic, req)
		if ic.WroteToCQ {
			r.wakeCQWaiters()
			r.flushEventFDSignal(ctx, true)
		}
		if res.Offload {
			site = siteWorker
			req.setDispatchedSite(site)
		} else if !linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
			req.finishFromIssuingCollect(ctx, res, q)
			return
		}
		pollFile = res.PollFile
		pollMask = res.PollMask
	}

	if lt := req.linkTimeout; lt != nil {
		if expired, ltRes := r.armLinkTimeout(ctx, lt); expired {
			req.finishFromIssuingCollect(ctx, req.canceledResult(ctx, false), q)
			lt.finishFromIssuingCollect(ctx, ltRes, q)
			return
		}
	}

	switch site {
	case siteWait:
		if req.SQE.Opcode == linux.IORING_OP_TIMEOUT {
			req.armTimeout(ctx)
		} else {
			ic := &IssueContext{
				Ctx:       issueCtx,
				Task:      ownerTask,
				Ring:      r,
				IsRegular: isRegular,
			}
			res := req.desc.Issue(ic, req)
			if !res.Parked {
				req.finishFromIssuingCollect(ctx, res, q)
			} else if ic.WroteToCQ {
				r.wakeCQWaiters()
				r.flushEventFDSignal(ctx, true)
			}
		}
	case sitePoll:
		start := req.multishotStart
		switch {
		case start == startBadFD:
			req.finishFromIssuingCollect(ctx, Result{Err: linuxerr.EBADFD}, q)
		case start == startArm:
			req.armPollFirst(issueCtx)
		case !asyncFlag:
			req.armPollTarget(issueCtx, pollFile, pollMask)
		case req.ownerTaskCtx == nil:
			req.finishFromIssuingCollect(ctx, Result{Err: linuxerr.EAGAIN}, q)
		default:
			// Attempt once from task work before arming; see
			// issueChainFromSubmitterBatch.
			if req.tryEnqueueFromIssuing() {
				req.ownerTaskCtx.enqueue(req, ownerTask != nil)
			}
		}
	default:
		req.dispatchWorker(ctx)
	}
}
