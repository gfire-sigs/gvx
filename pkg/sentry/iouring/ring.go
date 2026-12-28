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
	"context"
	"math"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	gvisorctx "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Ring implements vfs.FileDescriptionImpl for an io_uring instance.
//
// Lock order (strictly increasing):
//  1. submitMu
//  2. tableMu
//  3. mu
//  4. cqQueue (waiter.Queue)
//
// +stateify savable
type Ring struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	k        *kernel.Kernel
	registry *Registry
	mem      ringMem

	sqEntries    uint32
	sqMask       uint32
	cqEntries    uint32
	cqMask       uint32
	flags        uint32
	submitAll    bool
	singleIssuer bool
	coopTaskrun  bool
	taskrunFlag  bool
	deferTaskrun bool
	account      ringAccount

	// eventFDAtomic mirrors eventFD for lock-free self-wakeup detection inside
	// NotifyEvent without violating Lock Invariant I7. eventFDHostBacked
	// mirrors whether that registered eventfd has been backed by a host fd so
	// NotifyEvent never acquires efd.mu under efd.queue.mu.
	eventFDAtomic     atomic.Pointer[eventfd.EventFileDescription] `state:"nosave"`
	eventFDHostBacked atomic.Bool                                  `state:"nosave"`

	// taskrunMu is a leaf lock serializing pendingTaskWork, notifyClosed,
	// deferNotifyPending, deferNotifyEventFD, and atomic IORING_SQ_TASKRUN
	// flag updates so clear, set, and Release teardown of runTaskWorkNotify
	// never race.
	taskrunMu sync.Mutex `state:"nosave"`
	// +checklocks:taskrunMu
	pendingTaskWork int
	// +checklocks:taskrunMu
	deferNotifyPending bool `state:"nosave"`
	// +checklocks:taskrunMu
	deferNotifyEventFD bool `state:"nosave"`
	// +checklocks:taskrunMu
	notifyClosed bool `state:"nosave"`
	// +checklocks:taskrunMu
	notifyActive int `state:"nosave"`
	// +checklocks:taskrunMu
	notifyIdleCh chan struct{} `state:"nosave"`

	// registerMu serializes Ring.Register restriction enforcement and handler
	// execution against IORING_REGISTER_ENABLE_RINGS / IORING_REGISTER_RESTRICTIONS
	// (rank above submitMu).
	registerMu sync.RWMutex `state:"nosave"`

	submitMu sync.Mutex `state:"nosave"`
	// +checklocks:submitMu
	sqHead uint32
	// +checklocks:submitMu
	sqDropped uint32
	// +checklocks:submitMu
	disabled bool
	// +checklocks:submitMu
	issuerTask *kernel.Task
	// +checklocks:submitMu
	restrictions ringRestrictions
	// +checklocks:submitMu
	restricted bool
	// +checklocks:submitMu
	iowqAff []byte

	activeRestrictions atomic.Pointer[ringRestrictions] `state:"nosave"`

	tableMu sync.RWMutex `state:"nosave"`
	// +checklocks:tableMu
	files fileTable
	// +checklocks:tableMu
	personalities personalityTable
	// +checklocks:tableMu
	pbufs pbufTable
	// +checklocks:tableMu
	bufs bufTable
	// +checklocks:tableMu
	eventFDFile *vfs.FileDescription
	// +checklocks:tableMu
	eventFD *eventfd.EventFileDescription
	// +checklocks:tableMu
	eventFDAsync bool

	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	cqTail uint32
	// +checklocks:mu
	cqEventSeq uint64
	// +checklocks:mu
	cqTimeouts uint64
	// +checklocks:mu
	evfdLastCQTail uint32
	// +checklocks:mu
	overflow []linux.IOUringCqe
	// +checklocks:mu
	overflowHead int
	// cqDropped is set when the ring dropped a CQE that had neither an
	// inflight reservation nor free CQ space. The next wait that would block
	// clears it and returns EBADR, as Linux IO_CHECK_CQ_DROPPED_BIT does.
	//
	// +checklocks:mu
	cqDropped bool
	// +checklocks:mu
	inflight []*Request
	// +checklocks:mu
	closed bool
	// sqPollAdmissionClosed is 1 once the SQPOLL creator thread group
	// execs or loses its last task (LC-6). After that, revokedLocked
	// refuses every request whose chain pins the creator thread group, and
	// the poller refuses inline issues that borrow the creator identity
	// (sqPollInlineRevoked). It is written only under mu; the poller reads
	// it without mu.
	sqPollAdmissionClosed atomicbitops.Uint32 `state:"nosave"`
	// +checklocks:mu
	clockID uint32
	// +checklocks:mu
	nextSubmitSeq uint64
	// +checklocks:mu
	seqLowWater uint64
	// +checklocks:mu
	drainUntilSeq uint64
	// +checklocks:mu
	seqCompletedAhead map[uint64]struct{}
	// +checklocks:mu
	drainQueue []*Request
	// +checklocks:mu
	timeouts []*Request
	// +checklocks:mu
	countTimeouts []*Request
	// +checklocks:mu
	linkTimeouts []*Request
	// +checklocks:mu
	deferredMsgs []linux.IOUringCqe

	inflightWG sync.WaitGroup `state:"nosave"`

	// teardownRefs counts the actors that may still touch ring memory, the
	// eventfd, or fixed tables after Release: a base reference that Release
	// drops, one per request on r.inflight (paired with inflightWG), one per
	// active runTaskWorkNotify call, and one per running SQPOLL poller
	// goroutine. The actor that drops the last reference releases ring
	// resources (Section 2.6), so Release never waits for any of them.
	teardownRefs atomicbitops.Int32 `state:"nosave"`

	syncCancelWaiters  atomicbitops.Int32 `state:"nosave"`
	unsavableCQWaiters atomicbitops.Int32 `state:"nosave"`
	syncCancelQueue    waiter.Queue

	// clockOverride is set only by unit tests running without kernel.Timekeeper.
	clockOverride func(clockID uint32) ktime.SampledClock `state:"nosave"`

	workerCap ringWorkerCap

	sqPoll       *sqPoll
	sqPollIdleMS uint32
	sqPollCPU    uint32

	cqQueue waiter.Queue
}

var _ vfs.FileDescriptionImpl = (*Ring)(nil)

// afterLoad touches only r's own fields because stateify provides no ordering
// between sibling objects (M-4). Cross-object slot indices, inflightWG, and
// derived task-work counters are rebuilt in PrepareAfterRestore.
func (r *Ring) afterLoad(ctx context.Context) {
	mf := pgalloc.MemoryFileFromContext(ctx)
	r.mem.mf = mf
	r.mem.ringsMappable.mf = mf
	r.mem.sqesMappable.mf = mf
	r.mem.restoreOffsets()
	r.mem.bindHostWriteNoter()
	// The base teardown reference (T-1). PrepareAfterRestore adds one per
	// inflight request; a Release before it still releases the ring.
	r.teardownRefs.Store(1)
	r.submitMu.Lock()
	if r.restricted {
		snap := r.restrictions
		r.activeRestrictions.Store(&snap)
	}
	r.submitMu.Unlock()
	r.tableMu.Lock()
	r.eventFDAtomic.Store(r.eventFD)
	if r.eventFD != nil {
		r.eventFDHostBacked.Store(r.eventFD.IsHostBacked())
	} else {
		r.eventFDHostBacked.Store(false)
	}
	r.tableMu.Unlock()
}

func roundUpPowerOfTwo(n uint32) (uint32, bool) {
	if n == 0 || n > (1<<31) {
		return 0, false
	}
	res := uint32(1)
	for res < n {
		res <<= 1
	}
	return res, true
}

// New creates a new io_uring file description and populates params.
func New(ctx gvisorctx.Context, entries uint32, params *linux.IOUringParams) (*vfs.FileDescription, error) {
	if params == nil || entries == 0 {
		return nil, linuxerr.EINVAL
	}
	for _, v := range params.Resv {
		if v != 0 {
			return nil, linuxerr.EINVAL
		}
	}
	if params.Flags&^allowedSetupMask != 0 {
		return nil, linuxerr.EINVAL
	}
	if params.Flags&linux.IORING_SETUP_DEFER_TASKRUN != 0 && params.Flags&linux.IORING_SETUP_SINGLE_ISSUER == 0 {
		return nil, linuxerr.EINVAL
	}
	if params.Flags&linux.IORING_SETUP_TASKRUN_FLAG != 0 &&
		params.Flags&(linux.IORING_SETUP_COOP_TASKRUN|linux.IORING_SETUP_DEFER_TASKRUN) == 0 {
		return nil, linuxerr.EINVAL
	}

	clamp := params.Flags&linux.IORING_SETUP_CLAMP != 0
	if entries > linux.IORING_MAX_ENTRIES {
		if !clamp {
			return nil, linuxerr.EINVAL
		}
		entries = linux.IORING_MAX_ENTRIES
	}
	numSqEntries, ok := roundUpPowerOfTwo(entries)
	if !ok {
		return nil, linuxerr.EOVERFLOW
	}

	var numCqEntries uint32
	if params.Flags&linux.IORING_SETUP_CQSIZE != 0 {
		cqReq := params.CqEntries
		if cqReq == 0 {
			return nil, linuxerr.EINVAL
		}
		if cqReq > linux.IORING_MAX_CQ_ENTRIES {
			if !clamp {
				return nil, linuxerr.EINVAL
			}
			cqReq = linux.IORING_MAX_CQ_ENTRIES
		}
		numCqEntries, ok = roundUpPowerOfTwo(cqReq)
		if !ok || numCqEntries < numSqEntries || numCqEntries > linux.IORING_MAX_CQ_ENTRIES {
			return nil, linuxerr.EINVAL
		}
	} else {
		numCqEntries = 2 * numSqEntries
	}

	k := kernel.KernelFromContext(ctx)
	if k == nil {
		return nil, linuxerr.EINVAL
	}
	vfsObj := k.VFS()
	mf := pgalloc.MemoryFileFromContext(ctx)
	if mf == nil {
		mf = k.MemoryFile()
	}
	if mf == nil {
		return nil, linuxerr.EINVAL
	}

	reg := registryFor(k)
	reg.cleanupExecedTask(kernel.TaskFromContext(ctx))
	sqPollState, err := validateAndInitSQPoll(ctx, k, reg, params)
	if err != nil {
		return nil, err
	}
	releaseSQPollCap := func() {
		if sqPollState != nil {
			sqPollState.releaseCreatorRefs(ctx)
			reg.releaseSQPollRing()
		}
	}
	if err := reg.tryAcquireRing(); err != nil {
		releaseSQPollCap()
		return nil, err
	}

	noSQArray := params.Flags&linux.IORING_SETUP_NO_SQARRAY != 0
	cqesOffset, ok := hostarch.CacheLineRoundUp(uint64((*linux.IORings)(nil).SizeBytes()))
	if !ok {
		reg.releaseRing()
		releaseSQPollCap()
		return nil, linuxerr.EOVERFLOW
	}
	cqesEnd := cqesOffset + uint64(numCqEntries)*cqeByteSize

	var arrayOffset uint64
	ringsEnd := cqesEnd
	if !noSQArray {
		arrayOffset, ok = hostarch.CacheLineRoundUp(cqesEnd)
		if !ok {
			reg.releaseRing()
			releaseSQPollCap()
			return nil, linuxerr.EOVERFLOW
		}
		ringsEnd = arrayOffset + uint64(numSqEntries)*sqIdxByteSize
	}
	ringsSize, ok := hostarch.Addr(ringsEnd).RoundUp()
	if !ok {
		reg.releaseRing()
		releaseSQPollCap()
		return nil, linuxerr.EOVERFLOW
	}
	sqesSize, ok := hostarch.Addr(uint64(numSqEntries) * sqeByteSize).RoundUp()
	if !ok {
		reg.releaseRing()
		releaseSQPollCap()
		return nil, linuxerr.EOVERFLOW
	}

	memCgID := pgalloc.MemoryCgroupIDFromContext(ctx)
	ringsFR, err := allocateHostAligned(mf, uint64(ringsSize), pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: memCgID})
	if err != nil {
		reg.releaseRing()
		releaseSQPollCap()
		return nil, linuxerr.ENOMEM
	}
	sqesFR, err := allocateHostAligned(mf, uint64(sqesSize), pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: memCgID})
	if err != nil {
		mf.DecRef(ringsFR)
		reg.releaseRing()
		releaseSQPollCap()
		return nil, linuxerr.ENOMEM
	}

	sqOff := linux.PreComputedIOSqRingOffsets()
	sqOff.Array = uint32(arrayOffset)
	cqOff := linux.PreComputedIOCqRingOffsets()
	cqOff.Cqes = uint32(cqesOffset)

	disabled := params.Flags&linux.IORING_SETUP_R_DISABLED != 0
	var issuerTask *kernel.Task
	if params.Flags&linux.IORING_SETUP_SINGLE_ISSUER != 0 && !disabled {
		issuerTask = kernel.TaskFromContext(ctx)
	}

	r := &Ring{
		k:        k,
		registry: reg,
		mem: ringMem{
			mf: mf,
			ringsMappable: regionMappable{
				mf:   mf,
				fr:   ringsFR,
				size: uint64(ringsSize),
			},
			sqesMappable: regionMappable{
				mf:   mf,
				fr:   sqesFR,
				size: uint64(sqesSize),
			},
			cqesOffset:    cqesOffset,
			sqArrayOffset: arrayOffset,
			hasSQArray:    !noSQArray,
			sqOff:         sqOff,
			cqOff:         cqOff,
		},
		sqEntries:    numSqEntries,
		sqMask:       numSqEntries - 1,
		cqEntries:    numCqEntries,
		cqMask:       numCqEntries - 1,
		flags:        params.Flags,
		submitAll:    params.Flags&linux.IORING_SETUP_SUBMIT_ALL != 0,
		singleIssuer: params.Flags&linux.IORING_SETUP_SINGLE_ISSUER != 0,
		coopTaskrun:  params.Flags&linux.IORING_SETUP_COOP_TASKRUN != 0,
		taskrunFlag:  params.Flags&linux.IORING_SETUP_TASKRUN_FLAG != 0,
		deferTaskrun: params.Flags&linux.IORING_SETUP_DEFER_TASKRUN != 0,
		disabled:     disabled,
		issuerTask:   issuerTask,
		account:      newRingAccount(ctx),
		sqPoll:       sqPollState,
		sqPollIdleMS: params.SqThreadIdle,
		sqPollCPU:    params.SqThreadCPU,
	}
	r.teardownRefs.Store(1)
	if sqPollState != nil {
		sqPollState.ring = r
	}
	r.mem.bindHostWriteNoter()

	if err := r.mem.mapInternal(); err != nil {
		r.mem.release()
		reg.releaseRing()
		releaseSQPollCap()
		return nil, err
	}
	r.mem.initHeaderWords(numSqEntries, numCqEntries)

	vd := vfsObj.NewAnonVirtualDentry("[io_uring]")
	defer vd.DecRef(ctx)
	if err := r.vfsfd.Init(r, uint32(linux.O_RDWR), auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
		DenySpliceIn:      true,
	}); err != nil {
		r.mem.release()
		reg.releaseRing()
		releaseSQPollCap()
		return nil, err
	}

	reg.registerRing(r)
	if sqPollState != nil && !disabled {
		r.startSQPoll()
	}

	params.SqEntries = numSqEntries
	params.CqEntries = numCqEntries
	params.SqOff = sqOff
	params.CqOff = cqOff
	params.Features = advertisedFeatBit

	return &r.vfsfd, nil
}

// FromFile extracts the Ring owned by f when f is an io_uring file.
func FromFile(f *vfs.FileDescription) (*Ring, bool) {
	if f == nil {
		return nil, false
	}
	r, ok := f.Impl().(*Ring)
	return r, ok
}

// DenySCMRights opts io_uring ring descriptors out of AF_UNIX SCM_RIGHTS
// transfer so a ring cannot form an uncollectable Ring <-> AF_UNIX cycle
// through its own fixed file table.
func (*Ring) DenySCMRights() bool { return true }

// Disabled reports whether the ring is in the R_DISABLED state.
//
// +checklocksexclude:r.submitMu
func (r *Ring) Disabled() bool {
	return r.isDisabled()
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (r *Ring) ConfigureMMap(_ gvisorctx.Context, opts *memmap.MMapOpts) error {
	if opts.Private {
		return linuxerr.EINVAL
	}
	if opts.Perms.Execute {
		return linuxerr.EPERM
	}
	opts.MaxPerms.Execute = false

	if opts.Offset >= linux.IORING_OFF_PBUF_RING && opts.Offset < linux.IORING_OFF_PBUF_RING+(uint64(math.MaxUint16+1)<<linux.IORING_OFF_PBUF_SHIFT) {
		return r.configurePbufMMap(opts)
	}
	var m *regionMappable
	switch opts.Offset & linux.IORING_OFF_MMAP_MASK {
	case linux.IORING_OFF_SQ_RING, linux.IORING_OFF_CQ_RING:
		if opts.Offset != linux.IORING_OFF_SQ_RING && opts.Offset != linux.IORING_OFF_CQ_RING {
			return linuxerr.EINVAL
		}
		m = &r.mem.ringsMappable
	case linux.IORING_OFF_SQES:
		if opts.Offset != linux.IORING_OFF_SQES {
			return linuxerr.EINVAL
		}
		m = &r.mem.sqesMappable
	default:
		return linuxerr.EINVAL
	}
	if opts.Length > m.guestLen() {
		return linuxerr.EINVAL
	}
	opts.Offset = 0
	return vfs.GenericConfigureMMap(&r.vfsfd, m, opts)
}

// Release implements vfs.FileDescriptionImpl.Release.
//
// Release never waits for a worker, a futex watcher, a task-work notifier,
// or the SQPOLL poller, and never drops a guest file reference, whatever
// goroutine or context calls it (Section 2.6). A task goroutine reaches it
// from close, dup2, close_range, munmap, exit, execve, and registered ring
// descriptor drops; a wait there would hold up Kernel.Pause behind a host
// call. Linux defers the blocking part of ring exit to io_ring_exit_work in
// the same way. Release runs these steps:
//   - It counts a pending teardown (Registry.teardownRings), so checkpoint
//     quiesce reports busy until releaseResources returns.
//   - It signals the SQPOLL poller to stop (stopSQPollNoWait).
//   - It cancels every inflight request (cancelForRelease). Cancellation
//     posts CQEs, unqueues waiters, and interrupts workers. It runs with the
//     supervisor context (capNoBlock), so follow-ups run on laneCont and
//     reference drops on laneDrop (LC-7). A follow-up that runs after
//     releaseResources posts nothing: r.closed is set first.
//   - It closes task-work notification and drops the base teardown
//     reference.
//
// Teardown invariant (T-1): releaseResources runs exactly once, after the
// last teardown reference drops, so no request, notifier, or poller touches
// ring memory, the eventfd, or a fixed table after it. If the base reference
// is the last one and releaseResources drops no guest file
// (releaseInlineSafe), Release runs it inline, so the MaxRings and
// MaxSQPollRings slots are free before close returns. Otherwise the actor
// that drops the last reference queues it on laneDrop.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
// +checklocksexclude:r.taskrunMu
func (r *Ring) Release(ctx gvisorctx.Context) {
	r.registry.beginRingTeardown()
	r.stopSQPollNoWait()
	r.cancelForRelease()
	r.closeTaskWorkNotify()
	if r.teardownRefs.Add(-1) != 0 {
		return
	}
	if r.releaseInlineSafe() {
		// The actor may be a lanePin worker, so this is not laneDrop.
		r.releaseResources(ctx, false)
		return
	}
	r.queueReleaseResources()
}

// decTeardownRef drops one teardown reference. The caller that drops the
// last one queues releaseResources on laneDrop (T-1). It never blocks, so
// callers may hold any engine lock.
func (r *Ring) decTeardownRef() {
	if r == nil || r.teardownRefs.Add(-1) != 0 {
		return
	}
	r.queueReleaseResources()
}

// queueReleaseResources runs releaseResources on laneDrop: it can drop the
// last reference of a registered file or a SQPOLL creator namespace.
func (r *Ring) queueReleaseResources() {
	if r.registry == nil {
		r.releaseResources(supervisorContext(r.k), true)
		return
	}
	r.registry.submitDrop(supervisorContext(r.k), func(dctx gvisorctx.Context) {
		r.releaseResources(dctx, true)
	})
}

// releaseInlineSafe reports whether releaseResources drops no guest file
// reference: the fixed file table holds no file. A registered eventfd is
// always an eventfd, whose release never blocks, and SQPOLL creator
// references drop on laneDrop (releaseSQPollResources).
//
// Precondition: the last teardown reference dropped, so no request or
// registration can add a file.
//
// +checklocksexclude:r.tableMu
func (r *Ring) releaseInlineSafe() bool {
	r.tableMu.RLock()
	defer r.tableMu.RUnlock()
	for _, node := range r.files.slots {
		if node != nil && node.file != nil {
			return false
		}
	}
	return true
}

// cancelForRelease marks the ring closed, returns the reservations of
// overflowed and deferred MSG_RING CQEs, and cancels every inflight request
// with the supervisor context. It never blocks.
//
// +checklocksexclude:r.mu
func (r *Ring) cancelForRelease() {
	r.mu.Lock()
	r.closed = true
	inflight := append([]*Request(nil), r.inflight...)
	remaining := r.overflowLenLocked() + len(r.deferredMsgs)
	r.overflow = nil
	r.overflowHead = 0
	r.deferredMsgs = nil
	r.mu.Unlock()
	r.registry.releaseInflight(remaining)

	sctx := supervisorContext(r.k)
	for _, req := range inflight {
		req.cancel(sctx)
	}
}

// closeTaskWorkNotify stops new runTaskWorkNotify calls. An active call holds
// a teardown reference until it returns.
//
// +checklocksexclude:r.taskrunMu
func (r *Ring) closeTaskWorkNotify() {
	r.taskrunMu.Lock()
	r.notifyClosed = true
	r.taskrunMu.Unlock()
}

// releaseResources returns every reservation and frees ring memory, then
// ends the teardown that Release counted. onDropLane is true only when it
// runs as a laneDrop job or with no registry.
//
// Precondition: the last teardown reference dropped (T-1).
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
// +checklocksexclude:r.taskrunMu
func (r *Ring) releaseResources(ctx gvisorctx.Context, onDropLane bool) {
	r.syncCancelQueue.Notify(waiter.EventHUp | waiter.ReadableEvents)
	r.cqQueue.Notify(waiter.EventHUp | waiter.ReadableEvents | waiter.WritableEvents)
	r.clearEventFD(ctx)
	r.clearFiles(ctx)
	r.clearPersonalities()
	r.clearPbufs()
	r.clearBuffers(ctx)
	r.submitMu.Lock()
	r.mem.release()
	r.submitMu.Unlock()
	r.releaseSQPollResources(ctx, onDropLane)
	r.registry.unregisterRing(r)
	r.registry.releaseRing()
	r.registry.endRingTeardown()
}

// hasInflightTrackedInChainLocked reports whether req or any linked follower
// holds an inflight-tracked resource (such as an io_uring file descriptor),
// matching Linux io_match_linked (io_uring/io_uring.c:189-198).
//
// +checklocks:r.mu
func (r *Ring) hasInflightTrackedInChainLocked(req *Request) bool {
	for cur := req; cur != nil; cur = cur.linkNext {
		if cur.trackInflight {
			return true
		}
		if cur.linkTimeout != nil && cur.linkTimeout.trackInflight {
			return true
		}
	}
	return false
}

// pinsProcess reports whether req directly holds an address-space (hasMM),
// descriptor-table (hasFD), or transient MM/FDTable user reference
// (hasTransientPin) that can pin a process's Ring VMAs or ring descriptor
// across process exit.
//
// Precondition: caller holds r.mu (where req.id.hasMM and req.id.hasFD are
// immutable while req is on r.inflight, and hasTransientPin is atomic;
// owner-exclusive bufMM, extraMMs, and extraFDTables are never read here).
func (req *Request) pinsProcess() bool {
	if req == nil {
		return false
	}
	return req.id.hasMM || req.id.hasFD || req.hasTransientPin.Load() != 0
}

// pinsThreadGroup reports whether req holds an address-space or descriptor-
// table reference belonging to tg.
func (req *Request) pinsThreadGroup(tg *kernel.ThreadGroup) bool {
	if req == nil || tg == nil || !req.pinsProcess() {
		return false
	}
	if req.id.tg == tg {
		return true
	}
	return req.ownerTask != nil && req.ownerTask.ThreadGroup() == tg
}

// chainHasProcessPin reports whether req or any member of its linked chain
// (head, linkNext followers, or attached linkTimeout) holds an address-space
// or descriptor-table reference.
//
// Precondition: caller holds r.mu or req is not yet published to r.inflight.
func chainHasProcessPin(req *Request) bool {
	for cur := req; cur != nil; cur = cur.linkNext {
		if cur.pinsProcess() {
			return true
		}
		if cur.linkTimeout != nil && cur.linkTimeout.pinsProcess() {
			return true
		}
	}
	return false
}

// chainPinsThreadGroupLocked reports whether req or any member of its linked
// chain (head, linkNext followers, or attached linkTimeout) holds an address-
// space or descriptor-table reference belonging to tg.
//
// +checklocks:r.mu
func (r *Ring) chainPinsThreadGroupLocked(req *Request, tg *kernel.ThreadGroup) bool {
	if tg == nil {
		return false
	}
	for cur := req; cur != nil; cur = cur.linkNext {
		if cur.pinsThreadGroup(tg) {
			return true
		}
		if cur.linkTimeout != nil && cur.linkTimeout.pinsThreadGroup(tg) {
			return true
		}
	}
	return false
}

// survivesTaskExitLocked reports whether req may survive normal owner thread
// exit (cancelAll == false).
//
// Lifetime invariant: no request keeps alive, directly or through its chain,
// the address space of a thread group with no live task, except for an active
// request in another live thread group transiently borrowing a fixed buffer
// registered by the exiting group (CLONE_BUFFERS), which drops bufMM upon
// request completion. When the last task of a thread group exits
// (tgAlive == false), any request whose chain holds an address-space (hasMM)
// or descriptor-table (hasFD) reference for that group cancels so it cannot
// form a Ring to MM or Ring to FDTable cycle. While a sibling task remains
// alive (tgAlive == true), standalone timeouts, regular-file worker requests
// (bounded by I/O completion), non-ring POLL_ADD requests, link timeouts
// attached to a surviving master, and non-tracked DEFER_TASKRUN requests
// survive normal thread exit (matching Linux
// io_uring_cancel_generic(cancel_all=false), io_uring/io_uring.c:3149-3229).
//
// +checklocks:r.mu
func (r *Ring) survivesTaskExitLocked(req *Request, tgAlive bool) bool {
	if req.drainSlot > 0 || r.hasInflightTrackedInChainLocked(req) {
		return false
	}
	if !tgAlive && chainHasProcessPin(req) {
		return false
	}
	switch {
	case r.deferTaskrun:
		return true
	case req.SQE.Opcode == linux.IORING_OP_TIMEOUT:
		return true
	case req.SQE.Opcode == linux.IORING_OP_LINK_TIMEOUT:
		return req.linkMaster != nil && r.survivesTaskExitLocked(req.linkMaster, tgAlive)
	case req.isRegular && req.dispatchedSite == siteWorker && req.desc.Caps&OpCapNeedFDTable == 0:
		return true
	case req.SQE.Opcode == linux.IORING_OP_POLL_ADD:
		return true
	default:
		return false
	}
}

// revokedLocked reports whether req must not join r.inflight, or must be
// cancelled if it already has (LC-6). Each fact it reads is monotonic and is
// published before the sweep in cancelTaskRequests:
//   - the ring is closed;
//   - the owner called execve after req bound its owner task context;
//   - the owner exited and req may not survive a thread exit;
//   - SQPOLL admission is closed and req's chain pins the creator thread
//     group.
//
// A dead thread group's process pins are not read here: the last task's
// exit sweep cancels them, and later submissions come only from the SQPOLL
// poller, which the last fact covers.
//
// +checklocks:r.mu
func (r *Ring) revokedLocked(req *Request) bool {
	if r.closed {
		return true
	}
	if tc := req.ownerTaskCtx; tc != nil {
		if tc.execGen.Load() != req.submitExecGen {
			return true
		}
		if tc.isExited() && !r.survivesTaskExitLocked(req, true) {
			return true
		}
	}
	return r.sqPollAdmissionClosed.Load() != 0 && r.sqPoll != nil && r.chainPinsThreadGroupLocked(req, r.sqPoll.creatorTG)
}

// cancelTaskRequests cancels in-flight requests on r affected by t exiting or
// execing. It cancels every request that revokedLocked refuses. When
// cancelAll is true (execve), it also cancels every request owned by t. When
// cancelAll is false (thread exit), it preserves t's requests allowed by
// survivesTaskExitLocked, and when t is the last task of its thread group
// (!tgAlive) it cancels every request on r whose chain pins that thread
// group's address space or descriptor table regardless of ownerTask.
//
// +checklocksexclude:r.mu
func (r *Ring) cancelTaskRequests(ctx gvisorctx.Context, t *kernel.Task, cancelAll bool) {
	if t == nil {
		return
	}
	exitingTG := t.ThreadGroup()
	tgAlive := exitingTG != nil && exitingTG.HasNonExitingTasks()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	var owned []*Request
	for _, req := range r.inflight {
		switch {
		case (!tgAlive || cancelAll) && r.chainPinsThreadGroupLocked(req, exitingTG):
		case r.revokedLocked(req):
		case req.ownerTask == t && (cancelAll || !r.survivesTaskExitLocked(req, tgAlive)):
		case cancelAll && exitingTG != nil && req.ownerTask != nil && req.ownerTask.ThreadGroup() == exitingTG:
		default:
			continue
		}
		owned = append(owned, req)
	}
	r.mu.Unlock()

	for _, req := range owned {
		req.cancel(ctx)
	}
}

// CheckSingleIssuer enforces IORING_SETUP_SINGLE_ISSUER for t, returning EEXIST
// when t differs from the bound creator (or enabler under R_DISABLED).
//
// +checklocksexclude:r.submitMu
func (r *Ring) CheckSingleIssuer(t *kernel.Task) error {
	if !r.singleIssuer || t == nil {
		return nil
	}
	r.submitMu.Lock()
	defer r.submitMu.Unlock()
	return r.checkSingleIssuerLocked(t)
}

// checkSingleIssuerReadOnly returns EEXIST when r is bound to a single issuer
// task other than t, without modifying r.issuerTask.
//
// +checklocksexclude:r.submitMu
func (r *Ring) checkSingleIssuerReadOnly(t *kernel.Task) error {
	if !r.singleIssuer || t == nil {
		return nil
	}
	r.submitMu.Lock()
	defer r.submitMu.Unlock()
	if r.disabled || r.issuerTask == nil {
		return nil
	}
	if r.issuerTask != t {
		return linuxerr.EEXIST
	}
	return nil
}

// +checklocks:r.submitMu
func (r *Ring) checkSingleIssuerLocked(t *kernel.Task) error {
	if !r.singleIssuer || t == nil || r.disabled {
		return nil
	}
	if r.issuerTask == nil {
		r.issuerTask = t
		return nil
	}
	if r.issuerTask != t {
		return linuxerr.EEXIST
	}
	return nil
}

// issuerExited reports whether the task that IORING_SETUP_SINGLE_ISSUER binds
// to r has started to exit.
//
// +checklocksexclude:r.submitMu
func (r *Ring) issuerExited() bool {
	r.submitMu.Lock()
	defer r.submitMu.Unlock()
	return r.issuerTask != nil && r.issuerTask.ExitState() != kernel.TaskExitNone
}

// incPendingTaskWork increments the ring's pending task-work count and sets
// IORING_SQ_TASKRUN when TASKRUN_FLAG is configured.
//
// +checklocksexclude:r.taskrunMu
func (r *Ring) incPendingTaskWork() {
	if !r.taskrunFlag && !r.deferTaskrun && !r.coopTaskrun {
		return
	}
	r.taskrunMu.Lock()
	if r.notifyClosed {
		r.taskrunMu.Unlock()
		return
	}
	r.pendingTaskWork++
	if r.taskrunFlag && r.pendingTaskWork == 1 {
		r.mem.orSQFlags(linux.IORING_SQ_TASKRUN)
	}
	r.taskrunMu.Unlock()
}

// decPendingTaskWork decrements the ring's pending task-work count and clears
// IORING_SQ_TASKRUN when the count reaches zero.
//
// +checklocksexclude:r.taskrunMu
func (r *Ring) decPendingTaskWork() {
	if !r.taskrunFlag && !r.deferTaskrun && !r.coopTaskrun {
		return
	}
	r.taskrunMu.Lock()
	if r.notifyClosed {
		r.taskrunMu.Unlock()
		return
	}
	if r.pendingTaskWork > 0 {
		r.pendingTaskWork--
		if r.taskrunFlag && r.pendingTaskWork == 0 {
			r.mem.andNotSQFlags(linux.IORING_SQ_TASKRUN)
		}
	}
	r.taskrunMu.Unlock()
}

// hasPendingTaskWork reports whether this DEFER_TASKRUN or COOP_TASKRUN ring
// has pending task work waiting to execute.
//
// +checklocksexclude:r.taskrunMu
func (r *Ring) hasPendingTaskWork() bool {
	if !r.deferTaskrun && !r.coopTaskrun {
		return false
	}
	r.taskrunMu.Lock()
	pending := r.pendingTaskWork > 0
	r.taskrunMu.Unlock()
	return pending
}

// scheduleTaskWorkNotify wakes ring pollers and any registered eventfd outside
// waiter.Queue.mu (Invariant I7). The notifier holds a teardown reference,
// taken under taskrunMu, so releaseResources runs only after it returns.
//
// +checklocksexclude:r.taskrunMu
func (r *Ring) scheduleTaskWorkNotify() {
	r.scheduleTaskWorkNotifyMode(true)
}

// +checklocksexclude:r.taskrunMu
func (r *Ring) scheduleTaskWorkNotifyMode(signalEventFD bool) {
	r.taskrunMu.Lock()
	if r.notifyClosed {
		r.taskrunMu.Unlock()
		return
	}
	if signalEventFD {
		r.deferNotifyEventFD = true
	}
	if r.deferNotifyPending {
		r.taskrunMu.Unlock()
		return
	}
	r.deferNotifyPending = true
	r.notifyActive++
	// notifyClosed is false, so Release has not dropped the base teardown
	// reference yet (T-1).
	r.teardownRefs.Add(1)
	r.taskrunMu.Unlock()
	r.registry.spawn(goroutineTaskWorkNotify, r.runTaskWorkNotify)
}

// +checklocksexclude:r.taskrunMu
func (r *Ring) waitTaskWorkNotifyIdle() {
	for {
		r.taskrunMu.Lock()
		if r.notifyActive == 0 {
			r.taskrunMu.Unlock()
			return
		}
		ch := r.notifyIdleCh
		if ch == nil {
			ch = make(chan struct{})
			r.notifyIdleCh = ch
		}
		r.taskrunMu.Unlock()
		<-ch
	}
}

// +checklocksexclude:r.taskrunMu
func (r *Ring) waitTaskWorkNotifyIdleUntil(ctx context.Context, deadline time.Time) error {
	for {
		r.taskrunMu.Lock()
		if r.notifyActive == 0 {
			r.taskrunMu.Unlock()
			return nil
		}
		ch := r.notifyIdleCh
		if ch == nil {
			ch = make(chan struct{})
			r.notifyIdleCh = ch
		}
		r.taskrunMu.Unlock()
		if err := waitChanUntil(ctx, ch, deadline); err != nil {
			return err
		}
	}
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
// +checklocksexclude:r.taskrunMu
func (r *Ring) runTaskWorkNotify() {
	defer func() {
		// Drop the notifier's teardown reference before clearing notifyActive
		// and closing notifyIdleCh so any waiter observing idle state also
		// observes teardownRefs already decremented.
		r.decTeardownRef()
		r.taskrunMu.Lock()
		r.notifyActive--
		if r.notifyActive == 0 && r.notifyIdleCh != nil {
			close(r.notifyIdleCh)
			r.notifyIdleCh = nil
		}
		r.taskrunMu.Unlock()
	}()
	ctx := gvisorctx.Background()
	if r.k != nil {
		ctx = r.k.SupervisorContext()
	}
	r.taskrunMu.Lock()
	r.deferNotifyPending = false
	signalEventFD := r.deferNotifyEventFD
	r.deferNotifyEventFD = false
	closed := r.notifyClosed
	pending := r.pendingTaskWork > 0
	r.taskrunMu.Unlock()
	if closed || !pending {
		return
	}
	r.wakeCQWaiters()
	if signalEventFD {
		r.signalEventFDForTaskWork(ctx)
	}
}

// isDisabled reports whether the ring is in the R_DISABLED state.
//
// +checklocksexclude:r.submitMu
func (r *Ring) isDisabled() bool {
	r.submitMu.Lock()
	disabled := r.disabled
	r.submitMu.Unlock()
	return disabled
}
