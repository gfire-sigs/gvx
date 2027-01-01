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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

// capturedIdentity snapshots the submitter's execution identity at submit time
// so worker goroutines and deferred completions run with submit-time
// credentials and memory without touching a potentially exited Task.
//
// +stateify savable
type capturedIdentity struct {
	k        *kernel.Kernel
	tg       *kernel.ThreadGroup
	thread   kernel.ThreadIdentity
	pidns    *kernel.PIDNamespace
	utsns    *kernel.UTSNamespace
	ipcns    *kernel.IPCNamespace
	cgroupns *kernel.CgroupNamespace
	netns    *inet.Namespace
	creds    *auth.Credentials
	mm       *mm.MemoryManager
	fdTable  *kernel.FDTable
	root     vfs.VirtualDentry
	wd       vfs.VirtualDentry
	mntns    *vfs.MountNamespace
	limits   *limits.LimitSet
	futexMgr *futex.Manager
	memCgID  uint32
	tgid     int32
	umask    uint32

	hasMM       bool
	hasFD       bool
	hasFS       bool
	hasMntNS    bool
	hasUTSNS    bool
	hasIPCNS    bool
	hasNetNS    bool
	hasCgroupNS bool
}

func (id *capturedIdentity) hasRefs() bool {
	return id.hasMM || id.hasFD || id.hasFS || id.hasMntNS || id.hasUTSNS || id.hasIPCNS || id.hasNetNS || id.hasCgroupNS
}

// credContext overrides auth.CtxCredentials on a base context while delegating
// every other key and blocker operation to the underlying context.
type credContext struct {
	context.Context
	creds *auth.Credentials
}

// Value implements context.Context.Value.
func (c *credContext) Value(key any) any {
	if key == auth.CtxCredentials {
		return c.creds
	}
	return c.Context.Value(key)
}

// contextWithCreds returns a context carrying creds. When creds is nil or
// already matches ctx's credentials, it returns ctx directly.
func contextWithCreds(ctx context.Context, creds *auth.Credentials) context.Context {
	if ctx == nil || creds == nil {
		return ctx
	}
	if auth.CredentialsFromContext(ctx) == creds {
		return ctx
	}
	return &credContext{Context: ctx, creds: creds}
}

// captureIdentityWithCreds snapshots t's identity and substitutes credsOverride
// when non-nil so requests run with their selected personality or submit-time
// credentials across all execution sites.
func captureIdentityWithCreds(ctx context.Context, t *kernel.Task, credsOverride *auth.Credentials, holdMM, holdFD, holdFS bool) (capturedIdentity, error) {
	if t == nil {
		if holdMM {
			return capturedIdentity{}, linuxerr.EFAULT
		}
		if holdFS {
			return capturedIdentity{}, linuxerr.ENOENT
		}
		creds := credsOverride
		if creds == nil {
			creds = auth.CredentialsFromContext(ctx)
		}
		id := capturedIdentity{
			k:      kernel.KernelFromContext(ctx),
			tg:     kernel.CallerThreadGroup(ctx),
			thread: kernel.ThreadIdentityFromContext(ctx),
			pidns:  kernel.PIDNamespaceFromContext(ctx),
			creds:  creds,
			limits: limits.FromContext(ctx),
		}
		id.tgid, _ = auth.ThreadGroupIDFromContext(ctx)
		if id.k != nil {
			id.memCgID = pgalloc.MemoryCgroupIDFromContext(ctx)
		}
		if utsns := kernel.UTSNamespaceFromContext(ctx); utsns != nil {
			id.utsns = utsns
			id.hasUTSNS = true
		}
		if ipcns := kernel.IPCNamespaceFromContext(ctx); ipcns != nil {
			id.ipcns = ipcns
			id.hasIPCNS = true
		}
		if netns, _ := inet.NamespaceFromContext(ctx); netns != nil {
			id.netns = netns
			id.hasNetNS = true
		}
		if cgroupns := kernel.GetCgroupNamespaceFromContext(ctx); cgroupns != nil {
			id.cgroupns = cgroupns
			id.hasCgroupNS = true
		}
		return id, nil
	}

	creds := credsOverride
	if creds == nil {
		creds = t.Credentials()
	}
	id := capturedIdentity{
		k:        t.Kernel(),
		tg:       t.ThreadGroup(),
		thread:   t.ThreadIdentity(),
		pidns:    t.PIDNamespace(),
		creds:    creds,
		limits:   t.Limits(),
		futexMgr: t.Futex(),
		memCgID:  pgalloc.MemoryCgroupIDFromContext(t),
		tgid:     int32(t.ThreadGroup().ID()),
	}

	if utsns := t.GetUTSNamespace(); utsns != nil {
		id.utsns = utsns
		id.hasUTSNS = true
	}
	if ipcns := t.GetIPCNamespace(); ipcns != nil {
		id.ipcns = ipcns
		id.hasIPCNS = true
	}
	if netns := t.GetNetworkNamespace(); netns != nil {
		id.netns = netns
		id.hasNetNS = true
	}
	if cgroupns := t.GetCgroupNamespace(); cgroupns != nil {
		id.cgroupns = cgroupns
		id.hasCgroupNS = true
	}

	if holdMM {
		m := t.MemoryManager()
		if m == nil || !m.IncUsers() {
			id.release(t)
			return capturedIdentity{}, linuxerr.ECANCELED
		}
		id.mm = m
		id.hasMM = true
	}

	if holdFD {
		if fdt := t.FDTable(); fdt != nil {
			fdt.IncRef()
			id.fdTable = fdt
			id.hasFD = true
		}
	}

	if holdFS {
		fsCtx := t.FSContext()
		if fsCtx == nil {
			id.release(t)
			return capturedIdentity{}, linuxerr.ENOENT
		}
		id.root = fsCtx.RootDirectory()
		id.wd = fsCtx.WorkingDirectory()
		id.umask = uint32(fsCtx.Umask())
		id.hasFS = true
		if !id.root.Ok() || !id.wd.Ok() {
			id.release(t)
			return capturedIdentity{}, linuxerr.ENOENT
		}
		mntns := vfs.MountNamespaceFromContext(t)
		if mntns == nil {
			id.release(t)
			return capturedIdentity{}, linuxerr.ENOENT
		}
		id.mntns = mntns
		id.hasMntNS = true
	}

	return id, nil
}

// release drops every kernel reference owned by id. It is safe to call more
// than once.
func (id *capturedIdentity) release(ctx context.Context) {
	if ctx == nil && id.k != nil {
		ctx = id.k.SupervisorContext()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if id.hasMM && id.mm != nil {
		id.mm.DecUsers(ctx)
		id.mm = nil
		id.hasMM = false
	}
	if id.hasFD && id.fdTable != nil {
		id.fdTable.DecRef(ctx)
		id.fdTable = nil
		id.hasFD = false
	}
	if id.hasFS {
		if id.root.Ok() {
			id.root.DecRef(ctx)
			id.root = vfs.VirtualDentry{}
		}
		if id.wd.Ok() {
			id.wd.DecRef(ctx)
			id.wd = vfs.VirtualDentry{}
		}
		id.hasFS = false
	}
	if id.hasMntNS && id.mntns != nil {
		id.mntns.DecRef(ctx)
		id.mntns = nil
		id.hasMntNS = false
	}
	if id.hasUTSNS && id.utsns != nil {
		id.utsns.DecRef(ctx)
		id.utsns = nil
		id.hasUTSNS = false
	}
	if id.hasIPCNS && id.ipcns != nil {
		id.ipcns.DecRef(ctx)
		id.ipcns = nil
		id.hasIPCNS = false
	}
	if id.hasNetNS && id.netns != nil {
		id.netns.DecRef(ctx)
		id.netns = nil
		id.hasNetNS = false
	}
	if id.hasCgroupNS && id.cgroupns != nil {
		id.cgroupns.DecRef(ctx)
		id.cgroupns = nil
		id.hasCgroupNS = false
	}
}

// workerContext implements context.Context and context.Blocker for worker
// goroutines. It serves captured identity values without reading the owner
// Task, and unblocks with linuxerr.ErrInterrupted upon cancellation or a soft
// checkpoint quiesce interruption (Section 9.2).
//
// Invariant S-1: a soft interruption closes cancelCh only, so blocking waits
// unwind, but abandonCh stays open until request cancellation. A body that
// called MarkSideEffect waits for its remote reply on abandonCh rather than
// cancelCh, so a soft interruption never discards the result of a call that a
// peer outside the sandbox may apply.
type workerContext struct {
	context.Context
	id  *capturedIdentity
	reg *Registry
	// quiesceRequeue is set by checkpoint quiesce before the soft interruption.
	quiesceRequeue atomicbitops.Uint32
	// sideEffect is set by MarkSideEffect.
	sideEffect atomicbitops.Uint32
	cancelMu   sync.Mutex
	cancelled  bool
	// cancelCh closes on the first soft or hard interruption.
	cancelCh   chan struct{}
	cancelOnce sync.Once
	// abandonCh closes only on hard interruption (request cancellation).
	abandonCh   chan struct{}
	abandonOnce sync.Once
	// abortableWait is OpDesc.QuiesceAbortableWait of the request. It is set
	// before the context is published and read only by the body's goroutine.
	abortableWait func(waiter.Waitable) bool
	// inAbortableWait is nonzero while the body blocks in a wait that
	// abortableWait accepts. The body's goroutine sets it in BlockOn, and
	// checkpoint quiesce reads it.
	inAbortableWait atomicbitops.Uint32
	// quiesceClass holds the quiesceClass* bits of this attempt. The worker
	// goroutine stores it before Issue starts, while the request still owns
	// its file and arguments. Checkpoint quiesce reads only this word and
	// inAbortableWait, never the request.
	quiesceClass atomicbitops.Uint32
	// goid is the goroutine ID of the workerPool goroutine that runs this
	// attempt, or zero before runOnWorker starts it. callerCap grants
	// capWorker only on that goroutine.
	goid atomicbitops.Int64
	// drop is the reusable context of inline drops on that goroutine
	// (dropCtx). Only that goroutine touches it.
	drop dropContext
}

// quiesceClass bits record which proof lets quiesce soft-interrupt the body
// of one worker attempt (Section 9.2).
const (
	// quiesceClassRestartable marks an idempotent request (Q-2).
	quiesceClassRestartable = 1 << iota
	// quiesceClassTracked marks a request whose body reports every change
	// with MarkSideEffect.
	quiesceClassTracked
)

// quiesceInterruptible reports whether checkpoint quiesce may soft-interrupt
// the body of this attempt now: an idempotent or tracked request, or a body
// that blocks in an abortable wait. Every other body, for example a fuse or
// tmpfs mutation, runs to completion.
func (w *workerContext) quiesceInterruptible() bool {
	return w.quiesceClass.Load() != 0 || w.inAbortableWait.Load() != 0
}

func newWorkerContext(id *capturedIdentity) *workerContext {
	base := context.Background()
	var reg *Registry
	if id != nil && id.k != nil {
		base = id.k.SupervisorContext()
		reg = registryFor(id.k)
	}
	return &workerContext{
		Context:   base,
		id:        id,
		reg:       reg,
		cancelCh:  make(chan struct{}),
		abandonCh: make(chan struct{}),
	}
}

// Deadline implements context.Context.Deadline.
func (*workerContext) Deadline() (time.Time, bool) {
	return time.Time{}, false
}

// Done implements context.Context.Done.
func (w *workerContext) Done() <-chan struct{} {
	return w.cancelCh
}

// Err implements context.Context.Err.
func (w *workerContext) Err() error {
	if w.Interrupted() {
		return linuxerr.ErrInterrupted
	}
	return nil
}

// inThreadGroupOf implements kernel.CtxCanTrace.
func (w *workerContext) inThreadGroupOf(target *kernel.Task, _ bool) bool {
	return w.id != nil && w.id.thread.InThreadGroupOf(target)
}

// Value implements context.Context.Value.
//
// Fail-closed identity rule (BL-1):
// Every task-identity key is served exclusively from w.id and never delegates
// to w.Context (Kernel.SupervisorContext), so missing or uncaptured identity
// fails closed rather than falling back to global init root, root credentials,
// root namespaces, unlimited rlimits, or supervisor ptrace privileges. Only
// sandbox-global non-identity infrastructure keys delegate to w.Context.
func (w *workerContext) Value(key any) any {
	switch key {
	// Task-identity keys: fail closed when w.id lacks a captured value.
	case auth.CtxCredentials:
		if w.id != nil && w.id.creds != nil {
			return w.id.creds
		}
		return nil
	case auth.CtxThreadGroupID:
		if w.id != nil {
			return w.id.tgid
		}
		return int32(0)
	case limits.CtxLimits:
		if w.id != nil && w.id.limits != nil {
			return w.id.limits
		}
		return nil
	case pgalloc.CtxMemoryCgroupID:
		if w.id != nil {
			return w.id.memCgID
		}
		return uint32(0)
	case vfs.CtxRoot:
		if w.id != nil && w.id.root.Ok() {
			w.id.root.IncRef()
			return w.id.root
		}
		return vfs.VirtualDentry{}
	case vfs.CtxWorkingDirectory:
		if w.id != nil && w.id.wd.Ok() {
			w.id.wd.IncRef()
			return w.id.wd
		}
		return vfs.VirtualDentry{}
	case vfs.CtxMountNamespace:
		if w.id != nil && w.id.mntns != nil {
			w.id.mntns.IncRef()
			return w.id.mntns
		}
		return nil
	case kernel.CtxPIDNamespace:
		if w.id != nil && w.id.pidns != nil {
			return w.id.pidns
		}
		return nil
	case kernel.CtxUTSNamespace:
		if w.id != nil && w.id.utsns != nil {
			w.id.utsns.IncRef()
			return w.id.utsns
		}
		return nil
	case ipc.CtxIPCNamespace:
		if w.id != nil && w.id.ipcns != nil {
			w.id.ipcns.IncRef()
			return w.id.ipcns
		}
		return nil
	case kernel.CtxCgroupNamespace:
		// kernel.GetCgroupNamespaceFromContext takes the reference.
		if w.id != nil && w.id.cgroupns != nil {
			return w.id.cgroupns
		}
		return nil
	case inet.CtxNamespace:
		if w.id == nil || w.id.netns == nil {
			return (*inet.Namespace)(nil)
		}
		w.id.netns.IncRef()
		return w.id.netns
	case inet.CtxStack:
		if w.id != nil && w.id.netns != nil {
			return w.id.netns.Stack()
		}
		return nil
	case kernel.CtxThreadGroup:
		if w.id != nil && w.id.tg != nil {
			return w.id.tg
		}
		return nil
	case kernel.CtxCanTrace:
		// A Linux worker is a thread of the submitter's group, which may
		// always access the group (ptrace(2)). The answer is false once the
		// group has called execve.
		return w.inThreadGroupOf
	case kernel.CtxThreadIdentity:
		if w.id != nil {
			return w.id.thread
		}
		return nil
	case kernel.CtxTask:
		return nil
	case linux.CtxSignalNoInfoFunc:
		if w.id == nil || w.id.k == nil || w.id.tg == nil {
			return nil
		}
		k := w.id.k
		tg := w.id.tg
		return func(sig linux.Signal) error {
			return k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{
				Signo: int32(sig),
			})
		}

	// Sandbox-global non-identity infrastructure keys.
	case kernel.CtxKernel:
		if w.id != nil && w.id.k != nil {
			return w.id.k
		}
		return nil
	case pgalloc.CtxMemoryFile:
		if w.id != nil && w.id.k != nil {
			return w.id.k.MemoryFile()
		}
		return nil
	case ktime.CtxRealtimeClock:
		if w.id != nil && w.id.k != nil && w.id.k.Timekeeper() != nil {
			return w.id.k.RealtimeClock()
		}
		return nil

	// Remaining sandbox-global infrastructure keys (uniqueid, unimpl, cpuid,
	// platform) only; every other key (including IPC/net namespaces and unknown
	// keys) fails closed to nil.
	default:
		if w.id != nil && w.id.k != nil {
			return w.id.k.SupervisorInfraValue(key)
		}
		return nil
	}
}

// Interrupt cancels any current or future Block call on w and abandons the
// result of the running body (hard interruption for request cancellation).
func (w *workerContext) Interrupt() {
	w.interruptSoft()
	w.abandonOnce.Do(func() {
		close(w.abandonCh)
	})
}

// interruptForQuiesce marks w for checkpoint requeue and interrupts current
// and future Block calls on w without abandoning the result of the running
// body (soft interruption, Section 9.2).
func (w *workerContext) interruptForQuiesce() {
	w.quiesceRequeue.Store(1)
	w.interruptSoft()
}

func (w *workerContext) interruptSoft() {
	w.cancelMu.Lock()
	w.cancelled = true
	w.cancelMu.Unlock()
	w.cancelOnce.Do(func() {
		close(w.cancelCh)
	})
}

// Abandoned returns a channel that closes when the request is cancelled and
// the engine discards the result of the running body. A checkpoint quiesce
// interruption leaves it open. It implements rpcfs.SideEffectTracker.
func (w *workerContext) Abandoned() <-chan struct{} {
	return w.abandonCh
}

// MarkSideEffect records that the running body started an operation whose
// effect a peer outside the sandbox can apply, so a later interruption error
// does not prove zero side effects and the engine must not requeue the body.
// A filesystem that reports side effects (SideEffectReporter) calls it before
// every change. It implements rpcfs.SideEffectTracker.
func (w *workerContext) MarkSideEffect() {
	w.sideEffect.Store(1)
}

// HasSideEffect reports whether the running body called MarkSideEffect. It
// implements rpcfs.SideEffectTracker.
func (w *workerContext) HasSideEffect() bool {
	return w.sideEffect.Load() != 0
}

// Interrupted reports whether w has been cancelled.
func (w *workerContext) Interrupted() bool {
	w.cancelMu.Lock()
	c := w.cancelled
	w.cancelMu.Unlock()
	return c
}

// Killed implements context.Blocker.Killed.
func (w *workerContext) Killed() bool {
	return false
}

// Block implements context.Blocker.Block.
func (w *workerContext) Block(c <-chan struct{}) error {
	if w.Interrupted() {
		return linuxerr.ErrInterrupted
	}
	select {
	case <-w.cancelCh:
		return linuxerr.ErrInterrupted
	case <-c:
		return nil
	}
}

// blockWaiters returns the sandbox counter of worker channel waiters, or nil
// for a worker context without a Registry.
func (w *workerContext) blockWaiters() *atomicbitops.Int32 {
	if w.reg == nil {
		return nil
	}
	return &w.reg.workerBlockWaiters
}

// BlockOn implements context.Blocker.BlockOn.
func (w *workerContext) BlockOn(waitable waiter.Waitable, mask waiter.EventMask) bool {
	// Publish an abortable wait before the interruption check, so a soft
	// interruption that sees it also ends this wait (Section 9.2.2).
	if w.abortableWait != nil && w.abortableWait(waitable) {
		w.inAbortableWait.Store(1)
		defer w.inAbortableWait.Store(0)
	}
	if w.Interrupted() {
		return false
	}
	entry, ch := waiter.NewChannelEntry(mask)
	unregister, err := registerTransientWaiter(waitable, &entry, w.blockWaiters())
	if err != nil {
		return false
	}
	defer unregister()
	if waitable.Readiness(mask)&mask != 0 {
		return true
	}
	return w.Block(ch) == nil
}

// BlockWithTimeout implements context.Blocker.BlockWithTimeout.
func (w *workerContext) BlockWithTimeout(c chan struct{}, haveTimeout bool, timeout time.Duration) (time.Duration, error) {
	if w.Interrupted() {
		return timeout, linuxerr.ErrInterrupted
	}
	if !haveTimeout {
		return 0, w.Block(c)
	}
	if timeout <= 0 {
		select {
		case <-c:
			return 0, nil
		default:
			return 0, linuxerr.ETIMEDOUT
		}
	}
	start := time.Now()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-w.cancelCh:
		rem := max(timeout-time.Since(start), 0)
		return rem, linuxerr.ErrInterrupted
	case <-c:
		rem := max(timeout-time.Since(start), 0)
		return rem, nil
	case <-timer.C:
		return 0, linuxerr.ETIMEDOUT
	}
}

// BlockWithTimeoutOn implements context.Blocker.BlockWithTimeoutOn.
func (w *workerContext) BlockWithTimeoutOn(waitable waiter.Waitable, mask waiter.EventMask, timeout time.Duration) (time.Duration, bool) {
	if w.Interrupted() {
		return timeout, false
	}
	entry, ch := waiter.NewChannelEntry(mask)
	unregister, err := registerTransientWaiter(waitable, &entry, w.blockWaiters())
	if err != nil {
		return timeout, false
	}
	defer unregister()
	if waitable.Readiness(mask)&mask != 0 {
		return timeout, true
	}
	rem, err := w.BlockWithTimeout(ch, true, timeout)
	return rem, err == nil
}

// UninterruptibleSleepStart implements context.Blocker.UninterruptibleSleepStart.
func (*workerContext) UninterruptibleSleepStart() {}

// UninterruptibleSleepFinish implements context.Blocker.UninterruptibleSleepFinish.
func (*workerContext) UninterruptibleSleepFinish() {}

// copyIovecsFromTask reads iovcnt iovec entries from t at addr.
func copyIovecsFromTask(t *kernel.Task, addr hostarch.Addr, iovcnt int) ([]hostarch.AddrRange, error) {
	if t == nil {
		return nil, linuxerr.EFAULT
	}
	if iovcnt < 0 || iovcnt > linux.UIO_MAXIOV {
		return nil, linuxerr.EINVAL
	}
	if iovcnt == 0 {
		return nil, nil
	}
	return t.CopyInIovecsAsSlice(addr, iovcnt)
}

// Umask returns the submitter's captured file mode creation mask.
func (req *Request) Umask() uint {
	if req == nil || !req.id.hasFS {
		return 0
	}
	return uint(req.id.umask)
}
