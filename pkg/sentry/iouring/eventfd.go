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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_EVENTFD, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerEventFD(t, arg, nrArgs, false)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_EVENTFD_ASYNC, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerEventFD(t, arg, nrArgs, true)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_EVENTFD, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterEventFD(t, arg, nrArgs)
	})
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerEventFD(t *kernel.Task, arg hostarch.Addr, nrArgs uint32, async bool) (int, error) {
	if nrArgs != 1 {
		return 0, linuxerr.EINVAL
	}
	var fdBuf [4]byte
	if _, err := t.CopyInBytes(arg, fdBuf[:]); err != nil {
		return 0, err
	}
	fd := int32(hostarch.ByteOrder.Uint32(fdBuf[:]))
	file := t.GetFile(fd)
	if file == nil {
		return 0, linuxerr.EBADF
	}
	efd, ok := file.Impl().(*eventfd.EventFileDescription)
	if !ok {
		file.DecRef(t)
		return 0, linuxerr.EINVAL
	}

	r.submitMu.Lock()
	r.tableMu.Lock()
	if r.eventFDFile != nil {
		r.tableMu.Unlock()
		r.submitMu.Unlock()
		file.DecRef(t)
		return 0, linuxerr.EBUSY
	}
	r.mu.Lock()
	r.evfdLastCQTail = r.cqTail
	r.mu.Unlock()
	r.eventFDFile = file
	r.eventFD = efd
	r.eventFDHostBacked.Store(efd.IsHostBacked())
	r.eventFDAtomic.Store(efd)
	r.eventFDAsync = async
	r.tableMu.Unlock()
	r.submitMu.Unlock()
	return 0, nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
func (r *Ring) unregisterEventFD(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if arg != 0 || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	r.submitMu.Lock()
	r.tableMu.Lock()
	old := r.eventFDFile
	r.eventFDFile = nil
	r.eventFD = nil
	r.eventFDAtomic.Store(nil)
	r.eventFDHostBacked.Store(false)
	r.eventFDAsync = false
	r.tableMu.Unlock()
	r.submitMu.Unlock()

	if old == nil {
		return 0, linuxerr.ENXIO
	}
	old.DecRef(t)
	return 0, nil
}

// clearEventFD drops any registered eventfd reference during ring teardown.
//
// +checklocksexclude:r.tableMu
func (r *Ring) clearEventFD(ctx context.Context) {
	r.tableMu.Lock()
	old := r.eventFDFile
	r.eventFDFile = nil
	r.eventFD = nil
	r.eventFDAtomic.Store(nil)
	r.eventFDHostBacked.Store(false)
	r.eventFDAsync = false
	r.tableMu.Unlock()

	if old != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		old.DecRef(ctx)
	}
}

// flushEventFDSignal signals the registered eventfd outside all engine locks
// only when the CQ tail has advanced since the last notification. When
// IORING_REGISTER_EVENTFD_ASYNC is active, only async completion sites signal
// and advance evfdLastCQTail.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) flushEventFDSignal(ctx context.Context, async bool) {
	if r.mem.loadCQFlags()&linux.IORING_CQ_EVENTFD_DISABLED != 0 {
		return
	}

	r.tableMu.RLock()
	file := r.eventFDFile
	efd := r.eventFD
	asyncOnly := r.eventFDAsync
	if file == nil || efd == nil || (asyncOnly && !async) {
		r.tableMu.RUnlock()
		return
	}
	r.mu.Lock()
	skip := r.cqTail == r.evfdLastCQTail
	if !skip {
		r.evfdLastCQTail = r.cqTail
	}
	r.mu.Unlock()
	if skip {
		r.tableMu.RUnlock()
		return
	}
	file.IncRef()
	r.tableMu.RUnlock()
	defer func() {
		if ctx == nil {
			ctx = context.Background()
		}
		file.DecRef(ctx)
	}()

	if efd.IsHostBacked() {
		r.eventFDHostBacked.Store(true)
	}
	_ = efd.SignalWithMask(1, eventUringWake)
}

// scheduleEventFDFlush offloads flushEventFDSignal onto laneCont so callers
// holding ktime.SampledTimer.mu (NotifyTimer) never acquire r.tableMu, waiter
// queue locks, or call file.DecRef synchronously.
func (r *Ring) scheduleEventFDFlush(ctx context.Context) {
	if r == nil || r.eventFDAtomic.Load() == nil || r.registry == nil {
		return
	}
	if !r.vfsfd.TryIncRef() {
		return
	}
	sctx := supervisorContext(r.k)
	if sctx == nil {
		sctx = ctx
	}
	if sctx == nil {
		sctx = context.Background()
	}
	r.registry.submitCont(func() {
		defer func() {
			if !r.vfsfd.TryDecRefNotLast() {
				r.registry.submitDrop(sctx, func(dctx context.Context) {
					r.vfsfd.DecRef(dctx)
				})
			}
		}()
		r.flushEventFDSignal(sctx, true)
	})
}

// signalEventFDForTaskWork signals the registered eventfd when DEFER_TASKRUN
// or COOP_TASKRUN task work is pending, outside all engine locks. It obeys
// IORING_CQ_EVENTFD_DISABLED.
//
// +checklocksexclude:r.tableMu
func (r *Ring) signalEventFDForTaskWork(ctx context.Context) {
	if r.mem.loadCQFlags()&linux.IORING_CQ_EVENTFD_DISABLED != 0 {
		return
	}

	r.tableMu.RLock()
	file := r.eventFDFile
	efd := r.eventFD
	if file == nil || efd == nil {
		r.tableMu.RUnlock()
		return
	}
	file.IncRef()
	r.tableMu.RUnlock()
	defer func() {
		if ctx == nil {
			ctx = context.Background()
		}
		file.DecRef(ctx)
	}()

	if efd.IsHostBacked() {
		r.eventFDHostBacked.Store(true)
	}
	_ = efd.SignalWithMask(1, eventUringWake)
}
