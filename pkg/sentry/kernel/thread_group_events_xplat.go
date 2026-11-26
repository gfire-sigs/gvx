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

package kernel

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// SupervisorInfraValue returns the value for sandbox-global non-identity
// infrastructure keys from k.SupervisorContext(), and nil for every
// task-identity key (credentials, filesystem root/cwd, mount/PID/UTS/IPC/net
// namespaces, limits, ptrace, or unknown keys) so off-task workers fail closed
// without invoking SupervisorContext().Value on refcounted root namespaces.
func (k *Kernel) SupervisorInfraValue(key any) any {
	if k == nil || key == nil {
		return nil
	}
	switch key {
	case CtxKernel, platform.CtxPlatform:
		return k
	}
	t := reflect.TypeOf(key)
	if t == nil {
		return nil
	}
	switch t.PkgPath() {
	case "z.gfire.dev/gvx/pkg/sentry/uniqueid",
		"z.gfire.dev/gvx/pkg/sentry/unimpl",
		"z.gfire.dev/gvx/pkg/cpuid":
		return k.SupervisorContext().Value(key)
	default:
		return nil
	}
}

// OverrideCredentials temporarily installs creds on t for the duration of an
// io_uring request with a registered personality or submit-time credentials,
// returning a restore function that reinstates t's prior credentials.
//
// Preconditions: The caller must be running on t's goroutine.
func (t *Task) OverrideCredentials(creds *auth.Credentials) func() {
	if t == nil || creds == nil {
		return func() {}
	}
	prev := t.creds.Load()
	if prev == creds {
		return func() {}
	}
	t.creds.Store(creds)
	return func() {
		t.creds.Store(prev)
	}
}

// EventRegisterChildren registers e on tg's child-event waiter queue.
func (tg *ThreadGroup) EventRegisterChildren(e *waiter.Entry) {
	if tg == nil || e == nil {
		return
	}
	tg.eventQueue.EventRegister(e)
}

// EventUnregisterChildren unregisters e from tg's child-event waiter queue.
func (tg *ThreadGroup) EventUnregisterChildren(e *waiter.Entry) {
	if tg == nil || e == nil {
		return
	}
	tg.eventQueue.EventUnregister(e)
}

// WaitOnce inspects tg for an immediately waitable child or tracee event
// matching opts without blocking. When opts.SiblingChildren is false and
// parent belongs to tg, only parent's children and tracees are inspected.
func (tg *ThreadGroup) WaitOnce(parent *Task, opts *WaitOptions) (*WaitResult, error) {
	if tg == nil {
		return nil, linuxerr.ECHILD
	}
	tg.pidns.owner.mu.Lock()
	defer tg.pidns.owner.mu.Unlock()

	receiver := parent
	if receiver == nil || receiver.tg != tg {
		receiver = tg.leader
	}
	if receiver == nil {
		return nil, linuxerr.ECHILD
	}

	anyWaitableTasks := false
	if opts.SiblingChildren {
		for p := tg.tasks.Front(); p != nil; p = p.Next() {
			// receiver and p belong to tg, whose TaskSet mutex is held.
			wr, any := receiver.waitParentLocked(opts, p) // +checklocksignore
			if wr != nil {
				return wr, nil
			}
			anyWaitableTasks = anyWaitableTasks || any
		}
	} else {
		// receiver belongs to tg, whose TaskSet mutex is held.
		wr, any := receiver.waitParentLocked(opts, receiver) // +checklocksignore
		if wr != nil {
			return wr, nil
		}
		anyWaitableTasks = any
	}

	if anyWaitableTasks {
		return nil, ErrNoWaitableEvent
	}
	return nil, linuxerr.ECHILD
}

// ThreadGroupFromPIDFDFile returns the target ThreadGroup for a process pidfd
// file description and reports whether O_NONBLOCK is set on file.
//
// Matching Linux kernel_waitid_prepare for P_PIDFD, an already-reaped pidfd
// returns ECHILD, a non-pidfd returns EBADF, and a thread pidfd returns EINVAL.
func ThreadGroupFromPIDFDFile(file *vfs.FileDescription) (*ThreadGroup, bool, error) {
	if file == nil {
		return nil, false, linuxerr.EBADF
	}
	pfd, ok := file.Impl().(*pidFD)
	if !ok {
		return nil, false, linuxerr.EBADF
	}
	if pfd.isThread {
		return nil, false, linuxerr.EINVAL
	}
	target := pfd.pid.t.Load()
	if target == nil {
		return nil, false, linuxerr.ECHILD
	}
	return target.ThreadGroup(), pfd.vfsFD.StatusFlags()&linux.O_NONBLOCK != 0, nil
}
