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

// Pinned context for asynchronous I/O callbacks so task exit cannot clear or
// destroy the caller's namespaces, root/cwd dentries, or credentials before
// the callback returns.

package kernel

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// aioContext wraps Task.AsyncContext with references captured at QueueAIO
// time. Task exit clears and releases the task's namespace pointers; holding
// references here prevents nil dereferences and use-after-destroy in AIO
// callbacks. Root and working directory dentries are pinned directly instead
// of FSContext so FSContext.ReadRefs stays accurate for setns(CLONE_NEWNS) and
// execve privilege-gain checks.
type aioContext struct {
	context.Context
	k            *Kernel
	creds        *auth.Credentials
	heldUserNS   *auth.UserNamespace
	heldLandlock *vfs.LandlockDomain
	root         vfs.VirtualDentry
	wd           vfs.VirtualDentry
	utsns        *UTSNamespace
	ipcns        *IPCNamespace
	mntns        *vfs.MountNamespace
	netns        *inet.Namespace
	cgns         *CgroupNamespace
}

func (t *Task) newAIOContext() *aioContext {
	t.mu.Lock()
	creds := t.Credentials()
	var root, wd vfs.VirtualDentry
	if fsContext := t.FSContext(); fsContext != nil {
		root = fsContext.RootDirectory()
		wd = fsContext.WorkingDirectory()
	}
	utsns := t.utsns
	if utsns != nil {
		utsns.IncRef()
	}
	ipcns := t.ipcns
	if ipcns != nil {
		ipcns.IncRef()
	}
	mntns := t.mountNamespace
	if mntns != nil {
		mntns.IncRef()
	}
	netns := t.netns
	if netns != nil {
		netns.IncRef()
	}
	cgns := t.cgroupns
	if cgns != nil {
		cgns.IncRef()
	}
	// runExitMain clears all five namespace fields under t.mu before dropping
	// t's references on UserNamespace and LandlockDomain. Take references on
	// those only while t still owns its namespaces, with creds loaded under
	// the same lock so concurrent credential swaps cannot drop them first.
	var heldUserNS *auth.UserNamespace
	var heldLandlock *vfs.LandlockDomain
	if creds != nil && (utsns != nil || ipcns != nil || mntns != nil || netns != nil || cgns != nil) {
		if creds.UserNamespace != nil {
			creds.UserNamespace.IncRef()
			heldUserNS = creds.UserNamespace
		}
		if dom := vfs.LandlockDomainOf(creds); dom != nil {
			dom.IncRef()
			heldLandlock = dom
		}
	}
	t.mu.Unlock()

	return &aioContext{
		Context:      t.AsyncContext(),
		k:            t.k,
		creds:        creds,
		heldUserNS:   heldUserNS,
		heldLandlock: heldLandlock,
		root:         root,
		wd:           wd,
		utsns:        utsns,
		ipcns:        ipcns,
		mntns:        mntns,
		netns:        netns,
		cgns:         cgns,
	}
}

func (c *aioContext) release() {
	dropCtx := context.Background()
	if c.k != nil {
		dropCtx = c.k.SupervisorContext()
	}
	if c.utsns != nil {
		c.utsns.DecRef(dropCtx)
		c.utsns = nil
	}
	if c.ipcns != nil {
		c.ipcns.DecRef(dropCtx)
		c.ipcns = nil
	}
	if c.mntns != nil {
		c.mntns.DecRef(dropCtx)
		c.mntns = nil
	}
	if c.netns != nil {
		c.netns.DecRef(dropCtx)
		c.netns = nil
	}
	if c.cgns != nil {
		c.cgns.DecRef(dropCtx)
		c.cgns = nil
	}
	if c.root.Ok() {
		c.root.DecRef(dropCtx)
		c.root = vfs.VirtualDentry{}
	}
	if c.wd.Ok() {
		c.wd.DecRef(dropCtx)
		c.wd = vfs.VirtualDentry{}
	}
	if c.heldLandlock != nil {
		c.heldLandlock.DecRef(dropCtx)
		c.heldLandlock = nil
	}
	if c.heldUserNS != nil {
		c.heldUserNS.DecRef(dropCtx)
		c.heldUserNS = nil
	}
}

// Value implements context.Context.Value.
func (c *aioContext) Value(key any) any {
	switch key {
	case CtxUTSNamespace:
		if c.utsns == nil {
			return nil
		}
		c.utsns.IncRef()
		return c.utsns
	case ipc.CtxIPCNamespace:
		if c.ipcns == nil {
			return nil
		}
		c.ipcns.IncRef()
		return c.ipcns
	case vfs.CtxMountNamespace:
		if c.mntns == nil {
			return nil
		}
		c.mntns.IncRef()
		return c.mntns
	case CtxCgroupNamespace:
		// GetCgroupNamespaceFromContext acquires the reference.
		if c.cgns == nil {
			return nil
		}
		return c.cgns
	case inet.CtxNamespace:
		if c.netns == nil {
			return (*inet.Namespace)(nil)
		}
		c.netns.IncRef()
		return c.netns
	case inet.CtxStack:
		if c.netns == nil {
			return nil
		}
		return c.netns.Stack()
	case vfs.CtxRoot:
		if c.root.Ok() {
			c.root.IncRef()
			return c.root
		}
		return vfs.VirtualDentry{}
	case vfs.CtxWorkingDirectory:
		if c.wd.Ok() {
			c.wd.IncRef()
			return c.wd
		}
		return vfs.VirtualDentry{}
	case auth.CtxCredentials:
		return c.creds
	default:
		return c.Context.Value(key)
	}
}
