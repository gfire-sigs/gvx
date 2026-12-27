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

package binder

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Device is one binder device. It owns one core domain.
type Device struct {
	domain *bcore.Domain
}

// NewDevice returns a device with its own domain.
func NewDevice() *Device {
	return &Device{domain: bcore.NewDomain()}
}

// OpenFile opens one process of the device for the task in ctx. It needs a
// task, so it returns ESRCH without one. The process belongs to the thread
// group of the task until the file description is released.
func (d *Device) OpenFile(ctx context.Context, mnt *vfs.Mount, vd *vfs.Dentry, flags uint32) (*vfs.FileDescription, error) {
	task := kernel.TaskFromContext(ctx)
	if task == nil {
		return nil, linuxerr.ESRCH
	}
	fd := &fileDescription{
		dev:   d,
		owner: task.ThreadGroup(),
	}
	fd.proc = d.domain.OpenProc(bcore.ProcOptions{
		PID:    int32(task.TGIDInRoot()),
		KUID:   uint32(task.Credentials().EffectiveKUID),
		Owner:  task.ThreadGroup(),
		Notify: func() { fd.queue.Notify(waiter.EventIn) },
	})
	fd.buf.proc = fd.proc
	if err := fd.vfsfd.Init(fd, flags, auth.CredentialsFromContext(ctx), mnt, vd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		fd.proc.Close()
		return nil, err
	}
	return &fd.vfsfd, nil
}

// fileDescription is one open of a binder device. It implements
// vfs.FileDescriptionImpl.
type fileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	queue waiter.Queue
	dev   *Device
	proc  *bcore.Proc
	buf   bufferMap
	// owner is the thread group that opened the file. Only it may map the buffer.
	owner *kernel.ThreadGroup
}

var _ vfs.FileDescriptionImpl = (*fileDescription)(nil)

// Release implements vfs.FileDescriptionImpl.Release. It closes the process,
// and then it drops the buffer.
func (fd *fileDescription) Release(context.Context) {
	fd.proc.Close()
	fd.buf.release()
}

// OnClose implements vfs.FileDescriptionImpl.OnClose. It asks every thread of
// the process to return to user space.
func (fd *fileDescription) OnClose(context.Context) error {
	fd.proc.Flush()
	return nil
}

// Readiness implements waiter.Waitable.Readiness. It reports EventIn when a
// read of the process can make progress.
func (fd *fileDescription) Readiness(mask waiter.EventMask) waiter.EventMask {
	if fd.proc.PollReady() {
		return mask & waiter.EventIn
	}
	return 0
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *fileDescription) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *fileDescription) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *fileDescription) Epollable() bool {
	return true
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap. It needs a
// task. Only the thread group that opened the file may map it.
func (fd *fileDescription) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	task := kernel.TaskFromContext(ctx)
	if task == nil {
		return linuxerr.ESRCH
	}
	if task.ThreadGroup() != fd.owner {
		return linuxerr.EINVAL
	}
	return fd.buf.configure(&fd.vfsfd, opts)
}

// thread returns the core thread of the task for an ioctl. It creates the
// thread when it does not exist. A new thread has a return request. The ioctl
// clears it with EndIoctl.
func (fd *fileDescription) thread(task *kernel.Task) (*bcore.Thread, error) {
	return fd.proc.EnterThreadChecked(threadID(task))
}

// threadID returns the thread ID of the task in the root PID namespace.
func threadID(task *kernel.Task) int32 {
	return int32(task.Kernel().RootPIDNamespace().IDOfTask(task))
}

// fileRef implements bcore.File. It owns one reference of a file description.
type fileRef struct {
	fd *vfs.FileDescription // owns one reference
	k  *kernel.Kernel
}

var _ bcore.File = (*fileRef)(nil)

// Release implements bcore.File.Release. It drops the reference of fd.
func (f *fileRef) Release() { f.fd.DecRef(f.k.SupervisorContext()) }
