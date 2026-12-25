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

package input

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// The fields of an ioctl number that this file reads. The core reads the same
// fields to run the call. This file needs them to decide which bytes cross the
// boundary of guest memory.
const (
	// ioctlSizeShift and ioctlSizeMask select the size of the argument (bits 16 to 29).
	ioctlSizeShift = 16
	ioctlSizeMask  = 0x3fff
	// ioctlDirShift selects the direction (bits 30 and 31).
	ioctlDirShift = 30
	// ioctlDirWrite is the direction of a call that reads its argument from guest memory.
	ioctlDirWrite = 1
	// ioctlDirRead is the direction of a call that writes its result to guest memory.
	ioctlDirRead = 2
	// ioctlTypeShift and ioctlTypeMask select the magic type byte (bits 8 to 15).
	ioctlTypeShift = 8
	ioctlTypeMask  = 0xff
	// ioctlTypeEvdev is the evdev ioctl magic byte ('E').
	ioctlTypeEvdev = 'E'
	// ioctlNrMask selects the call number (bits 0 to 7).
	ioctlNrMask = 0xff
	// ioctlNrSetClock is the call number of the set clock call. It is the only write
	// call that has bytes in guest memory for the core. The other write calls have
	// no bytes: key repeat gives ENOSYS, and the grab call has a value as argument.
	ioctlNrSetClock = 0xa0
	// ioctlSetClockBytes is the argument size of EVIOCSCLOCKID (int32).
	ioctlSetClockBytes = 4
)

// eventDevice implements vfs.Device for the event file of one minor. The table
// of the VFS of the open holds the evdev device of the minor.
type eventDevice struct {
	minor uint32
}

// Open implements vfs.Device.Open. It gives ENODEV when the table has no device
// for the minor, and it gives the error of evdev.Device.Open (ENOSPC for the 33rd
// client, ENODEV for a device that is gone). Every open mode succeeds. A
// file that is not readable gives EBADF at the read call, as for every file.
func (e eventDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	dev := Of(mnt.Filesystem().VirtualFilesystem()).device(e.minor)
	if dev == nil {
		return nil, linuxerr.ENODEV
	}
	fd := &eventFD{}
	// The core can call the notify function before Open returns. The function
	// uses the queue only, and the queue is ready.
	client, err := dev.Open(fd.notify)
	if err != nil {
		return nil, err
	}
	fd.client = client
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		client.Close()
		return nil, err
	}
	return &fd.vfsfd, nil
}

// eventFD is one open of an event file. It implements vfs.FileDescriptionImpl.
// Its write method comes from vfs.FileDescriptionDefaultImpl and returns EINVAL.
type eventFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	// queue holds the waiters of the file.
	queue waiter.Queue
	// client is the client of the evdev device. It is set before the file description exists.
	client *evdev.Client
}

var _ vfs.FileDescriptionImpl = (*eventFD)(nil)

// notify is the notify function of the client. The device calls it, without a
// lock, when the client gets a record and when the device is destroyed. The mask
// holds the events of a record and the events of a hang-up, because the
// function cannot tell which one happened. A waiter that is not interested in
// the event reads the readiness again and finds nothing.
func (fd *eventFD) notify() {
	fd.queue.Notify(waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp)
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *eventFD) Release(context.Context) {
	fd.client.Close()
}

// Read implements vfs.FileDescriptionImpl.Read. It copies whole records of 24
// bytes, one record at a time. It passes ErrWouldBlock up, so that the read
// system call waits for a blocking file. It gives ENODEV after the device is
// removed, and EINVAL for a buffer of 1 to 23 bytes.
//
// A read of 0 bytes gives 0 when records are queued. It gives ErrWouldBlock for
// an empty queue of a nonblocking file, as on a Linux kernel. A blocking file
// gives 0 at once for an empty queue.
//
// A copy that faults stops the read, and the read gives EFAULT, also when it
// copied records before. The record of the fault is gone, as the records that
// were copied. The records that the read did not take stay in the queue.
func (fd *eventFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	size := dst.NumBytes()
	if size == 0 {
		return 0, fd.emptyRead()
	}
	if size < evdev.RecordSize {
		// The core gives its error for a buffer that is too short.
		_, err := fd.client.Read(int(size))
		return 0, err
	}
	// A queue holds less than QueueLen records, so a larger buffer gets no more records.
	limit := min(size/evdev.RecordSize, evdev.QueueLen)
	var copied int64
	for copied < limit {
		record, err := fd.client.Read(evdev.RecordSize)
		if err != nil {
			if copied > 0 {
				// The queue is empty, or the device is gone. The records that the read
				// copied are the result.
				break
			}
			return 0, err
		}
		if _, err := dst.DropFirst64(copied*evdev.RecordSize).CopyOut(ctx, record); err != nil {
			return 0, err
		}
		copied++
	}
	return copied * evdev.RecordSize, nil
}

// emptyRead gives the result of a read of 0 bytes. It takes no record.
func (fd *eventFD) emptyRead() error {
	readable, hangup := fd.client.Readiness()
	switch {
	case hangup:
		return linuxerr.ENODEV
	case readable, fd.vfsfd.StatusFlags()&linux.O_NONBLOCK == 0:
		return nil
	}
	return linuxerr.ErrWouldBlock
}

// Readiness implements waiter.Waitable.Readiness, as measured on a Linux kernel.
// A live file always has EventOut and EventWrNorm, as POLLOUT and
// POLLWRNORM. It has EventIn and EventRdNorm when records are queued. A file
// whose device is gone has EventIn, EventErr, and EventHUp, because a read gives
// ENODEV at once. The result holds the requested events only.
func (fd *eventFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	readable, hangup := fd.client.Readiness()
	ready := waiter.EventOut | waiter.EventWrNorm
	switch {
	case hangup:
		ready = waiter.EventIn | waiter.EventErr | waiter.EventHUp
	case readable:
		ready |= waiter.EventIn | waiter.EventRdNorm
	}
	return mask & ready
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *eventFD) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *eventFD) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *eventFD) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. It reads the direction and
// the size of the call number. The set clock call copies in size bytes from the
// argument. Every other write call gets no bytes, so the core gives its own
// result, also for an argument of 0. The grab call takes the argument as a
// value. A read call copies the result of the core out to the argument, and no
// more bytes than that result. The call returns the value that the core gives.
//
// EVIOCGMTSLOTS is the one read call that has input. For every size, the file
// copies in the 4 bytes of the axis code from the argument before the core call.
// A fault gives EFAULT. The file copies the values of the core out to the
// argument plus 4, at most size minus 4 bytes. It never writes the code.
func (fd *eventFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	arg := uint64(args[2].Value)
	size := int(cmd >> ioctlSizeShift & ioctlSizeMask)
	dir := cmd >> ioctlDirShift
	// The core defines which call is EVIOCGMTSLOTS and the size of its code.
	mtSlots := evdev.IsMTSlotsCall(cmd)

	// A call after Remove gives ENODEV before any copy, as the core gives it.
	if _, hangup := fd.client.Readiness(); hangup {
		return 0, linuxerr.ENODEV
	}
	var in []byte
	switch {
	case dir == ioctlDirWrite && (cmd>>ioctlTypeShift)&ioctlTypeMask == ioctlTypeEvdev && cmd&ioctlNrMask == ioctlNrSetClock && size == ioctlSetClockBytes:
		in = make([]byte, size)
	case mtSlots:
		in = make([]byte, evdev.MTCodeBytes)
	}
	if in != nil {
		if _, err := uio.CopyIn(ctx, hostarch.Addr(arg), in, usermem.IOOpts{}); err != nil {
			return 0, linuxerr.EFAULT
		}
	}
	out, ret, err := fd.client.Ioctl(cmd, arg, in)
	if err != nil {
		return 0, err
	}
	if dir == ioctlDirRead && len(out) > 0 {
		dst, limit := hostarch.Addr(arg), size
		if mtSlots {
			// The values follow the code, and the code stays as the guest wrote it.
			dst, limit = dst+evdev.MTCodeBytes, size-evdev.MTCodeBytes
		}
		// The core gives at most limit bytes. The limit keeps a wrong result from
		// writing outside the buffer of the guest.
		out = out[:min(len(out), max(limit, 0))]
		if len(out) > 0 {
			if _, err := uio.CopyOut(ctx, dst, out, usermem.IOOpts{}); err != nil {
				return 0, linuxerr.EFAULT
			}
		}
	}
	return ret, nil
}

// KernelClock returns the clock for Device.Inject. It maps the clock id 0 to
// CLOCK_REALTIME of k, 1 to CLOCK_MONOTONIC, and 7 to CLOCK_BOOTTIME. The core
// passes only these three ids. Another id gives CLOCK_REALTIME. The time has
// whole seconds and the microseconds of the rest, which the clock truncates.
func KernelClock(k *kernel.Kernel) evdev.Clock {
	return func(id int32) (sec, usec int64) {
		var now ktime.Time
		switch id {
		case 1:
			now = k.MonotonicClock().Now()
		case 7:
			now = k.BoottimeClock().Now()
		default:
			now = k.RealtimeClock().Now()
		}
		micros := now.Microseconds()
		return micros / 1_000_000, micros % 1_000_000
	}
}
