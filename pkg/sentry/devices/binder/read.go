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
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// reader is the part of kernel.Task that the read path uses.
type reader interface {
	guestMemory
	Block(C <-chan struct{}) error
}

// installFunc installs all files or none. It returns the numbers.
type installFunc func(files []bcore.File) ([]int32, error)

// senderFunc returns the PID of the sender for this reader, or 0.
type senderFunc func(owner any) uint32

// euidFunc maps a kernel UID to the user namespace of the reader. An unmapped
// UID gives the overflow UID 65534.
type euidFunc func(kuid uint32) uint32

// readEnv holds the parts of the reading task that the read path uses.
type readEnv struct {
	task     reader
	install  installFunc
	removeFD func(int32)
	sender   senderFunc
	euid     euidFunc
}

// taskReadEnv returns the read environment of the task t.
func taskReadEnv(t *kernel.Task) readEnv {
	return readEnv{
		task:     t,
		install:  installFiles(t),
		removeFD: removeFD(t),
		sender:   senderPID(t),
		euid:     senderEUID(t),
	}
}

// readReturns runs the read half of BINDER_WRITE_READ for the thread th. A
// blocking read waits when the thread has no work. A nonblocking read returns
// EAGAIN when it has no work, and it never waits. Then the return commands are
// written to the read buffer of bwr, and their size is added to
// bwr.ReadConsumed. An interrupted wait returns EINTR.
//
// A delivery is copied to the guest before it is committed. A failed copy
// removes the installed descriptors, and it fails the delivery.
func readReturns(env readEnv, mem bcore.Memory, th *bcore.Thread, bwr *linux.BinderWriteRead, nonblock bool) error {
	if bwr.ReadConsumed > bwr.ReadSize || bwr.ReadSize-bwr.ReadConsumed < 4 {
		return nil
	}
	r := readRun{
		readEnv: env,
		mem:     mem,
		th:      th,
		bwr:     bwr,
		// A read returns at most 64 KiB.
		limit: int(min(bwr.ReadSize-bwr.ReadConsumed, 64<<10)),
	}
	if bwr.ReadConsumed == 0 {
		r.out = binary.LittleEndian.AppendUint32(r.out, uint32(linux.BR_NOOP))
	}
	base := len(r.out) // the read ends when it has more than this
	// BeginRead sets whether this thread takes process work in this read.
	th.BeginRead()
	for {
		if err := r.waitWork(nonblock); err != nil {
			return err
		}
		stop, err := r.takeItems()
		if err != nil {
			return err
		}
		if len(r.out) > base || th.NeedReturn() || stop || r.remaining() < bcore.MaxItem {
			break
		}
	}
	return r.finish()
}

// readRun is the state of one run of readReturns.
type readRun struct {
	readEnv
	mem   bcore.Memory
	th    *bcore.Thread
	bwr   *linux.BinderWriteRead
	limit int    // the most bytes that this read returns
	out   []byte // the return commands of this read
	// delivered is set when a delivery is in the guest. Then out is already there.
	delivered bool
}

// remaining returns the number of bytes that the read can still return.
func (r *readRun) remaining() int {
	return r.limit - len(r.out)
}

// waitWork returns nil when the thread has work or must return. A nonblocking
// read checks for work, and it never enters the waiting list. A blocking read
// waits first. A caller with only a deferred complete sleeps until its reply
// arrives, so one read returns both.
func (r *readRun) waitWork(nonblock bool) error {
	if nonblock {
		if !r.th.HasWork() {
			return linuxerr.EAGAIN
		}
		return nil
	}
	for {
		ch := r.th.PrepareWait()
		if ch == nil {
			return nil
		}
		err := r.task.Block(ch)
		r.th.EndWait()
		if err != nil {
			r.th.AbortRead()
			return linuxerr.EINTR
		}
	}
}

// takeItems appends the items of the thread to out until no item fits or no item
// waits. It reports whether the read must stop. An error ends the read.
func (r *readRun) takeItems() (stop bool, err error) {
	for {
		it := r.th.Next(r.remaining())
		if it == nil {
			return false, nil
		}
		if it.Delivery != nil {
			stop, err = r.deliver(it.Delivery)
		} else {
			r.out = append(r.out, it.Bytes...)
			stop = it.Stop
		}
		if stop || err != nil {
			return stop, err
		}
	}
}

// deliver writes out and the command of the delivery dl to the guest, and then it
// commits the delivery. It reports whether the read must stop. A failed install
// fails only the delivery. Any other failure is an error that ends the read.
func (r *readRun) deliver(dl *bcore.Delivery) (stop bool, err error) {
	// Install the descriptors first. FinishDelivery moves the files out of dl.
	installed, err := r.installFixes(dl.Files)
	if err != nil {
		// An interrupted task ends the read here.
		return r.fail(dl) || r.task.Interrupted(), nil
	}
	// The commit comes after the copy. Encode the command, then write the
	// sender PID and the EUID into it.
	b := r.th.EncodeDelivery(dl)
	if b == nil {
		// The buffer is gone. This cannot happen, but it takes the failure path.
		return false, r.abort(dl, installed)
	}
	if dl.Owner != nil {
		binary.LittleEndian.PutUint32(b[28:32], r.sender(dl.Owner))
	}
	kuid := binary.LittleEndian.Uint32(b[32:36])
	binary.LittleEndian.PutUint32(b[32:36], r.euid(kuid))
	buf := make([]byte, 0, len(r.out)+len(b))
	buf = append(buf, r.out...)
	buf = append(buf, b...)
	if !r.copyOut(buf) {
		return false, r.abort(dl, installed)
	}
	// The bytes are in the guest. Only now the call is committed.
	r.th.FinishDelivery(dl)
	r.out = buf
	r.delivered = true
	return true, nil
}

// installFixes installs the files of fixes in the reading task, and it writes
// their numbers to the buffer. It returns the numbers. After an error no
// descriptor stays installed.
func (r *readRun) installFixes(fixes []bcore.FileFix) ([]int32, error) {
	if len(fixes) == 0 {
		return nil, nil
	}
	files := make([]bcore.File, len(fixes))
	for i, f := range fixes {
		files[i] = f.File
	}
	nums, err := r.install(files)
	if err != nil {
		return nil, err
	}
	if err := writeNumbers(r.mem, fixes, nums); err != nil {
		r.removeFDs(nums)
		return nil, err
	}
	return nums, nil
}

// removeFDs removes the descriptors nums from the reading task.
func (r *readRun) removeFDs(nums []int32) {
	for _, n := range nums {
		r.removeFD(n)
	}
}

// fail ends a delivery that failed. It appends the return of the failure.
// It reports whether the read must stop.
func (r *readRun) fail(dl *bcore.Delivery) bool {
	item := r.th.FailDelivery(dl)
	if item == nil {
		return false
	}
	r.out = append(r.out, item.Bytes...)
	return item.Stop
}

// abort ends the read after a delivery that did not reach the guest. It removes
// the installed descriptors, and it fails the delivery. It returns EFAULT.
func (r *readRun) abort(dl *bcore.Delivery, installed []int32) error {
	r.removeFDs(installed)
	r.th.FailDelivery(dl)
	r.th.AbortRead()
	return linuxerr.EFAULT
}

// copyOut writes b to the free part of the read buffer. It returns false when the
// range wraps or the copy is short.
func (r *readRun) copyOut(b []byte) bool {
	start, ok := hostarch.Addr(r.bwr.ReadBuffer).AddLength(r.bwr.ReadConsumed)
	return ok && copyOutFull(r.task, start, b)
}

// finish ends a read that did not fail. It writes out to the guest, unless a
// delivery did so already, and it adds the size of out to ReadConsumed.
func (r *readRun) finish() error {
	// A spawn request needs ReadConsumed 0, so out starts with BR_NOOP and holds at
	// least 4 bytes. A spawn code that does not reach the guest cancels its request.
	spawn := r.th.FinishRead(r.bwr.ReadConsumed == 0)
	if r.delivered {
		// The delivery is already in the guest. A spawn request changes only the
		// first 4 bytes. A failed copy of them keeps the delivery.
		if spawn {
			var code [4]byte
			binary.LittleEndian.PutUint32(code[:], uint32(linux.BR_SPAWN_LOOPER))
			if !r.copyOut(code[:]) {
				r.th.CancelSpawn()
			}
		}
	} else {
		if spawn {
			binary.LittleEndian.PutUint32(r.out[0:4], uint32(linux.BR_SPAWN_LOOPER))
		}
		if !r.copyOut(r.out) {
			if spawn {
				r.th.CancelSpawn()
			}
			r.th.AbortRead()
			return linuxerr.EFAULT
		}
	}
	r.bwr.ReadConsumed += uint64(len(r.out))
	return nil
}

// copyOutFull writes all of b to guest memory at addr. It returns false when
// the range wraps or the copy is short.
func copyOutFull(m guestMemory, addr hostarch.Addr, b []byte) bool {
	if _, ok := addr.AddLength(uint64(len(b))); !ok {
		return false
	}
	n, err := m.CopyOutBytes(addr, b)
	return err == nil && n == len(b)
}

// writeNumbers writes the number of each file to the buffer at the offset of
// that file. It writes 4 little-endian bytes for each file. nums has one
// number for each file.
func writeNumbers(mem bcore.Memory, fixes []bcore.FileFix, nums []int32) error {
	for i, f := range fixes {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(nums[i]))
		if err := mem.WriteAt(f.Off, b[:]); err != nil {
			return err
		}
	}
	return nil
}

// installFiles returns the install function of the task t. It adds each file
// to the descriptor table of t with close-on-exec set. The table takes its own
// references, so the caller keeps its own.
func installFiles(t *kernel.Task) installFunc {
	return func(files []bcore.File) ([]int32, error) {
		fds := make([]*vfs.FileDescription, 0, len(files))
		for _, f := range files {
			ref, ok := f.(*fileRef)
			if !ok {
				return nil, linuxerr.EBADF
			}
			fds = append(fds, ref.fd)
		}
		return t.NewFDs(0, fds, kernel.FDFlags{CloseOnExec: true})
	}
}

// senderPID returns the sender function of the task t. The PID is in the PID
// namespace of t. An owner of another type gives 0.
func senderPID(t *kernel.Task) senderFunc {
	return func(owner any) uint32 {
		tg, ok := owner.(*kernel.ThreadGroup)
		if !ok || tg == nil {
			return 0
		}
		return uint32(t.PIDNamespace().IDOfThreadGroup(tg))
	}
}

// senderEUID returns the EUID function of the task t. The UID is in the user
// namespace of t.
func senderEUID(t *kernel.Task) euidFunc {
	return func(kuid uint32) uint32 {
		return uint32(auth.KUID(kuid).In(t.UserNamespace()).OrOverflow())
	}
}
