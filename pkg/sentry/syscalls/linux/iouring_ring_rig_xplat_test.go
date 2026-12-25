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

package linux

import (
	"fmt"
	"io"
	"maps"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// noOffset is the sqe offset that selects the file position.
const noOffset = ^uint64(0)

// ringRig is a ring with the harness, task, and scratch memory of a test.
type ringRig struct {
	*taskRingHelper

	h     *ioUringTaskHarness
	arena *userArena
}

// newRingRig creates a ring of 32 entries on task.
func newRingRig(h *ioUringTaskHarness, task *kernel.Task, flags uint32) (*ringRig, error) {
	ring, err := newTaskRingHelper(task, h.scratch, 32, flags)
	if err != nil {
		return nil, err
	}
	return &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}, nil
}

// runRingTest boots a task named name and runs fn on it with a ring.
func runRingTest(t *testing.T, name string, flags uint32, fn func(*ringRig) error) {
	t.Helper()
	h := bootIOUringTestTask(t, name)
	h.run(t, func(task *kernel.Task) error {
		r, err := newRingRig(h, task, flags)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
		return r.arena.err
	})
}

// cqeWant is the result and the flags of a CQE.
type cqeWant struct {
	res   int32
	flags uint32
}

// bufferCQE returns the CQE of a request that filled n bytes of buffer bid.
func bufferCQE(n int32, bid uint16) cqeWant {
	return cqeWant{res: n, flags: linux.IORING_CQE_F_BUFFER | uint32(bid)<<linux.IORING_CQE_BUFFER_SHIFT}
}

// withMore adds IORING_CQE_F_MORE to w.
func (w cqeWant) withMore() cqeWant {
	w.flags |= linux.IORING_CQE_F_MORE
	return w
}

// expectCQE submits sqe and reports a CQE other than want.
func (r *ringRig) expectCQE(step string, sqe rawIOUringSQE, want cqeWant) error {
	if err := r.submitOnly(sqe); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	return r.expectNext(step, sqe.userData, want)
}

// expectNext waits for one CQE and reports one other than want.
func (r *ringRig) expectNext(step string, userData uint64, want cqeWant) error {
	cqe, err := r.waitOne()
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if got := (cqeWant{res: cqe.Res, flags: cqe.Flags}); cqe.UserData != userData || got != want {
		return fmt.Errorf("%s: CQE = %+v, want user_data %d and %+v", step, cqe, userData, want)
	}
	return nil
}

// expectAll waits for len(want) CQEs in any order and compares their results.
func (r *ringRig) expectAll(step string, want map[uint64]int32) error {
	cqes, err := r.waitN(len(want))
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	got := make(map[uint64]int32, len(cqes))
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	if !maps.Equal(got, want) {
		return fmt.Errorf("%s: CQEs = %+v, want results %v", step, cqes, want)
	}
	return nil
}

// expectStages runs every step in a batch with a NOP after it, on a ring
// without IORING_SETUP_SUBMIT_ALL. An error of Prep stops the submission before
// the NOP; an error of Issue does not.
func (r *ringRig) expectStages(atPrep bool, steps []ringStep) error {
	const stepData, nopData = 1, 2
	want := 2
	if atPrep {
		want = 1
	}
	for _, s := range steps {
		s.sqe.userData = stepData
		nop := rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: nopData}
		n, err := r.enterBatch([]rawIOUringSQE{s.sqe, nop})
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		if n != want {
			return fmt.Errorf("%s: submitted %d SQEs, want %d", s.name, n, want)
		}
		if atPrep {
			if _, err := r.enterBatch(nil); err != nil {
				return fmt.Errorf("%s: submit the NOP: %w", s.name, err)
			}
		}
		if err := r.expectAll(s.name, map[uint64]int32{stepData: s.want, nopData: 0}); err != nil {
			return err
		}
	}
	return nil
}

// enterBatch queues sqes, submits every queued SQE, and returns how many the
// ring consumed.
func (r *ringRig) enterBatch(sqes []rawIOUringSQE) (int, error) {
	for _, sqe := range sqes {
		if err := putUserSQERaw(r.task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe); err != nil {
			return 0, err
		}
		r.sqTail++
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return 0, err
	}
	n, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(r.params.SqEntries)},
	})
	return int(n), err
}

// expectPending reports a CQE that is already in the ring.
func (r *ringRig) expectPending(step string) error {
	tail, err := r.cqTail()
	if err != nil {
		return err
	}
	if tail != r.cqHead {
		return fmt.Errorf("%s: %d CQEs before the wake, want 0", step, tail-r.cqHead)
	}
	return nil
}

// pages maps n anonymous pages.
func (r *ringRig) pages(n uint64) (hostarch.Addr, error) {
	return mmapTaskAnonPages(r.task, n)
}

// pipe creates a pipe with the pipe2 flags.
func (r *ringRig) pipe(flags int32) (rfd, wfd int32, err error) {
	return makeTaskPipeFDs(r.task, hostarch.Addr(r.arena.reserve(8)), flags)
}

// iovecs places struct iovec entries.
func (r *ringRig) iovecs(iovs ...[2]uint64) uint64 {
	buf := make([]byte, 0, len(iovs)*16)
	for _, iov := range iovs {
		buf = hostarch.ByteOrder.AppendUint64(buf, iov[0])
		buf = hostarch.ByteOrder.AppendUint64(buf, iov[1])
	}
	return r.arena.put(buf)
}

// closeRing removes the ring descriptor from the task.
func (r *ringRig) closeRing() {
	if f := r.task.FDTable().Remove(r.task, r.ringFD); f != nil {
		f.DecRef(r.task)
	}
}

// writeTaskFD writes data to fd through its file description.
func writeTaskFD(task *kernel.Task, fd int32, data string) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	n, err := f.Write(task, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
	if err != nil {
		return fmt.Errorf("write to descriptor %d: %w", fd, err)
	}
	if n != int64(len(data)) {
		return fmt.Errorf("write to descriptor %d = %d, want %d", fd, n, len(data))
	}
	return nil
}

// expectFDData reads fd at its position and reports data other than want.
func expectFDData(task *kernel.Task, step string, fd int32, want string) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	got := make([]byte, len(want)+1)
	n, err := f.Read(task, usermem.BytesIOSequence(got), vfs.ReadOptions{})
	if err != nil {
		return fmt.Errorf("%s: read descriptor %d: %w", step, fd, err)
	}
	if string(got[:n]) != want {
		return fmt.Errorf("%s: descriptor %d data = %q, want %q", step, fd, got[:n], want)
	}
	return nil
}

// expectFileSize reports a size of fd other than want.
func expectFileSize(task *kernel.Task, step string, fd int32, want uint64) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	st, err := f.Stat(task, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		return fmt.Errorf("%s: stat: %w", step, err)
	}
	if st.Size != want {
		return fmt.Errorf("%s: size = %d, want %d", step, st.Size, want)
	}
	return nil
}

// expectOwner reports a file of fd whose user and group are not id.
func expectOwner(task *kernel.Task, step string, fd int32, id auth.KUID) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	st, err := f.Stat(task, vfs.StatOptions{Mask: linux.STATX_UID | linux.STATX_GID})
	if err != nil {
		return fmt.Errorf("%s: stat: %w", step, err)
	}
	if st.UID != uint32(id) || st.GID != uint32(id) {
		return fmt.Errorf("%s: owner = %d:%d, want %d:%d", step, st.UID, st.GID, id, id)
	}
	return nil
}

// pollableFile is a file that has positions and a poll method, such as
// /proc/[pid]/mountinfo in Linux.
type pollableFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	data string
}

func (*pollableFile) Release(context.Context) {}

func (*pollableFile) Epollable() bool { return true }

func (*pollableFile) Readiness(mask waiter.EventMask) waiter.EventMask {
	return mask & waiter.ReadableEvents
}

func (f *pollableFile) PRead(ctx context.Context, dst usermem.IOSequence, off int64, _ vfs.ReadOptions) (int64, error) {
	if off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n, err := dst.CopyOut(ctx, []byte(f.data[off:]))
	return int64(n), err
}

// newPollableFile installs a pollableFile with data on task.
func newPollableFile(task *kernel.Task, data string) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[pollable]")
	defer vd.DecRef(task)
	f := &pollableFile{data: data}
	if err := f.vfsfd.Init(f, linux.O_RDONLY, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		return -1, err
	}
	defer f.vfsfd.DecRef(task)
	return task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
}
