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
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// Offsets in the scratch pages that epollOpRig uses.
const (
	epollRigEventOff = 1024
	epollRigOutOff   = 1536
)

// epollOpRig is a ring with an epoll file and an empty eventfd.
type epollOpRig struct {
	*taskRingHelper

	epFD    int32
	evFD    int32
	evFile  *vfs.FileDescription
	evAddr  hostarch.Addr
	outAddr hostarch.Addr
}

// eventfdData is the epoll data of the eventfd of an epollOpRig.
var eventfdData = [2]int32{0x11223344, 0x556677}

func newEpollOpRig(task *kernel.Task, scratch hostarch.Addr, ringFlags uint32) (*epollOpRig, error) {
	ring, err := newTaskRingHelper(task, scratch, 16, ringFlags)
	if err != nil {
		return nil, err
	}
	epFD, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: linux.EPOLL_CLOEXEC}})
	if err != nil {
		return nil, fmt.Errorf("epoll_create1: %w", err)
	}
	r := &epollOpRig{
		taskRingHelper: ring,
		epFD:           int32(epFD),
		evAddr:         scratch + epollRigEventOff,
		outAddr:        scratch + epollRigOutOff,
	}
	// The descriptor table owns the eventfd after this function returns.
	r.evFile, err = eventfd.New(task, task.Kernel().VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		return nil, err
	}
	defer r.evFile.DecRef(task)
	r.evFD, err = task.NewFDFrom(0, r.evFile, kernel.FDFlags{})
	if err != nil {
		return nil, err
	}
	return r, r.setEvent(eventfdData)
}

// setEvent writes the epoll_event that EPOLL_CTL reads.
func (r *epollOpRig) setEvent(data [2]int32) error {
	ev := linux.EpollEvent{Events: linux.EPOLLIN, Data: data}
	_, err := ev.CopyOut(r.task, r.evAddr)
	return err
}

// signal makes the eventfd readable.
func (r *epollOpRig) signal() error {
	_, err := r.evFile.Write(r.task, usermem.BytesIOSequence([]byte{1, 0, 0, 0, 0, 0, 0, 0}), vfs.WriteOptions{})
	return err
}

func (r *epollOpRig) ctl(op uint32, fd int32) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_EPOLL_CTL,
		fd:     r.epFD,
		off:    uint64(uint32(fd)),
		addr:   uint64(r.evAddr),
		length: op,
	}
}

func (r *epollOpRig) wait(maxEvents uint32) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_EPOLL_WAIT,
		fd:     r.epFD,
		addr:   uint64(r.outAddr),
		length: maxEvents,
	}
}

// expectEvent verifies the first epoll_event that EPOLL_WAIT wrote.
func (r *epollOpRig) expectEvent(data [2]int32) error {
	var got linux.EpollEvent
	if _, err := got.CopyIn(r.task, r.outAddr); err != nil {
		return err
	}
	if got.Events != linux.EPOLLIN || got.Data != data {
		return fmt.Errorf("event = %+v, want EPOLLIN with data %v", got, data)
	}
	return nil
}

// withSQE returns sqe after edit.
func withSQE(sqe rawIOUringSQE, edit func(*rawIOUringSQE)) rawIOUringSQE {
	edit(&sqe)
	return sqe
}

func TestIOUringEpollCtlResults(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-ctl")
	h.run(t, func(task *kernel.Task) error {
		r, err := newEpollOpRig(task, h.scratch, 0)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/epoll-ctl-regular", nil)
		if err != nil {
			return err
		}
		return runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "MOD before ADD", sqe: r.ctl(linux.EPOLL_CTL_MOD, r.evFD), want: cqeErrno(linuxerr.ENOENT)},
			{name: "DEL before ADD", sqe: r.ctl(linux.EPOLL_CTL_DEL, r.evFD), want: cqeErrno(linuxerr.ENOENT)},
			{name: "ADD", sqe: r.ctl(linux.EPOLL_CTL_ADD, r.evFD)},
			{name: "ADD again", sqe: r.ctl(linux.EPOLL_CTL_ADD, r.evFD), want: cqeErrno(linuxerr.EEXIST)},
			{name: "MOD", sqe: r.ctl(linux.EPOLL_CTL_MOD, r.evFD)},
			{name: "DEL does not read the event", sqe: withSQE(r.ctl(linux.EPOLL_CTL_DEL, r.evFD), func(s *rawIOUringSQE) { s.addr = 0 })},
			{name: "async ADD", sqe: withSQE(r.ctl(linux.EPOLL_CTL_ADD, r.evFD), func(s *rawIOUringSQE) { s.flags = linux.IOSQE_ASYNC })},
			{name: "async DEL", sqe: withSQE(r.ctl(linux.EPOLL_CTL_DEL, r.evFD), func(s *rawIOUringSQE) { s.flags = linux.IOSQE_ASYNC })},
			{name: "regular file", sqe: r.ctl(linux.EPOLL_CTL_ADD, regFD), want: cqeErrno(linuxerr.EPERM)},
			{name: "epoll file in itself", sqe: r.ctl(linux.EPOLL_CTL_ADD, r.epFD), want: cqeErrno(linuxerr.EINVAL)},
			{name: "not an epoll file", sqe: withSQE(r.ctl(linux.EPOLL_CTL_ADD, r.evFD), func(s *rawIOUringSQE) { s.fd = r.evFD }), want: cqeErrno(linuxerr.EINVAL)},
			{name: "unknown operation", sqe: r.ctl(9, r.evFD), want: cqeErrno(linuxerr.EINVAL)},
		})
	})
}

// TestIOUringEpollCtlFields covers the fields that Linux v6.18 checks in
// io_epoll_ctl_prep, the fields that it ignores, and the descriptors that
// do_epoll_ctl looks up at issue time.
func TestIOUringEpollCtlFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-ctl-fields")
	h.run(t, func(task *kernel.Task) error {
		r, err := newEpollOpRig(task, h.scratch, 0)
		if err != nil {
			return err
		}
		opathFD, err := openOPathFD(task, "/epoll-ctl-opath")
		if err != nil {
			return err
		}
		if err := registerFixedTable(r.taskRingHelper, h.scratch+2048, []int32{r.evFD}); err != nil {
			return err
		}
		add := r.ctl(linux.EPOLL_CTL_ADD, r.evFD)
		del := r.ctl(linux.EPOLL_CTL_DEL, r.evFD)
		return runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "buf_index", sqe: withSQE(add, func(s *rawIOUringSQE) { s.bufIndex = 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "splice_fd_in", sqe: withSQE(add, func(s *rawIOUringSQE) { s.spliceFD = 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "event address", sqe: withSQE(add, func(s *rawIOUringSQE) { s.addr = 0 }), want: cqeErrno(linuxerr.EFAULT), failsPrep: true},
			{name: "EINVAL before EFAULT", sqe: withSQE(add, func(s *rawIOUringSQE) { s.addr, s.bufIndex = 0, 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "unknown operation reads the event", sqe: withSQE(r.ctl(9, r.evFD), func(s *rawIOUringSQE) { s.addr = 0 }), want: cqeErrno(linuxerr.EFAULT), failsPrep: true},
			{name: "epoll descriptor", sqe: withSQE(add, func(s *rawIOUringSQE) { s.fd = 9999 }), want: cqeErrno(linuxerr.EBADF)},
			{name: "O_PATH epoll descriptor", sqe: withSQE(add, func(s *rawIOUringSQE) { s.fd = opathFD }), want: cqeErrno(linuxerr.EBADF)},
			{name: "target descriptor", sqe: r.ctl(linux.EPOLL_CTL_ADD, 9999), want: cqeErrno(linuxerr.EBADF)},
			{name: "O_PATH target descriptor", sqe: r.ctl(linux.EPOLL_CTL_ADD, opathFD), want: cqeErrno(linuxerr.EBADF)},
			{name: "rw_flags is ignored", sqe: withSQE(add, func(s *rawIOUringSQE) { s.opFlags = 7 })},
			{name: "FIXED_FILE is ignored", sqe: withSQE(del, func(s *rawIOUringSQE) { s.flags = linux.IOSQE_FIXED_FILE })},
			{name: "high half of off is ignored", sqe: withSQE(add, func(s *rawIOUringSQE) { s.off |= 1 << 32 })},
		})
	})
}

// TestIOUringEpollCtlResolvesDescriptorAtIssue verifies that a linked
// EPOLL_CTL sees the table that its predecessors left behind.
func TestIOUringEpollCtlResolvesDescriptorAtIssue(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-ctl-linked")
	h.run(t, func(task *kernel.Task) error {
		r, err := newEpollOpRig(task, h.scratch, 0)
		if err != nil {
			return err
		}
		waitUD, addUD := uint64(1), uint64(2)
		head := withSQE(r.wait(1), func(s *rawIOUringSQE) { s.userData, s.flags = waitUD, linux.IOSQE_IO_LINK })
		add := withSQE(r.ctl(linux.EPOLL_CTL_ADD, 200), func(s *rawIOUringSQE) { s.userData = addUD })
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{3: 0},
			withSQE(r.ctl(linux.EPOLL_CTL_ADD, r.evFD), func(s *rawIOUringSQE) { s.userData = 3 })); err != nil {
			return err
		}
		if err := r.submitBatch([]rawIOUringSQE{head, add}); err != nil {
			return err
		}
		if err := expectNoWaitOpCQE(r.taskRingHelper); err != nil {
			return err
		}
		// Descriptor 200 does not exist until the head already waits.
		if _, _, err := Dup3(task, 0, arch.SyscallArguments{{Value: uintptr(r.evFD)}, {Value: 200}}); err != nil {
			return fmt.Errorf("dup3: %w", err)
		}
		if err := r.signal(); err != nil {
			return err
		}
		return expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{waitUD: 1, addUD: 0})
	})
}

func TestIOUringEpollWaitReportsEvents(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-wait")
	h.run(t, func(task *kernel.Task) error {
		r, err := newEpollOpRig(task, h.scratch, 0)
		if err != nil {
			return err
		}
		add := withSQE(r.ctl(linux.EPOLL_CTL_ADD, r.evFD), func(s *rawIOUringSQE) { s.userData = 1 })
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{1: 0}, add); err != nil {
			return fmt.Errorf("ADD: %w", err)
		}

		// The request waits until the eventfd becomes readable.
		if err := armWaitOp(r.taskRingHelper, withSQE(r.wait(4), func(s *rawIOUringSQE) { s.userData = 2 })); err != nil {
			return fmt.Errorf("arm EPOLL_WAIT: %w", err)
		}
		if err := r.signal(); err != nil {
			return err
		}
		if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{2: 1}); err != nil {
			return fmt.Errorf("armed EPOLL_WAIT: %w", err)
		}
		if err := r.expectEvent(eventfdData); err != nil {
			return fmt.Errorf("armed EPOLL_WAIT: %w", err)
		}

		// A ready epoll file completes the request at once, with the data
		// of the last EPOLL_CTL_MOD.
		newData := [2]int32{0x99, 0xaa}
		if err := r.setEvent(newData); err != nil {
			return err
		}
		mod := withSQE(r.ctl(linux.EPOLL_CTL_MOD, r.evFD), func(s *rawIOUringSQE) { s.userData = 3 })
		wait := withSQE(r.wait(4), func(s *rawIOUringSQE) { s.userData = 4 })
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{3: 0, 4: 1}, mod, wait); err != nil {
			return fmt.Errorf("MOD and EPOLL_WAIT: %w", err)
		}
		return r.expectEvent(newData)
	})
}

// TestIOUringEpollWaitFields covers the fields that Linux v6.18 checks in
// io_epoll_wait_prep and the parameters that ep_check_params checks at issue
// time.
func TestIOUringEpollWaitFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-wait-fields")
	h.run(t, func(task *kernel.Task) error {
		r, err := newEpollOpRig(task, h.scratch, 0)
		if err != nil {
			return err
		}
		opathFD, err := openOPathFD(task, "/epoll-wait-opath")
		if err != nil {
			return err
		}
		tooMany := uint32(math.MaxInt32/sizeofEpollEvent) + 1
		wait := r.wait(1)
		const badAddr = 1 << 52
		if err := runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "off", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.off = 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "rw_flags", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.opFlags = 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "buf_index", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.bufIndex = 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "splice_fd_in", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.spliceFD = 1 }), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
			{name: "maxevents 0", sqe: r.wait(0), want: cqeErrno(linuxerr.EINVAL)},
			{name: "maxevents above EP_MAX_EVENTS", sqe: r.wait(tooMany), want: cqeErrno(linuxerr.EINVAL)},
			{name: "maxevents before the address", sqe: withSQE(r.wait(0), func(s *rawIOUringSQE) { s.addr = badAddr }), want: cqeErrno(linuxerr.EINVAL)},
			{name: "address without an event", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.addr = badAddr }), want: cqeErrno(linuxerr.EFAULT)},
			{name: "address before the file type", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.fd, s.addr = r.evFD, badAddr }), want: cqeErrno(linuxerr.EFAULT)},
			{name: "not an epoll file", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.fd = r.evFD }), want: cqeErrno(linuxerr.EINVAL)},
			{name: "bad descriptor", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.fd = 9999 }), want: cqeErrno(linuxerr.EBADF)},
			{name: "O_PATH descriptor", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.fd = opathFD }), want: cqeErrno(linuxerr.EBADF)},
		}); err != nil {
			return err
		}
		// An unmapped array faults only after an event is ready.
		if err := r.signal(); err != nil {
			return err
		}
		return runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "ADD", sqe: r.ctl(linux.EPOLL_CTL_ADD, r.evFD)},
			{name: "unmapped array", sqe: withSQE(wait, func(s *rawIOUringSQE) { s.addr = 0 }), want: cqeErrno(linuxerr.EFAULT)},
		})
	})
}

func TestIOUringEpollOpsOnSQPollAndDeferTaskrun(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-ring-modes")
	h.run(t, func(task *kernel.Task) error {
		deferRing, err := newEpollOpRig(task, h.scratch, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN)
		if err != nil {
			return err
		}
		if err := checkEpollOpsRoundTrip(deferRing); err != nil {
			return fmt.Errorf("DEFER_TASKRUN: %w", err)
		}
		sqPollRing, err := newSQPollRingHelper(task, h.scratch, 8)
		if err != nil {
			return err
		}
		rig, err := newEpollOpRig(task, h.scratch, 0)
		if err != nil {
			return err
		}
		rig.taskRingHelper = sqPollRing
		if err := checkEpollOpsRoundTrip(rig); err != nil {
			return fmt.Errorf("SQPOLL: %w", err)
		}
		return nil
	})
}

// checkEpollOpsRoundTrip links EPOLL_CTL_ADD to EPOLL_WAIT, then signals the
// eventfd.
func checkEpollOpsRoundTrip(r *epollOpRig) error {
	add := withSQE(r.ctl(linux.EPOLL_CTL_ADD, r.evFD), func(s *rawIOUringSQE) { s.userData, s.flags = 1, linux.IOSQE_IO_LINK })
	wait := withSQE(r.wait(1), func(s *rawIOUringSQE) { s.userData = 2 })
	if err := queueWaitOps(r.taskRingHelper, add, wait); err != nil {
		return err
	}
	if r.params.Flags&linux.IORING_SETUP_SQPOLL == 0 {
		if _, err := enterWaitOps(r.taskRingHelper, 2); err != nil {
			return err
		}
	}
	if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{1: 0}); err != nil {
		return fmt.Errorf("ADD: %w", err)
	}
	if err := r.signal(); err != nil {
		return err
	}
	if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{2: 1}); err != nil {
		return fmt.Errorf("EPOLL_WAIT: %w", err)
	}
	return r.expectEvent(eventfdData)
}
