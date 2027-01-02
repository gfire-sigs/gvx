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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// sqPollAwake is an sq_thread_idle in milliseconds that outlasts a test, so the
// SQPOLL thread takes SQEs without a wakeup.
const sqPollAwake = 60_000

// sqPollNoEnterBound is how long a test waits for the CQEs of the thread.
const sqPollNoEnterBound = 10 * time.Second

// runWithoutEnter publishes sqes with one store of the SQ tail and waits for
// their CQEs in the shared ring. It never calls io_uring_enter. It fails if the
// ring asks for a wakeup.
func (r *ringRig) runWithoutEnter(sqes ...rawIOUringSQE) (map[uint64]int32, error) {
	for _, sqe := range sqes {
		if err := putUserSQERaw(r.task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe); err != nil {
			return nil, err
		}
		r.sqTail++
	}
	// The thread is awake, and a link ends with its submission batch, so the
	// tail must move once.
	if err := sqPollPushTail(r.task, r.ringsAddr, r.params, r.sqTail); err != nil {
		return nil, err
	}
	if err := waitUserCQTail(r.task, r.ringsAddr, r.params, r.cqHead+uint32(len(sqes)), sqPollNoEnterBound); err != nil {
		return nil, err
	}
	got := make(map[uint64]int32, len(sqes))
	for range sqes {
		cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
		if err != nil {
			return nil, err
		}
		r.cqHead++
		got[cqe.UserData] = cqe.Res
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead); err != nil {
		return nil, err
	}
	flags, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
	if err != nil {
		return nil, err
	}
	if flags&linux.IORING_SQ_NEED_WAKEUP != 0 {
		return nil, fmt.Errorf("SQ flags = %#x, want no IORING_SQ_NEED_WAKEUP", flags)
	}
	return got, nil
}

// runAwakeSQPollTest runs fn on a ring whose SQPOLL thread stays awake.
func runAwakeSQPollTest(t *testing.T, name string, fn func(*ringRig) error) {
	t.Helper()
	h := bootIOUringTestTask(t, name)
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, h.scratch, 8, sqPollAwake)
		if err != nil {
			return err
		}
		r := &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}
		if err := fn(r); err != nil {
			return err
		}
		return r.arena.err
	})
}

// TestIOUringSQPollReadWriteWithoutEnter verifies that the SQPOLL thread
// completes WRITE and READ without any io_uring_enter call, on a regular file
// and on a pipe.
func TestIOUringSQPollReadWriteWithoutEnter(t *testing.T) {
	runAwakeSQPollTest(t, "sqpoll-no-enter", func(r *ringRig) error {
		file, err := createTaskRegularFD(r.task, "/no-enter.dat", nil)
		if err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		const text = "without-enter"
		src, dst := r.arena.put([]byte(text)), hostarch.Addr(r.arena.reserve(len(text)))
		for _, tc := range []struct {
			name    string
			in, out int32
			off     uint64
		}{
			{"regular file", file, file, 0},
			{"pipe", rfd, wfd, noOffset},
		} {
			write := withUserData(liburingPrepWrite(tc.out, hostarch.Addr(src), uint32(len(text)), tc.off), 1)
			read := withUserData(liburingPrepRead(tc.in, dst, uint32(len(text)), tc.off), 2)
			for _, sqe := range []rawIOUringSQE{write, read} {
				got, err := r.runWithoutEnter(sqe)
				if err != nil {
					return fmt.Errorf("%s: opcode %d: %w", tc.name, sqe.opcode, err)
				}
				if got[sqe.userData] != int32(len(text)) {
					return fmt.Errorf("%s: opcode %d = %v, want %d", tc.name, sqe.opcode, got, len(text))
				}
			}
			if err := expectUserBytes(r.task, tc.name, uint64(dst), text); err != nil {
				return err
			}
			r.arena.overwrite(uint64(dst), make([]byte, len(text)))
		}
		return nil
	})
}

// TestIOUringSQPollLinkedDirectOpenAndMessage runs one chain on the SQPOLL
// thread: OPENAT into a fixed slot, WRITE_FIXED, READ_FIXED, and MSG_RING to a
// second ring.
func TestIOUringSQPollLinkedDirectOpenAndMessage(t *testing.T) {
	runAwakeSQPollTest(t, "sqpoll-linked-groups", func(r *ringRig) error {
		target, err := newTaskRingHelper(r.task, hostarch.Addr(r.arena.reserve(256)), 4, 0)
		if err != nil {
			return err
		}
		if err := r.registerFiles(-1); err != nil {
			return err
		}
		page, err := r.pages(1)
		if err != nil {
			return err
		}
		if err := r.registerBuffers(pageIovec(page, 0)); err != nil {
			return err
		}
		const text, message, value = "sqpoll-ok", 0x9999, 42
		r.arena.overwrite(uint64(page), []byte(text))
		open := liburingPrepOpenat(linux.AT_FDCWD, hostarch.Addr(r.arena.str("/linked.dat")), linux.O_CREAT|linux.O_RDWR, 0o600)
		open.spliceFD = 1
		chain := []rawIOUringSQE{
			open,
			onFixedFile(liburingPrepWriteFixed(0, page, uint32(len(text)), 0, 0), 0),
			onFixedFile(liburingPrepReadFixed(0, page+64, uint32(len(text)), 0, 0), 0),
			liburingPrepMsgRing(target.ringFD, value, message, 0),
		}
		for i := range chain {
			chain[i].userData = uint64(i)
			if i < len(chain)-1 {
				chain[i].flags |= linux.IOSQE_IO_LINK
			}
		}
		got, err := r.runWithoutEnter(chain...)
		if err != nil {
			return err
		}
		for i, want := range []int32{0, int32(len(text)), int32(len(text)), 0} {
			if got[uint64(i)] != want {
				return fmt.Errorf("chain = %v, want %d for request %d", got, want, i)
			}
		}
		if err := expectUserBytes(r.task, "READ_FIXED", uint64(page)+64, text); err != nil {
			return err
		}
		return expectPostedCQEs(target, map[uint64]int32{message: value})
	})
}
