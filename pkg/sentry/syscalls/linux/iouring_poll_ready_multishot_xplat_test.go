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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/waiter"
)

// The tests in this file arm a multishot POLL_ADD on a file that is ready. Linux
// v6.18 __io_arm_poll_handler leaves the CQE to task work (__io_poll_execute).

const (
	readyPollData   = 1
	readyPollOther  = 2
	readyPollEvents = linux.POLLIN | linux.POLLOUT
	deferTaskrun    = linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG
)

// readyPollRig is a ring with an eventfd, which reports POLLOUT until its
// counter is full and POLLIN while its counter is not zero.
type readyPollRig struct {
	*ringRig
	efd int32
	// one holds the uint64 1, and count takes the counter that consume reads.
	one, count hostarch.Addr
}

func runReadyPollTest(t *testing.T, name string, flags uint32, fn func(*readyPollRig) error) {
	t.Helper()
	runRingTest(t, name, linux.IORING_SETUP_NO_SQARRAY|flags, func(r *ringRig) error {
		efd, _, err := Eventfd2(r.task, 0, arch.SyscallArguments{{Value: 0}, {Value: linux.EFD_NONBLOCK}})
		if err != nil {
			return fmt.Errorf("eventfd2: %w", err)
		}
		p := &readyPollRig{ringRig: r, efd: int32(efd), one: hostarch.Addr(r.arena.reserve(8)), count: hostarch.Addr(r.arena.reserve(8))}
		if _, err := r.task.CopyOutBytes(p.one, hostarch.ByteOrder.AppendUint64(nil, 1)); err != nil {
			return err
		}
		return fn(p)
	})
}

// add adds 1 to the counter of the eventfd.
func (r *readyPollRig) add() error {
	_, _, err := Write(r.task, 0, arch.SyscallArguments{{Value: uintptr(r.efd)}, {Value: uintptr(r.one)}, {Value: 8}})
	return err
}

// consume resets the counter of the eventfd to 0.
func (r *readyPollRig) consume() error {
	_, _, err := Read(r.task, 0, arch.SyscallArguments{{Value: uintptr(r.efd)}, {Value: uintptr(r.count)}, {Value: 8}})
	return err
}

func (r *readyPollRig) poll(events uint32) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_POLL_ADD, fd: r.efd, length: linux.IORING_POLL_ADD_MULTI,
		opFlags: events, userData: readyPollData,
	}
}

func pollRemoveSQE(length, events uint32) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: linux.IORING_OP_POLL_REMOVE, fd: -1, addr: readyPollData, length: length,
		opFlags: events, userData: readyPollOther,
	}
}

func (r *readyPollRig) enter(sqes ...rawIOUringSQE) error {
	n, err := r.enterBatch(sqes)
	if err == nil && n != len(sqes) {
		err = fmt.Errorf("submitted %d SQEs, want %d", n, len(sqes))
	}
	return err
}

// readyPollStep is one action and the CQEs that follow it.
type readyPollStep struct {
	name string
	run  func() error
	// want lists the user data and the content of each CQE in order. An
	// empty list requires that task work posts none.
	want []pollCQE
}

type pollCQE struct {
	userData uint64
	cqeWant
}

func readyCQE(events int32) pollCQE {
	return pollCQE{readyPollData, cqeWant{res: events}.withMore()}
}

func (r *readyPollRig) runSteps(steps []readyPollStep) error {
	for _, s := range steps {
		if err := s.run(); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		// Run all task work before the comparison.
		if err := r.getEvents(); err != nil {
			return fmt.Errorf("%s: GETEVENTS: %w", s.name, err)
		}
		tail, err := r.cqTail()
		if err != nil {
			return err
		}
		if got := tail - r.cqHead; got != uint32(len(s.want)) {
			return fmt.Errorf("%s: %d CQEs, want %d", s.name, got, len(s.want))
		}
		for _, want := range s.want {
			if err := r.expectNext(s.name, want.userData, want.cqeWant); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *readyPollRig) consumeAnd(next func() error) func() error {
	return func() error {
		if err := r.consume(); err != nil {
			return err
		}
		return next()
	}
}

// TestIOUringPollReadyMultishotFollowsSubmission verifies that the first CQE of
// a multishot POLL_ADD on a ready file follows the CQEs of its submission, and
// that it reports an event which a later request of the submission causes.
func TestIOUringPollReadyMultishotFollowsSubmission(t *testing.T) {
	for _, mode := range []struct {
		name     string
		flags    uint32
		sqeFlags uint8
	}{
		{"default", 0, 0},
		{"coop-taskrun", linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG, 0},
		{"defer-taskrun", deferTaskrun, 0},
		{"defer-taskrun-async", deferTaskrun, linux.IOSQE_ASYNC},
	} {
		t.Run(mode.name, func(t *testing.T) {
			runReadyPollTest(t, "iouring-poll-ready-"+mode.name, mode.flags, func(r *readyPollRig) error {
				poll := r.poll(readyPollEvents)
				poll.flags = mode.sqeFlags
				// WRITE on an eventfd runs inline, so it completes during
				// the submission.
				write := rawIOUringSQE{
					opcode: linux.IORING_OP_WRITE, fd: r.efd, addr: uint64(r.one), length: 8, off: noOffset,
					userData: readyPollOther,
				}
				return r.runSteps([]readyPollStep{{
					name: "poll and write",
					run:  func() error { return r.enter(poll, write) },
					want: []pollCQE{{readyPollOther, cqeWant{res: 8}}, readyCQE(readyPollEvents)},
				}, {
					name: "event after the first CQE",
					run:  r.add,
					want: []pollCQE{readyCQE(readyPollEvents)},
				}})
			})
		})
	}
}

// TestIOUringPollReadyMultishotDeferred verifies on a DEFER_TASKRUN ring that a
// ready multishot POLL_ADD posts nothing before GETEVENTS, and what it posts
// after a change of the file in between.
func TestIOUringPollReadyMultishotDeferred(t *testing.T) {
	runReadyPollTest(t, "iouring-poll-ready-deferred", deferTaskrun, func(r *readyPollRig) error {
		pending := func() error {
			flags, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
			if err != nil {
				return err
			}
			if flags&linux.IORING_SQ_TASKRUN == 0 {
				return fmt.Errorf("SQ flags = %#x, want IORING_SQ_TASKRUN", flags)
			}
			return r.expectPending("before GETEVENTS")
		}
		if err := r.add(); err != nil {
			return err
		}
		if err := r.enter(r.poll(linux.POLLIN)); err != nil {
			return err
		}
		// io_poll_check_events posts the events of the arming when no wake
		// follows them, even after a read of the counter.
		if err := r.runSteps([]readyPollStep{
			{"event consumed without a wake", r.consumeAnd(pending), []pollCQE{readyCQE(linux.POLLIN)}},
			{"no event", func() error { return nil }, nil},
			{"next event", r.add, []pollCQE{readyCQE(linux.POLLIN)}},
			{"poll removed", func() error { return r.enter(pollRemoveSQE(0, 0)) }, []pollCQE{
				{readyPollData, cqeWant{res: errRes(linuxerr.ECANCELED)}},
				{readyPollOther, cqeWant{}},
			}},
		}); err != nil {
			return err
		}
		// A wake makes it read the state of the file again.
		if err := r.enter(r.poll(linux.POLLIN)); err != nil {
			return err
		}
		return r.runSteps([]readyPollStep{
			{"wake whose event is consumed", r.consumeAnd(func() error {
				if err := r.add(); err != nil {
					return err
				}
				return r.consume()
			}), nil},
			{"event of the armed request", r.add, []pollCQE{readyCQE(linux.POLLIN)}},
		})
	})
}

// TestIOUringPollReadyMultishotCancel verifies requests that target a multishot
// POLL_ADD whose first CQE waits for task work. POLL_REMOVE fails, as Linux
// io_poll_disarm cannot take ownership. ASYNC_CANCEL drops that CQE.
func TestIOUringPollReadyMultishotCancel(t *testing.T) {
	already := pollCQE{readyPollOther, cqeWant{res: errRes(linuxerr.EALREADY)}}
	canceled := pollCQE{readyPollData, cqeWant{res: errRes(linuxerr.ECANCELED)}}
	runReadyPollTest(t, "iouring-poll-ready-cancel", deferTaskrun, func(r *readyPollRig) error {
		poll := r.poll(linux.POLLOUT)
		submit := func(sqes ...rawIOUringSQE) func() error {
			return func() error { return r.enter(sqes...) }
		}
		return r.runSteps([]readyPollStep{
			{"POLL_REMOVE", submit(poll, pollRemoveSQE(0, 0)), []pollCQE{already, readyCQE(linux.POLLOUT)}},
			{"POLL_REMOVE of the armed request", submit(pollRemoveSQE(0, 0)), []pollCQE{canceled, {readyPollOther, cqeWant{}}}},
			{"update", submit(poll, pollRemoveSQE(linux.IORING_POLL_UPDATE_EVENTS, linux.POLLOUT)), []pollCQE{already, readyCQE(linux.POLLOUT)}},
			{"update of the armed request", submit(pollRemoveSQE(linux.IORING_POLL_UPDATE_EVENTS, linux.POLLOUT)), []pollCQE{{readyPollOther, cqeWant{}}, readyCQE(linux.POLLOUT)}},
			{"POLL_REMOVE after the update", submit(pollRemoveSQE(0, 0)), []pollCQE{canceled, {readyPollOther, cqeWant{}}}},
			{"ASYNC_CANCEL", submit(poll, rawIOUringSQE{
				opcode: linux.IORING_OP_ASYNC_CANCEL, fd: -1, addr: readyPollData, userData: readyPollOther,
			}), []pollCQE{canceled, {readyPollOther, cqeWant{}}}},
		})
	})
}

// TestIOUringPollRemoveQueuedRequest verifies POLL_REMOVE of a multishot
// POLL_ADD whose task work waits for GETEVENTS. It fails, and the task work then
// reports the events of the file at that time, as in Linux io_poll_check_events.
func TestIOUringPollRemoveQueuedRequest(t *testing.T) {
	already := pollCQE{readyPollOther, cqeWant{res: errRes(linuxerr.EALREADY)}}
	runReadyPollTest(t, "iouring-poll-remove-queued", deferTaskrun, func(r *readyPollRig) error {
		remove := func() error { return r.enter(pollRemoveSQE(0, 0)) }
		removed := readyPollStep{"POLL_REMOVE of the armed request", remove, []pollCQE{
			{readyPollData, cqeWant{res: errRes(linuxerr.ECANCELED)}},
			{readyPollOther, cqeWant{}},
		}}
		return r.runSteps([]readyPollStep{
			{"arm", func() error { return r.enter(r.poll(linux.POLLIN)) }, nil},
			{"POLL_REMOVE after a wake", func() error {
				if err := r.add(); err != nil {
					return err
				}
				return remove()
			}, []pollCQE{already, readyCQE(linux.POLLIN)}},
			removed,
			{"POLL_REMOVE after the event of the arming is consumed", func() error {
				if err := r.enter(r.poll(linux.POLLIN)); err != nil {
					return err
				}
				return r.consumeAnd(remove)()
			}, []pollCQE{already}},
			{"next event", r.add, []pollCQE{readyCQE(linux.POLLIN)}},
			removed,
		})
	})
}

// TestIOUringPollReadyMultishotRacesWake arms a ready multishot POLL_ADD while
// another goroutine signals the eventfd. The signal can come before the
// readiness test, before the request enters the task-work queue, or after it
// arms again. Its event must reach a CQE in each case (Invariant P-1).
func TestIOUringPollReadyMultishotRacesWake(t *testing.T) {
	for _, mode := range []struct {
		name  string
		flags uint32
	}{{"default", 0}, {"defer-taskrun", deferTaskrun}} {
		t.Run(mode.name, func(t *testing.T) {
			runReadyPollTest(t, "iouring-poll-ready-race-"+mode.name, mode.flags, func(r *readyPollRig) error {
				file := r.task.GetFile(r.efd)
				if file == nil {
					return linuxerr.EBADF
				}
				defer file.DecRef(r.task)
				efd := file.Impl().(*eventfd.EventFileDescription)
				for range 200 {
					if err := r.raceWake(efd); err != nil {
						return err
					}
				}
				return nil
			})
		})
	}
}

// raceWake runs one round of TestIOUringPollReadyMultishotRacesWake. It leaves
// no request and no count behind.
func (r *readyPollRig) raceWake(efd *eventfd.EventFileDescription) error {
	start, signaled := make(chan struct{}), make(chan error, 1)
	go func() {
		<-start
		signaled <- efd.Signal(1)
	}()
	close(start)
	if err := r.enter(r.poll(readyPollEvents)); err != nil {
		return err
	}
	if err := <-signaled; err != nil {
		return err
	}
	events, err := r.takeEvents()
	if err != nil {
		return err
	}
	if events != readyPollEvents {
		return fmt.Errorf("the CQEs report the events %#x, want %#x", events, readyPollEvents)
	}
	// The read wakes the request for POLLOUT. POLL_REMOVE needs that task work
	// to run first.
	if err := r.consume(); err != nil {
		return err
	}
	if _, err := r.takeEvents(); err != nil {
		return err
	}
	return r.runSteps([]readyPollStep{{
		name: "POLL_REMOVE",
		run:  func() error { return r.enter(pollRemoveSQE(0, 0)) },
		want: []pollCQE{{readyPollData, cqeWant{res: errRes(linuxerr.ECANCELED)}}, {readyPollOther, cqeWant{}}},
	}})
}

// takeEvents runs all task work and returns the union of the events in the
// CQEs. It reports a CQE that ends the request.
func (r *readyPollRig) takeEvents() (int32, error) {
	if err := r.getEvents(); err != nil {
		return 0, err
	}
	tail, err := r.cqTail()
	if err != nil {
		return 0, err
	}
	cqes, err := r.waitN(int(tail - r.cqHead))
	if err != nil {
		return 0, err
	}
	var events int32
	for _, cqe := range cqes {
		if cqe.Res < 0 || cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
			return 0, fmt.Errorf("CQE = %+v, want events of an armed request", cqe)
		}
		events |= cqe.Res
	}
	return events, nil
}

// getEvents runs all task work without a wait.
func (r *readyPollRig) getEvents() error {
	_, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_GETEVENTS},
	})
	return err
}

// TestIOUringPollReadyMultishotCoopOwnEventFD verifies that off-task ready
// multishot polls (linked behind an IOSQE_ASYNC NOP, and updated via an
// IOSQE_ASYNC POLL_REMOVE) on a COOP_TASKRUN ring polling its own registered
// eventfd do not recursively signal the eventfd or downgrade the first CQE to
// one-shot.
func TestIOUringPollReadyMultishotCoopOwnEventFD(t *testing.T) {
	const coopFlags = linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG
	runReadyPollTest(t, "iouring-poll-ready-coop-own-efd", coopFlags, func(r *readyPollRig) error {
		efdArg := hostarch.Addr(r.arena.put(hostarch.ByteOrder.AppendUint32(nil, uint32(r.efd))))
		if _, _, err := ioUringRegisterXplat(r.task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r.ringFD)}, {Value: linux.IORING_REGISTER_EVENTFD}, {Value: uintptr(efdArg)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("IORING_REGISTER_EVENTFD: %w", err)
		}

		ringFile := r.task.GetFile(r.ringFD)
		if ringFile == nil {
			return linuxerr.EBADF
		}
		defer ringFile.DecRef(r.task)

		checkOffTaskOwnEventFD := func(step string, trigger func() error) error {
			entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
			if err := ringFile.EventRegister(&entry); err != nil {
				return fmt.Errorf("%s: EventRegister(ring): %w", step, err)
			}
			defer ringFile.EventUnregister(&entry)

			if err := trigger(); err != nil {
				return fmt.Errorf("%s: trigger: %w", step, err)
			}
			// Wait for the off-task enqueue to set IORING_SQ_TASKRUN and run
			// its COOP_TASKRUN notifier (which wakes ringFile pollers).
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				return fmt.Errorf("%s: timed out waiting for COOP_TASKRUN ring notification", step)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				flags, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
				if err != nil {
					return err
				}
				if flags&linux.IORING_SQ_TASKRUN != 0 {
					break
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("%s: timed out waiting for IORING_SQ_TASKRUN", step)
				}
				time.Sleep(time.Millisecond)
			}
			// The queued task work must not have signaled the ring's own
			// eventfd before GETEVENTS posts the CQE.
			if err := r.consume(); err == nil {
				return fmt.Errorf("%s: eventfd was signaled before GETEVENTS", step)
			} else if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) && !linuxerr.Equals(linuxerr.EAGAIN, err) {
				return fmt.Errorf("%s: eventfd read before GETEVENTS = %w, want EAGAIN/ErrWouldBlock", step, err)
			}
			// GETEVENTS posts the initial POLLOUT CQE with IORING_CQE_F_MORE;
			// that CQE's eventfd signal then wakes the poll with eventUringWake
			// and terminates it cleanly with a final POLLIN|POLLOUT CQE.
			if err := r.getEvents(); err != nil {
				return fmt.Errorf("%s: GETEVENTS: %w", step, err)
			}
			if err := r.expectNext(step+" first CQE", readyPollData, cqeWant{res: linux.POLLOUT}.withMore()); err != nil {
				return err
			}
			if err := r.expectNext(step+" final CQE after CQE eventfd signal", readyPollData, cqeWant{res: readyPollEvents}); err != nil {
				return err
			}
			return r.consume()
		}

		// Case 1: linked ready multishot POLL_ADD behind an IOSQE_ASYNC NOP.
		if err := checkOffTaskOwnEventFD("linked-async-nop", func() error {
			nop := rawIOUringSQE{
				opcode:   linux.IORING_OP_NOP,
				flags:    linux.IOSQE_ASYNC | linux.IOSQE_IO_LINK | linux.IOSQE_CQE_SKIP_SUCCESS,
				userData: readyPollOther,
			}
			return r.enter(nop, r.poll(readyPollEvents))
		}); err != nil {
			return err
		}

		// Case 2: armed multishot POLL_ADD updated on a worker via IOSQE_ASYNC
		// POLL_REMOVE(UPDATE_EVENTS) to include POLLOUT.
		if err := r.enter(r.poll(linux.POLLIN)); err != nil {
			return fmt.Errorf("arm POLLIN: %w", err)
		}
		return checkOffTaskOwnEventFD("async-poll-update", func() error {
			upd := pollRemoveSQE(linux.IORING_POLL_UPDATE_EVENTS, readyPollEvents)
			upd.flags = linux.IOSQE_ASYNC | linux.IOSQE_CQE_SKIP_SUCCESS
			return r.enter(upd)
		})
	})
}
