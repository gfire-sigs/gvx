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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// amd64TimerfdSettime is the amd64 number of timerfd_settime. The test
	// passes it to the handler, which does not read it.
	amd64TimerfdSettime = 286

	// timerfdTestDeadline bounds the wait for a timer that is armed for 1 ms.
	timerfdTestDeadline = 5 * time.Second

	// timerfdOneMillisecond is 1 ms in nanoseconds.
	timerfdOneMillisecond = 1_000_000
)

// timerfdAlarmClocks lists the alarm clocks. Each one needs CAP_WAKE_ALARM.
var timerfdAlarmClocks = []struct {
	name  string
	clock uintptr
}{
	{"realtime alarm", linux.CLOCK_REALTIME_ALARM},
	{"boottime alarm", linux.CLOCK_BOOTTIME_ALARM},
}

// timerfdCreate calls timerfd_create with clock and flags on the task of w. It
// returns the descriptor and the error of timerfdCreateXplat.
func timerfdCreate(w *sxWorker, clock, flags uintptr) (uintptr, error) {
	var args arch.SyscallArguments
	args[0] = arch.SyscallArgument{Value: clock}
	args[1] = arch.SyscallArgument{Value: flags}
	var res uintptr
	var err error
	w.run(func(task *kernel.Task) {
		res, _, err = timerfdCreateXplat(task, amd64TimerfdCreate, args)
	})
	return res, err
}

// timerfdSet arms the timer of the descriptor fd with spec and flags on the
// task of w. The flags are the flags of timerfd_settime.
func timerfdSet(t *testing.T, w *sxWorker, fd, flags uintptr, spec linux.Itimerspec) {
	t.Helper()
	var args arch.SyscallArguments
	args[0] = arch.SyscallArgument{Value: fd}
	args[1] = arch.SyscallArgument{Value: flags}
	args[2] = arch.SyscallArgument{Value: uintptr(w.scratch)}
	var err error
	w.run(func(task *kernel.Task) {
		if _, err = spec.CopyOut(task, w.scratch); err != nil {
			return
		}
		_, _, err = TimerfdSettime(task, amd64TimerfdSettime, args)
	})
	if err != nil {
		t.Fatalf("timerfd_settime(%d, %#x): err = %v", fd, flags, err)
	}
}

// timerfdArmOneMillisecond arms the timer of the descriptor fd on the task of
// w. The timer has an initial expiry of 1 ms and an interval of 1 ms.
func timerfdArmOneMillisecond(t *testing.T, w *sxWorker, fd uintptr) {
	t.Helper()
	timerfdSet(t, w, fd, 0, linux.Itimerspec{
		Interval: linux.Timespec{Nsec: timerfdOneMillisecond},
		Value:    linux.Timespec{Nsec: timerfdOneMillisecond},
	})
}

// timerfdAbsoluteSpec returns the spec of a one-shot timer that expires at the
// time ns. The time is in nanoseconds of the clock of the timer.
func timerfdAbsoluteSpec(ns int64) linux.Itimerspec {
	return linux.Itimerspec{
		Value: linux.Timespec{Sec: ns / 1_000_000_000, Nsec: ns % 1_000_000_000},
	}
}

// timerfdReadOnce reads the expiration count of the descriptor fd once, on the
// task of w. It does not wait. When no timer has fired, it returns
// linuxerr.ErrWouldBlock, which carries the errno EAGAIN.
func timerfdReadOnce(w *sxWorker, fd uintptr) (uint64, error) {
	var count uint64
	var err error
	w.run(func(task *kernel.Task) {
		file := task.GetFile(int32(fd))
		if file == nil {
			err = linuxerr.EBADF
			return
		}
		defer file.DecRef(task)
		buf := make([]byte, 8)
		if _, err = file.Read(task, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); err == nil {
			count = hostarch.ByteOrder.Uint64(buf)
		}
	})
	return count, err
}

// timerfdPollExpirations reads the expiration count of the descriptor fd. It
// polls every millisecond until a read succeeds or until timerfdTestDeadline
// passes. On timeout, it returns the would-block error.
func timerfdPollExpirations(w *sxWorker, fd uintptr) (uint64, error) {
	deadline := time.Now().Add(timerfdTestDeadline)
	for {
		count, err := timerfdReadOnce(w, fd)
		if err != linuxerr.ErrWouldBlock || time.Now().After(deadline) {
			return count, err
		}
		time.Sleep(time.Millisecond)
	}
}

// TestTimerfdAlarmFires checks that each alarm clock creates a descriptor
// whose timer fires. The caller has CAP_WAKE_ALARM, and both guest kinds run
// the call.
func TestTimerfdAlarmFires(t *testing.T) {
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			for _, c := range timerfdAlarmClocks {
				t.Run(c.name, func(t *testing.T) {
					fd, err := timerfdCreate(f.a, c.clock, 0)
					if err != nil {
						t.Fatalf("timerfd_create(%d): err = %v, want nil", c.clock, err)
					}
					timerfdArmOneMillisecond(t, f.a, fd)
					count, err := timerfdPollExpirations(f.a, fd)
					if err != nil {
						t.Fatalf("read of timer %d: err = %v", fd, err)
					}
					if count == 0 {
						t.Errorf("timer %d reported no expirations", fd)
					}
				})
			}
		})
	}
}

// TestTimerfdAlarmNeedsCapability checks that an alarm clock gives EPERM when
// the caller has no CAP_WAKE_ALARM. Both guest kinds refuse the call.
func TestTimerfdAlarmNeedsCapability(t *testing.T) {
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			u := f.newUserWorker(t, 1000)
			for _, c := range timerfdAlarmClocks {
				t.Run(c.name, func(t *testing.T) {
					_, err := timerfdCreate(u, c.clock, 0)
					if err != linuxerr.EPERM {
						t.Errorf("timerfd_create(%d) without CAP_WAKE_ALARM: err = %v, want %v", c.clock, err, linuxerr.EPERM)
					}
				})
			}
		})
	}
}

// TestTimerfdAlarmBadFlagWithoutCapability checks that a flag outside
// TFD_CLOEXEC and TFD_NONBLOCK gives EINVAL before the capability check. The
// caller has no CAP_WAKE_ALARM.
func TestTimerfdAlarmBadFlagWithoutCapability(t *testing.T) {
	// Bit 0 is not a flag of timerfd_create.
	const badFlag = 0x1
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			u := f.newUserWorker(t, 1000)
			for _, c := range timerfdAlarmClocks {
				t.Run(c.name, func(t *testing.T) {
					_, err := timerfdCreate(u, c.clock, badFlag)
					if err != linuxerr.EINVAL {
						t.Errorf("timerfd_create(%d, %#x): err = %v, want %v", c.clock, badFlag, err, linuxerr.EINVAL)
					}
				})
			}
		})
	}
}

// TestTimerfdAlarmBaseClock checks that each alarm clock runs on its base
// clock. An absolute timer on CLOCK_REALTIME_ALARM fires at a time of
// CLOCK_REALTIME. An absolute timer on CLOCK_BOOTTIME_ALARM fires at a time of
// CLOCK_BOOTTIME. A realtime value is decades after the boot clock, so a boot
// timer with a realtime value must not fire within 200 ms.
func TestTimerfdAlarmBaseClock(t *testing.T) {
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			t.Run("realtime alarm fires at realtime", func(t *testing.T) {
				fd, err := timerfdCreate(f.a, linux.CLOCK_REALTIME_ALARM, 0)
				if err != nil {
					t.Fatalf("timerfd_create(CLOCK_REALTIME_ALARM): err = %v, want nil", err)
				}
				now := f.k.RealtimeClock().Now().Nanoseconds()
				timerfdSet(t, f.a, fd, linux.TFD_TIMER_ABSTIME, timerfdAbsoluteSpec(now+timerfdOneMillisecond))
				if _, err := timerfdPollExpirations(f.a, fd); err != nil {
					t.Fatalf("timer at CLOCK_REALTIME + 1 ms: err = %v, want it to fire", err)
				}
			})
			t.Run("boottime alarm fires at boottime", func(t *testing.T) {
				fd, err := timerfdCreate(f.a, linux.CLOCK_BOOTTIME_ALARM, 0)
				if err != nil {
					t.Fatalf("timerfd_create(CLOCK_BOOTTIME_ALARM): err = %v, want nil", err)
				}
				now := f.k.BoottimeClock().Now().Nanoseconds()
				timerfdSet(t, f.a, fd, linux.TFD_TIMER_ABSTIME, timerfdAbsoluteSpec(now+timerfdOneMillisecond))
				if _, err := timerfdPollExpirations(f.a, fd); err != nil {
					t.Fatalf("timer at CLOCK_BOOTTIME + 1 ms: err = %v, want it to fire", err)
				}
			})
			t.Run("boottime alarm does not fire at realtime", func(t *testing.T) {
				fd, err := timerfdCreate(f.a, linux.CLOCK_BOOTTIME_ALARM, 0)
				if err != nil {
					t.Fatalf("timerfd_create(CLOCK_BOOTTIME_ALARM): err = %v, want nil", err)
				}
				now := f.k.RealtimeClock().Now().Nanoseconds()
				timerfdSet(t, f.a, fd, linux.TFD_TIMER_ABSTIME, timerfdAbsoluteSpec(now+timerfdOneMillisecond))
				time.Sleep(200 * time.Millisecond)
				count, err := timerfdReadOnce(f.a, fd)
				if err != linuxerr.ErrWouldBlock {
					t.Errorf("timer at CLOCK_REALTIME + 1 ms after 200 ms: count = %d, err = %v, want EAGAIN", count, err)
				}
			})
		})
	}
}

// TestTimerfdAlarmOtherClock checks that the other clocks keep the upstream
// behavior. A caller without CAP_WAKE_ALARM creates a monotonic timer, and a
// clock that names no timer gives EINVAL.
func TestTimerfdAlarmOtherClock(t *testing.T) {
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			u := f.newUserWorker(t, 1000)
			if _, err := timerfdCreate(u, linux.CLOCK_MONOTONIC, 0); err != nil {
				t.Errorf("timerfd_create(CLOCK_MONOTONIC): err = %v, want nil", err)
			}
			// Clock 10 names no clock, so the upstream handler refuses it.
			_, err := timerfdCreate(u, 10, 0)
			if err != linuxerr.EINVAL {
				t.Errorf("timerfd_create(10): err = %v, want %v", err, linuxerr.EINVAL)
			}
		})
	}
}
