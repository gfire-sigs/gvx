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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

// futexWaitRestartBlockXplat restarts relative FUTEX_WAIT through
// futexWaitDurationXplat after a handled signal or stop.
//
// +stateify savable
type futexWaitRestartBlockXplat struct {
	duration time.Duration
	addr     uint64
	private  bool
	val      uint32
	mask     uint32
}

// Restart implements kernel.SyscallRestartBlock.Restart.
func (f *futexWaitRestartBlockXplat) Restart(t *kernel.Task) (uintptr, error) {
	return futexWaitDurationXplat(t, f.duration, false, hostarch.Addr(f.addr), f.private, f.val, f.mask)
}

// futexXplat wraps upstream Futex for blocking wait ops so a concurrent wakeup
// or PI lock transfer survives signal interruption and timeout.
func futexXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	addr := args[0].Pointer()
	futexOp := args[1].Int()
	val := int(args[2].Int())
	timeout := args[3].Pointer()
	val3 := args[5].Int()

	cmd := futexOp &^ (linux.FUTEX_PRIVATE_FLAG | linux.FUTEX_CLOCK_REALTIME)
	private := (futexOp & linux.FUTEX_PRIVATE_FLAG) != 0
	clockRealtime := (futexOp & linux.FUTEX_CLOCK_REALTIME) == linux.FUTEX_CLOCK_REALTIME
	mask := uint32(val3)

	switch cmd {
	case linux.FUTEX_WAIT, linux.FUTEX_WAIT_BITSET:
		forever := (timeout == 0)
		var timespec linux.Timespec
		if !forever {
			var err error
			timespec, err = copyTimespecIn(t, timeout)
			if err != nil {
				return 0, nil, err
			}
		}
		if cmd == linux.FUTEX_WAIT {
			mask = linux.FUTEX_BITSET_MATCH_ANY
			var timeoutDur time.Duration
			if !forever {
				timeoutDur = time.Duration(timespec.ToNsecCapped()) * time.Nanosecond
			}
			n, err := futexWaitDurationXplat(t, timeoutDur, forever, addr, private, uint32(val), mask)
			return n, nil, err
		}
		if mask == 0 {
			return 0, nil, linuxerr.EINVAL
		}
		n, err := futexWaitAbsoluteXplat(t, clockRealtime, timespec, forever, addr, private, uint32(val), mask)
		return n, nil, err

	case linux.FUTEX_LOCK_PI:
		forever := (timeout == 0)
		var timespec linux.Timespec
		if !forever {
			var err error
			timespec, err = copyTimespecIn(t, timeout)
			if err != nil {
				return 0, nil, err
			}
		}
		return 0, nil, futexLockPIXplat(t, timespec, forever, addr, private)

	default:
		return Futex(t, sysno, args)
	}
}

func futexWaitAbsoluteXplat(t *kernel.Task, clockRealtime bool, ts linux.Timespec, forever bool, addr hostarch.Addr, private bool, val, mask uint32) (uintptr, error) {
	w := t.FutexWaiter()
	err := t.Futex().WaitPrepare(w, t, addr, private, val, mask)
	if err != nil {
		return 0, err
	}

	if forever {
		err = t.Block(w.C)
	} else if clockRealtime {
		err = t.BlockWithDeadlineFrom(w.C, t.Kernel().RealtimeClock(), true, ktime.FromTimespec(ts))
	} else {
		err = t.BlockWithDeadline(w.C, true, ktime.FromTimespec(ts))
	}

	if t.Futex().CompleteWait(w, t, err) {
		return 0, nil
	}
	return 0, linuxerr.ConvertIntr(err, linuxerr.ERESTARTSYS)
}

func futexWaitDurationXplat(t *kernel.Task, duration time.Duration, forever bool, addr hostarch.Addr, private bool, val, mask uint32) (uintptr, error) {
	w := t.FutexWaiter()
	err := t.Futex().WaitPrepare(w, t, addr, private, val, mask)
	if err != nil {
		return 0, err
	}

	remaining, err := t.BlockWithTimeout(w.C, !forever, duration)
	if t.Futex().CompleteWait(w, t, err) {
		return 0, nil
	}
	if err != linuxerr.ErrInterrupted {
		return 0, err
	}
	if forever {
		return 0, linuxerr.ERESTARTSYS
	}
	t.SetSyscallRestartBlock(&futexWaitRestartBlockXplat{
		duration: remaining,
		addr:     uint64(addr),
		private:  private,
		val:      val,
		mask:     mask,
	})
	return 0, linuxerr.ERESTART_RESTARTBLOCK
}

func futexLockPIXplat(t *kernel.Task, ts linux.Timespec, forever bool, addr hostarch.Addr, private bool) error {
	w := t.FutexWaiter()
	locked, err := t.Futex().LockPI(w, t, addr, uint32(t.ThreadID()), private, false)
	if err != nil {
		return err
	}
	if locked {
		return nil
	}

	if forever {
		err = t.Block(w.C)
	} else {
		err = t.BlockWithDeadlineFrom(w.C, t.Kernel().RealtimeClock(), true, ktime.FromTimespec(ts))
	}

	if t.Futex().CompleteWait(w, t, err) {
		return nil
	}
	return linuxerr.ConvertIntr(err, linuxerr.ERESTARTSYS)
}
