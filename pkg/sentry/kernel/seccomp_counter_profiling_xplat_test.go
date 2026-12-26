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

//go:build amd64 && sentry_profiling

package kernel

import "testing"

// TestSeccompRecheckCounter tests that syscallCounter counts each call that
// runs once. A call that a tracer skips or a filter denies does not count. A
// call that runs after the event stop counts once. The metric is a no-op
// unless the build has the sentry_profiling tag (pkg/metric), so this test
// runs only with that tag.
func TestSeccompRecheckCounter(t *testing.T) {
	delta := func(run func()) uint64 {
		before := syscallCounter.Value()
		run()
		return syscallCounter.Value() - before
	}
	t.Run("untraced call counts once", func(t *testing.T) {
		task, _ := seccompOrderTask(t, false)
		seccompOrderSetNr(task, seccompOrderGetppid)
		if got := delta(func() { _ = task.doSyscall() }); got != 1 {
			t.Errorf("counter delta = %d, want 1", got)
		}
	})
	t.Run("denied call does not count", func(t *testing.T) {
		task, _ := seccompOrderTask(t, false)
		seccompOrderSetNr(task, seccompOrderGetuid)
		if got := delta(func() { _ = task.doSyscall() }); got != 0 {
			t.Errorf("counter delta = %d, want 0", got)
		}
	})
	t.Run("skipped call does not count", func(t *testing.T) {
		task, _ := seccompOrderTask(t, true)
		seccompOrderSetNr(task, seccompOrderGetppid)
		got := delta(func() {
			next := task.doSyscall()
			seccompOrderSetNr(task, ^uintptr(0))
			seccompOrderResume(task)
			_ = next.execute(task)
		})
		if got != 0 {
			t.Errorf("counter delta = %d, want 0", got)
		}
	})
	t.Run("call under syscall-enter stop counts once", func(t *testing.T) {
		task, _ := seccompOrderTask(t, true)
		seccompOrderSetNr(task, seccompOrderGetppid)
		got := delta(func() {
			next := task.doSyscall()
			seccompOrderResume(task)
			_ = next.execute(task)
		})
		if got != 1 {
			t.Errorf("counter delta = %d, want 1", got)
		}
	})
	t.Run("call after event stop counts once", func(t *testing.T) {
		task, _ := seccompOrderTask(t, true)
		seccompOrderSetNr(task, seccompOrderGetpid)
		got := delta(func() {
			next := task.doSyscall()
			seccompOrderResume(task)
			next = next.execute(task)
			seccompOrderSetNr(task, seccompOrderGettid)
			seccompOrderResume(task)
			_ = next.execute(task)
		})
		if got != 1 {
			t.Errorf("counter delta = %d, want 1", got)
		}
	})
}
