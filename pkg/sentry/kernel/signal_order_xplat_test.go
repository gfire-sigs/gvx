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

package kernel

import (
	"bytes"
	"context"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/state"
)

func TestSynchronousSignalDelivery(t *testing.T) {
	child := &linux.SignalInfo{Signo: int32(linux.SIGCHLD), Code: linux.CLD_EXITED}
	seccomp := &linux.SignalInfo{Signo: int32(linux.SIGSYS), Code: linux.SYS_SECCOMP}
	user := &linux.SignalInfo{Signo: int32(linux.SIGSYS), Code: linux.SI_USER}
	queued := &linux.SignalInfo{Signo: int32(linux.SIGSYS), Code: linux.SI_QUEUE}
	kill := &linux.SignalInfo{Signo: int32(linux.SIGKILL)}
	term := &linux.SignalInfo{Signo: int32(linux.SIGTERM)}
	for _, tc := range []struct {
		name   string
		local  []*linux.SignalInfo
		group  []*linux.SignalInfo
		mask   linux.SignalSet
		frozen bool
		want   []linux.Signal
		after  []linux.Signal // after unblocking and thawing
	}{
		{
			name:  "seccomp before SIGCHLD",
			local: []*linux.SignalInfo{child, seccomp},
			want:  []linux.Signal{linux.SIGSYS, linux.SIGCHLD},
		},
		{
			name:  "masked seccomp",
			local: []*linux.SignalInfo{child, seccomp},
			mask:  linux.SignalSetOf(linux.SIGSYS),
			want:  []linux.Signal{linux.SIGCHLD},
			after: []linux.Signal{linux.SIGSYS},
		},
		{
			name:  "user-generated SIGSYS",
			local: []*linux.SignalInfo{user, child},
			want:  []linux.Signal{linux.SIGCHLD, linux.SIGSYS},
		},
		{
			name:  "queued SIGSYS",
			local: []*linux.SignalInfo{queued, child},
			want:  []linux.Signal{linux.SIGCHLD, linux.SIGSYS},
		},
		{
			name:  "group-pending SIGSYS",
			group: []*linux.SignalInfo{seccomp, child},
			want:  []linux.Signal{linux.SIGCHLD, linux.SIGSYS},
		},
		{
			name:  "SIGKILL before seccomp",
			local: []*linux.SignalInfo{seccomp, kill},
			want:  []linux.Signal{linux.SIGKILL, linux.SIGSYS},
		},
		{
			name:   "frozen until thaw",
			local:  []*linux.SignalInfo{child, seccomp},
			frozen: true,
			after:  []linux.Signal{linux.SIGSYS, linux.SIGCHLD},
		},
		{
			name:   "fatal signal wakes frozen task",
			local:  []*linux.SignalInfo{seccomp, term},
			frozen: true,
			want:   []linux.Signal{linux.SIGTERM},
			after:  []linux.Signal{linux.SIGSYS},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := &Task{taskNode: taskNode{tg: &ThreadGroup{signalHandlers: &SignalHandlers{}}}}
			task.tg.signalHandlers.mu.Lock()
			defer task.tg.signalHandlers.mu.Unlock()
			task.freezeOrdered = tc.frozen
			for _, info := range tc.local {
				task.pendingSignals.enqueue(info, nil)
			}
			for _, info := range tc.group {
				task.tg.pendingSignals.enqueue(info, nil)
			}
			check := func(mask linux.SignalSet, want []linux.Signal) {
				t.Helper()
				for _, sig := range want {
					if info := task.dequeueSignalForDeliveryLocked(mask); info == nil || info.Signo != int32(sig) {
						t.Fatalf("dequeued %+v, want %v", info, sig)
					}
				}
				if info := task.dequeueSignalForDeliveryLocked(mask); info != nil {
					t.Fatalf("dequeued unexpected signal %+v", info)
				}
			}
			check(tc.mask, tc.want)
			if len(tc.after) != 0 {
				task.freezeOrdered = false
				check(0, tc.after)
			}
		})
	}
}

func TestSigtimedwaitKeepsOrdinarySignalOrder(t *testing.T) {
	task := &Task{taskNode: taskNode{tg: &ThreadGroup{signalHandlers: &SignalHandlers{}}}}
	task.tg.signalHandlers.mu.Lock()
	task.pendingSignals.enqueue(&linux.SignalInfo{Signo: int32(linux.SIGSYS), Code: linux.SYS_SECCOMP}, nil)
	task.pendingSignals.enqueue(&linux.SignalInfo{Signo: int32(linux.SIGCHLD), Code: linux.CLD_EXITED}, nil)
	task.tg.signalHandlers.mu.Unlock()

	set := linux.MakeSignalSet(linux.SIGSYS, linux.SIGCHLD)
	for _, sig := range []linux.Signal{linux.SIGCHLD, linux.SIGSYS} {
		if info, err := task.Sigtimedwait(set, 0); err != nil || info == nil || info.Signo != int32(sig) {
			t.Fatalf("Sigtimedwait = (%+v, %v), want (%v, nil)", info, err, sig)
		}
	}
}

func TestSynchronousSignalDeliveryAfterRestore(t *testing.T) {
	ctx := context.Background()
	seccomp := &linux.SignalInfo{Signo: int32(linux.SIGSYS), Code: linux.SYS_SECCOMP}
	seccomp.SetCallAddr(0x1234)
	seccomp.SetSyscall(42)

	var pending pendingSignals
	pending.enqueue(&linux.SignalInfo{Signo: int32(linux.SIGCHLD), Code: linux.CLD_EXITED}, nil)
	pending.enqueue(seccomp, nil)
	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &pending); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	task := &Task{taskNode: taskNode{tg: &ThreadGroup{signalHandlers: &SignalHandlers{}}}}
	if _, err := state.Load(ctx, &buf, &task.pendingSignals); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	task.tg.signalHandlers.mu.Lock()
	defer task.tg.signalHandlers.mu.Unlock()
	if got := task.dequeueSignalForDeliveryLocked(0); got == nil || got.Signo != int32(linux.SIGSYS) ||
		got.Code != linux.SYS_SECCOMP || got.CallAddr() != seccomp.CallAddr() || got.Syscall() != seccomp.Syscall() {
		t.Fatalf("first restored signal = %+v, want %+v", got, seccomp)
	}
	if got := task.dequeueSignalForDeliveryLocked(0); got == nil || got.Signo != int32(linux.SIGCHLD) || got.Code != linux.CLD_EXITED {
		t.Fatalf("second restored signal = %+v, want SIGCHLD CLD_EXITED", got)
	}
	if got := task.dequeueSignalForDeliveryLocked(0); got != nil {
		t.Fatalf("unexpected restored signal %+v", got)
	}
}
