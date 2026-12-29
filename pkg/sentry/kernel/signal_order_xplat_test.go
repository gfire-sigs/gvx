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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

func TestSynchronousSignalsComeFirst(t *testing.T) {
	const seccomp = 1 // SYS_SECCOMP
	for _, c := range []struct {
		name    string
		pending []linux.SignalInfo
		mask    linux.SignalSet
		want    linux.Signal // 0 if there is no synchronous signal
	}{
		{"caused by the task", []linux.SignalInfo{{Signo: int32(linux.SIGCHLD)}, {Signo: int32(linux.SIGSYS), Code: seccomp}}, 0, linux.SIGSYS},
		{"sent by kill", []linux.SignalInfo{{Signo: int32(linux.SIGCHLD)}, {Signo: int32(linux.SIGSYS)}}, 0, 0},
		{"blocked", []linux.SignalInfo{{Signo: int32(linux.SIGSYS), Code: seccomp}}, linux.SignalSetOf(linux.SIGSYS), 0},
		{"after SIGKILL", []linux.SignalInfo{{Signo: int32(linux.SIGKILL)}, {Signo: int32(linux.SIGSYS), Code: seccomp}}, 0, 0},
		{"none", []linux.SignalInfo{{Signo: int32(linux.SIGCHLD), Code: linux.CLD_EXITED}}, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var p pendingSignals
			for i := range c.pending {
				p.enqueue(&c.pending[i], nil)
			}
			var got linux.Signal
			if info := p.dequeueSynchronous(c.mask); info != nil {
				got = linux.Signal(info.Signo)
			}
			if got != c.want {
				t.Errorf("got signal %d, want %d", got, c.want)
			}
		})
	}
}
