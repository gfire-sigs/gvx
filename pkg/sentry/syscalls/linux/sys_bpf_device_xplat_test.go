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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/ebpf"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestReplaceDevice checks that a program changes only if it is attached and
// the parent cgroup allows it.
func TestReplaceDevice(t *testing.T) {
	old, next := &ebpf.Program{}, &ebpf.Program{}
	cgroup := func(flags uint8, prog *ebpf.Program) *kernel.Cgroup2BPF {
		c := &kernel.Cgroup2BPF{}
		slot := &c.Slots[ebpf.CGROUP_DEVICE]
		slot.Flags = flags
		slot.Progs = []*kernel.Cgroup2BPFProgram{{Prog: prog, Flags: uint32(flags)}}
		return c
	}
	for _, tc := range []struct {
		name      string
		ancestors []*kernel.Cgroup2BPF
		replaced  *ebpf.Program
		want      error
	}{
		{name: "no ancestor program", ancestors: []*kernel.Cgroup2BPF{nil}, replaced: old},
		{name: "ancestor allows multi", ancestors: []*kernel.Cgroup2BPF{cgroup(linux.BPF_F_ALLOW_MULTI, &ebpf.Program{})}, replaced: old},
		{name: "ancestor allows nothing", ancestors: []*kernel.Cgroup2BPF{cgroup(0, &ebpf.Program{})}, replaced: old, want: linuxerr.EPERM},
		{name: "not attached", replaced: &ebpf.Program{}, want: linuxerr.ENOENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cgroup(linux.BPF_F_ALLOW_MULTI, old)
			if err := replaceDevice(c, tc.ancestors, tc.replaced, next); err != tc.want {
				t.Fatalf("got error %v, want %v", err, tc.want)
			}
			want := old
			if tc.want == nil {
				want = next
			}
			if got := c.Slots[ebpf.CGROUP_DEVICE].Progs[0].Prog; got != want {
				t.Errorf("the attached program is wrong after error %v", tc.want)
			}
		})
	}
}
