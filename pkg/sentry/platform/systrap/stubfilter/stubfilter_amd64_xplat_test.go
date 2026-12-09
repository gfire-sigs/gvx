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

//go:build linux && amd64

package stubfilter

import (
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
)

func execStubProcessArchPrctl(t *testing.T, compiled bpf.Program, ip, op, addr uint64) linux.BPFAction {
	t.Helper()
	data := linux.SeccompData{
		Nr:                 unix.SYS_ARCH_PRCTL,
		Arch:               linux.AUDIT_ARCH_X86_64,
		InstructionPointer: ip,
		Args:               [6]uint64{op, addr},
	}
	buf := make([]byte, data.SizeBytes())
	data.MarshalUnsafe(buf)
	ret, err := bpf.Exec[bpf.NativeEndian](compiled, buf)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	return linux.BPFAction(ret)
}

func TestStubProcessWithInitGSBase(t *testing.T) {
	programs, err := RuntimePrecompiledPrograms()
	if err != nil {
		t.Fatalf("RuntimePrecompiledPrograms: %v", err)
	}
	if len(programs) != 1 || programs[0].Name != StubProcessName {
		t.Fatalf("got %d programs (%+v), want only %q", len(programs), programs, StubProcessName)
	}

	layout := StubLayout{
		MaxUserAddress: 0x0000_7fff_0000_0000,
		Start:          0x0000_7fff_1000_0000,
		SysmsgStart:    0x0000_7fff_1000_1000,
		SigreturnIP:    0x0000_7fff_1000_1009,
		ExecMapEnd:     0x0000_7fff_1000_4000,
		SyscallRules:   0x0000_7fff_1000_6000,
		ROMapEnd:       0x0000_7fff_1000_7000,
	}
	instrs, err := programs[0].RenderInstructions(StubProcessVars(layout))
	if err != nil {
		t.Fatalf("RenderInstructions: %v", err)
	}
	compiled, err := bpf.Compile(instrs, true)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	initIP := layout.Start + 0x42
	sysmsgIP := layout.SysmsgStart + 0x42
	stackSameHigh := layout.ROMapEnd + 0x20000
	stackHigher32LowZero := ((layout.ROMapEnd >> 32) + 1) << 32
	stackLower32HighLow := (((layout.ROMapEnd >> 32) - 1) << 32) | 0xffff_f000

	cases := []struct {
		name string
		ip   uint64
		op   uint64
		addr uint64
		want linux.BPFAction
	}{
		{"init ARCH_SET_GS at ROMapEnd", initIP, linux.ARCH_SET_GS, layout.ROMapEnd, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS in stub stack", initIP, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS higher high32 lower low32", initIP, linux.ARCH_SET_GS, stackHigher32LowZero, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS at SysmsgStart end boundary", layout.SysmsgStart, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_ALLOW},
		{"sysmsg ARCH_SET_GS preserved", sysmsgIP, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_ALLOW},
		{"sysmsg ARCH_SET_GS at ExecMapEnd boundary", layout.ExecMapEnd, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_ALLOW},
		{"sysmsg ARCH_SET_FS preserved", sysmsgIP, linux.ARCH_SET_FS, 0, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS below ROMapEnd rejected", initIP, linux.ARCH_SET_GS, layout.ROMapEnd - 1, linux.SECCOMP_RET_TRAP},
		{"init ARCH_SET_GS lower high32 higher low32 rejected", initIP, linux.ARCH_SET_GS, stackLower32HighLow, linux.SECCOMP_RET_TRAP},
		{"init ARCH_SET_GS zero rejected", initIP, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_TRAP},
		{"init ARCH_SET_FS rejected", initIP, linux.ARCH_SET_FS, stackSameHigh, linux.SECCOMP_RET_TRAP},
		{"init ARCH_SET_FS at SysmsgStart seam rejected", layout.SysmsgStart, linux.ARCH_SET_FS, stackSameHigh, linux.SECCOMP_RET_TRAP},
		{"init ARCH_GET_GS rejected", initIP, linux.ARCH_GET_GS, stackSameHigh, linux.SECCOMP_RET_TRAP},
		{"init ARCH_GET_FS rejected", initIP, linux.ARCH_GET_FS, stackSameHigh, linux.SECCOMP_RET_TRAP},
		{"guest IP ARCH_SET_GS rejected", layout.MaxUserAddress - 0x1000, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_TRAP},
		{"at Start boundary rejected", layout.Start, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_TRAP},
		{"past ExecMapEnd rejected", layout.ExecMapEnd + 2, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_TRAP},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := execStubProcessArchPrctl(t, compiled, tc.ip, tc.op, tc.addr)
			if got != tc.want {
				t.Errorf("ip=%#x op=%#x addr=%#x: got %#x, want %#x", tc.ip, tc.op, tc.addr, uint32(got), uint32(tc.want))
			}
		})
	}
}
