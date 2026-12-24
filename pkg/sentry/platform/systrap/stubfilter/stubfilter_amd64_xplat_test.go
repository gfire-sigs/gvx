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
	if len(programs) != 2 || programs[0].Name != StubProcessName || programs[1].Name != StubProcessArchPrctlName {
		t.Fatalf("got %d programs (%+v), want [%q, %q]", len(programs), programs, StubProcessName, StubProcessArchPrctlName)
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

	initIP := layout.Start + 0x42
	sysmsgIP := layout.SysmsgStart + 0x42
	stackSameHigh := layout.ROMapEnd + 0x20000
	stackHigher32LowZero := ((layout.ROMapEnd >> 32) + 1) << 32
	stackLower32HighLow := (((layout.ROMapEnd >> 32) - 1) << 32) | 0xffff_f000

	type testCase struct {
		name string
		ip   uint64
		op   uint64
		addr uint64
		want linux.BPFAction
	}

	commonCases := []testCase{
		{"init ARCH_SET_GS at ROMapEnd", initIP, linux.ARCH_SET_GS, layout.ROMapEnd, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS in stub stack", initIP, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS higher high32 lower low32", initIP, linux.ARCH_SET_GS, stackHigher32LowZero, linux.SECCOMP_RET_ALLOW},
		{"init ARCH_SET_GS at SysmsgStart end boundary", layout.SysmsgStart, linux.ARCH_SET_GS, stackSameHigh, linux.SECCOMP_RET_ALLOW},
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

	programCases := []struct {
		idx   int
		extra []testCase
	}{
		{
			idx: 0, // FSGSBASE host: sysmsg arch_prctl remains trapped.
			extra: []testCase{
				{"sysmsg ARCH_SET_GS trapped on FSGSBASE", sysmsgIP, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_TRAP},
				{"sysmsg ARCH_SET_GS at ExecMapEnd trapped on FSGSBASE", layout.ExecMapEnd, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_TRAP},
				{"sysmsg ARCH_SET_FS trapped on FSGSBASE", sysmsgIP, linux.ARCH_SET_FS, 0, linux.SECCOMP_RET_TRAP},
			},
		},
		{
			idx: 1, // Non-FSGSBASE host: sysmsg arch_prctl is allowed.
			extra: []testCase{
				{"sysmsg ARCH_SET_GS preserved", sysmsgIP, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_ALLOW},
				{"sysmsg ARCH_SET_GS at ExecMapEnd boundary", layout.ExecMapEnd, linux.ARCH_SET_GS, 0, linux.SECCOMP_RET_ALLOW},
				{"sysmsg ARCH_SET_FS preserved", sysmsgIP, linux.ARCH_SET_FS, 0, linux.SECCOMP_RET_ALLOW},
			},
		},
	}

	for _, pc := range programCases {
		prog := programs[pc.idx]
		t.Run(prog.Name, func(t *testing.T) {
			instrs, err := prog.RenderInstructions(StubProcessVars(layout))
			if err != nil {
				t.Fatalf("RenderInstructions: %v", err)
			}
			compiled, err := bpf.Compile(instrs, true)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			for _, tc := range append(append([]testCase(nil), commonCases...), pc.extra...) {
				t.Run(tc.name, func(t *testing.T) {
					got := execStubProcessArchPrctl(t, compiled, tc.ip, tc.op, tc.addr)
					if got != tc.want {
						t.Errorf("ip=%#x op=%#x addr=%#x: got %#x, want %#x", tc.ip, tc.op, tc.addr, uint32(got), uint32(tc.want))
					}
				})
			}
		})
	}
}
