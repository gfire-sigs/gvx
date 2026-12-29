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

//go:build linux && arm64

package kvm

import (
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/ring0"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

func TestCreateProbeVM(t *testing.T) {
	for _, final := range []unix.Errno{0, unix.EPERM} {
		calls := 0
		vm, err := createProbeVM(7, func(trap, fd, op, arg uintptr) (uintptr, unix.Errno) {
			if trap != unix.SYS_IOCTL || fd != 7 || op != KVM_CREATE_VM || arg != 0 {
				t.Fatalf("unexpected probe ioctl: %d %d %d %d", trap, fd, op, arg)
			}
			calls++
			switch calls {
			case 1, 2:
				return 0, unix.EINTR
			case 3:
				return 12, final
			default:
				t.Fatal("retried a completed probe")
				return 0, unix.EIO
			}
		})
		if vm != 12 || err != final || calls != 3 {
			t.Fatalf("probe = (%d, %v) after %d calls, want (12, %v) after 3", vm, err, calls, final)
		}
	}
}

func TestUserTrapResume(t *testing.T) {
	cpuid.Initialize()
	ids := guestIDRegisters(cpuid.HostFeatureSet())
	if minimal := guestIDRegisters(cpuid.FeatureSet{}); minimal.ISAR0 != 0 || minimal.ISAR1 != 0 {
		t.Fatalf("optional instructions advertised without capabilities: %+v", minimal)
	}
	// ESR_EL1 for MRS X9, S3_0_C0_C0_0, with IL set.
	const midr = 0x62300121
	for _, tc := range []struct {
		name   string
		vector ring0.Vector
		esr    uint64
		wantX9 uint64
	}{
		{"MIDR", ring0.El0SyncSys, midr, ids.MIDR},
		{"PFR0", ring0.El0SyncSys, midr | 4<<1, 0x11},
		{"ISAR0", ring0.El0SyncSys, midr | 6<<1, ids.ISAR0},
		{"XZR", ring0.El0SyncSys, midr | 31<<5, 99},
		{"WFI", ring0.El0SyncWfx, 0x06000000, 99},
		{"WFE", ring0.El0SyncWfx, 0x06000001, 99},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var regs arch.Registers
			regs.Pc, regs.Regs[0], regs.Regs[8], regs.Regs[9] = 0x4000, 1, 64, 99
			want := regs
			want.Pc += 4
			want.Regs[9] = tc.wantX9
			if err := handleUserTrap(tc.vector, tc.esr, &regs, &linux.SignalInfo{}); err != platform.ErrContextInterrupt || regs != want {
				t.Fatalf("trap = (%v, %+v), want resume with %+v", err, regs, want)
			}
		})
	}
}

func TestUserTrapIllegal(t *testing.T) {
	for name, esr := range map[string]uint64{
		"MRS DAIF":    0x6232d121,
		"MSR DAIF":    0x6232d120,
		"MSR DAIFSet": 0x620cd3e4,
		"MSR MIDR":    0x62300120,
		"MRS SCTLR":   0x62300521,
	} {
		t.Run(name, func(t *testing.T) {
			var regs arch.Registers
			regs.Pc, regs.Regs[8] = 0x4000, 64
			before := regs
			var info linux.SignalInfo
			err := handleUserTrap(ring0.El0SyncSys, esr, &regs, &info)
			if err != platform.ErrContextSignal || regs != before || info.Signo != int32(unix.SIGILL) || info.Code != 1 || info.Addr() != before.Pc {
				t.Fatalf("trap = (%v, %+v, %+v), want SIGILL at unchanged PC", err, regs, info)
			}
		})
	}
}
