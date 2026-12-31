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

//go:build linux

package gvx

import (
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

func TestExtensionSocketPolicy(t *testing.T) {
	const (
		first  = 7
		other  = 8
		second = 11
	)
	opt := config.Options{Platform: platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()}}
	rules, deny := config.Rules(opt)
	rules.Merge(embedderRules(Config{}, false, false))
	compile := func(fds []int) bpf.Program {
		t.Helper()
		program := buildSyscallFilterProgram(rules, deny, seccomp.RuleSet{}, config.SeccompOptions(opt), fds)
		insns, _, err := program.Build()
		if err != nil {
			t.Fatalf("build filter for grants %v: %v", fds, err)
		}
		compiled, err := bpf.Compile(insns, true)
		if err != nil {
			t.Fatalf("compile filter for grants %v: %v", fds, err)
		}
		return compiled
	}
	with := compile([]int{-1, first, second})
	without := compile(nil)
	allow := linux.SECCOMP_RET_ALLOW
	denySlot := linux.SECCOMP_RET_ERRNO.WithReturnCode(uint16(unix.EPERM))
	defaultAction := linux.SECCOMP_RET_KILL_PROCESS
	if seccompLogOnly {
		defaultAction = linux.SECCOMP_RET_LOG
	}
	for _, tc := range []struct {
		name          string
		nr            int32
		args          [6]uint64
		with, without linux.BPFAction
	}{
		{"receive on first socket", unix.SYS_RECVMSG, [6]uint64{first}, allow, defaultAction},
		{"receive on second socket", unix.SYS_RECVMSG, [6]uint64{second}, allow, defaultAction},
		{"receive on ungranted socket", unix.SYS_RECVMSG, [6]uint64{other}, defaultAction, defaultAction},
		{"ordinary send flags stay denied", unix.SYS_SENDMSG, [6]uint64{first}, defaultAction, defaultAction},
		{"existing send flags stay allowed", unix.SYS_SENDMSG, [6]uint64{first, 0, unix.MSG_DONTWAIT | unix.MSG_NOSIGNAL}, allow, allow},
		{"query received memfd seals", unix.SYS_FCNTL, [6]uint64{other, unix.F_GET_SEALS}, allow, defaultAction},
		{"seal query requires zero third argument", unix.SYS_FCNTL, [6]uint64{other, unix.F_GET_SEALS, 1}, defaultAction, defaultAction},
		{"seal query requires nonnegative descriptor", unix.SYS_FCNTL, [6]uint64{^uint64(0), unix.F_GET_SEALS}, defaultAction, defaultAction},
		{"adding seals stays denied", unix.SYS_FCNTL, [6]uint64{other, unix.F_ADD_SEALS}, defaultAction, defaultAction},
		{"close reserved socket", unix.SYS_CLOSE, [6]uint64{first}, denySlot, allow},
		{"close uses low descriptor bits", unix.SYS_CLOSE, [6]uint64{1<<32 | first}, denySlot, allow},
		{"close ordinary descriptor", unix.SYS_CLOSE, [6]uint64{other}, allow, allow},
		{"replace second reserved slot", unix.SYS_DUP3, [6]uint64{other, second, unix.O_CLOEXEC}, denySlot, allow},
		{"replacement uses low descriptor bits", unix.SYS_DUP3, [6]uint64{other, 1<<32 | second, unix.O_CLOEXEC}, denySlot, allow},
		{"duplicate to ordinary slot", unix.SYS_DUP3, [6]uint64{first, other, unix.O_CLOEXEC}, allow, allow},
		{"disconnect without releasing slot", unix.SYS_SHUTDOWN, [6]uint64{first, unix.SHUT_RDWR}, allow, allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := execSyscallAction(t, with, tc.nr, tc.args); got != tc.with {
				t.Errorf("filter action with grants = %#x, want %#x", got, tc.with)
			}
			if got := execSyscallAction(t, without, tc.nr, tc.args); got != tc.without {
				t.Errorf("filter action without grants = %#x, want %#x", got, tc.without)
			}
		})
	}
}
