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
	"math"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

func applyHostfsTestLockdown(dir string, readOnly bool) (hostlockdown.Status, error) {
	return applyHostfsTestLockdownOpts(hostlockdown.Options{
		Mounts: []hostlockdown.HostMount{
			{Path: dir, ReadOnly: readOnly},
		},
	})
}

func applyHostfsTestLockdownOpts(opts hostlockdown.Options) (hostlockdown.Status, error) {
	opts.InstallSyscallFilter = func() error {
		opt := config.Options{
			Platform:            platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()},
			HostFS:              config.HostFSReadWrite,
			ControllerFD:        math.MaxUint32,
			ProcSelfFD:          math.MaxUint32,
			CgoEnabled:          cgoBuild,
			OmitInstrumentation: true,
			NoMadvFree:          true,
		}
		rules, denyRules := config.Rules(opt)
		rules.Merge(raceRuntimeRules())
		rules.Merge(embedderRules(Config{}, true, false))
		if cgoBuild {
			rules.Remove(unix.SYS_CLONE3)
		}
		return buildSyscallFilterProgram(rules, denyRules, seccomp.RuleSet{}, config.SeccompOptions(opt)).Install(nil)
	}
	return hostlockdown.Apply(opts)
}

func extensionTestSyscallFilter() func() error {
	return func() error {
		const runtimeThread = unix.CLONE_VM |
			unix.CLONE_FS |
			unix.CLONE_FILES |
			unix.CLONE_SIGHAND |
			unix.CLONE_SYSVSEM |
			unix.CLONE_THREAD
		const libcThread = runtimeThread |
			unix.CLONE_SETTLS |
			unix.CLONE_PARENT_SETTID |
			unix.CLONE_CHILD_CLEARTID
		rejected := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_EXECVE:   seccomp.MatchAll{},
			unix.SYS_EXECVEAT: seccomp.MatchAll{},
			unix.SYS_CLONE:    seccomp.MatchAll{},
			unix.SYS_SOCKET:   seccomp.MatchAll{},
			unix.SYS_OPENAT:   seccomp.MatchAll{},
		})
		sets := []seccomp.RuleSet{
			{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_CLONE: seccomp.Or{
						seccomp.PerArg{seccomp.EqualTo(runtimeThread)},
						seccomp.PerArg{seccomp.EqualTo(runtimeThread | unix.CLONE_SETTLS)},
						seccomp.PerArg{seccomp.EqualTo(libcThread)},
						seccomp.PerArg{seccomp.EqualTo(libcThread | unix.CLONE_DETACHED)},
					},
				}),
				Action: seccomp.Allow,
			},
			{
				Rules:  rejected,
				Action: seccomp.ReturnError.Code(uint16(unix.EPERM)),
			},
		}
		program := &seccomp.Program{
			RuleSets: sets,
			Options:  seccomp.ProgramOptions{DefaultAction: seccomp.Allow},
		}
		return program.Install(nil)
	}
}

// applyExtensionTestLockdown applies real Linux Landlock and seccomp lockdown
// (blocking execve, execveat, non-thread clone, openat, and socket with EPERM)
// while keeping DefaultAction Allow so the Go -race test runtime does not die
// with SIGSYS during post-lockdown test assertions and teardown.
func applyExtensionTestLockdown() (bool, error) {
	_, err := hostlockdown.Apply(hostlockdown.Options{
		InstallSyscallFilter: extensionTestSyscallFilter(),
	})
	return true, err
}
