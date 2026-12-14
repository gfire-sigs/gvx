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

// applyNetLinkTestLockdownOpts installs the exact production NetModeLink
// seccomp-bpf policy (HostNetwork: false, no SYS_SOCKET/SYS_SENDTO/SYS_RECVFROM)
// alongside hostlockdown.Apply so the test exercises real Linux confinement.
func applyNetLinkTestLockdownOpts(opts hostlockdown.Options) (hostlockdown.Status, error) {
	opts.InstallSyscallFilter = func() error {
		opt := config.Options{
			Platform:            platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()},
			HostFS:              config.HostFSNone,
			HostNetwork:         opts.AllowOutboundNet,
			ControllerFD:        math.MaxUint32,
			ProcSelfFD:          math.MaxUint32,
			CgoEnabled:          cgoBuild,
			OmitInstrumentation: true,
			NoMadvFree:          true,
		}
		rules, denyRules := config.Rules(opt)
		rules.Merge(raceRuntimeRules())
		rules.Merge(embedderRules(Config{NetworkMode: NetModeLink}, false, false))
		if cgoBuild {
			rules.Remove(unix.SYS_CLONE3)
		}
		return buildSyscallFilterProgram(rules, denyRules, seccomp.RuleSet{}, config.SeccompOptions(opt)).Install(nil)
	}
	return hostlockdown.Apply(opts)
}
