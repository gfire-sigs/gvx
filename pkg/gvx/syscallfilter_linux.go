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
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"sync"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

type deferredMmapSealer interface {
	NeedsDeferredMmapTrap() bool
	SealError() error
	SealWithMmapTrap(mapsFD int, installFilter func(seccomp.RuleSet) error) error
}

// applyHostLockdown applies Landlock and seccomp containment. For deferred KVM
// mmap trapping, it opens /proc/self/maps before Landlock runs. SealWithMmapTrap
// then maps pre-lockdown VMAs right after hostlockdown.Apply installs seccomp.
func (s *Sandbox) applyHostLockdown() (hostlockdown.Status, error) {
	return s.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, nil)
}

func (s *Sandbox) applyHostLockdownWith(
	applyFn func(hostlockdown.Options) (hostlockdown.Status, error),
	isLockedFn func() bool,
	overrideFilter func() error,
) (hostlockdown.Status, error) {
	recvMsgFDs := s.snapshotExtRecvMsgFDs()
	devices := s.snapshotExtDevices()
	if err := beginProcessLockdownApply(s); err != nil {
		return hostlockdown.Status{}, err
	}
	st, installedBySelf, err := func() (hostlockdown.Status, bool, error) {
		procLockdownMu.Lock()
		defer func() {
			endProcessLockdownApply()
			procLockdownMu.Unlock()
		}()

		opts := s.lockdownOptions()
		mapsFD := -1
		sealer, hasSealer := s.plat.(deferredMmapSealer)
		if hasSealer {
			if err := sealer.SealError(); err != nil {
				return hostlockdown.Status{}, false, err
			}
		}
		if hasSealer && sealer.NeedsDeferredMmapTrap() {
			if isLockedFn() {
				return hostlockdown.Status{}, false, fmt.Errorf("kvm deferred mmap trap unavailable: %w", ErrLockdownActive)
			}
			fd, err := unix.Open("/proc/self/maps", unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return hostlockdown.Status{}, false, fmt.Errorf("open /proc/self/maps for kvm lockdown: %w", err)
			}
			defer unix.Close(fd)
			mapsFD = fd
		}
		baseFilter := overrideFilter
		if baseFilter == nil {
			baseFilter = s.syscallFilterWithMapsFD(mapsFD)
		}
		opts.InstallSyscallFilter = baseFilter
		installed := false
		opts.OnApplied = func() {
			installed = true
			recordProcessExtensionLockdown(recvMsgFDs, devices)
		}
		st, err := applyFn(opts)
		if err != nil {
			return st, false, err
		}
		// Guard against a direct hostlockdown.Apply racing between IsLockedDown and
		// Apply above, which skips InstallSyscallFilter and leaves KVM unsealed.
		if hasSealer && sealer.NeedsDeferredMmapTrap() {
			return hostlockdown.Status{}, false, fmt.Errorf("kvm deferred mmap trap unavailable: %w", ErrLockdownActive)
		}
		return st, installed, nil
	}()
	if err != nil {
		return st, err
	}
	if !installedBySelf {
		if err := s.verifyActiveExtensionLockdown(); err != nil {
			return hostlockdown.Status{}, err
		}
	}
	// Apply returns the status of an earlier lockdown when one is active, so
	// check the ABI that it actually enforced before granting host devices.
	weak, err := checkDeviceLockdown(devices, runtime.GOOS, s.cfg.AllowBindAttach, st.LandlockABI, s.cfg.DeviceLandlockV4)
	if err != nil {
		return hostlockdown.Status{}, fmt.Errorf("gvx: extension host devices: %w", err)
	}
	warnDeviceLandlockV4(s.cfg.Warnings, weak, st.LandlockABI)
	// The owner's apply succeeded and its grants are recorded. Release the
	// reservation so later sandboxes observe the active process lockdown.
	s.releaseProcessLockdownOwnership()
	return st, nil
}

// buildSyscallFilterProgram assembles the single Linux seccomp program for a
// Sandbox. When trapRule is non-empty, it sits between denyRules and Allow.
// Non-exec mmap calls trap to SIGSYS, while MAP_DENYWRITE re-executions pass.
func buildSyscallFilterProgram(rules, denyRules seccomp.SyscallRules, trapRule seccomp.RuleSet, seccompOpts seccomp.ProgramOptions, recvMsgFDs []int) *seccomp.Program {
	var sets []seccomp.RuleSet
	if allow, protect := extensionSocketRules(recvMsgFDs); allow.Has(unix.SYS_RECVMSG) {
		rules = rules.Copy().Merge(allow)
		sets = append(sets, seccomp.RuleSet{Rules: protect, Action: seccomp.ReturnError.Code(uint16(unix.EPERM))})
	}
	sets = append(sets, seccomp.RuleSet{Rules: denyRules})
	if trapRule.Rules.Size() > 0 {
		sets = append(sets, trapRule)
	}
	sets = append(sets, seccomp.RuleSet{Rules: rules, Action: seccomp.Allow})
	if cgoBuild {
		sets = append(sets, seccomp.RuleSet{
			Rules:  seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{unix.SYS_CLONE3: seccomp.MatchAll{}}),
			Action: seccomp.ReturnError.Code(uint16(unix.ENOSYS)),
		})
	}
	// The calls that hostlockdown probes, and the calls that code in the
	// embedding process may try, return EPERM. The Sentry kills the
	// process for them, but a Go program that embeds gvx expects an error
	// from os/exec or os.Open.
	sets = append(sets, seccomp.RuleSet{Rules: rejectedRules(), Action: seccomp.ReturnError.Code(uint16(unix.EPERM))})

	if seccompLogOnly {
		seccompOpts.DefaultAction = seccomp.Log
	}
	return &seccomp.Program{
		RuleSets: sets,
		Options:  seccompOpts,
	}
}

// syscallFilter returns the function that installs the seccomp program of the
// Sentry on every thread of the process. The program is the one that runsc
// builds for the Sentry: an allowlist, where every other system call kills the
// process. The options follow the config of the Sandbox. The platform adds its
// own rules, and NAT adds the host socket rules of hostinet. A bind mount or a
// hostfs volume adds the rules of the host filesystem, which allow opens
// relative to a directory descriptor only. An ext4lite volume adds none, because
// its image file is open already.
func (s *Sandbox) syscallFilter() func() error {
	return s.syscallFilterWithMapsFD(-1)
}

func (s *Sandbox) syscallFilterWithMapsFD(mapsFD int) func() error {
	return func() error {
		// Landlock is active when InstallSyscallFilter runs; refresh the source
		// stub before seccomp blocks clone so PTRACE_SEIZE shares the domain.
		if refresher, ok := s.plat.(interface{ RefreshSourceForLockdown() error }); ok {
			if err := refresher.RefreshSourceForLockdown(); err != nil {
				return err
			}
		}
		hostDirs := s.usesHostDirs() || s.cfg.AllowBindAttach
		hostFS := config.HostFSNone
		if hostDirs {
			hostFS = config.HostFSReadWrite
		}
		opt := config.Options{
			Platform:    s.plat.SeccompInfo(),
			HostNetwork: s.cfg.NetworkMode == NetModeNAT,
			HostFS:      hostFS,
			// gvx has no control server and opens no /proc/self/fd directory. No
			// descriptor has this number.
			ControllerFD: math.MaxUint32,
			ProcSelfFD:   math.MaxUint32,
			// The C library of a cgo build creates threads with clone3 or with
			// its own clone flags.
			CgoEnabled: cgoBuild,
			// The race rules of runsc allow clone and openat with any arguments.
			// raceRuntimeRules adds the one call that the race runtime needs.
			OmitInstrumentation: true,
		}
		deviceRules := s.extensionDeviceSeccompRules(&opt)
		rules, denyRules := config.Rules(opt)
		rules.Merge(raceRuntimeRules())
		rules.Merge(deviceRules)
		rules.Merge(embedderRules(s.cfg, hostDirs, len(s.volumes) > 0 || s.rootVolume != nil))
		extFDs := s.snapshotExtRecvMsgFDs()
		if helperPIDs := s.allLiveHelperPIDs(); len(helperPIDs) > 0 {
			rules.Merge(helperChildSeccompRules(helperPIDs))
		}
		if cgoBuild {
			// The cgo rules of runsc allow clone3 for any flags, because runsc
			// cannot return ENOSYS. Seccomp cannot read the flags of clone3,
			// so a cgo build answers it with ENOSYS. The C library then falls
			// back to clone with the thread flags that embedderRules allows.
			rules.Remove(unix.SYS_CLONE3)
		}
		install := func(trapRule seccomp.RuleSet) error {
			return buildSyscallFilterProgram(rules, denyRules, trapRule, config.SeccompOptions(opt), extFDs).Install(nil)
		}
		if sealer, ok := s.plat.(deferredMmapSealer); ok {
			if err := sealer.SealError(); err != nil {
				return err
			}
			if sealer.NeedsDeferredMmapTrap() {
				return sealer.SealWithMmapTrap(mapsFD, install)
			}
		}
		return install(seccomp.RuleSet{})
	}
}

// rejectedRules lists the calls that return EPERM when no allow rule matches.
// The list is short on purpose, because every call here keeps the process
// alive where the Sentry of runsc dies. Each call has a reason:
//   - hostlockdown probes execve, execveat, clone, openat, and socket.
//   - The Go runtime opens cgroup files once a second to adjust GOMAXPROCS and
//     treats a failure as "no limit". Code in the embedding process may call
//     os/exec, os.Open, or net.Dial, and expects an error from each.
//
// The calls open, creat, fork, vfork, clone3, and openat2 stay outside the
// list, so they kill the process. The Go standard library does not call them
// in a build without cgo.
func rejectedRules() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_EXECVE:   seccomp.MatchAll{},
		unix.SYS_EXECVEAT: seccomp.MatchAll{},
		unix.SYS_CLONE:    seccomp.MatchAll{},
		unix.SYS_OPENAT:   seccomp.MatchAll{},
		unix.SYS_SOCKET:   seccomp.MatchAll{},
	})
}

// embedderRules lists the host calls that gvx makes beyond the Sentry of runsc.
// The Sentry in runsc runs in its own process with a gofer and the control
// server. The Sentry in gvx runs in the host process and reaches the host
// through Go packages, so these calls come from pkg/fd, os.Root, and the net
// package. Each rule is as narrow as the call allows.
func embedderRules(cfg Config, hostDirs, volumes bool) seccomp.SyscallRules {
	rules := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		// pkg/fd marks a duplicated descriptor close-on-exec.
		unix.SYS_FCNTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.F_SETFD),
				seccomp.EqualTo(unix.FD_CLOEXEC),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.F_DUPFD_CLOEXEC),
			},
		},
	})
	// The Go runtime reads the CPU affinity mask once a second to adjust
	// GOMAXPROCS. The call reads one mask and has no side effect.
	rules.Add(unix.SYS_SCHED_GETAFFINITY, seccomp.MatchAll{})
	if cgoBuild {
		// Bionic pthread_create calls clone with these flags, and so does
		// glibc after clone3 fails with ENOSYS. The cgo rules of runsc allow
		// the flags of musl, which add CLONE_DETACHED. The flags create a
		// thread only.
		rules.Add(unix.SYS_CLONE, seccomp.PerArg{
			seccomp.EqualTo(unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES |
				unix.CLONE_SIGHAND | unix.CLONE_THREAD | unix.CLONE_SYSVSEM |
				unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID |
				unix.CLONE_CHILD_CLEARTID),
		})
		// A new bionic thread resets its own pointer authentication key A.
		rules.Add(unix.SYS_PRCTL, seccomp.PerArg{
			seccomp.EqualTo(unix.PR_PAC_RESET_KEYS),
			seccomp.EqualTo(unix.PR_PAC_APIAKEY),
		})
		// The C library waits with the bitset form of private futexes. The
		// form acts on the futex word of the caller only.
		for _, flags := range []uintptr{linux.FUTEX_PRIVATE_FLAG, linux.FUTEX_PRIVATE_FLAG | linux.FUTEX_CLOCK_REALTIME} {
			rules.Add(unix.SYS_FUTEX, seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.FUTEX_WAIT_BITSET | flags),
			})
		}
	}
	if hostDirs {
		// os.Root.Rename calls renameat. The host filesystem rules of runsc
		// have only renameat2.
		rules.Add(unix.SYS_RENAMEAT, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		})
		// hostfs opens entries beneath pinned directory descriptors with
		// openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS).
		rules.Add(unix.SYS_OPENAT2, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.SizeofOpenHow),
		})
		// hostfs creates hard links relative to pinned directory descriptors
		// with flags=0; runsc's filter allows linkat only for procSelfFD.
		rules.Add(unix.SYS_LINKAT, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		})
		// hostfs coordinates concurrent .gvx_meta reads and writes across
		// sandboxes with advisory flock locks on the pre-opened .gvx_meta.lock
		// descriptor.
		for _, op := range []uintptr{
			unix.LOCK_SH,
			unix.LOCK_EX,
			unix.LOCK_SH | unix.LOCK_NB,
			unix.LOCK_EX | unix.LOCK_NB,
			unix.LOCK_UN,
		} {
			rules.Add(unix.SYS_FLOCK, seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(op),
			})
		}
		// hostfs serves FALLOC_FL_KEEP_SIZE via fallocate(2); runsc's base
		// filter allows only mode 0 and FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE.
		rules.Add(unix.SYS_FALLOCATE, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(unix.FALLOC_FL_KEEP_SIZE),
		})
		// hostfs updates timestamps relative to pinned directory descriptors
		// with AT_SYMLINK_NOFOLLOW; runsc's filter allows named utimensat only
		// on procSelfFD.
		rules.Add(unix.SYS_UTIMENSAT, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW),
		})
		// hostfs updates host permission bits in PermHost mode via fchmodat2
		// without following symbolic links and never sets S_ISUID.
		rules.Add(unix.SYS_FCHMODAT2, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.MaskedEqual(unix.S_ISUID, 0),
			seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW),
		})
		// hostfs may stat entries in PermHost mode with AT_STATX_DONT_SYNC so
		// NFS can answer from the client attribute cache.
		rules.Add(unix.SYS_STATX, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT | unix.AT_STATX_DONT_SYNC),
			seccomp.EqualTo(unix.STATX_BASIC_STATS | unix.STATX_BTIME),
		})
		// hostfs checks symlink refusals with fstatat(AT_SYMLINK_NOFOLLOW),
		// which upstream removed from hostFilesystemFilters.
		rules.Add(unix.SYS_NEWFSTATAT, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW),
		})
		if !statxSupported() {
			// hostfs stats entries with fstatat when the kernel has no
			// statx (Linux before 4.11). fstatat accepts AT_NO_AUTOMOUNT
			// since Linux 2.6.38 (ignored on 3.1 to 4.10, implied on 4.11+).
			rules.Add(unix.SYS_NEWFSTATAT, seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT),
			})
		}
		if runtime.GOOS == "android" || !openat2Supported() {
			// hostfs falls back to single-component openat(O_NOFOLLOW|O_CLOEXEC)
			// when openat2 is unavailable (e.g. Android or older Linux kernels).
			rules.Add(unix.SYS_OPENAT, seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.MaskedEqual(unix.O_NOFOLLOW|unix.O_CLOEXEC, unix.O_NOFOLLOW|unix.O_CLOEXEC),
			})
		}
	}
	if volumes && !hostDirs {
		// An ext4lite volume holds an exclusive lock on its image file. The
		// close of the volume releases the lock with flock(LOCK_UN) before it
		// closes the descriptor. The rule allows no other operation.
		rules.Add(unix.SYS_FLOCK, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(unix.LOCK_UN),
		})
	}
	hasStreamForwards := cfg.CheckpointListener != nil || cfg.ControlListener != nil
	if !hasStreamForwards {
		for _, pf := range cfg.PortForwards {
			if pf.GuestSocket != "" || pf.HostSocket != "" || pf.Protocol == "" || pf.Protocol == "tcp" || pf.Protocol == "unix" {
				hasStreamForwards = true
				break
			}
		}
	}
	if hasStreamForwards {
		// AcceptListener / AcceptControlConn / AcceptCheckpointConn accepts
		// connections on pre-bound TCP and Unix listeners and configures
		// keepalive and TCP_NODELAY on accepted TCP sockets.
		rules.Add(unix.SYS_ACCEPT4, seccomp.MatchAll{})
		rules.Add(unix.SYS_GETSOCKNAME, seccomp.MatchAll{})
		rules.Add(unix.SYS_GETPEERNAME, seccomp.MatchAll{})
		rules.Add(unix.SYS_SETSOCKOPT, seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(unix.SOL_SOCKET),
				seccomp.EqualTo(unix.SO_KEEPALIVE),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(unix.IPPROTO_TCP),
				seccomp.EqualTo(unix.TCP_NODELAY),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(unix.IPPROTO_TCP),
				seccomp.EqualTo(unix.TCP_KEEPIDLE),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(unix.IPPROTO_TCP),
				seccomp.EqualTo(unix.TCP_KEEPINTVL),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(unix.IPPROTO_TCP),
				seccomp.EqualTo(unix.TCP_KEEPCNT),
			},
		})
	}
	if cfg.CheckpointListener != nil || cfg.ControlListener != nil {
		// Control/checkpoint listeners verify Unix peer UID via SO_PEERCRED.
		rules.Add(unix.SYS_GETEUID, seccomp.MatchAll{})
		rules.Add(unix.SYS_GETSOCKOPT, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(unix.SOL_SOCKET),
			seccomp.EqualTo(unix.SO_PEERCRED),
		})
		if cfg.AllowVolumeAttach || cfg.AllowBindAttach {
			// SCM_RIGHTS attachment receives pre-opened file or directory
			// descriptors over the control Unix socket and acquires
			// non-blocking advisory flock locks on them.
			rules.Add(unix.SYS_RECVMSG, seccomp.PerArg{
				seccomp.NonNegativeFD{},
			})
			for _, op := range []uintptr{
				unix.LOCK_SH | unix.LOCK_NB,
				unix.LOCK_EX | unix.LOCK_NB,
				unix.LOCK_UN,
			} {
				rules.Add(unix.SYS_FLOCK, seccomp.PerArg{
					seccomp.NonNegativeFD{},
					seccomp.EqualTo(op),
				})
			}
		}
	}
	switch cfg.NetworkMode {
	case NetModeNAT:
		// The net package opens sockets with protocol 0, but hostinet allows
		// only sockets with an explicit protocol.
		for _, family := range []uintptr{unix.AF_INET, unix.AF_INET6} {
			for _, typ := range []uintptr{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				rules.Add(unix.SYS_SOCKET, seccomp.PerArg{
					seccomp.EqualTo(family),
					seccomp.EqualTo(typ | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC),
					seccomp.EqualTo(0),
				})
			}
		}
	case NetModeWireGuard:
		// The pre-bound UDP socket of wireguard-go sends and receives
		// datagrams. Seccomp cannot read the peer address, so the filter cannot
		// pin the peer port the way the Seatbelt profile does.
		rules.Add(unix.SYS_SENDTO, seccomp.MatchAll{})
		rules.Add(unix.SYS_RECVFROM, seccomp.MatchAll{})
	case NetModeNone, NetModeLink:
	}
	if len(cfg.UnixForwards) > 0 {
		// Boot-time --unix-forward helpers (or embedder-managed dial helpers)
		// are spawned before lockdown and reaped/killed after lockdown.
		rules.Merge(helperChildSeccompRules(nil))
	}
	return rules
}

func (s *Sandbox) allLiveHelperPIDs() []int {
	pids := s.extensionHelperPIDs()
	for _, pid := range liveExtensionHelperPIDs() {
		if !slices.Contains(pids, pid) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (s *Sandbox) extensionHelperPIDs() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.extHelpers) == 0 {
		return nil
	}
	pids := make([]int, 0, len(s.extHelpers))
	for _, hp := range s.extHelpers {
		if hp == nil {
			continue
		}
		select {
		case <-hp.Done():
			// Already reaped before lockdown; do not pin a potentially recycled PID.
			continue
		default:
		}
		if pid := hp.PID(); pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// helperChildSeccompRules allows Go's os/exec child reaping and forced-kill
// calls for pre-lockdown helper processes (boot-time --unix-forward helpers
// and extension HelperProcess workers). Because pidfd_open and
// clone(CLONE_PIDFD) stay blocked, the pidfd rules operate only on descriptors
// opened before host lockdown. Forced Kill() of unpinned external helpers
// relies on pidfd_send_signal (Linux >= 5.4 and Android >= 12); HelperProcess
// additionally pins exact live helper PIDs for SYS_KILL fallback.
func helperChildSeccompRules(helperPIDs []int) seccomp.SyscallRules {
	rules := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		// Go's (*os.Process).pidfdWait calls waitid(P_PIDFD, fd, &info, WEXITED, &rusage)
		// on Linux >= 5.4 and Android >= 12. When pidfd is unavailable,
		// (*os.Process).blockUntilWaitable falls back to
		// waitid(P_PID, pid, &info, WEXITED|WNOWAIT, nil) before wait4.
		unix.SYS_WAITID: seccomp.Or{
			seccomp.PerArg{
				seccomp.EqualTo(unix.P_PIDFD),
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.WEXITED),
			},
			seccomp.And{
				seccomp.PerArg{
					seccomp.EqualTo(unix.P_PID),
					seccomp.NonNegativeFD{},
					seccomp.AnyValue{},
					seccomp.EqualTo(unix.WEXITED | unix.WNOWAIT),
					seccomp.EqualTo(0),
				},
				seccomp.PerArg{
					seccomp.AnyValue{},
					seccomp.GreaterThan(0),
				},
			},
		},
		// Go's (*os.Process).pidWait calls wait4(pid, &status, 0, &rusage) when
		// pidfd is unavailable.
		unix.SYS_WAIT4: seccomp.And{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.GreaterThan(0),
			},
		},
		// Go's (*os.Process).pidfdSendSignal calls pidfd_send_signal(fd, SIGKILL, nil, 0)
		// for Process.Kill() and Process.Signal(SIGKILL).
		unix.SYS_PIDFD_SEND_SIGNAL: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(unix.SIGKILL),
			seccomp.EqualTo(0),
			seccomp.EqualTo(0),
		},
	})
	for _, pid := range helperPIDs {
		if pid <= 0 {
			continue
		}
		// Fallback for HelperProcess.Kill() on Linux hosts without pidfd,
		// pinned to the exact pre-lockdown helper PID and SIGKILL.
		rules.Add(unix.SYS_KILL, seccomp.PerArg{
			seccomp.EqualTo(uintptr(pid)),
			seccomp.EqualTo(unix.SIGKILL),
		})
	}
	return rules
}

// extensionSocketRules grants recvmsg and keeps the pre-opened socket in its
// reserved slot for the life of the grant. The base rules deny dup2 and
// close_range. Do not extend sendmsg: seccomp cannot inspect SCM_RIGHTS.
func extensionSocketRules(recvMsgFDs []int) (allow, protect seccomp.SyscallRules) {
	allow = seccomp.MakeSyscallRules(nil)
	protect = seccomp.MakeSyscallRules(nil)
	for _, fd := range recvMsgFDs {
		if fd < 0 {
			continue
		}
		allow.Add(unix.SYS_RECVMSG, seccomp.PerArg{seccomp.EqualTo(uintptr(fd))})

		// Linux consumes only the low 32 bits of close and dup3 descriptors.
		match := seccomp.MaskedEqual(math.MaxUint32, uintptr(fd))
		protect.Add(unix.SYS_CLOSE, seccomp.PerArg{match})
		protect.Add(unix.SYS_DUP3, seccomp.PerArg{seccomp.AnyValue{}, match})
	}
	if allow.Has(unix.SYS_RECVMSG) {
		// The shared-memory importer queries seals on received memfds. The
		// kernel assigns those descriptors independently of the socket slots.
		allow.Add(unix.SYS_FCNTL, seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(unix.F_GET_SEALS),
			seccomp.EqualTo(0),
		})
	}
	return allow, protect
}

// statxSupported reports whether the host kernel implements statx(2).
// Only ENOSYS triggers fallback, matching host.go and openat2Supported.
// Callers must invoke this probe before installing the seccomp filter.
var statxSupported = sync.OnceValue(func() bool {
	var st unix.Statx_t
	err := unix.Statx(-1, "", 0, 0, &st)
	return !errors.Is(err, unix.ENOSYS)
})

// openat2Supported reports whether the host kernel implements openat2(2).
var openat2Supported = sync.OnceValue(func() bool {
	var how unix.OpenHow
	fd, err := unix.Openat2(-1, "", &how)
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	return !errors.Is(err, unix.ENOSYS)
})
