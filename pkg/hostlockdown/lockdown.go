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

// Package hostlockdown applies irreversible host OS self-containment to the
// current process after all required host handles are open. Windows uses a
// restricted thread token, an Untrusted primary token, a job object, and no
// win32k. macOS uses a Seatbelt profile and RLIMIT_NPROC=0. Linux uses Landlock
// LSM path rules and a seccomp system-call allowlist. A host mount is a
// directory, one regular file, or one character device on Linux.
package hostlockdown

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// ErrUnsupported reports that the host OS lacks a lockdown implementation or
// a required lockdown primitive such as Landlock. Apply never returns a
// success Status when it enforces nothing.
var ErrUnsupported = errors.New("hostlockdown: unsupported host OS")

// ErrNotLockedDown reports that BindThread ran before a successful Apply.
var ErrNotLockedDown = errors.New("hostlockdown: Apply has not succeeded")

// HostMount names one host directory or one host regular file that the locked
// process may open. A directory mount allows every file below the directory.
// A file mount allows that one file only. The parent directory and the
// sibling files of a file mount stay closed by path.
type HostMount struct {
	// Path is the host directory, or the host file when File is true. It must
	// exist when Apply runs. Apply refuses the root of a file system, such as
	// "/" or "C:\".
	Path string

	// ReadOnly limits the locked process to read access to Path and, for a
	// directory mount, to everything below it.
	ReadOnly bool

	// File marks Path as one regular file. Apply refuses the mount when Path
	// is not a regular file. Apply accepts a symbolic link to a regular file.
	// The lockdown does not allow access to the parent directory by path.
	File bool

	// Device marks Path as one host character device. Only Linux accepts it.
	// Landlock grants read, write, and, from ABI v5 on, ioctl(2) on the device
	// and nothing else. Apply refuses the mount when Path is not a character
	// device or when ReadOnly or File is also set.
	Device bool
}

// Options configures the host OS lockdown boundary.
type Options struct {
	// Mounts lists the host directories and files that the locked process
	// may open. Apply accepts duplicate and nested entries, including a file
	// mount below a directory mount. The lockdown only adds allow rules, so a
	// path is writable when any entry that covers it is writable.
	Mounts []HostMount

	// AllowOutboundNet permits new outbound TCP and UDP connections and accept
	// on pre-bound listeners when Track A (-net=nat) is active. Apply
	// blocks all outbound traffic when AllowOutboundNet is false and
	// OutboundUDPPorts is empty.
	AllowOutboundNet bool

	// PrewarmNetwork initializes host networking libraries before lockdown even
	// when AllowOutboundNet is false, so pre-connected stream sockets passed
	// into the sandbox (such as NetModeLink) remain usable after Apply.
	PrewarmNetwork bool

	// PreboundListeners counts pre-bound stream listeners that call
	// AcceptListener while AllowOutboundNet is true. Windows pre-warms at
	// least this many locked accept-broker threads before closing the broker
	// token handle.
	PreboundListeners int

	// AllowLoopbackBind permits binding new TCP and UDP listeners on host
	// loopback addresses (127.0.0.1 and ::1) after Apply while
	// AllowOutboundNet is true. Non-loopback interfaces and Unix domain
	// sockets remain blocked unless listed in AllowedBindAddrs.
	AllowLoopbackBind bool

	// AllowedBindAddrs lists explicit host IP literals (such as "0.0.0.0",
	// "::", or a LAN IP) that ListenAllowed and ListenPacketAllowed may bind
	// after Apply while AllowOutboundNet is true. Unlisted addresses and Unix
	// domain sockets remain blocked.
	AllowedBindAddrs []string

	// DynamicListeners bounds concurrent dynamic TCP listeners that call
	// AcceptListener while AllowLoopbackBind or AllowedBindAddrs is enabled.
	// Windows pre-warms enough locked accept-broker threads for
	// PreboundListeners plus DynamicListeners.
	DynamicListeners int

	// AllowBindAttach authorizes runtime hostfs bind-mount attachment via
	// control-socket FD transfer after Apply. On macOS Seatbelt, this permits
	// consuming explicit per-path sandbox file extension tokens issued by the
	// unlocked client while keeping all other host paths denied. On Linux, it
	// skips Landlock for boot-time and runtime bind mounts (leaving
	// Status.UnboundFileOpenBlocked false) while keeping seccomp active.
	// In-process hostfs then confines binds using openat2 or openat.
	AllowBindAttach bool

	// OutboundUDPPorts lists remote UDP ports that pre-bound UDP sockets may
	// send to and receive from. The -net=wg backend sets the WireGuard peer
	// port here. Seatbelt can match remote ports but not remote addresses.
	// Apply ignores OutboundUDPPorts when AllowOutboundNet is true.
	OutboundUDPPorts []uint16

	// CPUQuotaMillis caps the CPU time of the process, in thousandths of a CPU.
	// Zero means no cap. Only Windows enforces it, with a hard cap on the
	// containment job. Status.CPUQuotaEnforced reports whether Apply did.
	CPUQuotaMillis int64

	// TTYPath names the pre-opened host terminal device node (such as
	// "/dev/ttys001") that the locked process configures with ioctl to enter
	// and restore raw terminal mode. macOS grants file-ioctl on that literal
	// path without granting file-read or file-write.
	TTYPath string

	// InstallSyscallFilter installs the seccomp program of the embedder. Only
	// Linux uses it, and Apply fails there when it is nil. The caller builds the
	// program, because the allowlist depends on the Sentry platform, which this
	// package must not import. The function must install the program on every
	// thread of the process.
	InstallSyscallFilter func() error

	// OnApplied runs once inside the winning Apply call after OS containment
	// succeeds and before IsLockedDown transitions to true. It runs under the
	// internal lockdown mutex and must not call Apply. Later idempotent Apply
	// calls do not invoke it.
	OnApplied func()
}

// Status reports the containment primitives enforced by Apply. Apply sets a
// field only after the OS call succeeded. It also observes the effect with a
// self-probe in the locked process or by reading the OS state back.
type Status struct {
	Applied bool

	// SubprocessBlocked reports that the kernel rejects new child processes.
	// macOS: a spawn probe failed. Windows: the process belongs to a job
	// with an active process limit of one.
	SubprocessBlocked bool

	// UnboundFileOpenBlocked reports that opens outside every mount fail.
	// macOS: probe opens failed in the whole process. Windows: probe opens
	// failed under the NULL_SID restricted token attached to process threads
	// and maintained by BindThread and the background thread sweeper; mounted
	// files open only through the sealed pinned-root file broker. Linux:
	// Landlock confines descriptor-relative opens to Options.Mounts and seccomp
	// blocks other opens. On Linux this stays false when Options.AllowBindAttach
	// skips Landlock, and on Android when a mount exists because Android skips
	// Landlock under the Zygote seccomp policy.
	UnboundFileOpenBlocked bool

	// CPUQuotaEnforced reports that the OS caps the CPU time of the process at
	// Options.CPUQuotaMillis. It is false when the option is zero and on a host
	// OS that has no such cap. Windows reads the cap back from the job.
	CPUQuotaEnforced bool

	// IntegrityDowngraded reports an Untrusted integrity primary token. Windows only.
	IntegrityDowngraded bool

	// Win32kBlocked reports that the process mitigation policy blocks win32k system calls. Windows only.
	Win32kBlocked bool

	// NetworkOutboundBlocked reports that a self-probe observed a rejected
	// outbound TCP connect. Apply leaves it false when the options allow
	// outbound traffic.
	NetworkOutboundBlocked bool

	// LandlockABI is the Landlock ABI version of the ruleset that Apply
	// enforced on Linux. It is zero when Apply enforced no Landlock ruleset:
	// on other host OSes, on Android, with Options.AllowBindAttach, and on a
	// kernel without Landlock when Options.Mounts is empty.
	LandlockABI int

	SeatbeltProfile string
}

var (
	lockdownMu          sync.Mutex
	lockedDownFlag      atomic.Bool
	loopbackBindAllowed atomic.Bool
	allowedBindAddrs    atomic.Pointer[[]netip.Addr]
	lastStatus          Status
)

// Apply locks down the current host process using OS-native containment
// primitives. Apply is idempotent within a process.
//
// Apply returns an error when any required primitive fails to install or when
// a self-probe shows that the primitive does not hold. After an error the
// process can be partly locked and the caller must stop using it.
//
// Precondition: Open all hypervisor handles, cached .erofs layer descriptors,
// network listeners/sockets, and the os.Root handle of every host mount before
// calling Apply.
func Apply(opts Options) (Status, error) {
	lockdownMu.Lock()
	defer lockdownMu.Unlock()
	if lockedDownFlag.Load() {
		return lastStatus, nil
	}
	for _, port := range opts.OutboundUDPPorts {
		if port == 0 {
			return Status{}, errors.New("hostlockdown: OutboundUDPPorts contains port 0")
		}
	}
	if err := validateMounts(opts.Mounts); err != nil {
		return Status{}, err
	}
	parsedBindAddrs, err := parseAllowedBindAddrs(opts.AllowedBindAddrs)
	if err != nil {
		return Status{}, err
	}
	pinGOMAXPROCS()
	st, err := applyOSLockdown(opts)
	if err != nil {
		return st, err
	}
	st.Applied = true
	lastStatus = st
	loopbackBindAllowed.Store(opts.AllowOutboundNet && opts.AllowLoopbackBind)
	if opts.AllowOutboundNet && len(parsedBindAddrs) > 0 {
		copied := slices.Clone(parsedBindAddrs)
		allowedBindAddrs.Store(&copied)
	} else {
		allowedBindAddrs.Store(nil)
	}
	if opts.OnApplied != nil {
		opts.OnApplied()
	}
	lockedDownFlag.Store(true)
	return st, nil
}

func parseAllowedBindAddrs(raw []string) ([]netip.Addr, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("hostlockdown: invalid AllowedBindAddrs entry %q: want a bare IP literal", entry)
		}
		addr = addr.Unmap()
		if !slices.Contains(out, addr) {
			out = append(out, addr)
		}
	}
	return out, nil
}

func isBindAddrAllowed(addr netip.Addr) bool {
	if !IsLockedDown() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() && loopbackBindAllowed.Load() {
		return true
	}
	if ptr := allowedBindAddrs.Load(); ptr != nil {
		return slices.Contains(*ptr, addr)
	}
	return false
}

// pinGOMAXPROCS fixes GOMAXPROCS at its current value.
//
// WHY: Since Go 1.25 the runtime sysmon thread re-reads the CPU count once a
// second and resets GOMAXPROCS to it. On macOS the read is a sysctl call. The
// Seatbelt profile rejects it, the runtime sees one CPU, and GOMAXPROCS drops
// to 1 for the rest of the process. Calling GOMAXPROCS with a positive value
// marks the setting as manual, even when the value does not change, and sysmon
// then stops the updates. The pin is also harmless on the other hosts, because
// their CPU count does not change after lockdown.
func pinGOMAXPROCS() {
	runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
}

// validateMounts refuses an empty path and the root of a file system. A root
// mount would allow every host file. It also refuses a file mount whose path
// is missing or is not a regular file, and a device mount whose path is not a
// character device or whose host OS is not Linux.
func validateMounts(mounts []HostMount) error {
	for i, m := range mounts {
		if m.Path == "" {
			return fmt.Errorf("hostlockdown: mount %d has an empty path", i)
		}
		abs, err := filepath.Abs(m.Path)
		if err != nil {
			return fmt.Errorf("hostlockdown: resolve mount %q: %w", m.Path, err)
		}
		if filepath.Dir(abs) == abs {
			return fmt.Errorf("hostlockdown: mount %q is the root of a file system and would allow every host file", m.Path)
		}
		if m.Device {
			if err := validateDeviceMount(m, abs); err != nil {
				return err
			}
			continue
		}
		if !m.File {
			continue
		}
		info, err := os.Stat(abs)
		if err != nil {
			return fmt.Errorf("hostlockdown: stat file mount %q: %w", m.Path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("hostlockdown: file mount %q is not a regular file", m.Path)
		}
	}
	return nil
}

// validateDeviceMount refuses a device mount on a host OS other than Linux,
// one combined with File or ReadOnly, and one whose path is not a character
// device.
func validateDeviceMount(m HostMount, abs string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("hostlockdown: device mount %q needs Linux", m.Path)
	}
	if m.File || m.ReadOnly {
		return fmt.Errorf("hostlockdown: device mount %q cannot also be a file or read-only mount", m.Path)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("hostlockdown: stat device mount %q: %w", m.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("hostlockdown: device mount %q must not be a symlink", m.Path)
	}
	if info.Mode()&os.ModeCharDevice == 0 {
		return fmt.Errorf("hostlockdown: device mount %q is not a character device", m.Path)
	}
	return nil
}

// IsLockedDown reports whether Apply has succeeded in the current process.
func IsLockedDown() bool {
	return lockedDownFlag.Load()
}

// jobCPURate converts a CPU quota in thousandths of a CPU into the CpuRate of a
// Windows job object: hundredths of a percent of the total CPU time of the
// host, from 1 to 10000. A quota above the host capacity gives 10000.
func jobCPURate(quotaMillis int64, hostCPUs int) uint32 {
	hostCPUs = max(1, hostCPUs)
	rate := quotaMillis * 10000 / (int64(hostCPUs) * 1000)
	return uint32(min(10000, max(1, rate)))
}
