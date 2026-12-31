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

package gvx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"z.gfire.dev/gvx/pkg/gvx/shm"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// SPIVersion increments when an exported Extension SPI contract changes.
// Additive optional interfaces that existing Extension and BoundExtension
// implementations do not need keep the same version.
const SPIVersion = 4

var (
	// ErrLockdownActive reports that host lockdown is already active in this
	// process and cannot grant new helper spawns or seccomp descriptors.
	ErrLockdownActive = errors.New("gvx: host lockdown already active in this process")

	// ErrCheckpointExtensionUnsupported reports that an active extension or
	// imported shared-memory region does not support checkpoint or restore. A
	// sandbox with Config.AndroidDevices is refused with this error too, because
	// the Android devices have no save or restore code.
	ErrCheckpointExtensionUnsupported = errors.New("gvx: active extension or imported shared memory does not support checkpointing")

	// ErrSandboxClosing reports that a Sandbox method ran after Close started.
	ErrSandboxClosing = errors.New("gvx: sandbox is closing")
)

// CheckpointPolicy describes whether a BoundExtension supports checkpointing.
// The zero value fails closed as CheckpointUnsupported.
type CheckpointPolicy int

const (
	// CheckpointUnsupported disables Checkpoint and CheckpointStream for the
	// sandbox while keeping other control-socket operations active.
	CheckpointUnsupported CheckpointPolicy = iota
	// CheckpointSupported allows checkpointing when no shared memory was imported.
	CheckpointSupported
)

// ExtensionLockdown declares minimal pre-lockdown OS grants required by a
// BoundExtension. Core translates these fields into OS confinement rules;
// extensions never supply raw BPF programs or Seatbelt profiles.
type ExtensionLockdown struct {
	// RecvMsgFDs lists pre-opened socketpair file descriptors on which the
	// extension receives ancillary descriptors via recvmsg(2) on Linux. Core
	// pins SYS_RECVMSG to each listed FD. Keep each socket open until the
	// extension closes. After lockdown, disconnect sockets with shutdown;
	// seccomp reserves their descriptor numbers until process exit.
	RecvMsgFDs []int

	// HostDevices lists the host character devices that the extension opens
	// after lockdown, as absolute clean paths below /dev, such as
	// /dev/nvidiactl. Linux only. Core pins one /dev directory descriptor for
	// the process and passes it as KernelEnv.HostDevDirFD. Under host lockdown,
	// core grants Landlock read, write, and IOCTL_DEV on exactly these paths
	// and allows openat(2) relative to that descriptor only. Core rejects the
	// sandbox when Landlock would not be enforced at ABI v5 or later (unless
	// Config.DeviceLandlockV4 is set and ABI v4 is enforced, with a warning):
	// on a kernel without Landlock or with an older ABI, on Android, and with
	// Config.AllowBindAttach, which skips Landlock.
	HostDevices []string

	// DeviceFilters names core-owned seccomp rule sets that the devices in
	// HostDevices need. Core maps each name to rules defined in core code;
	// unknown names fail. A name applies only under host lockdown on Linux.
	//
	//   - "nvproxy": the ioctl, mmap, mremap, and madvise rules of the nvproxy NVIDIA
	//     device proxy for the default driver capabilities (compute,utility).
	//     "nvproxy:<caps>" selects a comma-separated capability list, as in
	//     NVIDIA_DRIVER_CAPABILITIES. It needs a Linux build with -tags
	//     nvproxy; other builds reject it.
	DeviceFilters []string
}

// HelperSpec configures one pre-lockdown host worker process launched via
// PreLockdownEnv.SpawnHelper.
type HelperSpec struct {
	// Name labels the worker in logs and status output.
	Name string
	// Path is the host executable path to launch.
	Path string
	// Args lists command-line arguments passed after Path.
	Args []string
	// Env overrides the worker environment when non-nil.
	Env []string
	// Dir sets the worker working directory when non-empty.
	Dir string
	// ExtraFiles lists additional open files that the helper inherits. A POSIX
	// helper gets them from descriptor 3. A Windows helper inherits exactly these
	// handles and no other. It reads their values from the variable that
	// package helperhandles names, in the order of this list.
	ExtraFiles []*os.File
	// Stdin, Stdout, and Stderr configure worker standard I/O streams. On
	// Windows each stream must be nil or an *os.File. A nil stream gives the
	// helper no handle for it.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// MaxProcesses bounds the active process count inside the helper's Windows
	// Job Object. Zero defaults to 1 (only the helper process itself).
	MaxProcesses uint32
	// MemoryLimitBytes bounds committed memory inside the helper's Windows Job
	// Object when non-zero.
	MemoryLimitBytes uint64
}

// HelperExitError reports that a helper process ended with a non-zero exit
// code, or that the sandbox killed it. HelperProcess.Wait returns it.
type HelperExitError struct {
	// Name is the diagnostic name of the helper.
	Name string
	// Code is the exit code of the helper process.
	Code uint32
	// Killed is true when Kill or Close ended the process. Code is then the
	// code of the kill, not a code that the helper chose.
	Killed bool
}

// Error describes the exit.
func (e *HelperExitError) Error() string {
	if e.Killed {
		return fmt.Sprintf("helper %q was killed", e.Name)
	}
	return fmt.Sprintf("helper %q exited with status %d", e.Name, e.Code)
}

// Extension configures an optional host-backed capability for one Sandbox.
// Implementations must be immutable and safe to reuse across Sandboxes.
type Extension interface {
	Name() string
	Validate(env ValidationEnv) error
	OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error)
}

// HelperSpawnExtension is an optional Extension interface for an extension
// whose OpenPreLockdown can start helper processes. Core reserves process
// lockdown ownership before calling OpenPreLockdown on such an extension, so
// a competing sandbox cannot apply host lockdown first. When host lockdown is
// already active, or another sandbox owns that reservation, core returns
// ErrLockdownActive without calling OpenPreLockdown.
type HelperSpawnExtension interface {
	NeedsHelperSpawn() bool
}

// ValidationEnv supplies sandbox configuration to Extension.Validate before
// opening any host handles.
type ValidationEnv struct {
	GOOS          string
	GOARCH        string
	Platform      PlatformType
	NetworkMode   NetworkMode
	HasCheckpoint bool // True when CheckpointDir != ""; ignores ControlListener.
	IsRestore     bool
}

// PreLockdownEnv supplies per-sandbox host resources to Extension.OpenPreLockdown
// before hostlockdown.Apply runs.
type PreLockdownEnv struct {
	PlatformName     string // "hvf", "whpx", "kvm", or "systrap"
	HostMappingAlign uint64 // 16384 on hvf and 16K Linux; 4096 on whpx, 4K Linux, winsystrap
	HostBlockSize    uint64 // resolved backend host block size; 0 when the platform maps single guest pages
	HostRAMBytes     uint64
	SharedMemory     *shm.Importer
	SpawnHelper      func(ctx context.Context, spec HelperSpec) (*HelperProcess, error)
	Logf             func(format string, args ...any)
}

// KernelEnv supplies per-kernel VFS and shared-memory access to
// BoundExtension.AttachKernel. It deliberately excludes *kernel.Kernel.
type KernelEnv struct {
	VFS          *vfs.VirtualFilesystem
	SharedMemory *shm.Importer
	Logf         func(format string, args ...any)
	// HostDevDirFD is the core-pinned O_PATH descriptor of the host /dev
	// directory when any bound extension lists HostDevices, else -1. Open the
	// listed devices relative to it. Core owns the descriptor and keeps it open
	// for the life of the process; extensions must not close it.
	HostDevDirFD int
}

// BoundExtension owns the live pre-lockdown resources of one Extension bound
// to one Sandbox instance.
type BoundExtension interface {
	NeedsHelperSpawn() bool
	LockdownRequirements() ExtensionLockdown
	CheckpointPolicy() CheckpointPolicy
	SysfsTopologies() []sys.TopologyAddition
	AttachKernel(ctx context.Context, kenv *KernelEnv) error
	AbortPending()
	Close(guestUnmapped bool) error
	Inspect() (json.RawMessage, error)
	Stats() (json.RawMessage, error)
}
