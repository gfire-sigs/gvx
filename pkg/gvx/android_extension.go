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
	"sync"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/ashmem"
	"z.gfire.dev/gvx/pkg/sentry/devices/dmaheap"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/binderfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// androidExtension is the built-in extension of Config.AndroidDevices. It
// registers the Android devices, binderfs, and block-device uevent sender in
// AttachKernel before /proc, /sys, and /dev are mounted. The sandbox creates
// one value for itself so AttachKernel reaches the root network namespace.
type androidExtension struct {
	sb *Sandbox
}

var (
	_ Extension      = androidExtension{}
	_ BoundExtension = (*androidBound)(nil)
)

// androidExtensionName is the name of the built-in Android extension. A caller
// cannot use the name for its own extension when Config.AndroidDevices is set.
const androidExtensionName = "android"

// Name implements Extension.Name.
func (androidExtension) Name() string { return androidExtensionName }

// Validate implements Extension.Validate. The Android devices need no
// platform feature, so every environment passes.
func (androidExtension) Validate(ValidationEnv) error { return nil }

// OpenPreLockdown implements Extension.OpenPreLockdown. The extension holds no
// host resource before lockdown, so it returns a value that only records state.
func (e androidExtension) OpenPreLockdown(context.Context, PreLockdownEnv) (BoundExtension, error) {
	if e.sb == nil {
		return nil, errors.New("gvx: the Android extension has no sandbox")
	}
	return &androidBound{sb: e.sb}, nil
}

// androidBound is the Android extension of one sandbox.
type androidBound struct {
	sb *Sandbox

	mu          sync.Mutex
	fileSystems []string
	devices     []string

	// emit replaces the delivery of the uevents when it is not nil. The sandbox
	// never sets it, so the events go to the sockets of the root network
	// namespace. A test sets it before AttachKernel, to keep the events. It returns
	// the wait function of the event, or nil.
	emit func(ctx gvcontext.Context, payload []byte) (wait func(gvcontext.Context))
}

// NeedsHelperSpawn implements BoundExtension.NeedsHelperSpawn. The extension
// starts no helper process.
func (*androidBound) NeedsHelperSpawn() bool { return false }

// LockdownRequirements implements BoundExtension.LockdownRequirements. The
// extension needs no grant from the host lockdown.
func (*androidBound) LockdownRequirements() ExtensionLockdown { return ExtensionLockdown{} }

// CheckpointPolicy implements BoundExtension.CheckpointPolicy. The binder,
// ashmem, hw_random, loop, and DMA heap devices have no save or restore code,
// so checkpoints are refused whenever Config.AndroidDevices is enabled.
func (*androidBound) CheckpointPolicy() CheckpointPolicy { return CheckpointUnsupported }

// SysfsTopologies implements BoundExtension.SysfsTopologies. The extension adds
// no sysfs topology.
func (*androidBound) SysfsTopologies() []sys.TopologyAddition { return nil }

// AttachKernel implements BoundExtension.AttachKernel. mountStandardSubfilesystems
// runs AttachKernel before mounting /proc, /sys, and /dev, so loop disks appear
// under /sys/devices/virtual/block, the DMA heap claims its dynamic character
// major before /proc/gvisor/checkpoint, and every device appears in /dev. It
// also registers the input event minors and /dev/uinput and shares one uevent
// sender between block disks and input devices.
func (b *androidBound) AttachKernel(_ context.Context, kenv *KernelEnv) error {
	vfsObj := kenv.VFS
	if _, err := loopdev.Register(vfsObj); err != nil {
		return fmt.Errorf("gvx: register loop devices: %w", err)
	}
	b.addDevice("/dev/loop-control")
	if _, err := dmaheap.Register(vfsObj); err != nil {
		return fmt.Errorf("gvx: register dma_heap: %w", err)
	}
	b.addDevice("/dev/dma_heap/system")
	if err := vfsObj.RegisterFilesystemType(binderfs.Name, binderfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true}); err != nil {
		return fmt.Errorf("gvx: register binderfs: %w", err)
	}
	b.addFileSystem(binderfs.Name)
	if err := ashmem.Register(vfsObj); err != nil {
		return fmt.Errorf("gvx: register ashmem: %w", err)
	}
	b.addDevice("/dev/ashmem")
	if err := memdev.RegisterHWRandom(vfsObj); err != nil {
		return fmt.Errorf("gvx: register hw_random: %w", err)
	}
	b.addDevice("/dev/hw_random")
	if err := input.Register(vfsObj); err != nil {
		return fmt.Errorf("gvx: register input event files: %w", err)
	}
	if err := input.RegisterUinput(vfsObj); err != nil {
		return fmt.Errorf("gvx: register uinput: %w", err)
	}
	b.addDevice("/dev/uinput")
	sender := newUeventSender(b.sb.rootNetworkNamespace())
	if b.emit != nil {
		sender = newUeventSenderEmit(b.emit)
	}
	blockdev.Of(vfsObj).SetEventSender(sender.send)
	input.Of(vfsObj).SetEventSender(sender.sendFields)
	return nil
}

// AbortPending implements BoundExtension.AbortPending. The extension has no
// pending work.
func (*androidBound) AbortPending() {}

// Close implements BoundExtension.Close. The extension holds no host resource.
func (*androidBound) Close(bool) error { return nil }

// Inspect implements BoundExtension.Inspect. It names the file systems and the
// devices that AttachKernel registered.
func (b *androidBound) Inspect() (json.RawMessage, error) { return b.report() }

// Stats implements BoundExtension.Stats. It returns the same object as Inspect.
func (b *androidBound) Stats() (json.RawMessage, error) { return b.report() }

// androidReport is the JSON object of Inspect and Stats.
type androidReport struct {
	FileSystems []string `json:"file_systems"`
	Devices     []string `json:"devices"`
}

// report returns the file systems and the devices that AttachKernel registered.
// Both lists are empty arrays before the attach.
func (b *androidBound) report() (json.RawMessage, error) {
	b.mu.Lock()
	r := androidReport{
		FileSystems: append([]string{}, b.fileSystems...),
		Devices:     append([]string{}, b.devices...),
	}
	b.mu.Unlock()
	return json.Marshal(r)
}

// addFileSystem records a file system type that AttachKernel registered.
func (b *androidBound) addFileSystem(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fileSystems = append(b.fileSystems, name)
}

// addDevice records a device path that AttachKernel registered.
func (b *androidBound) addDevice(path string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.devices = append(b.devices, path)
}

// rootNetworkNamespace returns the root network namespace of the sandbox. It
// returns nil before the kernel of the sandbox exists.
func (s *Sandbox) rootNetworkNamespace() *inet.Namespace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootNetNS
}
