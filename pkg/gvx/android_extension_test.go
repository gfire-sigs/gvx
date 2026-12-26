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
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// bindAndroidTestExtension binds the Android extension to a sandbox that has no
// kernel, as openExtensions does before the boot.
func bindAndroidTestExtension(t *testing.T) *androidBound {
	t.Helper()
	bound, err := androidExtension{sb: &Sandbox{}}.OpenPreLockdown(context.Background(), PreLockdownEnv{})
	if err != nil {
		t.Fatalf("OpenPreLockdown: %v", err)
	}
	return bound.(*androidBound)
}

// attachAndroidTestExtension attaches the Android extension to vfsObj, as the
// boot does before mounting /proc, /sys, and /dev. It does nothing when
// androidDevices is false.
func attachAndroidTestExtension(t *testing.T, vfsObj *vfs.VirtualFilesystem, androidDevices bool) {
	t.Helper()
	if !androidDevices {
		return
	}
	if err := bindAndroidTestExtension(t).AttachKernel(context.Background(), &KernelEnv{VFS: vfsObj}); err != nil {
		t.Fatalf("AttachKernel: %v", err)
	}
}

// extensionNames returns the names of exts in order.
func extensionNames(exts []Extension) []string {
	names := make([]string, 0, len(exts))
	for _, ext := range exts {
		names = append(names, ext.Name())
	}
	return names
}

// deviceRegisteredAt reports whether vfsObj has a device at the pathname.
func deviceRegisteredAt(t *testing.T, vfsObj *vfs.VirtualFilesystem, pathname string) bool {
	t.Helper()
	found := false
	if err := vfsObj.ForEachDevice(func(p string, _ vfs.DeviceKind, _, _ uint32, _ uint16) error {
		if p == pathname {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	return found
}

// TestAndroidExtensionSandboxListAddsOnlyWithOption verifies that the list of a
// sandbox gets the Android extension only with Config.AndroidDevices, after the
// user extensions.
func TestAndroidExtensionSandboxListAddsOnlyWithOption(t *testing.T) {
	user := &conformanceExtension{name: "user"}
	for _, tc := range []struct {
		name string
		cfg  Config
		want []string
	}{
		{"option off, one user extension", Config{Extensions: []Extension{user}}, []string{"user"}},
		{"option on, one user extension", Config{AndroidDevices: true, Extensions: []Extension{user}}, []string{"user", "android"}},
		{"option on, no user extension", Config{AndroidDevices: true}, []string{"android"}},
		{"option off, no user extension", Config{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := extensionNames(sandboxExtensions(tc.cfg, nil)); !slices.Equal(got, tc.want) {
				t.Errorf("sandbox extension names = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAndroidExtensionCallerConfigUnchanged verifies that opening two sandboxes
// from one Config leaves the caller's Config.Extensions unchanged. The caller
// slice has spare capacity. An append to it would write the Android entry into
// the spare element of the caller's backing array, so the test verifies that
// element too. Each Android entry must also hold the sandbox that bound it.
func TestAndroidExtensionCallerConfigUnchanged(t *testing.T) {
	user := &conformanceExtension{name: "user"}
	exts := make([]Extension, 1, 4)
	exts[0] = user
	cfg := Config{AndroidDevices: true, Extensions: exts}
	sandboxes := []*Sandbox{{cfg: cfg}, {cfg: cfg}}
	for i, sb := range sandboxes {
		if err := sb.openExtensions(context.Background()); err != nil {
			t.Fatalf("openExtensions of sandbox %d: %v", i+1, err)
		}
	}
	if len(cfg.Extensions) != 1 || cfg.Extensions[0] != Extension(user) {
		t.Errorf("caller Config.Extensions = %q, want the one user extension", extensionNames(cfg.Extensions))
	}
	if spare := exts[:cap(exts)][1]; spare != nil {
		t.Errorf("the spare element of the caller slice = %T, want nil", spare)
	}
	for i, sb := range sandboxes {
		var names []string
		var android *androidBound
		for _, entry := range sb.boundExts {
			names = append(names, entry.name)
			if b, ok := entry.bound.(*androidBound); ok {
				android = b
			}
		}
		if want := []string{"user", "android"}; !slices.Equal(names, want) {
			t.Errorf("sandbox %d bound extensions = %q, want %q", i+1, names, want)
		}
		if android == nil || android.sb != sb {
			t.Errorf("sandbox %d: the Android entry does not hold its own sandbox", i+1)
		}
	}
}

// TestAndroidExtensionDuplicateNameRejected verifies that a user extension named
// android is a duplicate when Config.AndroidDevices is set.
func TestAndroidExtensionDuplicateNameRejected(t *testing.T) {
	cfg := Config{AndroidDevices: true, Extensions: []Extension{&conformanceExtension{name: "android"}}}
	err := validateConfigExtensions(cfg, false)
	if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), `"android" is reserved for the built-in extension of Config.AndroidDevices`) {
		t.Errorf("validateConfigExtensions = %v, want a reserved name error naming Config.AndroidDevices", err)
	}
	// The name is free when the option is off.
	cfg.AndroidDevices = false
	if err := validateConfigExtensions(cfg, false); err != nil {
		t.Errorf("validateConfigExtensions with the option off = %v, want nil", err)
	}
}

// TestAndroidExtensionCoreDefersAndroidDevicesToAttach verifies that core
// registerKernelVFS leaves Android device and binderfs registration to the
// built-in Android extension's AttachKernel hook (which runs before /proc,
// /sys, and /dev are mounted).
func TestAndroidExtensionCoreDefersAndroidDevicesToAttach(t *testing.T) {
	vfsObj, _, _ := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, true); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	if loopdev.Of(vfsObj) != nil {
		t.Error("loop control is registered before the extension attaches")
	}
	if vfsObj.IsDeviceRegistered(vfs.BlockDevice, 7, 7) {
		t.Error("/dev/loop7 is registered before the extension attaches")
	}
	if deviceRegisteredAt(t, vfsObj, dmaHeapPathname) {
		t.Errorf("%s is registered before the extension attaches", dmaHeapPathname)
	}
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidAshmemMinor) {
		t.Error("/dev/ashmem is registered before the extension attaches")
	}
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidHWRandomMinor) {
		t.Error("/dev/hw_random is registered before the extension attaches")
	}
	if procFilesystemsHasBinder(vfsObj) {
		t.Error("/proc/filesystems lists binder before the extension attaches")
	}
}

// TestAndroidExtensionAttachRegistersAllItems verifies that AttachKernel
// registers loop devices, the DMA heap, binderfs, /dev/ashmem, and /dev/hw_random.
func TestAndroidExtensionAttachRegistersAllItems(t *testing.T) {
	vfsObj, _, _ := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, true); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	attachAndroidTestExtension(t, vfsObj, true)
	if loopdev.Of(vfsObj) == nil {
		t.Error("loop control is not registered by AttachKernel")
	}
	if !vfsObj.IsDeviceRegistered(vfs.BlockDevice, 7, 7) {
		t.Error("/dev/loop7 is not registered by AttachKernel")
	}
	if !deviceRegisteredAt(t, vfsObj, dmaHeapPathname) {
		t.Errorf("%s is not registered by AttachKernel", dmaHeapPathname)
	}
	if !procFilesystemsHasBinder(vfsObj) {
		t.Error("binder is not registered by AttachKernel")
	}
	if !vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidAshmemMinor) {
		t.Error("/dev/ashmem is not registered by AttachKernel")
	}
	if !vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidHWRandomMinor) {
		t.Error("/dev/hw_random is not registered by AttachKernel")
	}
}

// TestAndroidExtensionInspectAndStats verifies that Inspect and Stats name the
// file systems and the devices that AttachKernel registered.
func TestAndroidExtensionInspectAndStats(t *testing.T) {
	vfsObj, _, _ := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, true); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	bound := bindAndroidTestExtension(t)
	wantEmpty := `{"file_systems":[],"devices":[]}`
	before, err := bound.Inspect()
	if err != nil || string(before) != wantEmpty {
		t.Errorf("Inspect before the attach = %s, %v; want %s", before, err, wantEmpty)
	}
	if err := bound.AttachKernel(context.Background(), &KernelEnv{VFS: vfsObj}); err != nil {
		t.Fatalf("AttachKernel: %v", err)
	}
	const want = `{"file_systems":["binder"],"devices":["/dev/loop-control","/dev/dma_heap/system","/dev/ashmem","/dev/hw_random","/dev/uinput"]}`
	inspect, err := bound.Inspect()
	if err != nil || string(inspect) != want {
		t.Errorf("Inspect = %s, %v; want %s", inspect, err, want)
	}
	stats, err := bound.Stats()
	if err != nil || string(stats) != want {
		t.Errorf("Stats = %s, %v; want %s", stats, err, want)
	}
	var report androidReport
	if err := json.Unmarshal(inspect, &report); err != nil || len(report.Devices) != 5 {
		t.Errorf("Inspect does not decode to five devices: %+v, %v", report, err)
	}
}

// TestAndroidExtensionSandboxInspectNamesDevices verifies that the sandbox
// reports the Android extension under its name, as it reports the others.
func TestAndroidExtensionSandboxInspectNamesDevices(t *testing.T) {
	sb := &Sandbox{cfg: Config{AndroidDevices: true}}
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	raw, ok := sb.inspectExtensions()["android"]
	if !ok || string(raw) != `{"file_systems":[],"devices":[]}` {
		t.Errorf("inspectExtensions[android] = %s, %v; want the empty device report", raw, ok)
	}
}

// TestAndroidExtensionPolicyBlocksCheckpoint verifies that the extension sets
// the checkpoint guard, and that the guard returns the extension error.
func TestAndroidExtensionPolicyBlocksCheckpoint(t *testing.T) {
	if got := bindAndroidTestExtension(t).CheckpointPolicy(); got != CheckpointUnsupported {
		t.Errorf("CheckpointPolicy = %v, want CheckpointUnsupported", got)
	}
	sb := &Sandbox{cfg: Config{AndroidDevices: true}}
	if err := sb.checkExtensionCheckpointGuard(); err != nil {
		t.Fatalf("guard before openExtensions = %v, want nil", err)
	}
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	if err := sb.checkExtensionCheckpointGuard(); !errors.Is(err, ErrCheckpointExtensionUnsupported) {
		t.Errorf("guard after openExtensions = %v, want ErrCheckpointExtensionUnsupported", err)
	}
}

// newCloseSandbox returns a sandbox whose kernel never starts. The value android
// sets Config.AndroidDevices. When started is true, the sandbox looks like one
// whose run has begun. Close then waits for that kernel, and extStopTimeout
// bounds the wait.
func newCloseSandbox(t *testing.T, android, started bool) *Sandbox {
	t.Helper()
	sb := &Sandbox{
		cfg:            Config{AndroidDevices: android},
		kernelReady:    make(chan struct{}),
		runDone:        make(chan struct{}),
		runStarted:     started,
		extStopTimeout: 100 * time.Millisecond,
	}
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	return sb
}

// closeResults calls Close two times and returns the two error texts. The
// second call shows whether the first call kept the sandbox open for a retry.
func closeResults(sb *Sandbox) [2]string {
	var got [2]string
	for i := range got {
		got[i] = fmt.Sprint(sb.Close())
	}
	return got
}

// TestAndroidExtensionCloseKeepsLegacyPath verifies that Close of an Android
// sandbox gives the same results as Close of a sandbox without the option. A
// sandbox whose only extension is built in keeps the legacy Close.
func TestAndroidExtensionCloseKeepsLegacyPath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		started bool
	}{
		{"never ran", false},
		{"run started, kernel never ready", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := closeResults(newCloseSandbox(t, false, tc.started))
			start := time.Now()
			got := closeResults(newCloseSandbox(t, true, tc.started))
			if got != want {
				t.Errorf("Close results = %q, want %q as without the option", got, want)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("Close took %v, want at most two stop timeouts", d)
			}
		})
	}
}

// TestAndroidExtensionRefusalNamesOption verifies that a checkpoint or a restore
// refused by an extension names the option or the extension. errors.Is still
// matches ErrCheckpointExtensionUnsupported.
func TestAndroidExtensionRefusalNamesOption(t *testing.T) {
	ctx := context.Background()
	sb := newAndroidNeverStartedSandbox(t)
	err := sb.checkExtensionCheckpointGuard()
	if !errors.Is(err, ErrCheckpointExtensionUnsupported) || !strings.Contains(err.Error(), "Config.AndroidDevices") {
		t.Errorf("checkpoint guard = %v, want ErrCheckpointExtensionUnsupported naming Config.AndroidDevices", err)
	}
	if err := sb.Checkpoint(ctx, CheckpointOptions{}); !errors.Is(err, ErrCheckpointExtensionUnsupported) || !strings.Contains(err.Error(), "Config.AndroidDevices") {
		t.Errorf("Checkpoint = %v, want a refusal naming Config.AndroidDevices", err)
	}

	_, err = Restore(ctx, Config{AndroidDevices: true}, RestoreOptions{Dir: t.TempDir()})
	if !errors.Is(err, ErrCheckpointExtensionUnsupported) || !strings.Contains(err.Error(), "Config.AndroidDevices") {
		t.Errorf("Restore with AndroidDevices = %v, want a refusal naming Config.AndroidDevices", err)
	}

	user := &conformanceExtension{name: "user"}
	_, err = Restore(ctx, Config{Extensions: []Extension{user}}, RestoreOptions{Dir: t.TempDir()})
	if !errors.Is(err, ErrCheckpointExtensionUnsupported) || !strings.Contains(err.Error(), `extension "user"`) {
		t.Errorf("Restore with a user extension = %v, want a refusal naming the extension", err)
	}

	// A restore supports no extension, so the refusal names each one in order.
	a, b := &conformanceExtension{name: "a"}, &conformanceExtension{name: "b"}
	_, err = Restore(ctx, Config{Extensions: []Extension{a, b}, AndroidDevices: true}, RestoreOptions{Dir: t.TempDir()})
	const wantNames = `: extension "a", extension "b", Config.AndroidDevices`
	if !errors.Is(err, ErrCheckpointExtensionUnsupported) || !strings.HasSuffix(err.Error(), wantNames) {
		t.Errorf("Restore with two extensions and AndroidDevices = %v, want a refusal that ends with %q", err, wantNames)
	}

	usb := &Sandbox{cfg: Config{Extensions: []Extension{user}}}
	if err := usb.openExtensions(ctx); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	if err := usb.checkExtensionCheckpointGuard(); !errors.Is(err, ErrCheckpointExtensionUnsupported) || !strings.Contains(err.Error(), `extension "user"`) {
		t.Errorf("guard with a user extension = %v, want a refusal naming the extension", err)
	}
}
