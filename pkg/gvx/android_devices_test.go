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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/binderfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// androidMiscMajor and androidAshmemMinor name /dev/ashmem: the misc major
// and minor 58.
const (
	androidMiscMajor     = 10
	androidAshmemMinor   = 58
	androidHWRandomMinor = 183
)

// newAndroidTestVFS returns an initialized VFS and the context and the root
// credentials that the test uses with it.
func newAndroidTestVFS(t *testing.T) (*vfs.VirtualFilesystem, gvcontext.Context, *auth.Credentials) {
	t.Helper()
	mf := newTestMemoryFile(t, "android-devices-test")
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(sctx) })
	return vfsObj, sctx, creds
}

// procFilesystemsHasBinder reports whether a line of /proc/filesystems ends
// with binder.
func procFilesystemsHasBinder(vfsObj *vfs.VirtualFilesystem) bool {
	var buf bytes.Buffer
	vfsObj.GenerateProcFilesystems(&buf)
	for line := range strings.SplitSeq(buf.String(), "\n") {
		if strings.HasSuffix(line, "binder") {
			return true
		}
	}
	return false
}

// newAndroidNeverStartedSandbox returns a sandbox with the option on whose
// kernel never starts. Its kernelReady channel stays open. The checkpoint
// files are set, so Checkpoint gets past its configuration check and reaches
// the wait for the kernel. The extensions are opened as New opens them, so the
// checkpoint guard of the Android extension is set.
func newAndroidNeverStartedSandbox(t *testing.T) *Sandbox {
	t.Helper()
	s := &Sandbox{
		cfg:         Config{AndroidDevices: true},
		ckptFiles:   &checkpointBundleFiles{},
		kernelReady: make(chan struct{}),
		runDone:     make(chan struct{}),
	}
	if err := s.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	return s
}

func TestAndroidDevicesOffRegistersNoBinderOrAshmem(t *testing.T) {
	vfsObj, _, _ := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, false); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidAshmemMinor) {
		t.Error("/dev/ashmem is registered with the option off")
	}
	if procFilesystemsHasBinder(vfsObj) {
		t.Error("/proc/filesystems lists binder with the option off")
	}
}

func TestAndroidDevicesOnRegistersBinderAndAshmem(t *testing.T) {
	vfsObj, _, _ := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, true); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	attachAndroidTestExtension(t, vfsObj, true)
	if !vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidAshmemMinor) {
		t.Error("/dev/ashmem is not registered with the option on")
	}
	if !procFilesystemsHasBinder(vfsObj) {
		t.Error("/proc/filesystems does not list binder with the option on")
	}
}

// TestHWRandomRegisteredOnlyWithAndroidDevices verifies that /dev/hw_random
// (10:183) exists only with the Android devices.
func TestHWRandomRegisteredOnlyWithAndroidDevices(t *testing.T) {
	for _, tc := range []struct {
		name           string
		androidDevices bool
	}{
		{"option on registers /dev/hw_random", true},
		{"option off registers no /dev/hw_random", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj, _, _ := newAndroidTestVFS(t)
			if err := registerKernelVFS(vfsObj, nil, tc.androidDevices); err != nil {
				t.Fatalf("registerKernelVFS: %v", err)
			}
			attachAndroidTestExtension(t, vfsObj, tc.androidDevices)
			if got := vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidHWRandomMinor); got != tc.androidDevices {
				t.Errorf("/dev/hw_random is registered: %v, want %v", got, tc.androidDevices)
			}
		})
	}
}

func TestAndroidDevicesBinderUserMount(t *testing.T) {
	for _, tc := range []struct {
		name           string
		androidDevices bool
	}{
		{"option on lets the guest mount binder", true},
		{"option off refuses the guest mount of binder", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj, sctx, creds := newAndroidTestVFS(t)
			if err := registerKernelVFS(vfsObj, nil, tc.androidDevices); err != nil {
				t.Fatalf("registerKernelVFS: %v", err)
			}
			attachAndroidTestExtension(t, vfsObj, tc.androidDevices)
			fs, root, err := vfsObj.NewFilesystem(sctx, creds, "", binderfs.Name, &vfs.MountOptions{})
			if err == nil {
				root.DecRef(sctx)
				fs.DecRef(sctx)
			}
			if tc.androidDevices {
				if err != nil {
					t.Fatalf("guest mount of binder: %v", err)
				}
				return
			}
			if !linuxerr.Equals(linuxerr.ENODEV, err) {
				t.Errorf("guest mount of binder = %v, want ENODEV", err)
			}
		})
	}
}

func TestAndroidDevicesCheckpointRefusedAtOnce(t *testing.T) {
	// The context is already done. A refusal that waits for the kernel
	// returns ctx.Err() instead of the refusal.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	s := newAndroidNeverStartedSandbox(t)
	if err := s.Checkpoint(ctx, CheckpointOptions{}); !errors.Is(err, ErrCheckpointExtensionUnsupported) {
		t.Errorf("Checkpoint = %v, want ErrCheckpointExtensionUnsupported", err)
	}
	var dst bytes.Buffer
	if err := s.CheckpointStream(ctx, CheckpointOptions{}, &dst); !errors.Is(err, ErrCheckpointExtensionUnsupported) {
		t.Errorf("CheckpointStream = %v, want ErrCheckpointExtensionUnsupported", err)
	}
	if dst.Len() != 0 {
		t.Errorf("CheckpointStream wrote %d bytes to dst, want 0", dst.Len())
	}
}

func TestAndroidDevicesControlCheckpointStreamRefused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	s := newAndroidNeverStartedSandbox(t)
	// The handler returns before it uses the stream, so a nil stream is safe.
	err := s.handleCheckpointStream(ctx, nil, json.RawMessage(`{}`))
	var pe *control.ProtoError
	if !errors.As(err, &pe) || !strings.Contains(pe.Message, ErrCheckpointExtensionUnsupported.Error()) {
		t.Errorf("handleCheckpointStream = %v, want a control error with the refusal text", err)
	}
}

func TestAndroidDevicesRestoreRefusedBeforeManifest(t *testing.T) {
	for _, tc := range []struct {
		name string
		dir  func(t *testing.T) string
	}{
		{"empty directory", func(t *testing.T) string { return t.TempDir() }},
		{"missing directory", func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			sb, err := Restore(context.Background(), Config{
				AndroidDevices:  true,
				ControlListener: ln,
			}, RestoreOptions{Dir: tc.dir(t)})
			if sb != nil {
				_ = sb.Close()
				t.Error("Restore returned a sandbox, want a refusal")
			}
			if !errors.Is(err, ErrCheckpointExtensionUnsupported) {
				t.Errorf("Restore = %v, want ErrCheckpointExtensionUnsupported", err)
			}
			// A second Close fails only when Restore already closed the listener.
			if cerr := ln.Close(); !errors.Is(cerr, net.ErrClosed) {
				t.Errorf("control listener is open after the refusal: Close = %v", cerr)
			}
		})
	}
}
