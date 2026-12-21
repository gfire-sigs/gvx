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
	"strings"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestAndroidGuestConsoleNeedsTerminal verifies that an Android guest without a
// terminal gets no /dev/console. Android init runs a shell on the console, and
// an output-only console gives that shell EOF at once. Other guests keep the
// output-only console, and an Android guest with a terminal keeps its console.
func TestAndroidGuestConsoleNeedsTerminal(t *testing.T) {
	ctx, creds, _ := newBridgeTestContext(t)
	cases := []struct {
		name     string
		android  bool
		terminal bool
		want     bool
	}{
		{name: "other guest without terminal", android: false, terminal: false, want: true},
		{name: "Android guest without terminal", android: true, terminal: false, want: false},
		{name: "Android guest with terminal", android: true, terminal: true, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("vfsObj.Init: %v", err)
			}
			t.Cleanup(func() { vfsObj.Release(ctx) })
			vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			fs, rootDentry, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
			if err != nil {
				t.Fatalf("tmpfs GetFilesystem: %v", err)
			}
			mnt := vfsObj.NewDisconnectedMount(fs, rootDentry, &vfs.MountOptions{})
			fs.DecRef(ctx)
			root := vfs.MakeVirtualDentry(mnt, rootDentry)
			t.Cleanup(func() { root.DecRef(ctx) })
			if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				t.Fatalf("MkdirAt(/dev): %v", err)
			}

			var out bytes.Buffer
			stdoutMu := new(sync.Mutex)
			var tty *ttyState
			if tc.terminal {
				tty = newTTYState(strings.NewReader(""), &out, false, 24, 80)
			}
			sb := &Sandbox{cfg: Config{Stdout: &out, TTY: tc.terminal, AndroidDevices: tc.android}}
			if err := sb.addGuestConsole(ctx, vfsObj, creds, root, tty, stdoutMu); err != nil {
				t.Fatalf("addGuestConsole: %v", err)
			}

			if got := vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.TTYAUX_MAJOR, consoleDevMinor); got != tc.want {
				t.Errorf("device 5:1 registered = %v, want %v", got, tc.want)
			}
			vd, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/console")}, &vfs.GetDentryOptions{})
			if err == nil {
				vd.DecRef(ctx)
			}
			switch {
			case tc.want && err != nil:
				t.Errorf("GetDentryAt(/dev/console) = %v, want a node", err)
			case !tc.want && !linuxerr.Equals(linuxerr.ENOENT, err):
				t.Errorf("GetDentryAt(/dev/console) = %v, want ENOENT", err)
			}
		})
	}
}
