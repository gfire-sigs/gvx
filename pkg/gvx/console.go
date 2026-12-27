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
	"fmt"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// consoleDevMinor is the minor number of /dev/console (drivers/tty/tty_io.c:tty_init()).
const consoleDevMinor = 1

// addGuestConsole registers character device 5:1 (/dev/console) backed by the
// sandbox terminal in TTY mode, or by an output-only TTY writing to Stdout
// otherwise. systemd as PID 1 opens /dev/console and writes boot logs there.
// An Android guest without a terminal gets no console.
func (s *Sandbox) addGuestConsole(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, tty *ttyState, stdoutMu *sync.Mutex) error {
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.TTYAUX_MAJOR, consoleDevMinor) {
		return nil
	}
	// Android init runs a shell on the console. An output-only console gives
	// that shell EOF at once, so init starts the shell again every 5 s. An
	// Android guest without a terminal therefore gets no console.
	if tty == nil && s.cfg.AndroidDevices {
		return nil
	}
	in := s.cfg.Stdin
	consoleTTY := tty
	if consoleTTY == nil {
		consoleTTY = newOutputOnlyTTYState(s.cfg.Stdout, stdoutMu)
		in = nil
	}
	consoleDev := &stdioDevice{
		stream: stdioStreamConsole,
		reader: in,
		writer: s.cfg.Stdout,
		tty:    consoleTTY,
		mu:     consoleTTY.outMu,
	}
	if err := vfsObj.RegisterDevice(vfs.CharDevice, linux.TTYAUX_MAJOR, consoleDevMinor, consoleDev, &vfs.RegisterDeviceOptions{
		GroupName: "tty",
		Pathname:  "console",
		FilePerms: 0o600,
	}); err != nil {
		return fmt.Errorf("gvx: register /dev/console: %w", err)
	}
	// /dev (devtmpfs) mounts before setupKernelStdio, so create the node now.
	if err := createConsoleDeviceNode(ctx, vfsObj, creds, root); err != nil {
		vfsObj.UnregisterDevice(vfs.CharDevice, linux.TTYAUX_MAJOR, consoleDevMinor, consoleDev)
		return fmt.Errorf("gvx: create /dev/console node: %w", err)
	}
	return nil
}

// createConsoleDeviceNode creates /dev/console (5:1) and /dev/char/5:1 without
// following symlinks. It ignores missing, non-directory, symlink,
// permission-denied, or read-only /dev paths so custom user mounts stay intact.
func createConsoleDeviceNode(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) (retErr error) {
	devVD, err := vfsObj.GetDentryAt(ctx, creds, noSymlinkPathOp(root, "/dev"), &vfs.GetDentryOptions{CheckSearchable: true})
	if err != nil {
		if isIgnoredConsolePathErr(err) {
			return nil
		}
		return err
	}
	defer devVD.DecRef(ctx)

	consolePop := noSymlinkPathOp(devVD, "console")
	err = vfsObj.MknodAt(ctx, creds, consolePop, &vfs.MknodOptions{
		Mode:     linux.S_IFCHR | 0o600,
		DevMajor: linux.TTYAUX_MAJOR,
		DevMinor: consoleDevMinor,
	})
	if err == nil {
		defer func() {
			if retErr != nil {
				if mntns := vfs.MountNamespaceFromContext(ctx); mntns != nil {
					mntns.DecRef(ctx)
					_ = vfsObj.UnlinkAt(ctx, creds, consolePop)
				}
			}
		}()
	} else {
		if linuxerr.Equals(linuxerr.EROFS, err) || linuxerr.Equals(linuxerr.EACCES, err) {
			return nil
		}
		if !linuxerr.Equals(linuxerr.EEXIST, err) {
			return err
		}
		// Only create /dev/char/5:1 when the existing /dev/console is char 5:1.
		st, statErr := vfsObj.StatAt(ctx, creds, consolePop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if statErr != nil {
			if isIgnoredConsolePathErr(statErr) {
				return nil
			}
			return statErr
		}
		if st.Mode&linux.S_IFMT != linux.S_IFCHR || st.RdevMajor != linux.TTYAUX_MAJOR || st.RdevMinor != consoleDevMinor {
			return nil
		}
	}

	charPop := noSymlinkPathOp(devVD, "char")
	mkErr := vfsObj.MkdirAt(ctx, creds, charPop, &vfs.MkdirOptions{Mode: 0o755})
	if mkErr == nil {
		defer func() {
			if retErr != nil {
				if mntns := vfs.MountNamespaceFromContext(ctx); mntns != nil {
					mntns.DecRef(ctx)
					_ = vfsObj.RmdirAt(ctx, creds, charPop)
				}
			}
		}()
	} else if !linuxerr.Equals(linuxerr.EEXIST, mkErr) {
		if isIgnoredConsolePathErr(mkErr) {
			return nil
		}
		return mkErr
	}
	charVD, charErr := vfsObj.GetDentryAt(ctx, creds, charPop, &vfs.GetDentryOptions{CheckSearchable: true})
	if charErr != nil {
		if isIgnoredConsolePathErr(charErr) {
			return nil
		}
		return charErr
	}
	defer charVD.DecRef(ctx)

	linkPop := noSymlinkPathOp(charVD, fmt.Sprintf("%d:%d", linux.TTYAUX_MAJOR, consoleDevMinor))
	if symErr := vfsObj.SymlinkAt(ctx, creds, linkPop, "../console"); symErr != nil {
		if linuxerr.Equals(linuxerr.EEXIST, symErr) || linuxerr.Equals(linuxerr.EROFS, symErr) || linuxerr.Equals(linuxerr.EACCES, symErr) {
			return nil
		}
		return symErr
	}
	return nil
}

func noSymlinkPathOp(dir vfs.VirtualDentry, rel string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:               dir,
		Start:              dir,
		Path:               fspath.Parse(rel),
		FollowFinalSymlink: false,
		ResolveFlags:       linux.RESOLVE_NO_SYMLINKS,
	}
}

func isIgnoredConsolePathErr(err error) bool {
	return linuxerr.Equals(linuxerr.ENOENT, err) ||
		linuxerr.Equals(linuxerr.ENOTDIR, err) ||
		linuxerr.Equals(linuxerr.ELOOP, err) ||
		linuxerr.Equals(linuxerr.EROFS, err) ||
		linuxerr.Equals(linuxerr.EACCES, err)
}
