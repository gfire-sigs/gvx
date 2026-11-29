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
	"io"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// stdioDeviceMajor is a character device major number from the range that
// Linux reserves for local and experimental use. The three stdio streams use
// the minor numbers 0, 1, and 2.
const stdioDeviceMajor = 240

// Open implements vfs.Device.Open.
func (d *stdioDevice) Open(ctx gvcontext.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &stdioFD{
		stream:       d.stream,
		sharedOutErr: d.sharedOutErr,
		dev:          d,
		reader:       d.reader,
		writer:       d.writer,
		tty:          d.tty,
		pump:         d.pump,
		mu:           d.mu,
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		SpecialFile: d.tty != nil,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// openStdioFDs registers the PID 1 stdio devices at minors 0..2 in vfsObj and
// returns the file descriptions for stdin, stdout, and stderr.
func openStdioFDs(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, in io.Reader, out, errw io.Writer, tty *ttyState, pump *stdinPump) (fds [3]*vfs.FileDescription, err error) {
	fds, _, err = openStdioFDsAtMinor(ctx, vfsObj, creds, 0, in, out, errw, tty, pump)
	return fds, err
}

// openStdioFDsAtMinor registers three stdio character devices at consecutive
// minors starting at baseMinor and returns their file descriptions plus a
// cleanup callback that unregisters those device slots.
func openStdioFDsAtMinor(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, baseMinor uint32, in io.Reader, out, errw io.Writer, tty *ttyState, pump *stdinPump) (fds [3]*vfs.FileDescription, unregister func(), err error) {
	devs := [3]*stdioDevice{
		{stream: stdioStreamStdin, reader: in, pump: pump},
		{stream: stdioStreamStdout, writer: out},
		{stream: stdioStreamStderr, writer: errw},
	}
	names := [3]string{"stdin", "stdout", "stderr"}
	flags := [3]uint32{linux.O_RDONLY, linux.O_WRONLY, linux.O_WRONLY}
	if tty != nil {
		sharedOutErr := errw == out
		errMu := tty.outMu
		if !sharedOutErr {
			errMu = new(sync.Mutex)
		}
		devs = [3]*stdioDevice{
			{stream: stdioStreamStdin, reader: in, writer: out, tty: tty, mu: tty.outMu},
			{stream: stdioStreamStdout, reader: in, writer: out, tty: tty, mu: tty.outMu},
			{stream: stdioStreamStderr, sharedOutErr: sharedOutErr, reader: in, writer: errw, tty: tty, mu: errMu},
		}
		flags = [3]uint32{linux.O_RDWR, linux.O_RDWR, linux.O_RDWR}
	}
	var registered []uint32
	unregisterAll := func() {
		for _, minor := range registered {
			vfsObj.UnregisterDevice(vfs.CharDevice, stdioDeviceMajor, minor)
		}
	}
	for i, dev := range devs {
		if dev.mu == nil {
			dev.mu = new(sync.Mutex)
		}
		minor := baseMinor + uint32(i)
		if err := vfsObj.RegisterDevice(vfs.CharDevice, stdioDeviceMajor, minor, dev, &vfs.RegisterDeviceOptions{}); err != nil {
			unregisterAll()
			return fds, nil, fmt.Errorf("gvx: register the %s device: %w", names[i], err)
		}
		registered = append(registered, minor)
	}

	fs, rootDentry, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
	if err != nil {
		unregisterAll()
		return fds, nil, fmt.Errorf("gvx: create the stdio device filesystem: %w", err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, rootDentry, &vfs.MountOptions{Internal: true})
	fs.DecRef(ctx)
	root := vfs.MakeVirtualDentry(mnt, rootDentry)
	defer root.DecRef(ctx)

	defer func() {
		if err == nil {
			return
		}
		for i, fd := range fds {
			if fd != nil {
				fd.DecRef(ctx)
				fds[i] = nil
			}
		}
		unregisterAll()
	}()
	for i, name := range names {
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
		if err := vfsObj.MknodAt(ctx, creds, pop, &vfs.MknodOptions{
			Mode:     linux.S_IFCHR | 0o666,
			DevMajor: stdioDeviceMajor,
			DevMinor: baseMinor + uint32(i),
		}); err != nil {
			return fds, nil, fmt.Errorf("gvx: create the %s device node: %w", name, err)
		}
		fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: flags[i]})
		if err != nil {
			return fds, nil, fmt.Errorf("gvx: open the %s device node: %w", name, err)
		}
		fds[i] = fd
	}
	return fds, unregisterAll, nil
}
