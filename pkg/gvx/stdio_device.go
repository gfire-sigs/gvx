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
	"reflect"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// sameWriter reports whether a and b hold equal comparable io.Writer values.
// Uncomparable dynamic values return false instead of panicking on ==.
func sameWriter(a, b io.Writer) bool {
	if a == nil || b == nil {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() || !va.Comparable() || !vb.Comparable() {
		return false
	}
	return a == b
}

// mustShareWriterMu reports whether a and b must serialize under one mutex.
// Equal writers and uncomparable writer values share a mutex to prevent races.
func mustShareWriterMu(a, b io.Writer) bool {
	if a == nil || b == nil {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if !va.Comparable() || !vb.Comparable() {
		return true
	}
	return va.Type() == vb.Type() && a == b
}

// stdioDeviceMajor is a character device major number from the range that
// Linux reserves for local and experimental use. The three stdio streams use
// the minor numbers 0, 1, and 2.
const stdioDeviceMajor = 240

// Open implements vfs.Device.Open.
func (d *stdioDevice) Open(ctx gvcontext.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if mnt != nil && mnt.Options().Flags.NoDev {
		return nil, linuxerr.EACCES
	}
	isConsole := d.stream == stdioStreamConsole
	reader := d.reader
	writer := d.writer
	if isConsole {
		if !vfs.MayReadFileWithOpenFlags(opts.Flags) {
			reader = nil
		}
		if !vfs.MayWriteFileWithOpenFlags(opts.Flags) {
			writer = nil
		}
	}
	fd := &stdioFD{
		stream:       d.stream,
		sharedOutErr: d.sharedOutErr,
		dev:          d,
		reader:       reader,
		writer:       writer,
		tty:          d.tty,
		pump:         d.pump,
		mu:           d.mu,
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		DenyPRead:         isConsole,
		DenyPWrite:        isConsole,
		UseDentryMetadata: isConsole,
		SpecialFile:       d.tty != nil,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// openStdioFDs registers stdio devices at minors 0..2 with a fresh stdout mutex
// when tty is nil.
func openStdioFDs(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, in io.Reader, out, errw io.Writer, tty *ttyState, pump *stdinPump) (fds [3]*vfs.FileDescription, err error) {
	fds, _, err = openStdioFDsAtMinor(ctx, vfsObj, creds, 0, in, out, errw, tty, pump, nil)
	return fds, err
}

// openStdioFDsAtMinor registers three stdio devices starting at baseMinor.
// When tty is nil, stdoutMu serializes stdout writes with /dev/console.
func openStdioFDsAtMinor(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, baseMinor uint32, in io.Reader, out, errw io.Writer, tty *ttyState, pump *stdinPump, stdoutMu *sync.Mutex) (fds [3]*vfs.FileDescription, unregister func(), err error) {
	if tty != nil {
		stdoutMu = tty.outMu
	} else if stdoutMu == nil {
		stdoutMu = new(sync.Mutex)
	}
	sharedOutErr := sameWriter(errw, out)
	errMu := stdoutMu
	if !mustShareWriterMu(errw, out) {
		errMu = new(sync.Mutex)
	}
	devs := [3]*stdioDevice{
		{stream: stdioStreamStdin, reader: in, pump: pump},
		{stream: stdioStreamStdout, writer: out, mu: stdoutMu},
		{stream: stdioStreamStderr, sharedOutErr: sharedOutErr, writer: errw, mu: errMu},
	}
	names := [3]string{"stdin", "stdout", "stderr"}
	flags := [3]uint32{linux.O_RDONLY, linux.O_WRONLY, linux.O_WRONLY}
	if tty != nil {
		devs = [3]*stdioDevice{
			{stream: stdioStreamStdin, reader: in, writer: out, tty: tty, mu: tty.outMu},
			{stream: stdioStreamStdout, reader: in, writer: out, tty: tty, mu: tty.outMu},
			{stream: stdioStreamStderr, sharedOutErr: sharedOutErr, reader: in, writer: errw, tty: tty, mu: errMu},
		}
		flags = [3]uint32{linux.O_RDWR, linux.O_RDWR, linux.O_RDWR}
	}
	type registeredDev struct {
		minor uint32
		dev   vfs.Device
	}
	var registered []registeredDev
	unregisterAll := func() {
		for _, r := range registered {
			vfsObj.UnregisterDevice(vfs.CharDevice, stdioDeviceMajor, r.minor, r.dev)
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
		registered = append(registered, registeredDev{minor: minor, dev: dev})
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
