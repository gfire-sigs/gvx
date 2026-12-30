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

package linux

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func runDirectoryXattr(w *sxWorker, call kernel.SyscallFn, args ...uintptr) (uintptr, error) {
	var syscallArgs arch.SyscallArguments
	for i, arg := range args {
		syscallArgs[i].Value = arg
	}
	var n uintptr
	var err error
	w.run(func(task *kernel.Task) {
		n, _, err = call(task, 0, syscallArgs)
	})
	return n, err
}

func TestCgroup2DirectoryXattrFDPathParity(t *testing.T) {
	const (
		path    = "/cgroup/xattr"
		trusted = "trusted.gvisor.devices"
		user    = "user.example"
		initial = "initial"
		updated = "updated"
	)
	f := newSxFixture(t, false)
	w := f.a
	bpfMountCgroup2(t, f)
	fd := uintptr(bpfCgroupFD(t, f, w, "xattr"))
	pathAddr, nameAddr, valueAddr := w.scratch, w.scratch+64, w.scratch+128
	outAddr := w.scratch + 192
	nameArg, valueArg, outArg := uintptr(nameAddr), uintptr(valueAddr), uintptr(outAddr)
	w.put(t, pathAddr, []byte(path+"\x00"))
	w.put(t, nameAddr, []byte(trusted+"\x00"))
	w.put(t, valueAddr, []byte(initial))

	expect := func(what string, call kernel.SyscallFn, wantErr error, wantN uintptr, args ...uintptr) {
		t.Helper()
		n, err := runDirectoryXattr(w, call, args...)
		if err != wantErr || n != wantN {
			t.Fatalf("%s: got (%d, %v), want (%d, %v)", what, n, err, wantN, wantErr)
		}
	}
	expectOutput := func(want string) {
		t.Helper()
		if got := string(w.get(t, outAddr, len(want))); got != want {
			t.Fatalf("xattr output = %q, want %q", got, want)
		}
	}
	pathname := uintptr(pathAddr)
	expect("fd replace missing", Fsetxattr, linuxerr.ENODATA, 0, fd, nameArg, valueArg, uintptr(len(initial)), linux.XATTR_REPLACE)
	expect("fd create trusted", Fsetxattr, nil, 0, fd, nameArg, valueArg, uintptr(len(initial)), linux.XATTR_CREATE)
	expect("fd duplicate create", Fsetxattr, linuxerr.EEXIST, 0, fd, nameArg, valueArg, uintptr(len(initial)), linux.XATTR_CREATE)
	expect("path get fd-created value", GetXattr, nil, uintptr(len(initial)), pathname, nameArg, outArg, uintptr(len(initial)))
	expectOutput(initial)

	w.put(t, valueAddr, []byte(updated))
	expect("path replace trusted", SetXattr, nil, 0, pathname, nameArg, valueArg, uintptr(len(updated)), linux.XATTR_REPLACE)
	expect("fd get size probe", Fgetxattr, nil, uintptr(len(updated)), fd, nameArg, 0, 0)
	expect("fd get short buffer", Fgetxattr, linuxerr.ERANGE, 0, fd, nameArg, outArg, 1)
	expect("fd get path-updated value", Fgetxattr, nil, uintptr(len(updated)), fd, nameArg, outArg, uintptr(len(updated)))
	expectOutput(updated)
	for _, target := range []struct {
		label string
		arg   uintptr
		list  kernel.SyscallFn
	}{
		{"fd", fd, Flistxattr},
		{"path", pathname, ListXattr},
	} {
		size := uintptr(len(trusted) + 1)
		expect(target.label+" list size probe", target.list, nil, size, target.arg, 0, 0)
		expect(target.label+" list short buffer", target.list, linuxerr.ERANGE, 0, target.arg, outArg, size-1)
		expect(target.label+" list trusted", target.list, nil, size, target.arg, outArg, size)
		expectOutput(trusted + "\x00")
	}

	w.put(t, nameAddr, []byte("system.gvisor.invalid\x00"))
	expect("fd unsupported namespace", Fsetxattr, linuxerr.EOPNOTSUPP, 0, fd, nameArg, valueArg, uintptr(len(initial)), 0)
	w.put(t, nameAddr, []byte(trusted+"\x00"))
	expect("fd invalid flags", Fsetxattr, linuxerr.EINVAL, 0, fd, nameArg, valueArg, uintptr(len(initial)), 4)
	setReadOnly := func(readOnly bool) {
		t.Helper()
		var err error
		w.run(func(task *kernel.Task) {
			file := task.GetFile(int32(fd))
			defer file.DecRef(task)
			err = f.vfsObj.SetMountReadOnly(file.Mount(), readOnly)
		})
		if err != nil {
			t.Fatalf("set mount read-only = %t: %v", readOnly, err)
		}
	}
	setReadOnly(true)
	w.put(t, valueAddr, []byte(initial))
	expect("fd set after remount", Fsetxattr, linuxerr.EROFS, 0, fd, nameArg, valueArg, uintptr(len(initial)), 0)
	expect("path set after remount", SetXattr, linuxerr.EROFS, 0, pathname, nameArg, valueArg, uintptr(len(initial)), 0)
	expect("fd remove after remount", Fremovexattr, linuxerr.EROFS, 0, fd, nameArg)
	expect("path remove after remount", RemoveXattr, linuxerr.EROFS, 0, pathname, nameArg)
	expect("fd get unchanged value on read-only mount", Fgetxattr, nil, uintptr(len(updated)), fd, nameArg, outArg, uintptr(len(updated)))
	expectOutput(updated)
	setReadOnly(false)

	expect("fd remove", Fremovexattr, nil, 0, fd, nameArg)
	expect("path get after fd remove", GetXattr, linuxerr.ENODATA, 0, pathname, nameArg, 0, 0)
	expect("fd remove missing", Fremovexattr, linuxerr.ENODATA, 0, fd, nameArg)
	expect("path recreate trusted", SetXattr, nil, 0, pathname, nameArg, valueArg, uintptr(len(initial)), linux.XATTR_CREATE)
	w.put(t, nameAddr, []byte(user+"\x00"))
	expect("path create user", SetXattr, nil, 0, pathname, nameArg, valueArg, uintptr(len(initial)), linux.XATTR_CREATE)

	chmod := func(mode uint16) {
		t.Helper()
		pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
		err := f.vfsObj.SetStatAt(f.sctx, f.creds, pop, &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: mode},
		})
		if err != nil {
			t.Fatalf("chmod(%#o): %v", mode, err)
		}
	}
	chmod(0o777)
	var err error
	w.run(func(task *kernel.Task) { err = task.SetUID(1000) })
	if err != nil {
		t.Fatalf("drop privileges: %v", err)
	}
	w.put(t, nameAddr, []byte(trusted+"\x00"))
	expect("inherited fd hides trusted", Fgetxattr, linuxerr.ENODATA, 0, fd, nameArg, 0, 0)
	expect("path hides trusted", GetXattr, linuxerr.ENODATA, 0, pathname, nameArg, 0, 0)
	expect("unprivileged fd set on writable directory", Fsetxattr, linuxerr.EPERM, 0, fd, nameArg, valueArg, uintptr(len(initial)), 0)
	expect("unprivileged fd remove on writable directory", Fremovexattr, linuxerr.EPERM, 0, fd, nameArg)
	listSize := uintptr(len(user) + 1)
	expect("unprivileged fd list only user", Flistxattr, nil, listSize, fd, outArg, listSize)
	expectOutput(user + "\x00")
	expect("unprivileged path list only user", ListXattr, nil, listSize, pathname, outArg, listSize)
	expectOutput(user + "\x00")
	w.put(t, nameAddr, []byte(user+"\x00"))
	expect("unprivileged fd get user", Fgetxattr, nil, uintptr(len(initial)), fd, nameArg, outArg, uintptr(len(initial)))
	expectOutput(initial)
	chmod(0o711)
	expect("fd get checks current mode", Fgetxattr, linuxerr.EACCES, 0, fd, nameArg, 0, 0)
	expect("fd set checks current mode", Fsetxattr, linuxerr.EACCES, 0, fd, nameArg, valueArg, uintptr(len(initial)), 0)
	expect("fd remove checks current mode", Fremovexattr, linuxerr.EACCES, 0, fd, nameArg)
}

func TestKernfsDirectoryFDWithoutXattrs(t *testing.T) {
	f := newSxFixture(t, false)
	w := f.a
	fd := bpfMustInstall(t, w, func(task *kernel.Task) (*vfs.FileDescription, error) {
		if err := mountTestProc(task); err != nil {
			return nil, err
		}
		pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/proc")}
		return f.vfsObj.OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	})
	if n, err := runDirectoryXattr(w, Flistxattr, uintptr(fd), 0, 0); n != 0 || err != nil {
		t.Fatalf("flistxattr(/proc) = (%d, %v), want (0, nil)", n, err)
	}
	w.put(t, w.scratch, []byte("user.example\x00"))
	if _, err := runDirectoryXattr(w, Fgetxattr, uintptr(fd), uintptr(w.scratch), 0, 0); err != linuxerr.EOPNOTSUPP {
		t.Fatalf("fgetxattr(/proc): %v, want EOPNOTSUPP", err)
	}
}
