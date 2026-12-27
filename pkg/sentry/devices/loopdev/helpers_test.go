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

package loopdev

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// lpDummy is a device that only occupies a device number.
type lpDummy struct{}

// Open implements vfs.Device.Open. It always fails.
func (lpDummy) Open(context.Context, *vfs.Mount, *vfs.Dentry, vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, linuxerr.ENXIO
}

// lpWant fails the test when got is not want.
func lpWant(t *testing.T, what string, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got error %v, want %v", what, got, want)
	}
}

// lpVal converts a signed value to the argument of an ioctl.
func lpVal(v int64) hostarch.Addr {
	return hostarch.Addr(uint64(v))
}

// lpRegister runs Register on the VFS of f and fails the test on error.
func lpRegister(t *testing.T, f *lpFixture) *Registry {
	t.Helper()
	reg, err := Register(f.vfsObj)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	return reg
}

// lpOpenNode opens the device that is registered as kind with the numbers major and minor.
func lpOpenNode(t *testing.T, f *lpFixture, w *lpWorker, kind vfs.DeviceKind, major, minor uint32) *vfs.FileDescription {
	t.Helper()
	dev := f.vfsObj.GetRegisteredDevice(kind, major, minor)
	if dev == nil {
		t.Fatalf("no %s device %d:%d", kind, major, minor)
	}
	return f.open(t, w, dev, linux.O_RDWR)
}

// lpControl opens /dev/loop-control for worker w.
func lpControl(t *testing.T, f *lpFixture, w *lpWorker) *vfs.FileDescription {
	t.Helper()
	return lpOpenNode(t, f, w, vfs.CharDevice, linux.MISC_MAJOR, controlMinor)
}

// lpBlock opens /dev/loopN for worker w.
func lpBlock(t *testing.T, f *lpFixture, w *lpWorker, minor uint32) *vfs.FileDescription {
	t.Helper()
	return lpOpenNode(t, f, w, vfs.BlockDevice, loopMajor, minor)
}

// lpOpenPath opens name in the root file system of f and tracks the file.
func lpOpenPath(t *testing.T, f *lpFixture, name string, flags uint32) *vfs.FileDescription {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(name)}
	fd, err := f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: flags, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", name, err)
	}
	return f.track(fd)
}

// lpFile creates name in the root file system with data. It returns the file open for
// reading and writing.
func lpFile(t *testing.T, f *lpFixture, name string, data []byte) *vfs.FileDescription {
	t.Helper()
	fd := lpOpenPath(t, f, name, linux.O_CREAT|linux.O_RDWR)
	if len(data) > 0 {
		if _, err := fd.PWrite(f.sctx, usermem.BytesIOSequence(data), 0, vfs.WriteOptions{}); err != nil {
			t.Fatalf("PWrite(%s): %v", name, err)
		}
	}
	return fd
}

// lpInstall puts fd into the file table of worker w and returns its number.
func lpInstall(t *testing.T, w *lpWorker, fd *vfs.FileDescription) int32 {
	t.Helper()
	var n int32
	var err error
	w.run(func(task *kernel.Task) {
		n, err = task.FDTable().NewFD(task, 0, fd, kernel.FDFlags{})
	})
	if err != nil {
		t.Fatalf("NewFD: %v", err)
	}
	return n
}

// lpPatternLen is the size of the backing files of the tests. It is eight sectors.
const lpPatternLen = 4096

// lpPattern returns lpPatternLen bytes whose values change with the offset.
func lpPattern() []byte {
	b := make([]byte, lpPatternLen)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// lpConfigBytes returns the loop_config encoding of the descriptor fd, the block size bs,
// and the information info.
func lpConfigBytes(fd int32, bs uint32, info Info) []byte {
	b := make([]byte, ConfigSize)
	binary.LittleEndian.PutUint32(b[0:], uint32(fd))
	binary.LittleEndian.PutUint32(b[4:], bs)
	ib := info.Bytes()
	copy(b[8:8+InfoSize], ib[:])
	return b
}

// lpConfigure runs LOOP_CONFIGURE on blk with the descriptor fd. It returns the error of the call.
func lpConfigure(t *testing.T, w *lpWorker, blk *vfs.FileDescription, fd int32, bs uint32, info Info) error {
	t.Helper()
	w.put(t, w.scratch, lpConfigBytes(fd, bs, info))
	_, err := w.ioctl(blk, LOOP_CONFIGURE, w.scratch)
	return err
}

// lpSetFD runs LOOP_SET_FD on blk with the descriptor fd. It returns the error of the call.
func lpSetFD(w *lpWorker, blk *vfs.FileDescription, fd int32) error {
	_, err := w.ioctl(blk, LOOP_SET_FD, lpVal(int64(fd)))
	return err
}

// lpPRead reads up to n bytes at off from fd on the task of worker w.
func lpPRead(w *lpWorker, fd *vfs.FileDescription, off int64, n int) ([]byte, error) {
	buf := make([]byte, n)
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = fd.PRead(task, usermem.BytesIOSequence(buf), off, vfs.ReadOptions{})
	})
	return buf[:got], err
}

// lpRead reads up to n bytes from the current offset of fd on the task of worker w.
func lpRead(w *lpWorker, fd *vfs.FileDescription, n int) ([]byte, error) {
	buf := make([]byte, n)
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = fd.Read(task, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	})
	return buf[:got], err
}

// lpPWrite writes data at off through fd on the task of worker w.
func lpPWrite(w *lpWorker, fd *vfs.FileDescription, off int64, data []byte) (int64, error) {
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = fd.PWrite(task, usermem.BytesIOSequence(data), off, vfs.WriteOptions{})
	})
	return got, err
}

// lpSeek seeks fd on the task of worker w.
func lpSeek(w *lpWorker, fd *vfs.FileDescription, off int64, whence int32) (int64, error) {
	var pos int64
	var err error
	w.run(func(task *kernel.Task) {
		pos, err = fd.Seek(task, off, whence)
	})
	return pos, err
}

// lpGetU runs an ioctl that writes an integer to guest memory and returns the integer.
// The integer has at most 8 bytes. The bytes that the ioctl does not write stay zero.
func lpGetU(t *testing.T, w *lpWorker, fd *vfs.FileDescription, cmd uint32) (uint64, error) {
	t.Helper()
	out := w.scratch + 2048
	w.put(t, out, make([]byte, 8))
	_, err := w.ioctl(fd, cmd, out)
	return binary.LittleEndian.Uint64(w.get(t, out, 8)), err
}

// lpSetReadOnly runs BLKROSET with the 32-bit integer v in guest memory.
func lpSetReadOnly(t *testing.T, w *lpWorker, fd *vfs.FileDescription, v uint32) error {
	t.Helper()
	in := w.scratch + 2048
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	w.put(t, in, b)
	_, err := w.ioctl(fd, BLKROSET, in)
	return err
}
