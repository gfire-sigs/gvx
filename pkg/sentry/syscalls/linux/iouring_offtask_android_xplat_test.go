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

//go:build linux || windows || darwin

package linux

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/ashmem"
	"z.gfire.dev/gvx/pkg/sentry/devices/dmaheap"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/binderfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// Mount points and sources of the file systems that Config.AndroidDevices
// adds.
const (
	mxBinder = "/mx/binder"
	mxExt4RO = "/mx/ext4ro"
	// mxExt4ROImage is an ext4 image of mke2fs. Its root holds the regular
	// file hello.txt.
	mxExt4ROImage = "../../fsimpl/ext4ro/image/testdata/default4k.img.gz"
	mxLoopDevice  = "/dev/loop7"
)

// registerOffTaskAndroid registers what the Android extension of pkg/gvx
// registers in AttachKernel. Call it before /dev is mounted.
func registerOffTaskAndroid(vfsObj *vfs.VirtualFilesystem) error {
	vfsObj.MustRegisterFilesystemType(binderfs.Name, binderfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	if _, err := loopdev.Register(vfsObj); err != nil {
		return err
	}
	if _, err := dmaheap.Register(vfsObj); err != nil {
		return err
	}
	return errors.Join(ashmem.Register(vfsObj), memdev.RegisterHWRandom(vfsObj), input.Register(vfsObj), input.RegisterUinput(vfsObj))
}

// mountOffTaskAndroid mounts binderfs, and the ext4 image through a loop
// device over a hostfs file.
func mountOffTaskAndroid(h *ioUringTaskHarness, task *kernel.Task) error {
	if err := mxMount(task, binderfs.Name, mxBinder, nil); err != nil {
		return err
	}
	if err := unpackGzip(mxExt4ROImage, filepath.Join(h.hostDirs[0], "ext4ro.img")); err != nil {
		return err
	}
	img, err := mxOpen(task, mxHostfs+"/ext4ro.img", linux.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open the ext4 image: %w", err)
	}
	loop, err := mxOpen(task, mxLoopDevice, linux.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", mxLoopDevice, err)
	}
	if _, _, err := Ioctl(task, 0, arch.SyscallArguments{{Value: uintptr(loop)}, {Value: uintptr(loopdev.LOOP_SET_FD)}, {Value: uintptr(img)}}); err != nil {
		return fmt.Errorf("LOOP_SET_FD: %w", err)
	}
	if err := mxMkdirAll(task, mxExt4RO); err != nil {
		return err
	}
	pop, done := mxPathOp(task, mxExt4RO)
	defer done()
	if _, err := task.Kernel().VFS().MountAt(task, task.Credentials(), mxLoopDevice, pop, "ext4", &vfs.MountOptions{ReadOnly: true}); err != nil {
		return fmt.Errorf("mount %s at %s: %w", mxLoopDevice, mxExt4RO, err)
	}
	return nil
}

// unpackGzip writes the content of the gzip file src to the new file dst.
func unpackGzip(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, zr)
	return errors.Join(err, out.Close())
}
