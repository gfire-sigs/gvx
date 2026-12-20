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
	"encoding/binary"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func createTaskRegularFD(task *kernel.Task, name string, content []byte) (int32, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
	f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC,
		Mode:  0o600,
	})
	if err != nil {
		return -1, err
	}
	defer f.DecRef(task)
	if len(content) > 0 {
		if _, err := f.Write(task, usermem.BytesIOSequence(content), vfs.WriteOptions{}); err != nil {
			return -1, err
		}
		if _, err := f.Seek(task, 0, linux.SEEK_SET); err != nil {
			return -1, err
		}
	}
	return task.NewFDFrom(0, f, kernel.FDFlags{})
}

func putInt32Slice(task *kernel.Task, addr hostarch.Addr, vals []int32) error {
	buf := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(buf[i*4:(i+1)*4], uint32(v))
	}
	_, err := task.CopyOutBytes(addr, buf)
	return err
}

func putUint64Slice(task *kernel.Task, addr hostarch.Addr, vals []uint64) error {
	buf := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(buf[i*8:(i+1)*8], v)
	}
	_, err := task.CopyOutBytes(addr, buf)
	return err
}

func registerIOUringOp(task *kernel.Task, ringFD int32, op uint32, arg hostarch.Addr, nrArgs uint32) error {
	_, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(op)},
		{Value: uintptr(arg)},
		{Value: uintptr(nrArgs)},
	})
	return err
}

// registerFiles2 writes reg at regAddr and calls IORING_REGISTER_FILES2 with
// nrArgs as the argument size.
func registerFiles2(task *kernel.Task, ringFD int32, regAddr hostarch.Addr, reg linux.IOUringRsrcRegister, nrArgs uint32) error {
	var b [32]byte
	reg.MarshalBytes(b[:])
	if _, err := task.CopyOutBytes(regAddr, b[:]); err != nil {
		return err
	}
	return registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, regAddr, nrArgs)
}

func TestIOUringRegisterFiles2LimitsAndSparse(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-reg-files2")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxFixedFiles: 8}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		regAddr := h.scratch + 512

		// Wrong nrArgs size returns EINVAL.
		if err := registerFiles2(task, ringFD, regAddr, linux.IOUringRsrcRegister{Nr: 2, Flags: linux.IORING_RSRC_REGISTER_SPARSE}, 16); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("FILES2(nrArgs=16) err = %w, want EINVAL", err)
		}

		// SPARSE with nonzero Data or Tags returns EINVAL.
		if err := registerFiles2(task, ringFD, regAddr, linux.IOUringRsrcRegister{Nr: 2, Flags: linux.IORING_RSRC_REGISTER_SPARSE, Data: 0x1000}, 32); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("FILES2(SPARSE+Data) err = %w, want EINVAL", err)
		}

		// Exceeding per-sandbox MaxFixedFiles (8) returns ENFILE.
		if err := registerFiles2(task, ringFD, regAddr, linux.IOUringRsrcRegister{Nr: 9, Flags: linux.IORING_RSRC_REGISTER_SPARSE}, 32); !linuxerr.Equals(linuxerr.ENFILE, err) {
			return fmt.Errorf("FILES2(nr=9 > MaxFixedFiles=8) err = %w, want ENFILE", err)
		}

		// Exceeding RLIMIT_NOFILE returns EMFILE.
		oldLim, err := task.Limits().Set(limits.NumberOfFiles, limits.Limit{Cur: 4, Max: 1024}, true)
		if err != nil {
			return err
		}
		defer func() { _, _ = task.Limits().Set(limits.NumberOfFiles, oldLim, true) }()

		if err := registerFiles2(task, ringFD, regAddr, linux.IOUringRsrcRegister{Nr: 5, Flags: linux.IORING_RSRC_REGISTER_SPARSE}, 32); !linuxerr.Equals(linuxerr.EMFILE, err) {
			return fmt.Errorf("FILES2(nr=5 > RLIMIT_NOFILE=4) err = %w, want EMFILE", err)
		}

		// Empty slot (-1) with nonzero tag returns EINVAL.
		fdsAddr := h.scratch + 640
		tagsAddr := h.scratch + 704
		if err := putInt32Slice(task, fdsAddr, []int32{-1}); err != nil {
			return err
		}
		if err := putUint64Slice(task, tagsAddr, []uint64{42}); err != nil {
			return err
		}
		if err := registerFiles2(task, ringFD, regAddr, linux.IOUringRsrcRegister{Nr: 1, Data: uint64(fdsAddr), Tags: uint64(tagsAddr)}, 32); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("FILES2(fd=-1, tag=42) err = %w, want EINVAL", err)
		}

		// Valid sparse table of 4 slots succeeds.
		if err := registerFiles2(task, ringFD, regAddr, linux.IOUringRsrcRegister{Nr: 4, Flags: linux.IORING_RSRC_REGISTER_SPARSE}, 32); err != nil {
			return fmt.Errorf("FILES2(SPARSE nr=4): %w", err)
		}
		return nil
	})
}
