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
	"bytes"
	"fmt"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestIOUringXattrUnusedFieldAndFlagValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-xattr-val")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 64, linux.IORING_SETUP_SUBMIT_ALL)
		if err != nil {
			return err
		}
		fd, err := createTaskRegularFD(task, "/xval.txt", []byte("x"))
		if err != nil {
			return err
		}

		pathAddr := h.scratch + 512
		nameAddr := h.scratch + 640
		emptyAddr := h.scratch + 768
		longNameAddr := h.scratch + 1024
		valAddr := h.scratch + 1536
		if err := putCString(task, pathAddr, "/xval.txt"); err != nil {
			return err
		}
		if err := putCString(task, nameAddr, "user.k"); err != nil {
			return err
		}
		if err := putCString(task, emptyAddr, ""); err != nil {
			return err
		}
		if err := putCString(task, longNameAddr, "user."+strings.Repeat("a", linux.XATTR_NAME_MAX)); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(valAddr, []byte("val")); err != nil {
			return err
		}

		wantEINVAL := -int32(linuxerr.EINVAL.Errno())
		wantEBADF := -int32(linuxerr.EBADF.Errno())
		wantERANGE := -int32(linuxerr.ERANGE.Errno())
		wantE2BIG := -int32(linuxerr.E2BIG.Errno())
		wantEFAULT := -int32(linuxerr.EFAULT.Errno())

		cases := []struct {
			name string
			sqe  rawIOUringSQE
			want int32
		}{
			{"fsetxattr nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: uint64(nameAddr), off: uint64(valAddr), length: 3, bufIndex: 1}, wantEINVAL},
			{"fsetxattr nonzero splice_fd", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: uint64(nameAddr), off: uint64(valAddr), length: 3, spliceFD: 1}, wantEINVAL},
			{"fsetxattr bad flags", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: uint64(nameAddr), off: uint64(valAddr), length: 3, opFlags: 0x10}, wantEINVAL},
			{"fsetxattr empty name", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: uint64(emptyAddr), off: uint64(valAddr), length: 3}, wantERANGE},
			{"fsetxattr overlong name", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: uint64(longNameAddr), off: uint64(valAddr), length: 3}, wantERANGE},
			{"fsetxattr value > XATTR_SIZE_MAX", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: uint64(nameAddr), off: uint64(valAddr), length: linux.XATTR_SIZE_MAX + 1}, wantE2BIG},
			{"fsetxattr null name", rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, fd: fd, addr: 0, off: uint64(valAddr), length: 3}, wantEFAULT},

			{"setxattr fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_SETXATTR, flags: linux.IOSQE_FIXED_FILE, addr: uint64(nameAddr), off: uint64(valAddr), addr3: uint64(pathAddr), length: 3}, wantEBADF},
			{"setxattr bad flags", rawIOUringSQE{opcode: linux.IORING_OP_SETXATTR, addr: uint64(nameAddr), off: uint64(valAddr), addr3: uint64(pathAddr), length: 3, opFlags: 0x4}, wantEINVAL},
			{"setxattr null path", rawIOUringSQE{opcode: linux.IORING_OP_SETXATTR, addr: uint64(nameAddr), off: uint64(valAddr), addr3: 0, length: 3}, wantEFAULT},

			{"fgetxattr nonzero opFlags", rawIOUringSQE{opcode: linux.IORING_OP_FGETXATTR, fd: fd, addr: uint64(nameAddr), off: uint64(valAddr), length: 16, opFlags: 1}, wantEINVAL},
			{"fgetxattr empty name", rawIOUringSQE{opcode: linux.IORING_OP_FGETXATTR, fd: fd, addr: uint64(emptyAddr), off: uint64(valAddr), length: 16}, wantERANGE},

			{"getxattr fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_GETXATTR, flags: linux.IOSQE_FIXED_FILE, addr: uint64(nameAddr), off: uint64(valAddr), addr3: uint64(pathAddr), length: 16}, wantEBADF},
			{"getxattr nonzero opFlags", rawIOUringSQE{opcode: linux.IORING_OP_GETXATTR, addr: uint64(nameAddr), off: uint64(valAddr), addr3: uint64(pathAddr), length: 16, opFlags: 1}, wantEINVAL},
			{"getxattr nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_GETXATTR, addr: uint64(nameAddr), off: uint64(valAddr), addr3: uint64(pathAddr), length: 16, bufIndex: 1}, wantEINVAL},
		}

		for i, tc := range cases {
			tc.sqe.userData = uint64(100 + i)
			cqe, err := ring.submitAndWait(tc.sqe)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if cqe.Res != tc.want {
				return fmt.Errorf("%s: res = %d, want %d", tc.name, cqe.Res, tc.want)
			}
		}
		return nil
	})
}

func TestIOUringXattrSetGetAndFixedFile(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-xattr-ops")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		fd, err := createTaskRegularFD(task, "/xfile.txt", []byte("body"))
		if err != nil {
			return err
		}
		opathFD, err := openTmpfsFileFD(task, "/xfile.txt", linux.O_PATH)
		if err != nil {
			return err
		}
		if err := registerSparseFiles(task, ring.ringFD, h.scratch+512, 2); err != nil {
			return err
		}
		// Install fd into fixed slot 0 via REGISTER_FILES_UPDATE.
		fdArr := h.scratch + 560
		if err := putInt32Slice(task, fdArr, []int32{fd}); err != nil {
			return err
		}
		up := linux.IOUringFilesUpdate{Offset: 0, Fds: uint64(fdArr)}
		var upBuf [16]byte
		up.MarshalBytes(upBuf[:])
		if _, err := task.CopyOutBytes(h.scratch+512, upBuf[:]); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ring.ringFD, linux.IORING_REGISTER_FILES_UPDATE, h.scratch+512, 1); err != nil {
			return fmt.Errorf("REGISTER_FILES_UPDATE: %w", err)
		}

		pathAddr := h.scratch + 640
		nameAddr := h.scratch + 768
		valAddr := h.scratch + 896
		outAddr := h.scratch + 1024
		if err := putCString(task, pathAddr, "/xfile.txt"); err != nil {
			return err
		}
		if err := putCString(task, nameAddr, "user.alpha"); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(valAddr, []byte("hello-xattr")); err != nil {
			return err
		}

		// XATTR_REPLACE on missing attribute returns -ENODATA.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SETXATTR,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			addr3:    uint64(pathAddr),
			length:   11,
			opFlags:  linux.XATTR_REPLACE,
			userData: 1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENODATA.Errno()) {
			return fmt.Errorf("SETXATTR REPLACE missing = (%+v, %v), want -ENODATA", cqe, err)
		}

		// SETXATTR with XATTR_CREATE + SUBMIT_STABLE (clobber buffers immediately after submit).
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_SETXATTR,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			addr3:    uint64(pathAddr),
			length:   11,
			opFlags:  linux.XATTR_CREATE,
			userData: 2,
		}); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(valAddr, []byte("CLOBBERED!!")); err != nil {
			return err
		}
		cqe, err = ring.waitOne()
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SETXATTR CREATE = (%+v, %v)", cqe, err)
		}

		// Duplicate XATTR_CREATE returns -EEXIST.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SETXATTR,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			addr3:    uint64(pathAddr),
			length:   11,
			opFlags:  linux.XATTR_CREATE,
			userData: 3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EEXIST.Errno()) {
			return fmt.Errorf("SETXATTR duplicate CREATE = (%+v, %v), want -EEXIST", cqe, err)
		}

		// GETXATTR size query (len=0, addr2=0) returns 11.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_GETXATTR,
			addr:     uint64(nameAddr),
			off:      0,
			addr3:    uint64(pathAddr),
			length:   0,
			userData: 4,
		})
		if err != nil || cqe.Res != 11 {
			return fmt.Errorf("GETXATTR size query = (%+v, %v), want 11", cqe, err)
		}

		// GETXATTR with too-small buffer returns -ERANGE.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_GETXATTR,
			addr:     uint64(nameAddr),
			off:      uint64(outAddr),
			addr3:    uint64(pathAddr),
			length:   4,
			userData: 5,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ERANGE.Errno()) {
			return fmt.Errorf("GETXATTR small buf = (%+v, %v), want -ERANGE", cqe, err)
		}

		// GETXATTR full read verifies SUBMIT_STABLE preserved "hello-xattr".
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_GETXATTR,
			addr:     uint64(nameAddr),
			off:      uint64(outAddr),
			addr3:    uint64(pathAddr),
			length:   32,
			userData: 6,
		})
		if err != nil || cqe.Res != 11 {
			return fmt.Errorf("GETXATTR full = (%+v, %v), want 11", cqe, err)
		}
		got := make([]byte, 11)
		if _, err := task.CopyInBytes(outAddr, got); err != nil {
			return err
		}
		if !bytes.Equal(got, []byte("hello-xattr")) {
			return fmt.Errorf("GETXATTR value = %q, want %q", got, "hello-xattr")
		}

		// Linux v6.12 io_uring/xattr.c rejects IOSQE_FIXED_FILE on FSETXATTR and FGETXATTR with -EBADF.
		if _, err := task.CopyOutBytes(valAddr, []byte("updated-fixed")); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			length:   13,
			opFlags:  linux.XATTR_REPLACE,
			userData: 7,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("FSETXATTR fixed = (%+v, %v), want -EBADF", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FGETXATTR,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			addr:     uint64(nameAddr),
			off:      uint64(outAddr),
			length:   32,
			userData: 8,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("FGETXATTR fixed = (%+v, %v), want -EBADF", cqe, err)
		}

		// FSETXATTR with XATTR_REPLACE updates value on a regular fd, and FGETXATTR reads it.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			flags:    linux.IOSQE_ASYNC,
			fd:       fd,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			length:   13,
			opFlags:  linux.XATTR_REPLACE,
			userData: 81,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("FSETXATTR REPLACE = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FGETXATTR,
			flags:    linux.IOSQE_ASYNC,
			fd:       fd,
			addr:     uint64(nameAddr),
			off:      uint64(outAddr),
			length:   32,
			userData: 82,
		})
		if err != nil || cqe.Res != 13 {
			return fmt.Errorf("FGETXATTR = (%+v, %v), want 13", cqe, err)
		}
		got2 := make([]byte, 13)
		if _, err := task.CopyInBytes(outAddr, got2); err != nil {
			return err
		}
		if !bytes.Equal(got2, []byte("updated-fixed")) {
			return fmt.Errorf("FGETXATTR value = %q, want %q", got2, "updated-fixed")
		}

		// Empty value (len=0, addr2=0) sets empty xattr and reads back 0.
		if err := putCString(task, nameAddr, "user.empty"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			fd:       fd,
			addr:     uint64(nameAddr),
			off:      0,
			length:   0,
			userData: 9,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("FSETXATTR empty = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FGETXATTR,
			fd:       fd,
			addr:     uint64(nameAddr),
			off:      uint64(outAddr),
			length:   16,
			userData: 10,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("FGETXATTR empty = (%+v, %v), want 0", cqe, err)
		}

		// O_PATH fd returns -EBADF for FSETXATTR and FGETXATTR.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FGETXATTR,
			fd:       opathFD,
			addr:     uint64(nameAddr),
			off:      uint64(outAddr),
			length:   16,
			userData: 11,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("FGETXATTR O_PATH = (%+v, %v), want -EBADF", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			fd:       opathFD,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			length:   4,
			userData: 12,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("FSETXATTR O_PATH = (%+v, %v), want -EBADF", cqe, err)
		}
		return nil
	})
}

func TestIOUringXattrPersonalityAndSQPoll(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-xattr-pers-sqp")
	unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUnpriv := spawnPeerTaskWithCreds(t, hRoot, unprivCreds, nil)

	var (
		ringFile  *vfs.FileDescription
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		persID    uint16
	)
	hRoot.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/xsec")}
		if err := task.Kernel().VFS().MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o700}); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/xsec/f", []byte("x")); err != nil {
			return err
		}
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, hRoot.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(hRoot.k.SupervisorContext())
		}
	}()

	hUnpriv.run(t, func(task *kernel.Task) error {
		fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		id, err := registerIOUringOp(task, fd, linux.IORING_REGISTER_PERSONALITY, 0, 0)
		if err != nil {
			return err
		}
		persID = uint16(id)
		return nil
	})

	hRoot.run(t, func(task *kernel.Task) error {
		pAddr := hRoot.scratch + 512
		nAddr := hRoot.scratch + 640
		vAddr := hRoot.scratch + 768
		oAddr := hRoot.scratch + 896
		if err := putCString(task, pAddr, "/xsec/f"); err != nil {
			return err
		}
		if err := putCString(task, nAddr, "user.sqp"); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(vAddr, []byte("sqp-ok")); err != nil {
			return err
		}

		// Submit via SQPOLL: unpriv SETXATTR returns -EACCES, root SETXATTR returns 0, and root GETXATTR returns 6.
		sqes := []rawIOUringSQE{
			{opcode: linux.IORING_OP_SETXATTR, addr: uint64(nAddr), off: uint64(vAddr), addr3: uint64(pAddr), length: 6, personality: persID, userData: 1},
			{opcode: linux.IORING_OP_SETXATTR, flags: linux.IOSQE_IO_LINK, addr: uint64(nAddr), off: uint64(vAddr), addr3: uint64(pAddr), length: 6, userData: 2},
			{opcode: linux.IORING_OP_GETXATTR, addr: uint64(nAddr), off: uint64(oAddr), addr3: uint64(pAddr), length: 16, userData: 3},
		}
		for i, sqe := range sqes {
			raw := sqe.marshal()
			if _, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(i)*64, raw[:]); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), uint32(len(sqes))); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, uint32(len(sqes)), linux.IORING_ENTER_SQ_WAKEUP, defaultTestEnterTimeout); err != nil {
			return err
		}
		gotRes := make(map[uint64]int32, 3)
		for i := range uint32(3) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			gotRes[cqe.UserData] = cqe.Res
		}
		if gotRes[1] != -int32(linuxerr.EACCES.Errno()) {
			return fmt.Errorf("SQPOLL unpriv SETXATTR res = %d, want -EACCES", gotRes[1])
		}
		if gotRes[2] != 0 || gotRes[3] != 6 {
			return fmt.Errorf("SQPOLL root SETXATTR/GETXATTR = (%d, %d), want (0, 6)", gotRes[2], gotRes[3])
		}
		got := make([]byte, 6)
		if _, err := task.CopyInBytes(oAddr, got); err != nil {
			return err
		}
		if !bytes.Equal(got, []byte("sqp-ok")) {
			return fmt.Errorf("SQPOLL GETXATTR = %q, want sqp-ok", got)
		}
		return nil
	})
}
