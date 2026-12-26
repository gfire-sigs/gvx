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
	"slices"
	"testing"

	"sync"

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

func createTaskPipeFDs(task *kernel.Task, scratch hostarch.Addr) (int32, int32, error) {
	if _, _, err := Pipe2(task, 293, arch.SyscallArguments{{Value: uintptr(scratch)}, {Value: 0}}); err != nil {
		return -1, -1, err
	}
	fds, err := getInt32Slice(task, scratch, 2)
	if err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

func getInt32Slice(task *kernel.Task, addr hostarch.Addr, n int) ([]int32, error) {
	buf := make([]byte, n*4)
	if _, err := task.CopyInBytes(addr, buf); err != nil {
		return nil, err
	}
	out := make([]int32, n)
	for i := range n {
		out[i] = int32(binary.LittleEndian.Uint32(buf[i*4 : (i+1)*4]))
	}
	return out, nil
}

// registerTaggedFile registers fd as fixed file 0 of ringFD with tag through
// IORING_REGISTER_FILES2. It uses 160 bytes of scratch.
func registerTaggedFile(task *kernel.Task, ringFD int32, scratch hostarch.Addr, fd int32, tag uint64) error {
	fdsAddr := scratch
	tagsAddr := scratch + 64
	regAddr := scratch + 128
	if err := putInt32Slice(task, fdsAddr, []int32{fd}); err != nil {
		return err
	}
	if err := putUint64Slice(task, tagsAddr, []uint64{tag}); err != nil {
		return err
	}
	var regBuf [32]byte
	(&linux.IOUringRsrcRegister{Nr: 1, Data: uint64(fdsAddr), Tags: uint64(tagsAddr)}).MarshalBytes(regBuf[:])
	if _, err := task.CopyOutBytes(regAddr, regBuf[:]); err != nil {
		return err
	}
	if err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, regAddr, 32); err != nil {
		return fmt.Errorf("FILES2(tag): %w", err)
	}
	return nil
}

// writeTaskFile writes data to the file at fd in the task FD table.
func writeTaskFile(task *kernel.Task, fd int32, data []byte) error {
	f := task.GetFile(fd)
	if f == nil {
		return fmt.Errorf("missing fd %d", fd)
	}
	defer f.DecRef(task)
	_, err := f.Write(task, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	return err
}

// cqeResultsByUserData reads the first n CQEs and maps each user data to its
// result.
func cqeResultsByUserData(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, n uint32) (map[uint64]int32, error) {
	byUD := make(map[uint64]int32, n)
	for i := range n {
		c, err := getUserCQE(task, ringsAddr, params, i)
		if err != nil {
			return nil, err
		}
		byUD[c.UserData] = c.Res
	}
	return byUD, nil
}

// submitArmedFixedRead submits a 16-byte READ of fixed file 0 into bufAddr
// with user data ud. It expects the read to stay armed.
func submitArmedFixedRead(task *kernel.Task, r *taskRingCursor, bufAddr hostarch.Addr, ud uint64) error {
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_READ,
		Flags:           linux.IOSQE_FIXED_FILE,
		Fd:              0,
		AddrOrSpliceOff: uint64(bufAddr),
		Len:             16,
		UserData:        ud,
	}, 0); err != nil {
		return err
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
	}); err != nil || n != 1 {
		return fmt.Errorf("submit armed read = (%d, %w)", n, err)
	}
	return nil
}

func TestIOUringRsrcTagsDeferredWhileInflight(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-rsrc-tags")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		rFD, wFD, err := createTaskPipeFDs(task, h.scratch+448)
		if err != nil {
			return err
		}

		const tagVal = uint64(0xdeadbeef01)
		if err := registerTaggedFile(task, ringFD, h.scratch+512, rFD, tagVal); err != nil {
			return err
		}

		// Submit an armed fixed read on the empty pipe.
		r := &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringAddr, sqesAddr: sqesAddr}
		if err := submitArmedFixedRead(task, r, h.scratch+1024, 700); err != nil {
			return err
		}

		// Unregister files while the read holds the node reference; unregister
		// must return immediately without posting tagVal yet.
		if err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_FILES, 0, 0); err != nil {
			return fmt.Errorf("UNREGISTER_FILES during inflight: %w", err)
		}
		cqTail, err := getUserU32(task, ringAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 0 {
			return fmt.Errorf("cq.tail = %d while inflight read holds tag, want 0", cqTail)
		}

		// Write to the pipe so the armed read wakes and completes.
		if err := writeTaskFile(task, wFD, []byte("wake-tag")); err != nil {
			return err
		}

		if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0); err != nil {
			return fmt.Errorf("enter wait(2): %w", err)
		}
		byUD, err := cqeResultsByUserData(task, ringAddr, params, 2)
		if err != nil {
			return err
		}
		if byUD[700] != 8 {
			return fmt.Errorf("read CQE res = %d, want 8 (all=%+v)", byUD[700], byUD)
		}
		if res, ok := byUD[tagVal]; !ok || res != 0 {
			return fmt.Errorf("missing tag CQE %#x in %+v", tagVal, byUD)
		}
		return nil
	})
}

func TestIOUringConcurrentUpdateAndSubmitRace(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ff-concurrent")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		ringFile := task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("missing ring file")
		}
		defer ringFile.DecRef(task)
		ring, ok := iouring.FromFile(ringFile)
		if !ok {
			return fmt.Errorf("FromFile failed")
		}

		regFD, err := createTaskRegularFD(task, "/race.txt", []byte("race-payload"))
		if err != nil {
			return err
		}
		regFile := task.GetFile(regFD)
		if regFile == nil {
			return fmt.Errorf("missing reg file")
		}
		defer regFile.DecRef(task)

		fdsAddr := h.scratch + 512
		if err := putInt32Slice(task, fdsAddr, []int32{regFD, regFD}); err != nil {
			return err
		}
		if err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES, fdsAddr, 2); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}

		// Concurrently update/close fixed slots while submitting fixed reads.
		var wg sync.WaitGroup
		wg.Go(func() {
			sctx := task.Kernel().SupervisorContext()
			for i := range 20 {
				if i%2 == 0 {
					_ = ring.CloseDirectFile(sctx, 0)
				} else {
					_, _ = ring.InstallDirectFile(sctx, regFile, 1)
				}
			}
		})

		r := &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringAddr, sqesAddr: sqesAddr}
		err = submitRacingFixedReads(task, r, h.scratch+1024)
		wg.Wait()
		return err
	})
}

// submitRacingFixedReads submits 16 fixed-file READs of slot 0 one at a time.
// Each read must complete with 12 bytes or EBADF while another goroutine
// replaces the slot.
func submitRacingFixedReads(task *kernel.Task, r *taskRingCursor, bufAddr hostarch.Addr) error {
	for i := range 16 {
		if err := r.queue(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_FIXED_FILE,
			Fd:              0,
			AddrOrSpliceOff: uint64(bufAddr),
			Len:             12,
			UserData:        uint64(i + 1),
		}, 0); err != nil {
			return err
		}
		if err := r.publish(task); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, r.ringFD, 1, 1, 0); err != nil {
			return err
		}
		cqe, err := r.popCQE(task)
		if err != nil {
			return err
		}
		if cqe.Res != 12 && cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("concurrent fixed read res = %d, want 12 or -EBADF", cqe.Res)
		}
	}
	return nil
}

func TestIOUringConcurrentUnregisterAndSubmitRace(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ff-unreg-race")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		ringFile := task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("missing ring file")
		}
		defer ringFile.DecRef(task)
		ring, ok := iouring.FromFile(ringFile)
		if !ok {
			return fmt.Errorf("FromFile failed")
		}

		rFD, wFD, err := createTaskPipeFDs(task, h.scratch+448)
		if err != nil {
			return err
		}
		wFile := task.GetFile(wFD)
		if wFile == nil {
			return fmt.Errorf("missing pipe write file")
		}
		defer wFile.DecRef(task)

		fdsAddr := h.scratch + 512
		if err := putInt32Slice(task, fdsAddr, []int32{rFD}); err != nil {
			return err
		}
		if err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES, fdsAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}

		// Arm an in-flight fixed read on the empty pipe, then race unregister
		// against additional submits and pipe wakeups.
		bufAddr := h.scratch + 1024
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_FIXED_FILE,
			Fd:              0,
			AddrOrSpliceOff: uint64(bufAddr),
			Len:             8,
			UserData:        900,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}

		var wg sync.WaitGroup
		wg.Go(func() {
			_, _ = ring.Register(task, linux.IORING_UNREGISTER_FILES, 0, 0)
			_, _ = wFile.Write(task.Kernel().SupervisorContext(), usermem.BytesIOSequence([]byte("ok")), vfs.WriteOptions{})
		})

		seq := uint32(1)
		for i := range 4 {
			if err := putUserSQE(task, sqesAddr, seq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ,
				Flags:           linux.IOSQE_FIXED_FILE,
				Fd:              0,
				AddrOrSpliceOff: uint64(bufAddr + 64),
				Len:             8,
				UserData:        uint64(901 + i),
			}); err != nil {
				wg.Wait()
				return err
			}
			seq++
			if err := putUserU32(task, ringAddr+hostarch.Addr(params.SqOff.Tail), seq); err != nil {
				wg.Wait()
				return err
			}
			_, _, _ = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
			})
		}
		wg.Wait()

		// Ensure at least the armed request (or all submitted) complete cleanly.
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0); err != nil {
			return fmt.Errorf("wait after unregister race: %w", err)
		}
		return nil
	})
}

// registerIOUringOpN is registerIOUringOp that also returns the result.
func registerIOUringOpN(task *kernel.Task, ringFD int32, op uint32, arg hostarch.Addr, nrArgs uint32) (int, error) {
	ret, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(op)},
		{Value: uintptr(arg)},
		{Value: uintptr(nrArgs)},
	})
	return int(ret), err
}

func TestIOUringRegisterFilesAndFixedIO(t *testing.T) {
	const content = "initial-fixed-data"
	h := bootIOUringTestTask(t, "iouring-reg-files")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/fixed_rw.txt", []byte(content))
		if err != nil {
			return err
		}
		// Slot 0 holds a regular file, and slot 1 is sparse.
		if err := registerFilesErrors(ring, h.scratch+512, []int32{regFD, -1}); err != nil {
			return err
		}
		// Slot 0 keeps its own reference after the descriptor closes.
		if _, _, err := Close(task, 3, arch.SyscallArguments{{Value: uintptr(regFD)}}); err != nil {
			return fmt.Errorf("Close(regFD): %w", err)
		}

		arena := newUserArena(task, h.scratch)
		buf, unused := arena.reserve(32), arena.reserve(32)
		if arena.err != nil {
			return arena.err
		}
		read := rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, fd: 0, addr: buf, length: 32, userData: 11}
		empty := rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, fd: 1, addr: unused, length: 32, userData: 12}
		fsync := rawIOUringSQE{opcode: linux.IORING_OP_FSYNC, flags: linux.IOSQE_FIXED_FILE, fd: 0, userData: 13}
		if err := ring.expectBatch("fixed I/O", []rawIOUringSQE{read, empty, fsync}, map[uint64]int32{
			11: int32(len(content)),
			12: errRes(linuxerr.EBADF),
			13: 0,
		}); err != nil {
			return err
		}
		if err := expectUserBytes(task, "fixed READ", buf, content); err != nil {
			return err
		}
		return ring.expectRegisters([]registerStep{
			{"UNREGISTER_FILES with nr_args 1", linux.IORING_UNREGISTER_FILES, 0, 1, linuxerr.EINVAL},
			{"UNREGISTER_FILES", linux.IORING_UNREGISTER_FILES, 0, 0, nil},
			{"second UNREGISTER_FILES", linux.IORING_UNREGISTER_FILES, 0, 0, linuxerr.ENXIO},
		})
	})
}

// registerFilesErrors registers fds and verifies the errors around it.
func registerFilesErrors(ring *taskRingHelper, scratch hostarch.Addr, fds []int32) error {
	ringArg, fdsArg := scratch, scratch+64
	if err := putInt32Slice(ring.task, ringArg, []int32{ring.ringFD}); err != nil {
		return err
	}
	if err := putInt32Slice(ring.task, fdsArg, fds); err != nil {
		return err
	}
	n := uint32(len(fds))
	return ring.expectRegisters([]registerStep{
		{"UNREGISTER_FILES without a table", linux.IORING_UNREGISTER_FILES, 0, 0, linuxerr.ENXIO},
		{"REGISTER_FILES of the ring", linux.IORING_REGISTER_FILES, ringArg, 1, linuxerr.EBADF},
		{"REGISTER_FILES", linux.IORING_REGISTER_FILES, fdsArg, n, nil},
		{"second REGISTER_FILES", linux.IORING_REGISTER_FILES, fdsArg, n, linuxerr.EBUSY},
	})
}

func TestIOUringFilesUpdateAllocRangeCloseAndInstall(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fd-ops")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		if err := registerSparseFiles(task, ring.ringFD, h.scratch+512, 6); err != nil {
			return fmt.Errorf("FILES2(SPARSE): %w", err)
		}
		arena := newUserArena(task, h.scratch)
		if err := setAllocRange(ring, arena); err != nil {
			return err
		}
		if err := allocUpdate(ring, arena); err != nil {
			return err
		}

		// Install slot 2 with the default O_CLOEXEC and slot 3 without it.
		install := rawIOUringSQE{opcode: linux.IORING_OP_FIXED_FD_INSTALL, flags: linux.IOSQE_FIXED_FILE, fd: 2}
		cloexecFD, err := ring.expectFD("FIXED_FD_INSTALL", install)
		if err != nil {
			return err
		}
		install.fd, install.opFlags = 3, linux.IORING_FIXED_FD_NO_CLOEXEC
		keepFD, err := ring.expectFD("FIXED_FD_INSTALL IORING_FIXED_FD_NO_CLOEXEC", install)
		if err != nil {
			return err
		}
		if err := expectCloseOnExec(task, cloexecFD, true); err != nil {
			return err
		}
		if err := expectCloseOnExec(task, keepFD, false); err != nil {
			return err
		}

		// A direct close of slot 2 leaves the installed descriptor open.
		closeSlot := rawIOUringSQE{opcode: linux.IORING_OP_CLOSE, spliceFD: 3}
		if err := ring.expectSteps([]ringStep{
			{"direct CLOSE", closeSlot, 0},
			{"second direct CLOSE", closeSlot, errRes(linuxerr.EBADF)},
		}); err != nil {
			return err
		}
		return expectCloseOnExec(task, cloexecFD, true)
	})
}

// setAllocRange sets the allocation range [2, 4) after invalid ranges.
func setAllocRange(ring *taskRingHelper, arena *userArena) error {
	rng := func(off, length uint32) hostarch.Addr {
		var b [16]byte
		(&linux.IOUringFileIndexRange{Off: off, Len: length}).MarshalBytes(b[:])
		return hostarch.Addr(arena.put(b[:]))
	}
	const op = linux.IORING_REGISTER_FILE_ALLOC_RANGE
	steps := []registerStep{
		{"ALLOC_RANGE overflow", op, rng(0xffffffff, 2), 0, linuxerr.EOVERFLOW},
		{"ALLOC_RANGE beyond the table", op, rng(4, 3), 0, linuxerr.EINVAL},
		{"ALLOC_RANGE with nr_args 1", op, rng(2, 2), 1, linuxerr.EINVAL},
		{"ALLOC_RANGE [2,4)", op, rng(2, 2), 0, nil},
	}
	if arena.err != nil {
		return arena.err
	}
	return ring.expectRegisters(steps)
}

// allocUpdate allocates slots 2 and 3 with IORING_OP_FILES_UPDATE.
func allocUpdate(ring *taskRingHelper, arena *userArena) error {
	fdA, err := createTaskRegularFD(ring.task, "/a.txt", []byte("file-A"))
	if err != nil {
		return err
	}
	fdB, err := createTaskRegularFD(ring.task, "/b.txt", []byte("file-B"))
	if err != nil {
		return err
	}
	fds := arena.reserve(8)
	if err := putInt32Slice(ring.task, hostarch.Addr(fds), []int32{fdA, fdB}); err != nil {
		return err
	}
	if err := ring.expect("FILES_UPDATE alloc", rawIOUringSQE{
		opcode: linux.IORING_OP_FILES_UPDATE, fd: -1, off: linux.IORING_FILE_INDEX_ALLOC, addr: fds, length: 2,
	}, 2); err != nil {
		return err
	}
	slots, err := getInt32Slice(ring.task, hostarch.Addr(fds), 2)
	if err != nil {
		return err
	}
	if !slices.Equal(slots, []int32{2, 3}) {
		return fmt.Errorf("allocated slots = %v, want [2 3]", slots)
	}
	return nil
}

// filesUpdateN calls IORING_REGISTER_FILES_UPDATE for nr slots from slot 0 and
// expects it to update want slots.
func filesUpdateN(ring *taskRingHelper, scratch, fds hostarch.Addr, nr uint32, want int) error {
	var b [16]byte
	(&linux.IOUringFilesUpdate{Fds: uint64(fds)}).MarshalBytes(b[:])
	if _, err := ring.task.CopyOutBytes(scratch, b[:]); err != nil {
		return err
	}
	n, err := registerIOUringOpN(ring.task, ring.ringFD, linux.IORING_REGISTER_FILES_UPDATE, scratch, nr)
	if err != nil {
		return fmt.Errorf("REGISTER_FILES_UPDATE of %d slots: %w", nr, err)
	}
	if n != want {
		return fmt.Errorf("REGISTER_FILES_UPDATE of %d slots = %d, want %d", nr, n, want)
	}
	return nil
}

func TestIOUringFilesUpdatePartialProgressAndAsyncOps(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ff-partial-async")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/partial.txt", []byte("partial-ok"))
		if err != nil {
			return err
		}
		if err := registerSparseFiles(task, ring.ringFD, h.scratch+512, 3); err != nil {
			return err
		}

		// Slot 0 gets a valid descriptor and slot 1 an invalid one, so the
		// update returns 1.
		fds, up := h.scratch+576, h.scratch+640
		if err := putInt32Slice(task, fds, []int32{regFD, 9999}); err != nil {
			return err
		}
		if err := filesUpdateN(ring, up, fds, 2, 1); err != nil {
			return err
		}

		// IOSQE_ASYNC runs both requests on a worker with the captured FDTable.
		fd, err := ring.expectFD("async FIXED_FD_INSTALL", rawIOUringSQE{
			opcode: linux.IORING_OP_FIXED_FD_INSTALL, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_ASYNC,
		})
		if err != nil {
			return err
		}
		if err := ring.expect("async CLOSE", rawIOUringSQE{opcode: linux.IORING_OP_CLOSE, flags: linux.IOSQE_ASYNC, fd: fd}, 0); err != nil {
			return err
		}
		if f := task.GetFile(fd); f != nil {
			f.DecRef(task)
			return fmt.Errorf("descriptor %d is still open after async CLOSE", fd)
		}

		// An entry of -1 clears slot 0.
		if err := putInt32Slice(task, fds, []int32{-1}); err != nil {
			return err
		}
		if err := filesUpdateN(ring, up, fds, 1, 1); err != nil {
			return err
		}
		return ring.expect("FSYNC of the cleared slot", rawIOUringSQE{opcode: linux.IORING_OP_FSYNC, flags: linux.IOSQE_FIXED_FILE}, errRes(linuxerr.EBADF))
	})
}
