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
	"fmt"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// submitAndReap queues sqe on r, submits it, waits for one CQE, and pops that
// CQE.
func submitAndReap(task *kernel.Task, r *taskRingCursor, sqe linux.IOUringSqe) (linux.IOUringCqe, error) {
	if err := r.queue(task, sqe, 0); err != nil {
		return linux.IOUringCqe{}, err
	}
	if err := r.publish(task); err != nil {
		return linux.IOUringCqe{}, err
	}
	if n, err := ioUringEnterBounded(task, r.ringFD, 1, 1, 0); err != nil || n != 1 {
		return linux.IOUringCqe{}, fmt.Errorf("enter = (%d, %w), want (1, nil)", n, err)
	}
	return r.popCQE(task)
}

// openTaskRWFile creates or truncates path for reading and writing and
// installs it in the task FD table. The caller owns the returned reference.
func openTaskRWFile(task *kernel.Task, path string) (*vfs.FileDescription, int32, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	file, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC,
		Mode:  0o644,
	})
	if err != nil {
		return nil, -1, fmt.Errorf("OpenAt(%s): %w", path, err)
	}
	fd, err := task.NewFDFrom(0, file, kernel.FDFlags{})
	if err != nil {
		file.DecRef(task)
		return nil, -1, fmt.Errorf("NewFDFrom: %w", err)
	}
	return file, fd, nil
}

// writeCurPosTokens submits one IOSQE_ASYNC WRITE at the current file
// position (offset -1) of fd for each token, then requires each CQE to report
// 4 bytes. Each token is 4 bytes and is staged 16 bytes apart from bufBase.
func writeCurPosTokens(task *kernel.Task, r *taskRingCursor, fd int32, bufBase hostarch.Addr, tokens []string) error {
	for i, tok := range tokens {
		addr := bufBase + hostarch.Addr(i*16)
		if _, err := task.CopyOutBytes(addr, []byte(tok)); err != nil {
			return fmt.Errorf("CopyOutBytes(tok %d): %w", i, err)
		}
		if err := r.queue(task, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Flags:            linux.IOSQE_ASYNC,
			Fd:               fd,
			OffOrAddrOrCmdOp: ^uint64(0),
			AddrOrSpliceOff:  uint64(addr),
			Len:              4,
			UserData:         uint64(10 + i),
		}, 0); err != nil {
			return err
		}
	}
	if err := r.publish(task); err != nil {
		return err
	}
	n := uint32(len(tokens))
	if got, err := ioUringEnterBounded(task, r.ringFD, n, n, 0); err != nil || got != uintptr(n) {
		return fmt.Errorf("enter %d async writes = (%d, %w), want (%d, nil)", n, got, err, n)
	}
	for i := range n {
		cqe, err := r.popCQE(task)
		if err != nil {
			return err
		}
		if cqe.Res != 4 {
			return fmt.Errorf("write cqe[%d] = %+v, want Res=4", i, cqe)
		}
	}
	return nil
}

// readBackTokens reads 4*len(tokens) bytes of fd at offset 0 through
// IORING_OP_READ and requires every token to appear as one 4-byte chunk.
func readBackTokens(task *kernel.Task, r *taskRingCursor, fd int32, readBuf hostarch.Addr, tokens []string) error {
	size := 4 * len(tokens)
	cqe, err := submitAndReap(task, r, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_READ,
		Fd:              fd,
		AddrOrSpliceOff: uint64(readBuf),
		Len:             uint32(size),
		UserData:        50,
	})
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if cqe.UserData != 50 || cqe.Res != int32(size) {
		return fmt.Errorf("read cqe = %+v, want UserData=50 Res=%d", cqe, size)
	}
	got := make([]byte, size)
	if _, err := task.CopyInBytes(readBuf, got); err != nil {
		return fmt.Errorf("CopyInBytes(readBuf): %w", err)
	}
	seen := make(map[string]bool)
	for i := range len(tokens) {
		seen[string(got[i*4:(i+1)*4])] = true
	}
	for _, tok := range tokens {
		if !seen[tok] {
			return fmt.Errorf("missing token %q in serialized writes %q", tok, string(got))
		}
	}
	return nil
}

// queueAndEnter queues sqe with opFlags on r, publishes the SQ tail, and
// submits one SQE without waiting.
func queueAndEnter(task *kernel.Task, r *taskRingCursor, sqe linux.IOUringSqe, opFlags uint32) (uintptr, error) {
	if err := r.queue(task, sqe, opFlags); err != nil {
		return 0, err
	}
	if err := r.publish(task); err != nil {
		return 0, err
	}
	n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
	})
	return n, err
}

// requireSQTaskrun requires IORING_SQ_TASKRUN in the SQ flags of r to be set
// when want is true and clear otherwise.
func requireSQTaskrun(task *kernel.Task, r *taskRingCursor, want bool) error {
	sqFlags, err := getUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
	if err != nil {
		return err
	}
	if got := sqFlags&linux.IORING_SQ_TASKRUN != 0; got != want {
		return fmt.Errorf("sq.flags = %#x, want IORING_SQ_TASKRUN set=%t", sqFlags, want)
	}
	return nil
}

// fillPipeLeavingOneByte fills the nonblocking pipe through wFile until it
// returns ErrWouldBlock, then reads one byte back through rFile. The pipe then
// reports writable while an atomic 64-byte write still blocks.
func fillPipeLeavingOneByte(task *kernel.Task, rFile, wFile *vfs.FileDescription) error {
	chunk := make([]byte, 4096)
	for {
		_, err := wFile.Write(task, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			break
		}
		if err != nil {
			return fmt.Errorf("fill pipe: %w", err)
		}
	}
	var one [1]byte
	if n, err := rFile.Read(task, usermem.BytesIOSequence(one[:]), vfs.ReadOptions{}); err != nil || n != 1 {
		return fmt.Errorf("read 1 byte from full pipe = (%d, %w), want (1, nil)", n, err)
	}
	return nil
}

// writeGeteventsArg stores timeout at tsAddr and an io_uring_getevents_arg
// that points at it at extAddr.
func writeGeteventsArg(task *kernel.Task, tsAddr, extAddr hostarch.Addr, timeout linux.Timespec) error {
	if _, err := timeout.CopyOut(task, tsAddr); err != nil {
		return err
	}
	var extBuf [24]byte
	extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
	extArg.MarshalBytes(extBuf[:])
	_, err := task.CopyOutBytes(extAddr, extBuf[:])
	return err
}

// waitOneWithExtArg runs io_uring_enter(GETEVENTS|EXT_ARG) for one CQE with
// the io_uring_getevents_arg at extAddr.
func waitOneWithExtArg(task *kernel.Task, ringFD int32, extAddr hostarch.Addr) error {
	_, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: 0},
		{Value: 1},
		{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
		{Value: uintptr(extAddr)},
		{Value: 24},
	})
	return err
}

// readTaskFile reads len(buf) bytes or fewer from the file at fd in the task
// FD table.
func readTaskFile(task *kernel.Task, fd int32, buf []byte) error {
	f := task.GetFile(fd)
	if f == nil {
		return fmt.Errorf("missing fd %d", fd)
	}
	defer f.DecRef(task)
	_, err := f.Read(task, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	return err
}

// makeTaskPipeFDs creates a pipe with pipe2 flags and returns its read and
// write descriptors. It uses 8 bytes of scratch.
func makeTaskPipeFDs(task *kernel.Task, scratch hostarch.Addr, flags int32) (int32, int32, error) {
	if err := pipe2(task, scratch, flags); err != nil {
		return -1, -1, err
	}
	var fds [2]int32
	if _, err := primitive.CopyInt32SliceIn(task, scratch, fds[:]); err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

// queueAll queues sqes on r and publishes the SQ tail.
func queueAll(task *kernel.Task, r *taskRingCursor, sqes ...linux.IOUringSqe) error {
	for _, sqe := range sqes {
		if err := r.queue(task, sqe, 0); err != nil {
			return err
		}
	}
	return r.publish(task)
}

// requireCQEAt reads CQE seq of r and requires its user data and result.
func requireCQEAt(task *kernel.Task, r *taskRingCursor, seq uint32, wantUD uint64, wantRes int32) error {
	cqe, err := getUserCQE(task, r.ringsAddr, r.params, seq)
	if err != nil {
		return err
	}
	if cqe.UserData != wantUD || cqe.Res != wantRes {
		return fmt.Errorf("cqe[%d] = %+v, want UserData=%d Res=%d", seq, cqe, wantUD, wantRes)
	}
	return nil
}

// queueAsyncCurPos queues eight IOSQE_ASYNC requests of opcode on fd at the
// current file position, with buffers from bufAt and user data from udBase,
// and publishes the SQ tail.
func queueAsyncCurPos(task *kernel.Task, r *taskRingCursor, opcode uint8, fd int32, bufAt func(i uint32) hostarch.Addr, udBase uint64) error {
	for i := range uint32(8) {
		if err := r.queue(task, linux.IOUringSqe{
			Opcode:           opcode,
			Flags:            linux.IOSQE_ASYNC,
			Fd:               fd,
			OffOrAddrOrCmdOp: ^uint64(0),
			AddrOrSpliceOff:  uint64(bufAt(i)),
			Len:              4,
			UserData:         udBase + uint64(i),
		}, 0); err != nil {
			return err
		}
	}
	return r.publish(task)
}

// startConcurrentFileIO writes "SSSS" to f eight times, or reads four bytes
// eight times, from a new goroutine. The returned channel reports the result.
func startConcurrentFileIO(ctx context.Context, f *vfs.FileDescription, write bool) <-chan error {
	errCh := make(chan error, 1)
	f.IncRef()
	go func() {
		defer f.DecRef(ctx)
		var tmp [4]byte
		for range 8 {
			var n int64
			var err error
			if write {
				n, err = f.Write(ctx, usermem.BytesIOSequence([]byte("SSSS")), vfs.WriteOptions{})
			} else {
				n, err = f.Read(ctx, usermem.BytesIOSequence(tmp[:]), vfs.ReadOptions{})
			}
			if err != nil || n != 4 {
				errCh <- fmt.Errorf("concurrent file I/O (write=%t) = (%d, %w)", write, n, err)
				return
			}
		}
		errCh <- nil
	}()
	return errCh
}

// awaitConcurrentFileIO waits up to 5 seconds for the result on errCh.
func awaitConcurrentFileIO(errCh <-chan error) error {
	select {
	case err := <-errCh:
		return err
	case <-time.After(5 * time.Second):
		return fmt.Errorf("timed out waiting for concurrent file I/O goroutine")
	}
}

// requireFileOffset requires the current offset of f to equal want.
func requireFileOffset(task *kernel.Task, f *vfs.FileDescription, want int64, what string) error {
	pos, err := f.Seek(task, 0, linux.SEEK_CUR)
	if err != nil {
		return err
	}
	if pos != want {
		return fmt.Errorf("file offset after %s = %d, want %d", what, pos, want)
	}
	return nil
}
