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
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// Offsets in the scratch page of ckptNetSockets.
const (
	ckptNetRecvBuf  = 0
	ckptNetFDs      = 128
	ckptNetAddress  = 256
	ckptNetUserRecv = 1
	ckptNetUserAcc  = 2
)

const ckptNetListenerName = "\x00iouring-ckpt-net-ready"

// ckptNetSockets holds a ring with a parked RECV and a parked multishot ACCEPT.
type ckptNetSockets struct {
	ringFD              int32
	params              linux.IOUringParams
	ringsAddr, sqesAddr hostarch.Addr
	page                hostarch.Addr
	recvPeer            *vfs.FileDescription
	client              int32
}

// arm opens the sockets and submits both requests.
func (s *ckptNetSockets) arm(task *kernel.Task, scratch hostarch.Addr) error {
	var err error
	if s.ringFD, s.params, s.ringsAddr, s.sqesAddr, err = ckptSetupRing(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY); err != nil {
		return err
	}
	if s.page, err = task.MemoryManager().MMap(task, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}); err != nil {
		return err
	}
	if _, _, err := slinux.SocketPair(task, 0, arch.SyscallArguments{
		{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {}, {Value: uintptr(s.page + ckptNetFDs)},
	}); err != nil {
		return fmt.Errorf("SocketPair: %w", err)
	}
	server, err := ckptGetU32(task, s.page+ckptNetFDs)
	if err != nil {
		return err
	}
	peer, err := ckptGetU32(task, s.page+ckptNetFDs+4)
	if err != nil {
		return err
	}
	s.recvPeer = task.GetFile(int32(peer))
	listener, err := s.listen(task)
	if err != nil {
		return err
	}
	for i, sqe := range []linux.IOUringSqe{
		{
			Opcode: linux.IORING_OP_RECV, Fd: int32(server), AddrOrSpliceOff: uint64(s.page + ckptNetRecvBuf),
			Len: 4, UserData: ckptNetUserRecv,
		},
		{Opcode: linux.IORING_OP_ACCEPT, Fd: listener, IoPrio: linux.IORING_ACCEPT_MULTISHOT, UserData: ckptNetUserAcc},
	} {
		if err := ckptPutSQE(task, s.sqesAddr, uint32(i), sqe, 0); err != nil {
			return err
		}
	}
	if err := ckptPutU32(task, s.ringsAddr+hostarch.Addr(s.params.SqOff.Tail), 2); err != nil {
		return err
	}
	if n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(s.ringFD)}, {Value: 2}}); err != nil || n != 2 {
		return fmt.Errorf("submit = (%d, %w), want 2", n, err)
	}
	return nil
}

// listen opens an abstract AF_UNIX listener and an unconnected client socket.
func (s *ckptNetSockets) listen(task *kernel.Task) (int32, error) {
	socket := func(typ linux.SockType) (int32, error) {
		fd, _, err := slinux.Socket(task, 0, arch.SyscallArguments{{Value: linux.AF_UNIX}, {Value: uintptr(typ)}})
		return int32(fd), err
	}
	listener, err := socket(linux.SOCK_STREAM)
	if err != nil {
		return -1, fmt.Errorf("Socket(listener): %w", err)
	}
	if s.client, err = socket(linux.SOCK_STREAM | linux.SOCK_NONBLOCK); err != nil {
		return -1, fmt.Errorf("Socket(client): %w", err)
	}
	name := append(hostarch.ByteOrder.AppendUint16(nil, linux.AF_UNIX), ckptNetListenerName...)
	if _, err := task.CopyOutBytes(s.page+ckptNetAddress, name); err != nil {
		return -1, err
	}
	if _, _, err := slinux.Bind(task, 0, s.addressArgs(listener)); err != nil {
		return -1, fmt.Errorf("Bind: %w", err)
	}
	if _, _, err := slinux.Listen(task, 0, arch.SyscallArguments{{Value: uintptr(listener)}, {Value: 8}}); err != nil {
		return -1, fmt.Errorf("Listen: %w", err)
	}
	return listener, nil
}

func (s *ckptNetSockets) addressArgs(fd int32) arch.SyscallArguments {
	return arch.SyscallArguments{
		{Value: uintptr(fd)}, {Value: uintptr(s.page + ckptNetAddress)}, {Value: uintptr(2 + len(ckptNetListenerName))},
	}
}

// verify reaps the CQEs of both requests.
func (s *ckptNetSockets) verify(task *kernel.Task) error {
	cqes, err := ckptReapCQEs(task, s.ringFD, s.params, s.ringsAddr, 2)
	if err != nil {
		return err
	}
	slices.SortFunc(cqes, func(a, b linux.IOUringCqe) int { return int(a.UserData) - int(b.UserData) })
	if recv := cqes[0]; recv.UserData != ckptNetUserRecv || recv.Res != 4 || recv.Flags != 0 {
		return fmt.Errorf("RECV CQE = %+v, want result 4", recv)
	}
	if accept := cqes[1]; accept.UserData != ckptNetUserAcc || accept.Res < 0 || accept.Flags != linux.IORING_CQE_F_MORE {
		return fmt.Errorf("multishot ACCEPT CQE = %+v, want a descriptor and IORING_CQE_F_MORE", accept)
	}
	var buf [4]byte
	if _, err := task.CopyInBytes(s.page+ckptNetRecvBuf, buf[:]); err != nil || string(buf[:]) != "RECV" {
		return fmt.Errorf("RECV data = (%q, %w), want RECV", buf, err)
	}
	return nil
}

// TestIOUringNetReadyBetweenQuiesceAndSave makes the sockets of a parked RECV
// and a parked multishot ACCEPT ready after QuiesceForSave and before SaveTo.
// The resumed kernel and the restored kernel must both complete the requests
// without another socket event.
func TestIOUringNetReadyBetweenQuiesceAndSave(t *testing.T) {
	const name = "iouring-net-ready-between-quiesce-save"
	h := bootCkptIOUringKernel(t, name)
	var s ckptNetSockets
	h.run(t, func(task *kernel.Task) error { return s.arm(task, h.scratch) })
	sctx := h.k.SupervisorContext()
	defer s.recvPeer.DecRef(sctx)

	if err := iouring.QuiesceForSave(sctx, h.k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	if _, err := s.recvPeer.Write(sctx, usermem.BytesIOSequence([]byte("RECV")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("write to the RECV socket: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		_, _, err := slinux.Connect(task, 0, s.addressArgs(s.client))
		return err
	})

	h.k.Pause()
	if err := h.k.ReceiveTaskStatesChecked(); err != nil {
		h.k.Unpause()
		t.Fatalf("ReceiveTaskStatesChecked: %v", err)
	}
	var state, pagesMeta, pages bufWriteCloser
	if err := h.k.SaveTo(
		sctx, &state, &pagesMeta, stateio.NewIOWriter(&pages, 256<<10, 64, 4), true, true, nil, vfs.PrepareSaveOptions{}, nil,
	); err != nil {
		h.k.Unpause()
		t.Fatalf("SaveTo: %v", err)
	}
	h.k.BeforeResume(sctx)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	h.k.OnCheckpointAttempt(nil)
	h.run(t, s.verify)

	restoreCkptTestKernel(t, name, state.Bytes(), pagesMeta.Bytes(), pages.Bytes()).run(t, s.verify)
}
