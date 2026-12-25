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

package binder

import (
	"encoding/binary"
	"math"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/usermem"
)

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. It needs a task, and it
// returns ESRCH without one. The argument structures are little endian.
func (fd *fileDescription) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.ESRCH
	}
	cmd := args[1].Uint()
	arg := args[2].Pointer()
	if cmd == linux.BINDER_THREAD_EXIT {
		fd.proc.ExitThread(threadID(t))
		return 0, nil
	}
	// Every other ioctl starts on its thread. A new thread has a return request,
	// which the ioctl clears at its end.
	th, err := fd.thread(t)
	if err != nil {
		return 0, err
	}
	defer th.EndIoctl()
	switch cmd {
	case linux.BINDER_VERSION:
		return 0, protocolVersion(t, arg)

	case linux.BINDER_SET_MAX_THREADS:
		return 0, fd.setMaxThreads(t, arg)

	case linux.BINDER_SET_CONTEXT_MGR:
		// The argument is not read. The node has no pointer and no cookie.
		return 0, fd.proc.SetContextManager(uint32(t.Credentials().EffectiveKUID), 0, 0, 0)

	case linux.BINDER_SET_CONTEXT_MGR_EXT:
		return 0, fd.setContextManagerExt(t, arg)

	case linux.BINDER_FREEZE:
		return 0, fd.freeze(t, arg)

	case linux.BINDER_GET_FROZEN_INFO:
		return 0, fd.frozenInfo(t, arg)

	case linux.BINDER_GET_NODE_DEBUG_INFO:
		return 0, fd.nodeDebugInfo(t, arg)

	case linux.BINDER_GET_NODE_INFO_FOR_REF:
		return 0, fd.nodeInfoForRef(t, arg)

	case linux.BINDER_ENABLE_ONEWAY_SPAM_DETECTION:
		return 0, fd.setSpamDetection(t, arg)

	case linux.BINDER_GET_EXTENDED_ERROR:
		e := th.TakeExtendedError()
		enc := encodeExtendedError(linux.BinderExtendedError{ID: e.ID, Command: e.Command, Param: e.Param})
		return 0, copyOut(t, arg, enc[:])

	case linux.BINDER_WRITE_READ:
		return 0, fd.writeRead(t, th, arg)

	default:
		// This covers BINDER_SET_IDLE_TIMEOUT, BINDER_SET_IDLE_PRIORITY, and every unknown number.
		return 0, linuxerr.EINVAL
	}
}

// protocolVersion runs BINDER_VERSION. A fault gives EINVAL.
func protocolVersion(t *kernel.Task, arg hostarch.Addr) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], linux.BINDER_CURRENT_PROTOCOL_VERSION)
	if err := copyOut(t, arg, b[:]); err != nil {
		return linuxerr.EINVAL
	}
	return nil
}

// setMaxThreads runs BINDER_SET_MAX_THREADS. A fault gives EINVAL.
func (fd *fileDescription) setMaxThreads(t *kernel.Task, arg hostarch.Addr) error {
	var b [4]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return linuxerr.EINVAL
	}
	fd.proc.SetMaxThreads(binary.LittleEndian.Uint32(b[:]))
	return nil
}

// setContextManagerExt runs BINDER_SET_CONTEXT_MGR_EXT. The flat object of the
// argument gives the pointer, the cookie, and the flags of the node. A fault
// gives EINVAL.
func (fd *fileDescription) setContextManagerExt(t *kernel.Task, arg hostarch.Addr) error {
	var b [24]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return linuxerr.EINVAL
	}
	obj := decodeFlat(b)
	return fd.proc.SetContextManager(uint32(t.Credentials().EffectiveKUID), obj.Binder, obj.Cookie, obj.Flags)
}

// resolveRootPID translates a caller-namespace PID into the root PID
// namespace used by binder domains. It returns EINVAL if no live thread group
// in the caller's PID namespace matches pid.
func resolveRootPID(t *kernel.Task, pid uint32) (int32, error) {
	if pid == 0 || pid > math.MaxInt32 {
		return 0, linuxerr.EINVAL
	}
	tg := t.PIDNamespace().ThreadGroupWithID(kernel.ThreadID(pid))
	if tg == nil {
		return 0, linuxerr.EINVAL
	}
	rootPID := t.Kernel().RootPIDNamespace().IDOfThreadGroup(tg)
	if rootPID == 0 {
		return 0, linuxerr.EINVAL
	}
	return int32(rootPID), nil
}

// frozenInfo runs BINDER_GET_FROZEN_INFO for the process of the PID in the
// argument.
func (fd *fileDescription) frozenInfo(t *kernel.Task, arg hostarch.Addr) error {
	var b [12]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return err
	}
	in := decodeFrozenInfo(b)
	pid, err := resolveRootPID(t, in.PID)
	if err != nil {
		return err
	}
	syncRecv, asyncRecv, err := fd.dev.domain.FrozenInfo(pid)
	if err != nil {
		return err
	}
	out := encodeFrozenInfo(linux.BinderFrozenStatusInfo{PID: in.PID, SyncRecv: syncRecv, AsyncRecv: asyncRecv})
	return copyOut(t, arg, out[:])
}

// nodeDebugInfo runs BINDER_GET_NODE_DEBUG_INFO. It returns the node with the
// lowest pointer above the pointer of the argument.
func (fd *fileDescription) nodeDebugInfo(t *kernel.Task, arg hostarch.Addr) error {
	var b [24]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return err
	}
	in := decodeNodeDebugInfo(b)
	n := fd.proc.NodeDebugInfo(in.Ptr)
	out := linux.BinderNodeDebugInfo{Ptr: n.Ptr, Cookie: n.Cookie}
	if n.HasStrong {
		out.HasStrong = 1
	}
	if n.HasWeak {
		out.HasWeak = 1
	}
	enc := encodeNodeDebugInfo(out)
	return copyOut(t, arg, enc[:])
}

// nodeInfoForRef runs BINDER_GET_NODE_INFO_FOR_REF. Every field of the argument
// except the handle must be 0.
func (fd *fileDescription) nodeInfoForRef(t *kernel.Task, arg hostarch.Addr) error {
	var b [24]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return err
	}
	in := decodeNodeInfoForRef(b)
	if in.Strong != 0 || in.Weak != 0 || in.R1 != 0 || in.R2 != 0 || in.R3 != 0 {
		return linuxerr.EINVAL
	}
	strong, weak, err := fd.proc.NodeInfoForRef(in.Handle)
	if err != nil {
		return err
	}
	in.Strong, in.Weak = strong, weak
	enc := encodeNodeInfoForRef(in)
	return copyOut(t, arg, enc[:])
}

// setSpamDetection runs BINDER_ENABLE_ONEWAY_SPAM_DETECTION. Any value other
// than 0 sets the detection on.
func (fd *fileDescription) setSpamDetection(t *kernel.Task, arg hostarch.Addr) error {
	var b [4]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return err
	}
	fd.proc.SetSpamDetection(binary.LittleEndian.Uint32(b[:]) != 0)
	return nil
}

// writeRead runs BINDER_WRITE_READ for the task t on its thread th. It runs the
// write half, and then the read half. A write error skips the read half and sets
// ReadConsumed to 0. The structure is written back in every case. If that write
// fails, the result is EFAULT.
func (fd *fileDescription) writeRead(t *kernel.Task, th *bcore.Thread, arg hostarch.Addr) error {
	// Linux gives the current EUID of the opener process. A task that shares
	// the file description never gives its own UID, so use the leader of the
	// opener's thread group.
	if l := fd.owner.Leader(); l != nil {
		fd.proc.SetKUID(uint32(l.Credentials().EffectiveKUID))
	}
	var in [48]byte
	if err := copyIn(t, arg, in[:]); err != nil {
		return err
	}
	bwr := decodeWriteRead(in)
	var err error
	if bwr.WriteSize > 0 {
		if err = writeCommands(t, taskFiles(t), fd.closeFDs(t), fd.proc, th, &bwr); err != nil {
			bwr.ReadConsumed = 0
		}
	}
	if err == nil && bwr.ReadSize > 0 {
		nonblock := fd.vfsfd.StatusFlags()&linux.O_NONBLOCK != 0
		err = readReturns(taskReadEnv(t), &fd.buf, th, &bwr, nonblock)
	}
	out := encodeWriteRead(bwr)
	if copyOut(t, arg, out[:]) != nil {
		return linuxerr.EFAULT
	}
	return err
}

// decodeWriteRead decodes the argument of BINDER_WRITE_READ.
func decodeWriteRead(b [48]byte) linux.BinderWriteRead {
	le := binary.LittleEndian
	return linux.BinderWriteRead{
		WriteSize:     le.Uint64(b[0:]),
		WriteConsumed: le.Uint64(b[8:]),
		WriteBuffer:   le.Uint64(b[16:]),
		ReadSize:      le.Uint64(b[24:]),
		ReadConsumed:  le.Uint64(b[32:]),
		ReadBuffer:    le.Uint64(b[40:]),
	}
}

// encodeWriteRead encodes the argument of BINDER_WRITE_READ.
func encodeWriteRead(v linux.BinderWriteRead) [48]byte {
	var b [48]byte
	le := binary.LittleEndian
	le.PutUint64(b[0:], v.WriteSize)
	le.PutUint64(b[8:], v.WriteConsumed)
	le.PutUint64(b[16:], v.WriteBuffer)
	le.PutUint64(b[24:], v.ReadSize)
	le.PutUint64(b[32:], v.ReadConsumed)
	le.PutUint64(b[40:], v.ReadBuffer)
	return b
}

// freeze runs BINDER_FREEZE for the process of the PID in the argument at arg.
// With enable 0 it unfreezes the process. Otherwise it freezes the process
// once. Then it waits, in steps of 1 ms, while calls of the process are still
// pending, until timeout_ms has passed. The pending count is read from the
// sync state, so the freeze is not set again while it waits. A call that is
// still pending at the end gives EAGAIN. An interrupt gives ERESTARTSYS.
// Both of them unfreeze the process again.
func (fd *fileDescription) freeze(t *kernel.Task, arg hostarch.Addr) error {
	var b [12]byte
	if err := copyIn(t, arg, b[:]); err != nil {
		return err
	}
	in := decodeFreezeInfo(b)
	pid, err := resolveRootPID(t, in.PID)
	if err != nil {
		return err
	}
	if in.Enable == 0 {
		_, err := fd.dev.domain.Freeze(pid, false)
		return err
	}
	if _, err := fd.dev.domain.Freeze(pid, true); err != nil {
		return err
	}
	clock := t.Kernel().MonotonicClock()
	deadline := clock.Now().Add(time.Duration(in.TimeoutMS) * time.Millisecond)
	for {
		// Bit 1 of the sync state means that calls are pending.
		sync, _, err := fd.dev.domain.FrozenInfo(pid)
		if err != nil {
			return err
		}
		if sync&2 == 0 {
			return nil
		}
		if !clock.Now().Before(deadline) {
			fd.unfreeze(pid)
			return linuxerr.EAGAIN
		}
		if _, err := t.BlockWithTimeout(nil, true, time.Millisecond); !linuxerr.Equals(linuxerr.ETIMEDOUT, err) {
			// Any error other than the timeout is an interrupt.
			fd.unfreeze(pid)
			return linuxerr.ConvertIntr(err, linuxerr.ERESTARTSYS)
		}
	}
}

// unfreeze clears the frozen state of the processes with pid. The PID was
// valid a moment earlier, so the error of the domain does not matter here.
func (fd *fileDescription) unfreeze(pid int32) {
	_, _ = fd.dev.domain.Freeze(pid, false)
}

// copyIn reads len(b) bytes of guest memory at addr into b.
func copyIn(t *kernel.Task, addr hostarch.Addr, b []byte) error {
	_, err := t.CopyInBytes(addr, b)
	return err
}

// copyOut writes b to guest memory at addr.
func copyOut(t *kernel.Task, addr hostarch.Addr, b []byte) error {
	_, err := t.CopyOutBytes(addr, b)
	return err
}

// decodeFlat decodes a flat binder object.
func decodeFlat(b [24]byte) linux.FlatBinderObject {
	return linux.FlatBinderObject{
		Type:   binary.LittleEndian.Uint32(b[0:]),
		Flags:  binary.LittleEndian.Uint32(b[4:]),
		Binder: binary.LittleEndian.Uint64(b[8:]),
		Cookie: binary.LittleEndian.Uint64(b[16:]),
	}
}

// decodeNodeDebugInfo decodes the argument of BINDER_GET_NODE_DEBUG_INFO.
func decodeNodeDebugInfo(b [24]byte) linux.BinderNodeDebugInfo {
	return linux.BinderNodeDebugInfo{
		Ptr:       binary.LittleEndian.Uint64(b[0:]),
		Cookie:    binary.LittleEndian.Uint64(b[8:]),
		HasStrong: binary.LittleEndian.Uint32(b[16:]),
		HasWeak:   binary.LittleEndian.Uint32(b[20:]),
	}
}

// encodeNodeDebugInfo encodes the argument of BINDER_GET_NODE_DEBUG_INFO.
func encodeNodeDebugInfo(v linux.BinderNodeDebugInfo) [24]byte {
	var b [24]byte
	binary.LittleEndian.PutUint64(b[0:], v.Ptr)
	binary.LittleEndian.PutUint64(b[8:], v.Cookie)
	binary.LittleEndian.PutUint32(b[16:], v.HasStrong)
	binary.LittleEndian.PutUint32(b[20:], v.HasWeak)
	return b
}

// decodeNodeInfoForRef decodes the argument of BINDER_GET_NODE_INFO_FOR_REF.
func decodeNodeInfoForRef(b [24]byte) linux.BinderNodeInfoForRef {
	return linux.BinderNodeInfoForRef{
		Handle: binary.LittleEndian.Uint32(b[0:]),
		Strong: binary.LittleEndian.Uint32(b[4:]),
		Weak:   binary.LittleEndian.Uint32(b[8:]),
		R1:     binary.LittleEndian.Uint32(b[12:]),
		R2:     binary.LittleEndian.Uint32(b[16:]),
		R3:     binary.LittleEndian.Uint32(b[20:]),
	}
}

// encodeNodeInfoForRef encodes the argument of BINDER_GET_NODE_INFO_FOR_REF.
func encodeNodeInfoForRef(v linux.BinderNodeInfoForRef) [24]byte {
	var b [24]byte
	binary.LittleEndian.PutUint32(b[0:], v.Handle)
	binary.LittleEndian.PutUint32(b[4:], v.Strong)
	binary.LittleEndian.PutUint32(b[8:], v.Weak)
	binary.LittleEndian.PutUint32(b[12:], v.R1)
	binary.LittleEndian.PutUint32(b[16:], v.R2)
	binary.LittleEndian.PutUint32(b[20:], v.R3)
	return b
}

// decodeFreezeInfo decodes the argument of BINDER_FREEZE.
func decodeFreezeInfo(b [12]byte) linux.BinderFreezeInfo {
	return linux.BinderFreezeInfo{
		PID:       binary.LittleEndian.Uint32(b[0:]),
		Enable:    binary.LittleEndian.Uint32(b[4:]),
		TimeoutMS: binary.LittleEndian.Uint32(b[8:]),
	}
}

// decodeFrozenInfo decodes the argument of BINDER_GET_FROZEN_INFO.
func decodeFrozenInfo(b [12]byte) linux.BinderFrozenStatusInfo {
	return linux.BinderFrozenStatusInfo{
		PID:       binary.LittleEndian.Uint32(b[0:]),
		SyncRecv:  binary.LittleEndian.Uint32(b[4:]),
		AsyncRecv: binary.LittleEndian.Uint32(b[8:]),
	}
}

// encodeFrozenInfo encodes the argument of BINDER_GET_FROZEN_INFO.
func encodeFrozenInfo(v linux.BinderFrozenStatusInfo) [12]byte {
	var b [12]byte
	binary.LittleEndian.PutUint32(b[0:], v.PID)
	binary.LittleEndian.PutUint32(b[4:], v.SyncRecv)
	binary.LittleEndian.PutUint32(b[8:], v.AsyncRecv)
	return b
}

// encodeExtendedError encodes the argument of BINDER_GET_EXTENDED_ERROR.
func encodeExtendedError(v linux.BinderExtendedError) [12]byte {
	var b [12]byte
	binary.LittleEndian.PutUint32(b[0:], v.ID)
	binary.LittleEndian.PutUint32(b[4:], v.Command)
	binary.LittleEndian.PutUint32(b[8:], uint32(v.Param))
	return b
}
