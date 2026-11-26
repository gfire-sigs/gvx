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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const supportedIOUringEnterFlags = linux.IORING_ENTER_GETEVENTS |
	linux.IORING_ENTER_SQ_WAKEUP |
	linux.IORING_ENTER_SQ_WAIT |
	linux.IORING_ENTER_EXT_ARG |
	linux.IORING_ENTER_REGISTERED_RING

// ioUringSetupXplat implements Linux syscall io_uring_setup(2) using
// pkg/sentry/iouring.
func ioUringSetupXplat(t *kernel.Task, _ uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if !t.Kernel().IOUringEnabled {
		return 0, nil, linuxerr.ENOSYS
	}

	entries := args[0].Uint()
	paramsAddr := args[1].Pointer()

	var params linux.IOUringParams
	if _, err := params.CopyIn(t, paramsAddr); err != nil {
		return 0, nil, err
	}

	file, err := iouring.New(t, entries, &params)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)

	if _, err := params.CopyOut(t, paramsAddr); err != nil {
		return 0, nil, err
	}

	fd, err := t.NewFDFrom(0, file, kernel.FDFlags{
		CloseOnExec: true,
	})
	if err != nil {
		return 0, nil, err
	}
	return uintptr(fd), nil, nil
}

// ioUringEnterXplat implements Linux syscall io_uring_enter(2) using
// pkg/sentry/iouring.
func ioUringEnterXplat(t *kernel.Task, _ uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if !t.Kernel().IOUringEnabled {
		return 0, nil, linuxerr.ENOSYS
	}

	fd := args[0].Int()
	toSubmit := args[1].Uint()
	minComplete := args[2].Uint()
	flags := args[3].Uint()
	argp := args[4].Pointer()
	argsz := args[5].Uint64()

	if flags&^supportedIOUringEnterFlags != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	var (
		file *vfs.FileDescription
		err  error
	)
	if flags&linux.IORING_ENTER_REGISTERED_RING != 0 {
		file, err = iouring.LookupRegisteredRing(t, fd)
		if err != nil {
			return 0, nil, err
		}
	} else {
		file = t.GetFile(fd)
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
	}
	defer file.DecRef(t)

	ring, ok := iouring.FromFile(file)
	if !ok {
		return 0, nil, linuxerr.EOPNOTSUPP
	}
	if ring.Disabled() {
		return 0, nil, linuxerr.EBADFD
	}

	var submitted int
	if ring.IsSQPoll() {
		n, err := ring.EnterSQPoll(t, toSubmit, flags)
		if err != nil {
			return 0, nil, err
		}
		submitted = n
	} else if toSubmit > 0 {
		n, err := ring.Submit(t, toSubmit)
		if err != nil && n == 0 {
			return 0, nil, err
		}
		submitted = n
		// Match Linux io_uring_enter: a short submission returns at once
		// without entering the completion wait.
		if uint32(submitted) != toSubmit {
			return uintptr(submitted), nil, nil
		}
	} else {
		ring.FlushOverflow(t)
	}

	if flags&linux.IORING_ENTER_GETEVENTS != 0 {
		waitSpec := iouring.WaitSpec{
			MinComplete: minComplete,
		}
		var parseErr error
		if flags&linux.IORING_ENTER_EXT_ARG != 0 {
			parseErr = parseIOUringExtArg(t, ring, argp, argsz, &waitSpec)
		} else if argp != 0 {
			parseErr = setIOUringTempSignalSet(t, argp, uint(argsz), &waitSpec)
		}
		if parseErr != nil {
			if submitted > 0 {
				return uintptr(submitted), nil, nil
			}
			return 0, nil, parseErr
		}

		waitErr := ring.Wait(t, waitSpec)
		if submitted > 0 {
			return uintptr(submitted), nil, nil
		}
		if waitErr == linuxerr.ErrInterrupted {
			ring.SetWaitRestartBlock(t, waitSpec)
			return 0, nil, linuxerr.ERESTART_RESTARTBLOCK
		}
		if waitErr != nil {
			return 0, nil, waitErr
		}
	}

	return uintptr(submitted), nil, nil
}

func setIOUringTempSignalSet(t *kernel.Task, maskAddr hostarch.Addr, maskSize uint, waitSpec *iouring.WaitSpec) error {
	if maskAddr == 0 {
		return nil
	}
	if err := setTempSignalSet(t, maskAddr, maskSize); err != nil {
		return err
	}
	waitSpec.HasSigMask = true
	waitSpec.SigMask = t.SignalMask()
	return nil
}

func parseIOUringExtArg(t *kernel.Task, ring *iouring.Ring, argp hostarch.Addr, argsz uint64, waitSpec *iouring.WaitSpec) error {
	var extArg linux.IOUringGeteventsArg
	if argsz != uint64(extArg.SizeBytes()) {
		return linuxerr.EINVAL
	}
	var buf [24]byte
	if _, err := t.CopyInBytes(argp, buf[:]); err != nil {
		return err
	}
	extArg.UnmarshalBytes(buf[:])
	if extArg.MinWaitUsec != 0 {
		return linuxerr.EINVAL
	}
	if extArg.Ts != 0 {
		var ts linux.Timespec
		if _, err := ts.CopyIn(t, hostarch.Addr(extArg.Ts)); err != nil {
			return err
		}
		if !ts.Valid() {
			return linuxerr.EINVAL
		}
		waitSpec.HasDeadline = true
		waitSpec.Deadline = ring.Clock().Now().Add(ts.ToDuration())
	}
	if extArg.Sigmask != 0 {
		if err := setIOUringTempSignalSet(t, hostarch.Addr(extArg.Sigmask), uint(extArg.SigmaskSz), waitSpec); err != nil {
			return err
		}
	}
	return nil
}

// ioUringRegisterXplat implements Linux syscall io_uring_register(2) using
// pkg/sentry/iouring.
func ioUringRegisterXplat(t *kernel.Task, _ uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if !t.Kernel().IOUringEnabled {
		return 0, nil, linuxerr.ENOSYS
	}

	fd := args[0].Int()
	op := args[1].Uint()
	arg := args[2].Pointer()
	nrArgs := args[3].Uint()

	useRegistered := op&linux.IORING_REGISTER_USE_REGISTERED_RING != 0
	op &^= linux.IORING_REGISTER_USE_REGISTERED_RING

	var (
		file *vfs.FileDescription
		err  error
	)
	if useRegistered {
		file, err = iouring.LookupRegisteredRing(t, fd)
		if err != nil {
			return 0, nil, err
		}
	} else {
		file = t.GetFile(fd)
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
	}
	defer file.DecRef(t)

	ring, ok := iouring.FromFile(file)
	if !ok {
		return 0, nil, linuxerr.EOPNOTSUPP
	}

	ret, err := ring.Register(t, op, arg, nrArgs)
	if err != nil {
		return 0, nil, err
	}
	return uintptr(ret), nil, nil
}

// CheckSCMRightsNoRingFD inspects raw cmsg control bytes and rejects any
// SCM_RIGHTS message carrying an io_uring file descriptor with EINVAL, matching
// Linux 6.12 net/core/scm.c:scm_fp_copy (io_is_uring_fops).
func CheckSCMRightsNoRingFD(t *kernel.Task, control []byte) error {
	hdrLen := uint64(linux.SizeOfControlMessageHeader) // 16 bytes on 64-bit Linux
	align := func(n uint64) uint64 {
		return (n + 7) &^ 7
	}
	for off := uint64(0); off+hdrLen <= uint64(len(control)); {
		cmsgLen := hostarch.ByteOrder.Uint64(control[off : off+8])
		if cmsgLen < hdrLen || cmsgLen > uint64(len(control))-off {
			// Let the core control parser return its normal EINVAL.
			return nil
		}
		level := int32(hostarch.ByteOrder.Uint32(control[off+8 : off+12]))
		cmsgType := int32(hostarch.ByteOrder.Uint32(control[off+12 : off+16]))
		if level == linux.SOL_SOCKET && cmsgType == linux.SCM_RIGHTS {
			data := control[off+hdrLen : off+cmsgLen]
			for i := 0; i+4 <= len(data); i += 4 {
				fd := int32(hostarch.ByteOrder.Uint32(data[i : i+4]))
				file := t.GetFile(fd)
				if file == nil {
					continue
				}
				_, isRing := iouring.FromFile(file)
				file.DecRef(t)
				if isRing {
					return linuxerr.EINVAL
				}
			}
		}
		step := align(cmsgLen)
		if step == 0 || step > uint64(len(control))-off {
			break
		}
		off += step
	}
	return nil
}

func checkMsgHeaderNoRingFD(t *kernel.Task, msg *MessageHeader64) error {
	if msg.ControlLen == 0 || msg.ControlLen > maxControlLen {
		return nil
	}
	buf := make([]byte, msg.ControlLen)
	if _, err := t.CopyInBytes(hostarch.Addr(msg.Control), buf); err != nil {
		// Let SendMsg surface EFAULT consistently.
		return nil
	}
	return CheckSCMRightsNoRingFD(t, buf)
}

// sendMsgXplat wraps SendMsg to refuse io_uring file descriptors in SCM_RIGHTS
// with EINVAL when io_uring is enabled (Linux 6.12 net/core/scm.c:scm_fp_copy),
// keeping upstream socket/control files pristine.
func sendMsgXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if t.Kernel().IOUringEnabled && t.Arch().Width() == 8 {
		var msg MessageHeader64
		if _, err := msg.CopyIn(t, args[1].Pointer()); err == nil {
			if err := checkMsgHeaderNoRingFD(t, &msg); err != nil {
				return 0, nil, err
			}
		}
	}
	return SendMsg(t, sysno, args)
}

// sendMMsgXplat wraps SendMMsg to refuse io_uring file descriptors in
// SCM_RIGHTS with EINVAL when io_uring is enabled.
func sendMMsgXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if t.Kernel().IOUringEnabled && t.Arch().Width() == 8 {
		vlen := min(args[2].Uint(), linux.UIO_MAXIOV)
		msgPtr := args[1].Pointer()
		for i := uint32(0); i < vlen; i++ {
			var mmsg multipleMessageHeader64
			addr, ok := msgPtr.AddLength(uint64(i) * multipleMessageHeader64Len)
			if !ok {
				break
			}
			if _, err := mmsg.CopyIn(t, addr); err != nil {
				break
			}
			if err := checkMsgHeaderNoRingFD(t, &mmsg.msgHdr); err != nil {
				return 0, nil, err
			}
		}
	}
	return SendMMsg(t, sysno, args)
}
