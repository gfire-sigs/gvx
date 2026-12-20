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

// ioUringEnterArgs holds the decoded arguments of io_uring_enter(2).
type ioUringEnterArgs struct {
	fd          int32
	toSubmit    uint32
	minComplete uint32
	flags       uint32
	argp        hostarch.Addr
	argsz       uint64
}

// ioUringEnterXplat implements Linux syscall io_uring_enter(2) using
// pkg/sentry/iouring.
func ioUringEnterXplat(t *kernel.Task, _ uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if !t.Kernel().IOUringEnabled {
		return 0, nil, linuxerr.ENOSYS
	}

	a := ioUringEnterArgs{
		fd:          args[0].Int(),
		toSubmit:    args[1].Uint(),
		minComplete: args[2].Uint(),
		flags:       args[3].Uint(),
		argp:        args[4].Pointer(),
		argsz:       args[5].Uint64(),
	}
	if a.flags&^supportedIOUringEnterFlags != 0 {
		return 0, nil, linuxerr.EINVAL
	}

	file, err := ioUringEnterFile(t, a.fd, a.flags)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)

	ring, ok := iouring.FromFile(file)
	if !ok {
		return 0, nil, linuxerr.EOPNOTSUPP
	}
	if ring.Disabled() {
		return 0, nil, linuxerr.EBADFD
	}

	submitted, short, err := ioUringEnterSubmit(t, ring, a.toSubmit, a.flags)
	if err != nil {
		return 0, nil, err
	}
	if short || a.flags&linux.IORING_ENTER_GETEVENTS == 0 {
		return uintptr(submitted), nil, nil
	}
	return ioUringEnterWait(t, ring, submitted, a)
}

// ioUringEnterFile returns a reference to the ring file that fd names. With
// IORING_ENTER_REGISTERED_RING, fd indexes the task's registered ring table.
func ioUringEnterFile(t *kernel.Task, fd int32, flags uint32) (*vfs.FileDescription, error) {
	if flags&linux.IORING_ENTER_REGISTERED_RING != 0 {
		return iouring.LookupRegisteredRing(t, fd)
	}
	file := t.GetFile(fd)
	if file == nil {
		return nil, linuxerr.EBADF
	}
	return file, nil
}

// ioUringEnterSubmit submits up to toSubmit SQEs, or flushes overflowed CQEs
// when toSubmit is zero. short reports a short submission; as in Linux
// io_uring_enter, the caller then returns without the completion wait.
func ioUringEnterSubmit(t *kernel.Task, ring *iouring.Ring, toSubmit, flags uint32) (submitted int, short bool, err error) {
	if ring.IsSQPoll() {
		n, err := ring.EnterSQPoll(t, toSubmit, flags)
		return n, false, err
	}
	if toSubmit == 0 {
		ring.FlushOverflow(t)
		return 0, false, nil
	}
	n, err := ring.Submit(t, toSubmit)
	if err != nil && n == 0 {
		return 0, false, err
	}
	return n, uint32(n) != toSubmit, nil
}

// ioUringEnterWait parses the wait argument and waits for a.minComplete
// CQEs. A call that submitted SQEs returns the submitted count and drops wait
// errors, as Linux io_uring_enter does.
func ioUringEnterWait(t *kernel.Task, ring *iouring.Ring, submitted int, a ioUringEnterArgs) (uintptr, *kernel.SyscallControl, error) {
	waitSpec := iouring.WaitSpec{
		MinComplete: a.minComplete,
	}
	var parseErr error
	if a.flags&linux.IORING_ENTER_EXT_ARG != 0 {
		parseErr = parseIOUringExtArg(t, ring, a.argp, a.argsz, &waitSpec)
	} else if a.argp != 0 {
		parseErr = setIOUringTempSignalSet(t, a.argp, uint(a.argsz), &waitSpec)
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
	return 0, nil, nil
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
		waitSpec.Deadline = ring.Clock().Now().Add(iouring.SafeTimespecDuration(ts))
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

	// Linux v6.18 io_uring/register.c:io_uring_register rejects an unknown
	// opcode before it looks at fd, and sends every fd == -1 call to
	// io_uring_register_blind whether or not USE_REGISTERED_RING is set.
	if op >= linux.IORING_REGISTER_LAST {
		return 0, nil, linuxerr.EINVAL
	}
	if fd == -1 {
		return ioUringRegisterBlind(t, op, arg, nrArgs)
	}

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

// ioUringRegisterBlind runs a register opcode that takes no ring, as Linux
// v6.18 io_uring/register.c:io_uring_register_blind does. gvx does not
// implement IORING_REGISTER_QUERY, so only SEND_MSG_RING succeeds here.
func ioUringRegisterBlind(t *kernel.Task, op uint32, arg hostarch.Addr, nrArgs uint32) (uintptr, *kernel.SyscallControl, error) {
	if op != linux.IORING_REGISTER_SEND_MSG_RING {
		return 0, nil, linuxerr.EINVAL
	}
	ret, err := iouring.RegisterSendMsgRing(t, arg, nrArgs)
	if err != nil {
		return 0, nil, err
	}
	return uintptr(ret), nil, nil
}
