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

//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and structs for M7c (personalities,
// restrictions, registered ring descriptors, and worker limits) from
// include/uapi/linux/io_uring.h.
const (
	ioRingFeatRegRegRing = 1 << 13

	ioRingEnterRegisteredRing = 1 << 4

	ioRingRegisterPersonality        = 9
	ioRingUnregisterPersonality      = 10
	ioRingRegisterRestrictions       = 11
	ioRingRegisterIOWQAff            = 17
	ioRingUnregisterIOWQAff          = 18
	ioRingRegisterIOWQMaxWorkers     = 19
	ioRingRegisterRingFDs            = 20
	ioRingUnregisterRingFDs          = 21
	ioRingRegisterUseRegisteredRing  = 1 << 31
	ioRingRestrictionRegisterOp      = 0
	ioRingRestrictionSQEOp           = 1
	ioRingRestrictionSQEFlagsAllowed = 2
	ioRingRestrictionSQEFlagsReq     = 3
	ioRingRestrictionLast            = 4

	ioRingRingFDAlloc = ^uint32(0)
	ioRingRingFDMax   = 16
)

type ioUringRestriction struct {
	Opcode    uint16
	OpOrFlags uint8
	Resv      uint8
	Resv2     [3]uint32
}

type ioUringRsrcUpdate struct {
	Offset uint32
	Resv   uint32
	Data   uint64
}

func init() {
	registerSubtest("identity", "personality", testIdentityPersonality)
	registerSubtest("identity", "cur-personality-after-setuid", testIdentityCurPersonalityAfterSetuid)
	registerSubtest("identity", "restrictions", testIdentityRestrictions)
	registerSubtest("identity", "restrictions-once", testIdentityRestrictionsOnce)
	registerSubtest("identity", "enable-rings", testIdentityEnableRings)
	registerSubtest("identity", "registered-ring-enter", testIdentityRegisteredRingEnter)
	registerSubtest("identity", "registered-ring-register", testIdentityRegisteredRingRegister)
	registerSubtest("identity", "iowq-max-workers", testIdentityIOWQMaxWorkers)
	registerSubtest("identity", "iowq-aff", testIdentityIOWQAff)
}

func testIdentityPersonality() error {
	cmd := exec.Command("/proc/self/exe", "identity-personality-child")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("identity-personality-child failed: %v\n%s", err, string(out))
	}
	return nil
}

func runIdentityPersonalityChild() error {
	// Starts as root (CAP_SYS_ADMIN). Open /proc/sys/kernel/dmesg_restrict so
	// subsequent writes test real CAP_SYS_ADMIN credential enforcement.
	dmesgFD, err := unix.Open("/proc/sys/kernel/dmesg_restrict", unix.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open dmesg_restrict: %w", err)
	}
	defer unix.Close(dmesgFD)

	r1, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r1.Close()

	r2, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r2.Close()

	// Register root personality on r1.
	persRoot, errno := r1.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || persRoot < 1 {
		return fmt.Errorf("REGISTER_PERSONALITY(root) = (%d, %v)", persRoot, errno)
	}

	// Drop all privileges to uid/gid 65534 in this child process.
	if err := unix.Setresgid(65534, 65534, 65534); err != nil {
		return fmt.Errorf("setresgid: %w", err)
	}
	if err := unix.Setresuid(65534, 65534, 65534); err != nil {
		return fmt.Errorf("setresuid: %w", err)
	}
	if uid := unix.Geteuid(); uid != 65534 {
		return fmt.Errorf("geteuid after drop = %d, want 65534", uid)
	}

	persUnpriv, errno := r1.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || persUnpriv < 1 || persUnpriv == persRoot {
		return fmt.Errorf("REGISTER_PERSONALITY(unpriv) = (%d, %v)", persUnpriv, errno)
	}

	one := []byte("1\n")
	zero := []byte("0\n")

	submitOne := func(r *probeRing, sqe ioUringSQE) (ioUringCQE, error) {
		r.pushSQE(sqe)
		if n, e := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); e != 0 || n != 1 {
			return ioUringCQE{}, fmt.Errorf("enter = (%d, %v)", n, e)
		}
		cqes, err := probeWaitCQE(r, 1)
		if err != nil {
			return ioUringCQE{}, err
		}
		return cqes[0], nil
	}

	// 1. Default personality (0) runs as unprivileged UID 65534 and returns EPERM.
	cqe, err := submitOne(r1, ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(dmesgFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&one[0]))),
		Len:      uint32(len(one)),
		UserData: 1,
	})
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EPERM) {
		return fmt.Errorf("write dmesg_restrict (pers=0) res=%d, want -EPERM", cqe.Res)
	}

	// 2. persRoot grants CAP_SYS_ADMIN on inline site.
	cqe, err = submitOne(r1, ioUringSQE{
		Opcode:      ioRingOpWrite,
		FD:          int32(dmesgFD),
		Addr:        uint64(uintptr(unsafe.Pointer(&one[0]))),
		Len:         uint32(len(one)),
		Personality: uint16(persRoot),
		UserData:    2,
	})
	if err != nil {
		return err
	}
	if cqe.Res != int32(len(one)) {
		return fmt.Errorf("write dmesg_restrict (persRoot inline) res=%d, want %d", cqe.Res, len(one))
	}

	// 3. persRoot grants CAP_SYS_ADMIN on worker site (IOSQE_ASYNC) and restores 0.
	cqe, err = submitOne(r1, ioUringSQE{
		Opcode:      ioRingOpWrite,
		Flags:       ioSQEAsync,
		FD:          int32(dmesgFD),
		Addr:        uint64(uintptr(unsafe.Pointer(&zero[0]))),
		Len:         uint32(len(zero)),
		Personality: uint16(persRoot),
		UserData:    3,
	})
	if err != nil {
		return err
	}
	if cqe.Res != int32(len(zero)) {
		return fmt.Errorf("write dmesg_restrict (persRoot async) res=%d, want %d", cqe.Res, len(zero))
	}

	// 4. persUnpriv fails EPERM.
	cqe, err = submitOne(r1, ioUringSQE{
		Opcode:      ioRingOpWrite,
		FD:          int32(dmesgFD),
		Addr:        uint64(uintptr(unsafe.Pointer(&one[0]))),
		Len:         uint32(len(one)),
		Personality: uint16(persUnpriv),
		UserData:    4,
	})
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EPERM) {
		return fmt.Errorf("write dmesg_restrict (persUnpriv) res=%d, want -EPERM", cqe.Res)
	}

	// 5. IORING_OP_PIPE reflects personality UID/GID on fstat.
	var pfds [2]int32
	cqe, err = submitOne(r1, ioUringSQE{
		Opcode:      ioRingOpPipe,
		Addr:        uint64(uintptr(unsafe.Pointer(&pfds[0]))),
		Personality: uint16(persRoot),
		UserData:    5,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("pipe (persRoot) = (%+v, %v)", cqe, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(pfds[0]), &st); err != nil {
		return err
	}
	unix.Close(int(pfds[0]))
	unix.Close(int(pfds[1]))
	if st.Uid != 0 || st.Gid != 0 {
		return fmt.Errorf("pipe (persRoot) uid/gid = (%d, %d), want (0, 0)", st.Uid, st.Gid)
	}

	// 6. Personality from r1 is invalid on r2 (-EINVAL).
	cqe, err = submitOne(r2, ioUringSQE{
		Opcode:      ioRingOpNOP,
		Personality: uint16(persRoot),
		UserData:    6,
	})
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("cross-ring personality res=%d, want -EINVAL", cqe.Res)
	}

	// 7. Unknown and unregistered personalities fail -EINVAL.
	cqe, err = submitOne(r1, ioUringSQE{
		Opcode:      ioRingOpNOP,
		Personality: 4242,
		UserData:    7,
	})
	if err != nil || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("unknown personality = (%+v, %v), want -EINVAL", cqe, err)
	}
	if _, errno := r1.register(ioRingUnregisterPersonality, nil, uint32(persRoot)); errno != 0 {
		return fmt.Errorf("UNREGISTER_PERSONALITY(persRoot): %v", errno)
	}
	cqe, err = submitOne(r1, ioUringSQE{
		Opcode:      ioRingOpNOP,
		Personality: uint16(persRoot),
		UserData:    8,
	})
	if err != nil || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("unregistered personality = (%+v, %v), want -EINVAL", cqe, err)
	}
	return nil
}

func testIdentityCurPersonalityAfterSetuid() error {
	cmd := exec.Command("/proc/self/exe", "identity-cur-personality-child")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("identity-cur-personality-child failed: %v\n%s", err, string(out))
	}
	return nil
}

func runIdentityCurPersonalityChild() error {
	dmesgFD, err := unix.Open("/proc/sys/kernel/dmesg_restrict", unix.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open dmesg_restrict: %w", err)
	}
	defer unix.Close(dmesgFD)

	var pfds [2]int
	if err := unix.Pipe(pfds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(pfds[0])
	defer unix.Close(pfds[1])

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// As root, submit linked [READ(empty pipe), WRITE(dmesg_restrict, "0\n")]
	// with personality=0 so submit-time root credentials are captured for the
	// deferred successor before setresuid drops privileges.
	readBuf := make([]byte, 4)
	zero := []byte("0\n")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(pfds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      1,
		UserData: 201,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(dmesgFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&zero[0]))),
		Len:      uint32(len(zero)),
		UserData: 202,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm linked chain = (%d, %v), want (2, 0)", n, errno)
	}

	// Drop privileges to uid 65534 before waking the pipe.
	if err := unix.Setresgid(65534, 65534, 65534); err != nil {
		return err
	}
	if err := unix.Setresuid(65534, 65534, 65534); err != nil {
		return err
	}
	if _, err := unix.Write(pfds[1], []byte("x")); err != nil {
		return err
	}

	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 201 || cqes[0].Res != 1 {
		return fmt.Errorf("cqe[0] = %+v, want UserData=201 Res=1", cqes[0])
	}
	if cqes[1].UserData != 202 || cqes[1].Res != int32(len(zero)) {
		return fmt.Errorf("deferred write after setuid cqe[1] = %+v, want UserData=202 Res=%d", cqes[1], len(zero))
	}

	// A new write submitted after setuid with personality=0 must fail -EPERM.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(dmesgFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&zero[0]))),
		Len:      uint32(len(zero)),
		UserData: 203,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("post-setuid enter = (%d, %v)", n, errno)
	}
	post, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if post[0].Res != -int32(unix.EPERM) {
		return fmt.Errorf("post-setuid write res = %d, want -EPERM", post[0].Res)
	}
	return nil
}

func testIdentityRestrictions() error {
	r, _, err := openRing(8, ioRingSetupRDisabled|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	rules := []ioUringRestriction{
		{Opcode: ioRingRestrictionRegisterOp, OpOrFlags: ioRingRegisterProbe},
		{Opcode: ioRingRestrictionRegisterOp, OpOrFlags: ioRingRegisterRingFDs},
		{Opcode: ioRingRestrictionRegisterOp, OpOrFlags: ioRingUnregisterRingFDs},
		{Opcode: ioRingRestrictionSQEOp, OpOrFlags: ioRingOpNOP},
		{Opcode: ioRingRestrictionSQEFlagsAllowed, OpOrFlags: ioSQEIOLink},
		{Opcode: ioRingRestrictionSQEFlagsReq, OpOrFlags: ioSQEFixedFile},
	}
	if _, errno := r.register(ioRingRegisterRestrictions, unsafe.Pointer(&rules[0]), uint32(len(rules))); errno != 0 {
		return fmt.Errorf("REGISTER_RESTRICTIONS: %v", errno)
	}
	if _, errno := r.register(ioRingRegisterEnableRings, nil, 0); errno != 0 {
		return fmt.Errorf("ENABLE_RINGS: %v", errno)
	}

	// Allowed register op: PROBE succeeds.
	var probe struct {
		hdr ioUringProbeHeader
		ops [4]ioUringProbeOp
	}
	if _, errno := r.register(ioRingRegisterProbe, unsafe.Pointer(&probe), 4); errno != 0 {
		return fmt.Errorf("allowed PROBE failed: %v", errno)
	}

	// Disallowed register op: PERSONALITY returns EACCES.
	if _, errno := r.register(ioRingRegisterPersonality, nil, 0); errno != unix.EACCES {
		return fmt.Errorf("disallowed PERSONALITY = %v, want EACCES", errno)
	}

	// Register ring fd (allowed) to test registered ring cannot bypass restrictions.
	up := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(r.fd)}
	if n, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&up), 1); errno != 0 || n != 1 {
		return fmt.Errorf("REGISTER_RING_FDS = (%d, %v)", n, errno)
	}
	regIdx := up.Offset
	defer func() {
		un := ioUringRsrcUpdate{Offset: regIdx}
		_, _ = r.register(ioRingUnregisterRingFDs, unsafe.Pointer(&un), 1)
	}()
	if _, errno := rawRegister(int(regIdx), ioRingRegisterPersonality|ioRingRegisterUseRegisteredRing, nil, 0); errno != unix.EACCES {
		return fmt.Errorf("disallowed PERSONALITY via registered ring = %v, want EACCES", errno)
	}

	// Allowed NOP with required FIXED_FILE succeeds.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, Flags: ioSQEFixedFile, UserData: 301})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("allowed NOP enter = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("allowed NOP cqe = (%+v, %v), want Res=0", cqes, err)
	}

	// Missing required flag fails with -EACCES.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 302})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("missing req flag enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != -int32(unix.EACCES) {
		return fmt.Errorf("missing req flag cqe = (%+v, %v), want -EACCES", cqes, err)
	}

	// Disallowed flag ASYNC fails with -EACCES.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, Flags: ioSQEFixedFile | ioSQEAsync, UserData: 303})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("disallowed flag enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != -int32(unix.EACCES) {
		return fmt.Errorf("disallowed flag cqe = (%+v, %v), want -EACCES", cqes, err)
	}

	// Disallowed opcode via registered ring fails with -EACCES.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, UserData: 304})
	if n, errno := rawEnter(int(regIdx), 1, 1, ioRingEnterGetEvents|ioRingEnterRegisteredRing, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("disallowed op via reg ring enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != -int32(unix.EACCES) {
		return fmt.Errorf("disallowed op via reg ring cqe = (%+v, %v), want -EACCES", cqes, err)
	}

	// Linked successor cannot bypass disallowed opcode.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, Flags: ioSQEFixedFile | ioSQEIOLink, UserData: 305})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, UserData: 306})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("link bypass enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].Res != -int32(unix.ECANCELED) || cqes[1].Res != -int32(unix.EACCES) {
		return fmt.Errorf("link bypass cqes = %+v, want [-ECANCELED, -EACCES]", cqes)
	}
	return nil
}

func testIdentityRestrictionsOnce() error {
	// Enabled ring rejects REGISTER_RESTRICTIONS with EBADFD.
	en, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer en.Close()

	valid := ioUringRestriction{Opcode: ioRingRestrictionSQEOp, OpOrFlags: ioRingOpNOP}
	if _, errno := en.register(ioRingRegisterRestrictions, unsafe.Pointer(&valid), 1); errno != unix.EBADFD {
		return fmt.Errorf("enabled ring REGISTER_RESTRICTIONS = %v, want EBADFD", errno)
	}

	// Disabled ring accepts restrictions exactly once.
	dis, _, err := openRing(4, ioRingSetupRDisabled|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer dis.Close()

	bad := ioUringRestriction{Opcode: ioRingRestrictionLast}
	if _, errno := dis.register(ioRingRegisterRestrictions, unsafe.Pointer(&bad), 1); errno != unix.EINVAL {
		return fmt.Errorf("bad restriction = %v, want EINVAL", errno)
	}
	if _, errno := dis.register(ioRingRegisterRestrictions, unsafe.Pointer(&valid), 1); errno != 0 {
		return fmt.Errorf("first valid restriction: %v", errno)
	}
	if _, errno := dis.register(ioRingRegisterRestrictions, unsafe.Pointer(&valid), 1); errno != unix.EBUSY {
		return fmt.Errorf("second restriction = %v, want EBUSY", errno)
	}
	if _, errno := dis.register(ioRingRegisterEnableRings, nil, 0); errno != 0 {
		return fmt.Errorf("enable rings: %v", errno)
	}
	if _, errno := dis.register(ioRingRegisterRestrictions, unsafe.Pointer(&valid), 1); errno != unix.EACCES {
		return fmt.Errorf("restriction after enable = %v, want EACCES", errno)
	}
	return nil
}

func testIdentityEnableRings() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, _, err := openRing(4, ioRingSetupRDisabled|ioRingSetupSingleIssuer|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if _, errno := r.enter(0, 0, 0, nil, 0); errno != unix.EBADFD {
		return fmt.Errorf("disabled enter = %v, want EBADFD", errno)
	}

	// Main thread configures restrictions without binding single issuer.
	rule := ioUringRestriction{Opcode: ioRingRestrictionSQEOp, OpOrFlags: ioRingOpNOP}
	if _, errno := r.register(ioRingRegisterRestrictions, unsafe.Pointer(&rule), 1); errno != 0 {
		return fmt.Errorf("creator REGISTER_RESTRICTIONS: %v", errno)
	}

	// Dedicated OS thread enables the ring and becomes the single issuer.
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if _, errno := r.register(ioRingRegisterEnableRings, nil, 0); errno != 0 {
			done <- fmt.Errorf("worker ENABLE_RINGS: %v", errno)
			return
		}
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 401})
		if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
			done <- fmt.Errorf("worker enter = (%d, %v)", n, errno)
			return
		}
		cqes, err := probeWaitCQE(r, 1)
		if err != nil || cqes[0].Res != 0 {
			done <- fmt.Errorf("worker cqe = (%+v, %v)", cqes, err)
			return
		}
		done <- nil
	}()
	if err := <-done; err != nil {
		return err
	}

	// Creator thread is rejected with EEXIST because worker thread enabled it.
	if _, errno := r.enter(1, 0, 0, nil, 0); errno != unix.EEXIST {
		return fmt.Errorf("creator enter after worker enabled = %v, want EEXIST", errno)
	}
	return nil
}

func testIdentityRegisteredRingEnter() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	if r.params.Features&ioRingFeatRegRegRing == 0 {
		r.Close()
		return fmt.Errorf("IORING_FEAT_REG_REG_RING not advertised in %#x", r.params.Features)
	}

	// Fill all 16 slots and verify the 17th auto-alloc returns EBUSY.
	var slots []uint32
	unregisterRemaining := func() {
		for _, s := range slots {
			un := ioUringRsrcUpdate{Offset: s}
			_, _ = rawRegister(int(s), ioRingUnregisterRingFDs|ioRingRegisterUseRegisteredRing, unsafe.Pointer(&un), 1)
		}
		slots = nil
	}
	defer func() {
		unregisterRemaining()
		r.Close()
	}()
	for i := range ioRingRingFDMax {
		up := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(r.fd)}
		n, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&up), 1)
		if errno != 0 || n != 1 {
			return fmt.Errorf("register slot %d = (%d, %v)", i, n, errno)
		}
		slots = append(slots, up.Offset)
	}
	overflow := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(r.fd)}
	if _, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&overflow), 1); errno != unix.EBUSY {
		return fmt.Errorf("17th auto-alloc = %v, want EBUSY", errno)
	}

	// Duplicate explicit offset returns EBUSY.
	dup := ioUringRsrcUpdate{Offset: slots[0], Data: uint64(r.fd)}
	if _, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&dup), 1); errno != unix.EBUSY {
		return fmt.Errorf("duplicate slot = %v, want EBUSY", errno)
	}

	// Free slots 1..15, keeping slot 0.
	for i := 1; i < len(slots); i++ {
		un := ioUringRsrcUpdate{Offset: slots[i]}
		if n, errno := r.register(ioRingUnregisterRingFDs, unsafe.Pointer(&un), 1); errno != 0 || n != 1 {
			return fmt.Errorf("unregister slot %d = (%d, %v)", i, n, errno)
		}
	}
	slots = slots[:1]

	// Close the regular ring fd; slot 0 keeps the ring alive for this task.
	_ = unix.Close(r.fd)
	r.fd = -1

	// Submit via IORING_ENTER_REGISTERED_RING on this thread.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 501})
	if n, errno := rawEnter(int(slots[0]), 1, 1, ioRingEnterGetEvents|ioRingEnterRegisteredRing, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("registered enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil || cqes[0].UserData != 501 || cqes[0].Res != 0 {
		return fmt.Errorf("registered enter cqe = (%+v, %v)", cqes, err)
	}

	// Another OS thread cannot use this thread's registered ring index.
	peerErr := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if _, errno := rawEnter(int(slots[0]), 0, 0, ioRingEnterRegisteredRing, nil, 0); errno != unix.EBADF {
			peerErr <- fmt.Errorf("other thread registered enter = %v, want EBADF", errno)
			return
		}
		peerErr <- nil
	}()
	if err := <-peerErr; err != nil {
		return err
	}

	// Verify execve clears registered ring descriptors.
	cmd := exec.Command("/proc/self/exe", "identity-exec-stage1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("identity-exec-stage1 failed: %v\n%s", err, string(out))
	}
	return nil
}

func runIdentityExecStage1() error {
	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	up := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(r.fd)}
	if n, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&up), 1); errno != 0 || n != 1 {
		return fmt.Errorf("stage1 register ring fd = (%d, %v)", n, errno)
	}
	_ = unix.Close(r.fd)
	r.fd = -1
	return syscall.Exec("/proc/self/exe", []string{
		"/proc/self/exe", "identity-exec-stage2",
		strconv.FormatUint(uint64(up.Offset), 10),
	}, os.Environ())
}

func runIdentityExecStage2(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing slot argument")
	}
	slot, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	if _, errno := rawEnter(slot, 0, 0, ioRingEnterRegisteredRing, nil, 0); errno != unix.EBADF {
		return fmt.Errorf("post-exec registered enter(%d) = %v, want EBADF", slot, errno)
	}
	return nil
}

func testIdentityRegisteredRingRegister() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	up := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(r.fd)}
	if n, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&up), 1); errno != 0 || n != 1 {
		r.Close()
		return fmt.Errorf("REGISTER_RING_FDS = (%d, %v)", n, errno)
	}
	regIdx := up.Offset

	// Close original fd so only the registered slot retains the ring.
	_ = unix.Close(r.fd)
	r.fd = -1
	defer r.Close()

	// PROBE via IORING_REGISTER_USE_REGISTERED_RING succeeds.
	var probe struct {
		hdr ioUringProbeHeader
		ops [4]ioUringProbeOp
	}
	if _, errno := rawRegister(int(regIdx), ioRingRegisterProbe|ioRingRegisterUseRegisteredRing, unsafe.Pointer(&probe), 4); errno != 0 {
		return fmt.Errorf("PROBE via registered ring = %v", errno)
	}
	if probe.ops[0].Flags&ioUringOpSupported == 0 {
		return fmt.Errorf("PROBE via registered ring missing NOP support")
	}

	// Self-unregister via IORING_REGISTER_USE_REGISTERED_RING succeeds and releases the slot.
	un := ioUringRsrcUpdate{Offset: regIdx}
	if n, errno := rawRegister(int(regIdx), ioRingUnregisterRingFDs|ioRingRegisterUseRegisteredRing, unsafe.Pointer(&un), 1); errno != 0 || n != 1 {
		return fmt.Errorf("self-unregister = (%d, %v), want (1, 0)", n, errno)
	}
	if _, errno := rawRegister(int(regIdx), ioRingRegisterProbe|ioRingRegisterUseRegisteredRing, unsafe.Pointer(&probe), 4); errno != unix.EBADF {
		return fmt.Errorf("PROBE after unregister = %v, want EBADF", errno)
	}
	return nil
}

func testIdentityIOWQMaxWorkers() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Query defaults with [0, 0].
	vals := [2]uint32{0, 0}
	if _, errno := r.register(ioRingRegisterIOWQMaxWorkers, unsafe.Pointer(&vals[0]), 2); errno != 0 {
		return fmt.Errorf("query IOWQ_MAX_WORKERS: %v", errno)
	}
	if vals[0] == 0 || vals[1] == 0 {
		return fmt.Errorf("default IOWQ_MAX_WORKERS = %v, want positive values", vals)
	}
	defBound, defUnbound := vals[0], vals[1]

	// Set bound cap to 1, query unbound unchanged. Linux returns previous limits.
	vals = [2]uint32{1, 0}
	if _, errno := r.register(ioRingRegisterIOWQMaxWorkers, unsafe.Pointer(&vals[0]), 2); errno != 0 {
		return fmt.Errorf("set IOWQ_MAX_WORKERS(1,0): %v", errno)
	}
	if vals[0] != defBound || vals[1] != defUnbound {
		return fmt.Errorf("set IOWQ_MAX_WORKERS(1,0) previous = %v, want [%d %d]", vals, defBound, defUnbound)
	}
	vals = [2]uint32{0, 0}
	if _, errno := r.register(ioRingRegisterIOWQMaxWorkers, unsafe.Pointer(&vals[0]), 2); errno != 0 {
		return fmt.Errorf("query IOWQ_MAX_WORKERS after set: %v", errno)
	}
	if vals[0] != 1 || vals[1] != defUnbound {
		return fmt.Errorf("query IOWQ_MAX_WORKERS after set = %v, want [1 %d]", vals, defUnbound)
	}

	// Wrong nrArgs and values > INT_MAX return EINVAL.
	if _, errno := r.register(ioRingRegisterIOWQMaxWorkers, unsafe.Pointer(&vals[0]), 1); errno != unix.EINVAL {
		return fmt.Errorf("IOWQ_MAX_WORKERS(nrArgs=1) = %v, want EINVAL", errno)
	}
	bad := [2]uint32{0x80000000, 0}
	if _, errno := r.register(ioRingRegisterIOWQMaxWorkers, unsafe.Pointer(&bad[0]), 2); errno != unix.EINVAL {
		return fmt.Errorf("IOWQ_MAX_WORKERS(>INT_MAX) = %v, want EINVAL", errno)
	}

	// Verify multiple async worker requests still complete cleanly under bound cap 1.
	fd, dir, err := probeTempFile("iowq-cap-", []byte("hello-iowq"))
	if err != nil {
		return err
	}
	defer func() {
		_ = unix.Close(fd)
		_ = os.RemoveAll(dir)
	}()

	bufs := [3][10]byte{}
	for i := range 3 {
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpRead,
			Flags:    ioSQEAsync,
			FD:       int32(fd),
			Addr:     uint64(uintptr(unsafe.Pointer(&bufs[i][0]))),
			Len:      10,
			UserData: uint64(600 + i),
		})
	}
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter 3 async reads = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 3)
	if err != nil {
		return err
	}
	for _, cqe := range cqes {
		if cqe.Res != 10 {
			return fmt.Errorf("async read cqe = %+v, want Res=10", cqe)
		}
	}
	return nil
}

func testIdentityIOWQAff() error {
	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Valid mask with CPU 0 set succeeds.
	mask := make([]byte, 128)
	mask[0] = 0x01
	if _, errno := r.register(ioRingRegisterIOWQAff, unsafe.Pointer(&mask[0]), uint32(len(mask))); errno != 0 {
		return fmt.Errorf("REGISTER_IOWQ_AFF(cpu 0): %v", errno)
	}

	// Empty mask fails EINVAL.
	mask[0] = 0x00
	if _, errno := r.register(ioRingRegisterIOWQAff, unsafe.Pointer(&mask[0]), uint32(len(mask))); errno != unix.EINVAL {
		return fmt.Errorf("REGISTER_IOWQ_AFF(empty) = %v, want EINVAL", errno)
	}

	// Zero length fails EINVAL.
	if _, errno := r.register(ioRingRegisterIOWQAff, unsafe.Pointer(&mask[0]), 0); errno != unix.EINVAL {
		return fmt.Errorf("REGISTER_IOWQ_AFF(len=0) = %v, want EINVAL", errno)
	}

	// UNREGISTER_IOWQ_AFF succeeds and rejects nonzero args.
	if _, errno := r.register(ioRingUnregisterIOWQAff, nil, 1); errno != unix.EINVAL {
		return fmt.Errorf("UNREGISTER_IOWQ_AFF(nrArgs=1) = %v, want EINVAL", errno)
	}
	if _, errno := r.register(ioRingUnregisterIOWQAff, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_IOWQ_AFF: %v", errno)
	}

	// Keep time import used by avoiding unused warning if refactored later.
	_ = time.Second
	return nil
}
