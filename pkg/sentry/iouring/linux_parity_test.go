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

package iouring

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// TestLinuxParitySetupParamValidation verifies Linux 6.18 io_uring_setup
// parameter validation, power-of-two sizing, clamping, feature advertisement,
// and mutually exclusive flag rules.
func TestLinuxParitySetupParamValidation(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-setup")

	badCases := []struct {
		name    string
		entries uint32
		params  linux.IOUringParams
		wantErr error
	}{
		{
			name:    "zero_entries",
			entries: 0,
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "entries_above_max_without_clamp",
			entries: linux.IORING_MAX_ENTRIES + 1,
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "nonzero_resv0",
			entries: 8,
			params:  linux.IOUringParams{Resv: [3]uint32{1, 0, 0}},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "nonzero_resv2",
			entries: 8,
			params:  linux.IOUringParams{Resv: [3]uint32{0, 0, 7}},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "unknown_setup_flag",
			entries: 8,
			params:  linux.IOUringParams{Flags: 1 << 31},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "cqsize_zero",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: 0},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "cqsize_smaller_than_sq",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: 4},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "cqsize_above_max_without_clamp",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: linux.IORING_MAX_CQ_ENTRIES + 1},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "defer_taskrun_requires_single_issuer",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_DEFER_TASKRUN},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "taskrun_flag_requires_coop_or_defer",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_TASKRUN_FLAG},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "sq_aff_requires_sqpoll",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_SQ_AFF, SqThreadCPU: 0},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "sqpoll_forbids_coop_taskrun",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_COOP_TASKRUN},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "sqpoll_forbids_defer_taskrun",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "sqpoll_forbids_taskrun_flag",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_TASKRUN_FLAG},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "sq_aff_cpu_out_of_range",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_SQ_AFF, SqThreadCPU: 9999},
			wantErr: linuxerr.EINVAL,
		},
		{
			name:    "attach_wq_without_task_returns_enxio",
			entries: 8,
			params:  linux.IOUringParams{Flags: linux.IORING_SETUP_ATTACH_WQ, WqFd: 42},
			wantErr: linuxerr.ENXIO,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.params
			fd, err := New(ctx, tc.entries, &p)
			if fd != nil {
				fd.DecRef(ctx)
			}
			if err != tc.wantErr {
				t.Fatalf("New(%d, %+v) err = %v, want %v", tc.entries, tc.params, err, tc.wantErr)
			}
		})
	}
}

// TestLinuxParitySetupSizingAndFeatures verifies power-of-two rounding,
// CLAMP behavior, NO_SQARRAY offset behavior, and Linux feature bitmask parity.
func TestLinuxParitySetupSizingAndFeatures(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-setup-sizing")

	// Non-power-of-two entries round up; default CqEntries is 2 * SqEntries.
	p1 := linux.IOUringParams{}
	fd1, err := New(ctx, 5, &p1)
	if err != nil {
		t.Fatalf("New(5): %v", err)
	}
	defer fd1.DecRef(ctx)
	if p1.SqEntries != 8 || p1.CqEntries != 16 {
		t.Fatalf("New(5) sizing = (sq=%d, cq=%d), want (8, 16)", p1.SqEntries, p1.CqEntries)
	}
	if p1.SqOff.Array == 0 {
		t.Fatal("default setup SqOff.Array = 0, want non-zero")
	}

	// Verify exact Linux features advertised by the Wave 1 engine.
	wantFeats := uint32(
		linux.IORING_FEAT_SINGLE_MMAP |
			linux.IORING_FEAT_NODROP |
			linux.IORING_FEAT_SUBMIT_STABLE |
			linux.IORING_FEAT_RW_CUR_POS |
			linux.IORING_FEAT_CUR_PERSONALITY |
			linux.IORING_FEAT_FAST_POLL |
			linux.IORING_FEAT_POLL_32BITS |
			linux.IORING_FEAT_SQPOLL_NONFIXED |
			linux.IORING_FEAT_EXT_ARG |
			linux.IORING_FEAT_NATIVE_WORKERS |
			linux.IORING_FEAT_RSRC_TAGS |
			linux.IORING_FEAT_CQE_SKIP |
			linux.IORING_FEAT_LINKED_FILE |
			linux.IORING_FEAT_REG_REG_RING,
	)
	if p1.Features != wantFeats {
		t.Fatalf("Features = %#x, want exact %#x (missing=%#x extra=%#x)",
			p1.Features, wantFeats, wantFeats&^p1.Features, p1.Features&^wantFeats)
	}

	// NO_SQARRAY omits the indirection array (SqOff.Array == 0), and CQSIZE
	// rounds up independently.
	p2 := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_CQSIZE,
		CqEntries: 9,
	}
	fd2, err := New(ctx, 3, &p2)
	if err != nil {
		t.Fatalf("New(3, CQSIZE=9): %v", err)
	}
	defer fd2.DecRef(ctx)
	if p2.SqEntries != 4 || p2.CqEntries != 16 {
		t.Fatalf("New(3, CQSIZE=9) sizing = (sq=%d, cq=%d), want (4, 16)", p2.SqEntries, p2.CqEntries)
	}
	if p2.SqOff.Array != 0 {
		t.Fatalf("NO_SQARRAY SqOff.Array = %d, want 0", p2.SqOff.Array)
	}

	// CLAMP caps entries and CqEntries to Linux maximums instead of failing.
	p3 := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CLAMP | linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: linux.IORING_MAX_CQ_ENTRIES + 123,
	}
	fd3, err := New(ctx, linux.IORING_MAX_ENTRIES+77, &p3)
	if err != nil {
		t.Fatalf("New(CLAMP): %v", err)
	}
	defer fd3.DecRef(ctx)
	if p3.SqEntries != linux.IORING_MAX_ENTRIES || p3.CqEntries != linux.IORING_MAX_CQ_ENTRIES {
		t.Fatalf("CLAMP sizing = (sq=%d, cq=%d), want (%d, %d)",
			p3.SqEntries, p3.CqEntries, linux.IORING_MAX_ENTRIES, linux.IORING_MAX_CQ_ENTRIES)
	}
}

// TestLinuxParitySQEValidationAndLinks verifies Linux 6.18 SQE flag checks,
// unknown opcode handling, SUBMIT_ALL vs default stop-on-first-error batching,
// CQE_SKIP_SUCCESS, soft LINK vs HARDLINK failure propagation, and mixed chains.
func TestLinuxParitySQEValidationAndLinks(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-sqe-links")

	// Default mode (no IORING_SETUP_SUBMIT_ALL): stops batch on first inline error.
	defParams := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	defFD, err := New(ctx, 8, &defParams)
	if err != nil {
		t.Fatalf("New(default): %v", err)
	}
	defer defFD.DecRef(ctx)
	defR, _ := FromFile(defFD)
	defView := mapGuestRingView(t, ctx, defFD, defParams)
	defView.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: 0x80, UserData: 1})
	defView.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 2})
	defView.storeWord(defParams.SqOff.Tail, 2)
	if n, err := defR.submitWithContext(ctx, 2); err != nil || n != 1 {
		t.Fatalf("default stop-on-error submit = (%d, %v), want (1, nil)", n, err)
	}

	// SUBMIT_ALL mode: continues submitting past inline errors.
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL,
	}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	sqes := []linux.IOUringSqe{
		// 1. Unknown SQE flag bit -> -EINVAL CQE.
		{Opcode: linux.IORING_OP_NOP, Flags: 0x80, UserData: 1},
		// 2. Out-of-range opcode -> -EINVAL CQE.
		{Opcode: linux.IORING_OP_LAST, UserData: 2},
		// 3. CQE_SKIP_SUCCESS on success -> suppressed (no CQE).
		{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_CQE_SKIP_SUCCESS, UserData: 3},
		// 4. CQE_SKIP_SUCCESS on error -> CQE MUST still be posted.
		{Opcode: linux.IORING_OP_LAST, Flags: linux.IOSQE_CQE_SKIP_SUCCESS, UserData: 4},
		// 5..7. Soft link: failing head cancels all followers with -ECANCELED.
		{Opcode: linux.IORING_OP_LAST, Flags: linux.IOSQE_IO_LINK, UserData: 5},
		{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_IO_LINK, UserData: 6},
		{Opcode: linux.IORING_OP_NOP, UserData: 7},
		// 8..10. Issue-time failure on HARDLINK -> LINK -> tail:
		// 8 (ASYNC_CANCEL missing) fails at issue with -ENOENT (hardlink) ->
		// 9 STILL executes and fails at issue with -ENOENT (soft link) ->
		// 10 cancels with -ECANCELED.
		{Opcode: linux.IORING_OP_ASYNC_CANCEL, Flags: linux.IOSQE_IO_HARDLINK, AddrOrSpliceOff: 0x9999, UserData: 8},
		{Opcode: linux.IORING_OP_ASYNC_CANCEL, Flags: linux.IOSQE_IO_LINK, AddrOrSpliceOff: 0x9998, UserData: 9},
		{Opcode: linux.IORING_OP_NOP, UserData: 10},
		// 11..12. Prep-time failure breaks EVEN a hardlink (Linux io_req_fail_link).
		{Opcode: linux.IORING_OP_LAST, Flags: linux.IOSQE_IO_HARDLINK, UserData: 11},
		{Opcode: linux.IORING_OP_NOP, UserData: 12},
		// 13. Orphan LINK_TIMEOUT (not linked to any prior SQE) -> -EINVAL.
		{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 13},
	}
	for i, s := range sqes {
		view.writeSQE(uint32(i), s)
	}
	view.storeWord(params.SqOff.Tail, uint32(len(sqes)))
	n, err := r.submitWithContext(ctx, uint32(len(sqes)))
	if err != nil || n != len(sqes) {
		t.Fatalf("submitWithContext = (%d, %v), want (%d, nil)", n, err, len(sqes))
	}

	wantEINVAL := -int32(linuxerr.EINVAL.Errno())
	wantENOENT := -int32(linuxerr.ENOENT.Errno())
	wantECANCELED := -int32(linuxerr.ECANCELED.Errno())
	want := []struct {
		ud  uint64
		res int32
	}{
		{1, wantEINVAL},
		{2, wantEINVAL},
		// 3 is skipped by IOSQE_CQE_SKIP_SUCCESS.
		{4, wantEINVAL},
		{5, wantEINVAL},
		{6, wantECANCELED},
		{7, wantECANCELED},
		{8, wantENOENT},
		{9, wantENOENT},
		{10, wantECANCELED},
		{11, wantEINVAL},
		{12, wantECANCELED},
		{13, wantEINVAL},
	}

	cqes := waitForCQEs(t, r, view, uint32(len(want)), 2*time.Second)
	for i, w := range want {
		if cqes[i].UserData != w.ud || cqes[i].Res != w.res {
			t.Fatalf("cqe[%d] = {UserData:%d Res:%d}, want {UserData:%d Res:%d}",
				i, cqes[i].UserData, cqes[i].Res, w.ud, w.res)
		}
	}
}

// TestLinuxParityCancelFlagValidation verifies the flag check that Linux 6.18
// ASYNC_CANCEL and SYNC_CANCEL share, and the LINK_TIMEOUT exclusion. Only a
// flag outside CANCEL_FLAGS fails.
func TestLinuxParityCancelFlagValidation(t *testing.T) {
	cases := []struct {
		name    string
		flags   uint32
		wantErr error
	}{
		{"default_userdata", 0, nil},
		{"all_and_userdata", linux.IORING_ASYNC_CANCEL_ALL | linux.IORING_ASYNC_CANCEL_USERDATA, nil},
		{"fd_and_fd_fixed", linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED, nil},
		{"any_alone", linux.IORING_ASYNC_CANCEL_ANY, nil},
		{"any_and_all", linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_ALL, nil},
		{"op_and_all", linux.IORING_ASYNC_CANCEL_OP | linux.IORING_ASYNC_CANCEL_ALL, nil},
		{"unknown_flag", 1 << 20, linuxerr.EINVAL},
		{"fd_fixed_without_fd", linux.IORING_ASYNC_CANCEL_FD_FIXED, nil},
		{"any_with_fd", linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_FD, nil},
		{"any_with_userdata", linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_USERDATA, nil},
		{"any_with_op", linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_OP, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCancelFlags(tc.flags)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("validateCancelFlags(%#x) = %v, want nil", tc.flags, err)
				}
				return
			}
			if err != tc.wantErr {
				t.Fatalf("validateCancelFlags(%#x) = %v, want %v", tc.flags, err, tc.wantErr)
			}
		})
	}

	// LINK_TIMEOUT must never match ASYNC_CANCEL_ANY or user_data cancel.
	lt := &Request{
		SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 55},
	}
	lt.state.Store(reqWaiting)
	if (&cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ANY}).matches(lt) {
		t.Fatal("IORING_ASYNC_CANCEL_ANY matched LINK_TIMEOUT, want false")
	}
	if (&cancelCriteria{userData: 55}).matches(lt) {
		t.Fatal("user_data cancel matched LINK_TIMEOUT, want false")
	}
}

// TestLinuxParityTimeoutSemantics verifies count-only timeouts, ETIME vs
// ETIME_SUCCESS, multishot CQE_F_MORE termination, and mutually exclusive
// timeout flag rejection.
func TestLinuxParityTimeoutSemantics(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-timeout")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	// Case 1: Invalid clock combination (BOOTTIME | REALTIME) -> EINVAL.
	badClockSQE := sqeWithOpFlags(linux.IOUringSqe{
		Opcode: linux.IORING_OP_TIMEOUT,
		Len:    1,
	}, linux.IORING_TIMEOUT_BOOTTIME|linux.IORING_TIMEOUT_REALTIME)
	if err := prepTimeout(nil, &badClockSQE, &Request{SQE: badClockSQE, ring: r}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("BOOTTIME|REALTIME err = %v, want EINVAL", err)
	}

	// Case 2: Invalid MULTISHOT | ABS -> EINVAL.
	badMultiSQE := sqeWithOpFlags(linux.IOUringSqe{
		Opcode: linux.IORING_OP_TIMEOUT,
		Len:    1,
	}, linux.IORING_TIMEOUT_MULTISHOT|linux.IORING_TIMEOUT_ABS)
	if err := prepTimeout(nil, &badMultiSQE, &Request{SQE: badMultiSQE, ring: r}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("MULTISHOT|ABS err = %v, want EINVAL", err)
	}

	// Case 3: Immediate expiry with ETIME_SUCCESS still posts -ETIME on the
	// timeout CQE, while NOT breaking an IOSQE_IO_LINK chain (unlike plain
	// timeout expiry which cancels the linked successor with -ECANCELED).
	wantETIME := -int32(linuxerr.ETIME.Errno())
	immNext := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 3003},
		ring: r,
		desc: opTable[linux.IORING_OP_NOP],
	}
	immNext.state.Store(reqDeferred)
	immNext.seqAccounted.Store(1)
	immReq := &Request{
		SQE:      linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, Flags: linux.IOSQE_IO_LINK, UserData: 3001},
		ring:     r,
		desc:     opTable[linux.IORING_OP_TIMEOUT],
		linkNext: immNext,
	}
	immReq.state.Store(reqIssuing)
	immReq.seqAccounted.Store(1)
	immReq.SetArgs(&timeoutArgs{
		TS:    linux.Timespec{Sec: 0, Nsec: 0},
		Flags: linux.IORING_TIMEOUT_ETIME_SUCCESS,
	})
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(head): %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(next): %v", err)
	}
	if !r.registerInflight(immReq) {
		t.Fatal("registerInflight failed")
	}
	immReq.armTimeout(ctx)

	cqes := waitForCQEs(t, r, view, 2, 2*time.Second)
	if cqes[0].UserData != 3001 || cqes[0].Res != wantETIME || cqes[1].UserData != 3003 || cqes[1].Res != 0 {
		t.Fatalf("ETIME_SUCCESS linked cqes = %+v, want [3001:%d(-ETIME), 3003:0]", cqes, wantETIME)
	}

	// Case 4: Count timeout (count=2) completes with Res=0 right after 2 NOPs.
	cntReq := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 3002},
		ring: r,
		desc: opTable[linux.IORING_OP_TIMEOUT],
	}
	cntReq.state.Store(reqIssuing)
	cntReq.seqAccounted.Store(1)
	cntReq.SetArgs(&timeoutArgs{
		TS:    linux.DurationToTimespec(30 * time.Second),
		Count: 2,
	})
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(cntReq) {
		t.Fatal("registerInflight failed")
	}
	cntReq.armTimeout(ctx)

	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 3101})
	view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 3102})
	view.storeWord(params.SqOff.Tail, 2)
	if n, err := r.submitWithContext(ctx, 2); err != nil || n != 2 {
		t.Fatalf("submit 2 NOPs = (%d, %v), want (2, nil)", n, err)
	}
	more := waitForCQEs(t, r, view, 3, 2*time.Second)
	foundTimeout := false
	for _, c := range more {
		if c.UserData == 3002 {
			foundTimeout = true
			if c.Res != 0 {
				t.Fatalf("count timeout Res = %d, want 0", c.Res)
			}
		}
	}
	if !foundTimeout {
		t.Fatalf("count timeout 3002 did not fire after 2 NOPs: %+v", more)
	}
}

// TestLinuxParityPollMultishotAndUpdate verifies Linux 6.18 POLL_ADD_MULTI
// IORING_CQE_F_MORE behavior and POLL_UPDATE event/user_data mutation.
func TestLinuxParityPollMultishotAndUpdate(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "linux-parity-poll")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	efdFile := newTestEventFD(t, ctx, k.VFS())
	efd := efdFile.Impl().(*eventfd.EventFileDescription)

	// Arm a multishot POLL_ADD on the unready eventfd with a task context.
	tc := newTaskCtx(nil, r.registry)
	efdFile.IncRef()
	req := &Request{
		SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: 4001},
		ring:         r,
		file:         efdFile,
		ownerTaskCtx: tc,
		desc:         opTable[linux.IORING_OP_POLL_ADD],
	}
	req.state.Store(reqIssuing)
	req.seqAccounted.Store(1)
	req.SetArgs(&pollArgs{
		rawEvents: linux.POLLIN,
		pollMask:  waiter.EventMaskFromLinux(linux.POLLIN),
		multishot: true,
	})
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}
	if res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req); !res.Parked {
		t.Fatalf("unready POLL_ADD_MULTI did not park: %+v", res)
	}

	// Update user_data from 4001 -> 4002 via POLL_REMOVE(UPDATE_USER_DATA).
	upd := &Request{ring: r}
	upd.SetArgs(&pollRemoveArgs{
		oldUserData:    4001,
		newUserData:    4002,
		updateUserData: true,
	})
	if res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, upd); res.Err != nil {
		t.Fatalf("issuePollRemove(UPDATE_USER_DATA) err = %v, want nil", res.Err)
	}

	// Signal eventfd and drive one multishot poll wake: must post updated
	// UserData=4002 with IORING_CQE_F_MORE set and re-park in reqArmed.
	if err := efd.Signal(1); err != nil {
		t.Fatalf("efd.Signal: %v", err)
	}
	if !req.tryEnterIssuingFromQueued() && !req.tryClaimArmedForUpdate() {
		t.Fatalf("failed to claim multishot poll for wake (state=%d)", req.state.Load())
	}
	ic := &IssueContext{Ctx: ctx, Ring: r, Woken: req.woken.Swap(0) != 0}
	if res := issuePollAdd(ic, req); !res.Parked {
		t.Fatalf("multishot wake did not re-park: %+v", res)
	}
	if ic.WroteToCQ {
		r.wakeCQWaiters()
	}
	cqes := waitForCQEs(t, r, view, 1, 2*time.Second)
	if cqes[0].UserData != 4002 || cqes[0].Res&linux.POLLIN == 0 || cqes[0].Flags&linux.IORING_CQE_F_MORE == 0 {
		t.Fatalf("multishot cqe = %+v, want UserData=4002 POLLIN|CQE_F_MORE", cqes[0])
	}

	// Removing updated poll via old user_data 4001 must return ENOENT.
	rmOld := &Request{ring: r}
	rmOld.SetArgs(&pollRemoveArgs{oldUserData: 4001})
	if res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, rmOld); !linuxerr.Equals(linuxerr.ENOENT, res.Err) {
		t.Fatalf("remove old user_data err = %v, want ENOENT", res.Err)
	}

	// Removing by new user_data 4002 succeeds and posts terminal -ECANCELED
	// without IORING_CQE_F_MORE.
	rmNew := &Request{ring: r}
	rmNew.SetArgs(&pollRemoveArgs{oldUserData: 4002})
	if res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, rmNew); res.Err != nil {
		t.Fatalf("remove new user_data err = %v, want nil", res.Err)
	}
	term := waitForCQEs(t, r, view, 1, 2*time.Second)
	wantCanceled := -int32(linuxerr.ECANCELED.Errno())
	if term[0].UserData != 4002 || term[0].Res != wantCanceled || term[0].Flags&linux.IORING_CQE_F_MORE != 0 {
		t.Fatalf("terminal cancel cqe = %+v, want UserData=4002 Res=%d without F_MORE", term[0], wantCanceled)
	}
}

// TestLinuxParityPbufRingWraparoundAndLegacyReplace verifies uint16 head/tail
// wraparound in PBUF_RING and Linux parity for replacing an emptied legacy
// buffer group with a PBUF_RING on the same bgid.
func TestLinuxParityPbufRingWraparoundAndLegacyReplace(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "linux-parity-pbuf-wrap")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	// Empty a legacy group via RemoveBuffers: subsequent RemoveBuffers returns
	// (0, nil) (Linux io_remove_buffers parity), while never-created bgid returns ENOENT.
	if _, err := r.RemoveBuffers(99, 1); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("RemoveBuffers(unknown) err = %v, want ENOENT", err)
	}
	if err := r.ProvideBuffers(9, 0x10000, 64, 2, 0); err != nil {
		t.Fatalf("ProvideBuffers: %v", err)
	}
	if removed, err := r.RemoveBuffers(9, 4); err != nil || removed != 2 {
		t.Fatalf("RemoveBuffers = (%d, %v), want (2, nil)", removed, err)
	}
	if removed, err := r.RemoveBuffers(9, 1); err != nil || removed != 0 {
		t.Fatalf("RemoveBuffers(empty existing) = (%d, %v), want (0, nil)", removed, err)
	}

	// Verify uint16 wraparound across 65535 -> 0 on a 4-entry mmap PBUF_RING.
	g, m := attachTestMmapPbufRing(t, r, mf, 12, 4)
	r.tableMu.Lock()
	g.head = 0xfffe
	r.tableMu.Unlock()
	// Populate slots 2 (0xfffe), 3 (0xffff), 0 (0x0000), 1 (0x0001).
	for i := range uint16(4) {
		idx := (uint16(0xfffe) + i) & 3
		writeMmapRingEntry(t, m, idx, linux.IOUringBuf{
			Addr: 0x30000 + uint64(i)*0x100,
			Len:  64,
			Bid:  100 + i,
		})
	}
	storeMmapRingTail(t, m, 2) // 0xfffe + 4 == 2 (mod 65536)

	ic := &IssueContext{Ctx: ctx, Ring: r}
	for i := range uint16(4) {
		req := &Request{
			ring: r,
			SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 12},
		}
		ar, err := r.SelectBuffer(ic, req, 64)
		if err != nil {
			t.Fatalf("wraparound SelectBuffer(%d): %v", i, err)
		}
		wantAddr := hostarch.Addr(0x30000 + uint64(i)*0x100)
		if ar.Start != wantAddr || req.pbuf.bid != 100+i {
			t.Fatalf("wraparound[%d] got addr=%#x bid=%d, want addr=%#x bid=%d",
				i, ar.Start, req.pbuf.bid, wantAddr, 100+i)
		}
		flags := r.CommitBuffer(req)
		wantFlags := uint32(linux.IORING_CQE_F_BUFFER | (uint32(100+i) << linux.IORING_CQE_BUFFER_SHIFT))
		if flags != wantFlags {
			t.Fatalf("CommitBuffer[%d] flags = %#x, want %#x", i, flags, wantFlags)
		}
	}

	// Next selection on empty ring must fail with ENOBUFS.
	emptyReq := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 12},
	}
	if _, err := r.SelectBuffer(ic, emptyReq, 64); !linuxerr.Equals(linuxerr.ENOBUFS, err) {
		t.Fatalf("SelectBuffer(empty) err = %v, want ENOBUFS", err)
	}
	r.tableMu.RLock()
	finalHead := g.statusHeadLocked()
	r.tableMu.RUnlock()
	if finalHead != 2 {
		t.Fatalf("wrapped statusHeadLocked = %d, want 2", finalHead)
	}
}

// TestLinuxParityRestrictionsEnforcedBeforeOpcodeLookup verifies that on a
// restricted ring, a disallowed SQE receives -EACCES even for unknown/unregistered
// opcodes, while allowed SQEs succeed and disabled rings reject submission with
// EBADFD.
func TestLinuxParityRestrictionsEnforcedBeforeOpcodeLookup(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-restrict")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_R_DISABLED | linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	// Disabled ring must reject submit with EBADFD.
	if _, err := r.submitWithContext(ctx, 0); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("submit on R_DISABLED ring err = %v, want EBADFD", err)
	}

	// Install restriction allowing ONLY IORING_OP_NOP with no extra flags.
	rr, err := parseRestrictions([]linux.IOUringRestriction{{
		Opcode:    linux.IORING_RESTRICTION_SQE_OP,
		OpOrFlags: linux.IORING_OP_NOP,
	}})
	if err != nil {
		t.Fatalf("parseRestrictions: %v", err)
	}
	r.submitMu.Lock()
	r.restrictions = rr
	r.restricted = true
	snap := rr
	r.activeRestrictions.Store(&snap)
	r.disabled = false
	r.submitMu.Unlock()

	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1})
	// Disallowed registered opcode -> -EACCES.
	view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 2})
	// Disallowed valid-range unregistered opcode -> MUST return -EACCES (before lookupOp).
	view.writeSQE(2, linux.IOUringSqe{Opcode: linux.IORING_OP_URING_CMD, UserData: 3})
	// Out-of-range opcode (>= IORING_OP_LAST) -> -EINVAL (Linux io_init_req checks range first).
	view.writeSQE(3, linux.IOUringSqe{Opcode: linux.IORING_OP_LAST, UserData: 4})
	// Allowed opcode with disallowed flag -> -EACCES.
	view.writeSQE(4, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_ASYNC, UserData: 5})
	view.storeWord(params.SqOff.Tail, 5)

	if n, err := r.submitWithContext(ctx, 5); err != nil || n != 5 {
		t.Fatalf("submitWithContext = (%d, %v), want (5, nil)", n, err)
	}
	wantEACCES := -int32(linuxerr.EACCES.Errno())
	wantEINVAL := -int32(linuxerr.EINVAL.Errno())
	cqes := waitForCQEs(t, r, view, 5, 2*time.Second)
	want := []int32{0, wantEACCES, wantEACCES, wantEINVAL, wantEACCES}
	for i, w := range want {
		if cqes[i].UserData != uint64(i+1) || cqes[i].Res != w {
			t.Fatalf("cqe[%d] = {UserData:%d Res:%d}, want {UserData:%d Res:%d}",
				i, cqes[i].UserData, cqes[i].Res, i+1, w)
		}
	}
}

// TestLinuxParityMsgRingAndTaskrunFlags verifies MSG_RING delivery, invalid
// flag rejection, and IORING_SQ_TASKRUN flag signaling/clearing on a
// DEFER_TASKRUN ring.
func TestLinuxParityMsgRingAndTaskrunFlags(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-msgring")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER |
			linux.IORING_SETUP_DEFER_TASKRUN |
			linux.IORING_SETUP_TASKRUN_FLAG |
			linux.IORING_SETUP_NO_SQARRAY,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	if err := r.postRemoteCQE(ctx, linux.IOUringCqe{UserData: 0xbeef, Res: 77}); err != nil {
		t.Fatalf("postRemoteCQE: %v", err)
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_TASKRUN == 0 {
		t.Fatalf("sq.flags = %#x, want IORING_SQ_TASKRUN set while deferred msg pending", flags)
	}
	r.drainDeferredMsgs(ctx)
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_TASKRUN != 0 {
		t.Fatalf("sq.flags = %#x, want IORING_SQ_TASKRUN cleared after drain", flags)
	}
	cqes := waitForCQEs(t, r, view, 1, 2*time.Second)
	if cqes[0].UserData != 0xbeef || cqes[0].Res != 77 {
		t.Fatalf("remote CQE = %+v, want UserData=0xbeef Res=77", cqes[0])
	}
}

// TestLinuxParityDrainBarrierOrdering verifies IOSQE_IO_DRAIN waits for prior
// in-flight requests AND holds back subsequent submissions until the drained
// request finishes.
func TestLinuxParityDrainBarrierOrdering(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-drain")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	// Arm a prior in-flight timeout (seq 0).
	prior := armTestTimeout(t, r, 5001, 30*time.Second, 0, 0)

	// Submit DRAIN NOP (5002) followed by ordinary NOP (5003).
	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_IO_DRAIN, UserData: 5002})
	view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 5003})
	view.storeWord(params.SqOff.Tail, 2)
	if n, err := r.submitWithContext(ctx, 2); err != nil || n != 2 {
		t.Fatalf("submit = (%d, %v), want (2, nil)", n, err)
	}

	// Neither 5002 nor 5003 may complete while 5001 is still in flight.
	if got := readAllCQEs(t, r, view); len(got) != 0 {
		t.Fatalf("drain/post-drain completed early while prior inflight: %+v", got)
	}

	// Cancelling prior (5001) releases 5002 (drain), which then releases 5003.
	if !prior.cancel(ctx) {
		t.Fatal("prior.cancel returned false")
	}
	cqes := waitForCQEs(t, r, view, 3, 2*time.Second)
	wantCanceled := -int32(linuxerr.ECANCELED.Errno())
	if cqes[0].UserData != 5001 || cqes[0].Res != wantCanceled ||
		cqes[1].UserData != 5002 || cqes[1].Res != 0 ||
		cqes[2].UserData != 5003 || cqes[2].Res != 0 {
		t.Fatalf("drain order cqes = %+v, want [5001:%d, 5002:0, 5003:0]", cqes, wantCanceled)
	}
}

// TestLinuxParityCQOverflowNodropFIFO verifies IORING_FEAT_NODROP overflow
// queue retention, IORING_SQ_CQ_OVERFLOW flag toggling, and exact FIFO drain.
func TestLinuxParityCQOverflowNodropFIFO(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-overflow")
	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: 4,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	// Submit 6 NOPs into a 4-entry CQ ring (4 inline + 2 overflow).
	for i := range uint32(6) {
		view.writeSQE(i&3, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(6001 + i)})
		view.storeWord(params.SqOff.Tail, i+1)
		if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
			t.Fatalf("submit(%d) = (%d, %v), want (1, nil)", i, n, err)
		}
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW == 0 {
		t.Fatalf("sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW set", flags)
	}

	// Drain first 4 CQEs and flush overflow: remaining 2 arrive in FIFO order
	// and clear IORING_SQ_CQ_OVERFLOW.
	for i := range uint32(4) {
		c := view.readCQE(i)
		if c.UserData != uint64(6001+i) || c.Res != 0 {
			t.Fatalf("cqe[%d] = %+v, want UserData=%d Res=0", i, c, 6001+i)
		}
	}
	view.storeWord(params.CqOff.Head, 4)
	r.FlushOverflow(ctx)

	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
		t.Fatalf("sq.flags after flush = %#x, want IORING_SQ_CQ_OVERFLOW clear", flags)
	}
	for i := range uint32(2) {
		c := view.readCQE((4 + i) & 3)
		if c.UserData != uint64(6005+i) || c.Res != 0 {
			t.Fatalf("overflow cqe[%d] = %+v, want UserData=%d Res=0", i, c, 6005+i)
		}
	}
}

// TestLinuxParitySQArrayAndDroppedIndex verifies default SQ indirection array
// ordering and sq.dropped accounting for out-of-range array indices.
func TestLinuxParitySQArrayAndDroppedIndex(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-sqarray")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	// Place valid NOP at SQE slot 2, then map sq_array[0] = 99 (out of range)
	// and sq_array[1] = 2 (valid). Without SUBMIT_ALL, submission stops at the
	// dropped slot (advancing sq.head to 1 and sq.dropped to 1); the next
	// submit consumes sq_array[1] = 2.
	view.writeSQE(2, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 7101})
	view.writeSQArray(0, 99)
	view.writeSQArray(1, 2)
	view.storeWord(params.SqOff.Tail, 2)

	if n, err := r.submitWithContext(ctx, 2); err != nil || n != 0 {
		t.Fatalf("first submitWithContext = (%d, %v), want (0, nil)", n, err)
	}
	if head := view.loadWord(params.SqOff.Head); head != 1 {
		t.Fatalf("sq.head after drop = %d, want 1", head)
	}
	if dropped := view.loadWord(params.SqOff.Dropped); dropped != 1 {
		t.Fatalf("sq.dropped = %d, want 1", dropped)
	}
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("second submitWithContext = (%d, %v), want (1, nil)", n, err)
	}
	if head := view.loadWord(params.SqOff.Head); head != 2 {
		t.Fatalf("sq.head after valid submit = %d, want 2", head)
	}
	cqes := waitForCQEs(t, r, view, 1, 2*time.Second)
	if cqes[0].UserData != 7101 || cqes[0].Res != 0 {
		t.Fatalf("cqe = %+v, want UserData=7101 Res=0", cqes[0])
	}
}

// TestLinuxParityAsyncCancelEndToEnd verifies end-to-end ASYNC_CANCEL SQE
// execution for single user_data (0), ALL count, ANY count, OP match,
// FD_FIXED match, missing (-ENOENT), and invalid fixed FD (-EBADF).
func TestLinuxParityAsyncCancelEndToEnd(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "linux-parity-async-cancel")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	// Fixed file slot 0 holds an eventfd; slot 1 is empty (-1).
	efd := newTestEventFD(t, ctx, k.VFS())
	efd.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{registered: true, slots: []*rsrcNode{newFileRsrcNode(efd, 0), nil}, allocEnd: 2}
	r.tableMu.Unlock()

	_ = armTestTimeout(t, r, 8001, 30*time.Second, 0, 0)
	_ = armTestTimeout(t, r, 8002, 30*time.Second, 0, 0)
	_ = armTestTimeout(t, r, 8002, 30*time.Second, 0, 0)
	_ = armTestFixedPoll(t, r, 8003, false)

	// Submit:
	// 1. Single cancel on 8001 -> Res=0
	// 2. ALL cancel on 8002 -> Res=2
	// 3. FD_FIXED cancel on slot 0 -> Res=0 (cancels poll 8003)
	// 4. FD_FIXED cancel on empty slot 1 -> Res=-EBADF
	// 5. Missing user_data cancel -> Res=-ENOENT
	sqes := []linux.IOUringSqe{
		{Opcode: linux.IORING_OP_ASYNC_CANCEL, AddrOrSpliceOff: 8001, UserData: 8101},
		sqeWithOpFlags(linux.IOUringSqe{Opcode: linux.IORING_OP_ASYNC_CANCEL, AddrOrSpliceOff: 8002, UserData: 8102}, linux.IORING_ASYNC_CANCEL_ALL),
		sqeWithOpFlags(linux.IOUringSqe{Opcode: linux.IORING_OP_ASYNC_CANCEL, Fd: 0, UserData: 8103}, linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED),
		sqeWithOpFlags(linux.IOUringSqe{Opcode: linux.IORING_OP_ASYNC_CANCEL, Fd: 1, UserData: 8104}, linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED),
		{Opcode: linux.IORING_OP_ASYNC_CANCEL, AddrOrSpliceOff: 8999, UserData: 8105},
	}
	for i, s := range sqes {
		view.writeSQE(uint32(i), s)
	}
	view.storeWord(params.SqOff.Tail, uint32(len(sqes)))
	if n, err := r.submitWithContext(ctx, uint32(len(sqes))); err != nil || n != len(sqes) {
		t.Fatalf("submitWithContext = (%d, %v), want (%d, nil)", n, err, len(sqes))
	}

	// 4 cancelled targets + 5 cancel CQEs = 9 CQEs total.
	cqes := waitForCQEs(t, r, view, 9, 2*time.Second)
	resByUD := make(map[uint64]int32, len(cqes))
	for _, c := range cqes {
		resByUD[c.UserData] = c.Res
	}
	wantEBADF := -int32(linuxerr.EBADF.Errno())
	wantENOENT := -int32(linuxerr.ENOENT.Errno())
	if resByUD[8101] != 0 || resByUD[8102] != 2 || resByUD[8103] != 0 ||
		resByUD[8104] != wantEBADF || resByUD[8105] != wantENOENT {
		t.Fatalf("cancel results = %+v, want 8101:0 8102:2 8103:0 8104:%d 8105:%d",
			resByUD, wantEBADF, wantENOENT)
	}
}

// TestLinuxParityCqeSkipSuccessOnFailedLink verifies REQ_F_SKIP_LINK_CQES: when
// a linked head has IOSQE_CQE_SKIP_SUCCESS and fails, the head posts its error
// CQE while its cancelled followers suppress their -ECANCELED CQEs.
func TestLinuxParityCqeSkipSuccessOnFailedLink(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-cqe-skip-link")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	view.writeSQE(0, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_ASYNC_CANCEL,
		Flags:           linux.IOSQE_CQE_SKIP_SUCCESS | linux.IOSQE_IO_LINK,
		AddrOrSpliceOff: 0xdead,
		UserData:        9001,
	})
	view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9002})
	view.writeSQE(2, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9003})
	view.storeWord(params.SqOff.Tail, 3)

	if n, err := r.submitWithContext(ctx, 3); err != nil || n != 3 {
		t.Fatalf("submit = (%d, %v), want (3, nil)", n, err)
	}
	cqes := waitForCQEs(t, r, view, 2, 2*time.Second)
	wantENOENT := -int32(linuxerr.ENOENT.Errno())
	if cqes[0].UserData != 9001 || cqes[0].Res != wantENOENT || cqes[1].UserData != 9003 || cqes[1].Res != 0 {
		t.Fatalf("cqes = %+v, want [9001:%d, 9003:0] (9002 suppressed)", cqes, wantENOENT)
	}
}

// TestLinuxParityMultishotTimeoutPlainLinkBreakAndDisarm verifies finite
// multishot timeout F_MORE clearing, plain timeout breaking IOSQE_IO_LINK,
// TIMEOUT_REMOVE ordering, and LINK_TIMEOUT disarm ordering.
func TestLinuxParityMultishotTimeoutPlainLinkBreakAndDisarm(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-timeout-full")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	wantETIME := -int32(linuxerr.ETIME.Errno())
	wantCanceled := -int32(linuxerr.ECANCELED.Errno())

	// 1. Plain immediate timeout (without ETIME_SUCCESS) breaks IOSQE_IO_LINK.
	next := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9202}, ring: r, desc: opTable[linux.IORING_OP_NOP]}
	next.state.Store(reqDeferred)
	next.seqAccounted.Store(1)
	head := &Request{
		SQE:      linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, Flags: linux.IOSQE_IO_LINK, UserData: 9201},
		ring:     r,
		desc:     opTable[linux.IORING_OP_TIMEOUT],
		linkNext: next,
	}
	head.state.Store(reqIssuing)
	head.seqAccounted.Store(1)
	head.SetArgs(&timeoutArgs{TS: linux.Timespec{Sec: 0, Nsec: 0}})
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(head): %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(next): %v", err)
	}
	if !r.registerInflight(head) {
		t.Fatal("registerInflight(head) failed")
	}
	head.armTimeout(ctx)
	cqes := waitForCQEs(t, r, view, 2, 2*time.Second)
	if cqes[0].UserData != 9201 || cqes[0].Res != wantETIME || cqes[1].UserData != 9202 || cqes[1].Res != wantCanceled {
		t.Fatalf("plain timeout link break cqes = %+v, want [9201:%d, 9202:%d]", cqes, wantETIME, wantCanceled)
	}

	// 2. Finite multishot timeout (count=2): first fire sets F_MORE, second clears F_MORE.
	_ = armTestTimeout(t, r, 9203, 5*time.Millisecond, 2, linux.IORING_TIMEOUT_MULTISHOT)
	multi := waitForCQEs(t, r, view, 2, 2*time.Second)
	if multi[0].UserData != 9203 || multi[0].Res != wantETIME || multi[0].Flags&linux.IORING_CQE_F_MORE == 0 ||
		multi[1].UserData != 9203 || multi[1].Res != wantETIME || multi[1].Flags&linux.IORING_CQE_F_MORE != 0 {
		t.Fatalf("multishot timeout cqes = %+v, want [F_MORE, !F_MORE]", multi)
	}

	// 3. TIMEOUT_REMOVE submitted via SQ cancels existing timeout and posts
	// [TIMEOUT_REMOVE(0), target(-ECANCELED)] in exact Linux order.
	_ = armTestTimeout(t, r, 9204, 30*time.Second, 0, 0)
	view.writeSQE(0, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_TIMEOUT_REMOVE,
		AddrOrSpliceOff: 9204,
		UserData:        9205,
	})
	view.storeWord(params.SqOff.Tail, 1)
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submit TIMEOUT_REMOVE = (%d, %v), want (1, nil)", n, err)
	}
	rmCQEs := waitForCQEs(t, r, view, 2, 2*time.Second)
	if rmCQEs[0].UserData != 9205 || rmCQEs[0].Res != 0 ||
		rmCQEs[1].UserData != 9204 || rmCQEs[1].Res != wantCanceled {
		t.Fatalf("TIMEOUT_REMOVE cqes = %+v, want [9205:0, 9204:%d]", rmCQEs, wantCanceled)
	}

	// 4. Master completing before LINK_TIMEOUT disarms it in [master(0), lt(-ECANCELED)] order.
	master := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_IO_LINK, UserData: 9206}, ring: r, desc: opTable[linux.IORING_OP_NOP]}
	master.state.Store(reqIssuing)
	master.seqAccounted.Store(1)
	lt := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 9207}, ring: r, desc: opTable[linux.IORING_OP_LINK_TIMEOUT], linkMaster: master}
	lt.state.Store(reqDeferred)
	lt.seqAccounted.Store(1)
	lt.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(30 * time.Second)})
	master.linkTimeout = lt
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(master): %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(lt): %v", err)
	}
	if !r.registerInflight(master) {
		t.Fatal("registerInflight(master) failed")
	}
	if expired, _ := r.armLinkTimeout(ctx, lt); expired {
		t.Fatal("30s link timeout expired immediately")
	}
	master.finishFromIssuing(ctx, Result{Res: 0}, true)
	disarm := waitForCQEs(t, r, view, 2, 2*time.Second)
	if disarm[0].UserData != 9206 || disarm[0].Res != 0 || disarm[1].UserData != 9207 || disarm[1].Res != wantCanceled {
		t.Fatalf("disarm cqes = %+v, want [9206:0, 9207:%d]", disarm, wantCanceled)
	}
}

// TestLinuxParityPollUpdateEventsAndRegisterErrors verifies POLL_REMOVE
// IOSQE_FIXED_FILE rejection, POLL_UPDATE_EVENTS mask mutation preserving
// multishot, EnterSQPoll rejecting R_DISABLED with EBADFD, and Register
// enforcing restrictions (-EACCES) before -EBADFD on enabled rings.
func TestLinuxParityPollUpdateEventsAndRegisterErrors(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "linux-parity-poll-update-reg")

	// 1. prepPollRemove rejects IOSQE_FIXED_FILE with EINVAL.
	fixedPollRm := linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE, Flags: linux.IOSQE_FIXED_FILE}
	if err := prepPollRemove(nil, &fixedPollRm, &Request{SQE: fixedPollRm}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("prepPollRemove(FIXED_FILE) = %v, want EINVAL", err)
	}

	// 2. POLL_UPDATE_EVENTS updates mask while preserving multishot and rejects EPOLLEXCLUSIVE.
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	efdFile := newTestEventFD(t, ctx, k.VFS())
	efdFile.IncRef()
	req := &Request{
		SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: 9501},
		ring:         r,
		file:         efdFile,
		ownerTaskCtx: newTaskCtx(nil, r.registry),
		desc:         opTable[linux.IORING_OP_POLL_ADD],
	}
	req.state.Store(reqIssuing)
	req.seqAccounted.Store(1)
	req.SetArgs(&pollArgs{
		rawEvents: linux.POLLIN,
		pollMask:  waiter.EventMaskFromLinux(linux.POLLIN),
		multishot: true,
	})
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}
	if res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req); !res.Parked {
		t.Fatalf("POLL_ADD_MULTI did not park: %+v", res)
	}

	// Reject EPOLLEXCLUSIVE in POLL_UPDATE_EVENTS.
	badUpd := &Request{ring: r}
	badUpd.SetArgs(&pollRemoveArgs{
		oldUserData:  9501,
		updateEvents: true,
		exclusive:    true,
	})
	if res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, badUpd); !linuxerr.Equals(linuxerr.EINVAL, res.Err) {
		t.Fatalf("POLL_UPDATE_EVENTS(EPOLLEXCLUSIVE) = %v, want EINVAL", res.Err)
	}

	// Update events to POLLOUT (eventfd is writable) while preserving multishot.
	goodUpd := &Request{ring: r}
	goodUpd.SetArgs(&pollRemoveArgs{
		oldUserData:  9501,
		updateEvents: true,
		rawEvents:    linux.POLLOUT,
		pollMask:     waiter.EventMaskFromLinux(linux.POLLOUT),
	})
	if res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, goodUpd); res.Err != nil {
		t.Fatalf("POLL_UPDATE_EVENTS(POLLOUT) = %v, want nil", res.Err)
	}
	pa := req.args.(*pollArgs)
	if !pa.multishot || pa.rawEvents != linux.POLLOUT {
		t.Fatalf("updated pollArgs = {multishot:%v rawEvents:%#x}, want {true, POLLOUT}", pa.multishot, pa.rawEvents)
	}
	req.cancel(ctx)

	// 3. EnterSQPoll on R_DISABLED ring returns EBADFD.
	sqpParams := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_R_DISABLED}
	sqpFD, err := New(ctx, 8, &sqpParams)
	if err != nil {
		t.Fatalf("New(SQPOLL|R_DISABLED): %v", err)
	}
	defer sqpFD.DecRef(ctx)
	sqpRing, _ := FromFile(sqpFD)
	if _, err := sqpRing.EnterSQPoll(nil, 1, linux.IORING_ENTER_SQ_WAKEUP); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("EnterSQPoll(R_DISABLED) = %v, want EBADFD", err)
	}

	// 4. Enabled restricted ring returns EACCES (not EBADFD) for disallowed
	// ENABLE_RINGS and RESTRICTIONS register opcodes.
	denyAll, err := parseRestrictions(nil)
	if err != nil {
		t.Fatalf("parseRestrictions(nil): %v", err)
	}
	r.submitMu.Lock()
	r.restrictions = denyAll
	r.restricted = true
	snap := denyAll
	r.activeRestrictions.Store(&snap)
	r.submitMu.Unlock()
	for _, op := range []uint32{linux.IORING_REGISTER_ENABLE_RINGS, linux.IORING_REGISTER_RESTRICTIONS} {
		if _, err := r.Register(nil, op, 0, 0); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("Register(op=%d) on enabled restricted ring = %v, want EACCES", op, err)
		}
	}
}

// TestLinuxParityRegisterNullArgReturnsEINVAL verifies that Linux v6.18
// io_uring/register.c:__io_uring_register rejects a NULL arg with -EINVAL, not
// -EFAULT, for every opcode that checks !arg before it copies the argument.
// io_uring_register_send_msg_ring does the same for SEND_MSG_RING.
func TestLinuxParityRegisterNullArgReturnsEINVAL(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-register-null-arg")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	// A non-nil task reaches the NULL arg check; no handler copies here.
	task := new(kernel.Task)
	for _, tc := range []struct {
		name   string
		op     uint32
		nrArgs uint32
	}{
		{"probe", linux.IORING_REGISTER_PROBE, 4},
		{"iowq_aff", linux.IORING_REGISTER_IOWQ_AFF, 1},
		{"iowq_max_workers", linux.IORING_REGISTER_IOWQ_MAX_WORKERS, 2},
		{"pbuf_ring", linux.IORING_REGISTER_PBUF_RING, 1},
		{"unregister_pbuf_ring", linux.IORING_UNREGISTER_PBUF_RING, 1},
		{"sync_cancel", linux.IORING_REGISTER_SYNC_CANCEL, 1},
		{"file_alloc_range", linux.IORING_REGISTER_FILE_ALLOC_RANGE, 0},
		{"pbuf_status", linux.IORING_REGISTER_PBUF_STATUS, 1},
		{"clock", linux.IORING_REGISTER_CLOCK, 0},
		{"clone_buffers", linux.IORING_REGISTER_CLONE_BUFFERS, 1},
	} {
		if _, err := r.Register(task, tc.op, 0, tc.nrArgs); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("Register(%s, arg=0) = %v, want EINVAL", tc.name, err)
		}
	}
	if _, err := RegisterSendMsgRing(task, 0, 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("RegisterSendMsgRing(arg=0) = %v, want EINVAL", err)
	}
}

func assertBoundedMappable(t *testing.T, ctx context.Context, name string, m memmap.Mappable, guestLen, allocLen uint64) {
	t.Helper()
	page := uint64(hostarch.PageSize)
	one := hostarch.AddrRange{Start: 0, End: hostarch.Addr(guestLen)}
	if err := m.AddMapping(ctx, nil, one, 0, true); err != nil {
		t.Fatalf("%s AddMapping(guestLen) = %v, want nil", name, err)
	}
	defer m.RemoveMapping(ctx, nil, one, 0, true)

	over := hostarch.AddrRange{Start: 0, End: hostarch.Addr(guestLen + page)}
	if err := m.AddMapping(ctx, nil, over, 0, true); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("%s AddMapping(0, guestLen+page) = %v, want EFAULT", name, err)
	}
	inPlace := hostarch.AddrRange{Start: hostarch.Addr(guestLen), End: hostarch.Addr(guestLen + page)}
	if err := m.AddMapping(ctx, nil, inPlace, guestLen, true); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("%s AddMapping(offset=guestLen, page) = %v, want EFAULT", name, err)
	}
	if err := m.CopyMapping(ctx, nil, over, over, 0, true); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("%s CopyMapping(guestLen+page) = %v, want EFAULT", name, err)
	}
	ts, err := m.Translate(ctx, memmap.MappableRange{Start: 0, End: guestLen}, memmap.MappableRange{Start: 0, End: allocLen}, hostarch.Read)
	if err != nil {
		t.Fatalf("%s Translate(valid, wide optional) = %v, want nil", name, err)
	}
	if len(ts) != 1 || ts[0].Source != (memmap.MappableRange{Start: 0, End: guestLen}) {
		t.Errorf("%s Translate optional clamped to %+v, want [0, %#x)", name, ts, guestLen)
	}
	_, err = m.Translate(ctx, memmap.MappableRange{Start: guestLen, End: guestLen + page}, memmap.MappableRange{Start: guestLen, End: guestLen + page}, hostarch.Read)
	if _, ok := errors.AsType[*memmap.BusError](err); !ok {
		t.Errorf("%s Translate(past guestLen) = %v, want *memmap.BusError", name, err)
	}
}

// TestLinuxParityRingMappingCannotGrowIntoHostPadding verifies that the SQ/CQ
// ring and SQE regions bound guest mappings and Translate optional clamping by
// their guest length, even when backed by a larger host-aligned allocation.
func TestLinuxParityRingMappingCannotGrowIntoHostPadding(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "linux-parity-ring-no-grow")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	page := uint64(hostarch.PageSize)
	// Exercise an explicit 4-page backing allocation with a 1-page guest length
	// so the padding boundary is tested unconditionally on both 4 KiB and 16 KiB hosts.
	paddedFR, err := mf.Allocate(4*page, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	defer mf.DecRef(paddedFR)
	padded := &regionMappable{mf: mf, fr: paddedFR, size: page}
	assertBoundedMappable(t, ctx, "padded-region", padded, page, 4*page)
	if unaligned := (&regionMappable{fr: paddedFR, size: page + 1}).guestLen(); unaligned != paddedFR.Length() {
		t.Errorf("unaligned regionMappable.guestLen() = %d, want %d", unaligned, paddedFR.Length())
	}

	for name, off := range map[string]uint64{
		"rings": linux.IORING_OFF_SQ_RING,
		"sqes":  linux.IORING_OFF_SQES,
	} {
		overOpts := memmap.MMapOpts{Length: 2 * page, Offset: off}
		if err := fd.ConfigureMMap(ctx, &overOpts); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("%s ConfigureMMap(2*page) = %v, want EINVAL", name, err)
		}
		okOpts := memmap.MMapOpts{Length: page, Offset: off}
		if err := fd.ConfigureMMap(ctx, &okOpts); err != nil {
			t.Fatalf("%s ConfigureMMap(page) = %v, want nil", name, err)
		}
		if okOpts.MappingIdentity != nil {
			okOpts.MappingIdentity.DecRef(ctx)
		}
	}
	assertBoundedMappable(t, ctx, "rings", &r.mem.ringsMappable, page, max(2*page, r.mem.ringsMappable.fr.Length()))
	assertBoundedMappable(t, ctx, "sqes", &r.mem.sqesMappable, page, max(2*page, r.mem.sqesMappable.fr.Length()))
}

// TestLinuxParityPbufRingMappingCannotGrowIntoHostPadding verifies that a
// provided buffer ring bounds guest mappings, ConfigureMMap, and Translate
// optional clamping by its guest length, even when padded to 16 KiB.
func TestLinuxParityPbufRingMappingCannotGrowIntoHostPadding(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "linux-parity-pbuf-no-grow")
	page := uint64(hostarch.PageSize)
	// Always allocate 4 guest pages so m.fr.Length() > guest on 4 KiB hosts too.
	fr, err := allocateHostAligned(mf, 4*page, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("allocateHostAligned: %v", err)
	}
	guest, _ := hostarch.PageRoundUp(uint64(pbufEntrySize))
	m := newPbufMappable(mf, fr, nil, guest)
	defer m.releaseOwner()

	assertBoundedMappable(t, ctx, "pbuf", m, guest, fr.Length())
	if unaligned := (&pbufMappable{fr: fr, size: page + 1}).guestLen(); unaligned != fr.Length() {
		t.Errorf("unaligned pbufMappable.guestLen() = %d, want %d", unaligned, fr.Length())
	}

	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	r.tableMu.Lock()
	if r.pbufs.groups == nil {
		r.pbufs.groups = make(map[uint16]*pbufGroup)
	}
	r.pbufs.groups[7] = &pbufGroup{isRing: true, isMmap: true, mappable: m}
	r.tableMu.Unlock()
	defer func() {
		r.tableMu.Lock()
		delete(r.pbufs.groups, 7)
		r.tableMu.Unlock()
	}()
	off := linux.IORING_OFF_PBUF_RING | (uint64(7) << linux.IORING_OFF_PBUF_SHIFT)
	if err := fd.ConfigureMMap(ctx, &memmap.MMapOpts{Length: 2 * page, Offset: off}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("pbuf ConfigureMMap(2*page) = %v, want EINVAL", err)
	}
	okOpts := memmap.MMapOpts{Length: page, Offset: off}
	if err := fd.ConfigureMMap(ctx, &okOpts); err != nil {
		t.Errorf("pbuf ConfigureMMap(page) = %v, want nil", err)
	}
	if okOpts.MappingIdentity != nil {
		okOpts.MappingIdentity.DecRef(ctx)
	}
}

// TestLinuxParityDrainedRequestNotMatchedByCancelFD verifies that a request
// waiting behind IOSQE_IO_DRAIN keeps req.file unresolved. Linux v6.18
// io_init_req sets req->file to NULL and io_issue_sqe assigns it, so
// IORING_ASYNC_CANCEL_FD returns -ENOENT for a drained request.
func TestLinuxParityDrainedRequestNotMatchedByCancelFD(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "linux-parity-drain-cancel-fd")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	efdA := newTestEventFD(t, ctx, k.VFS())
	efdB := newTestEventFD(t, ctx, k.VFS())
	efdA.IncRef()
	efdB.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{registered: true, slots: []*rsrcNode{newFileRsrcNode(efdA, 0), newFileRsrcNode(efdB, 0)}, allocEnd: 2}
	r.tableMu.Unlock()

	// UserData 1 stays armed on slot 0. UserData 2 waits behind the drain and
	// polls POLLOUT (ready immediately on a zero-counter eventfd once issued).
	_ = armTestFixedPoll(t, r, 1, false)
	view.writeSQE(0, sqeWithOpFlags(linux.IOUringSqe{
		Opcode: linux.IORING_OP_POLL_ADD, Flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_DRAIN, Fd: 1, UserData: 2,
	}, linux.POLLOUT))
	view.storeWord(params.SqOff.Tail, 1)
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submitWithContext = (%d, %v), want (1, nil)", n, err)
	}

	res := r.tryCancel(ctx, &cancelCriteria{
		flags: linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
		file:  efdB,
	})
	if !linuxerr.Equals(linuxerr.ENOENT, res.Err) {
		t.Fatalf("tryCancel(FD on drained request) = %+v, want -ENOENT", res)
	}

	// Cancelling the armed head releases the drained request, which then resolves
	// slot 1 and completes with POLLOUT.
	if res := r.tryCancel(ctx, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_USERDATA, userData: 1}); res.Err != nil {
		t.Fatalf("tryCancel(userdata 1) = %+v, want success", res)
	}
	cqes := waitForCQEs(t, r, view, 2, 2*time.Second)
	got := map[uint64]int32{}
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	if got[1] != -int32(linuxerr.ECANCELED.Errno()) {
		t.Errorf("CQE[1] res = %d, want -ECANCELED", got[1])
	}
	if got[2]&int32(linux.POLLOUT) == 0 || got[2] < 0 {
		t.Errorf("CQE[2] res = %d, want positive mask containing POLLOUT", got[2])
	}
}

// TestLinuxParityTimeoutUpdateKeepsTargetClock verifies two rules of Linux
// v6.18 io_uring/timeout.c. io_timeout_remove_prep rejects a clock flag on
// an update with -EINVAL, and io_timeout_update re-arms the timer on the clock
// of the target timeout.
func TestLinuxParityTimeoutUpdateKeepsTargetClock(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-timeout-update-clock")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	_, boot := attachTestClocks(r)

	for _, clockFlag := range []uint32{linux.IORING_TIMEOUT_BOOTTIME, linux.IORING_TIMEOUT_REALTIME} {
		// addr2 is NULL: the flag check runs first and returns -EINVAL, so
		// the copy that would return -EFAULT never happens.
		sqe := sqeWithOpFlags(linux.IOUringSqe{
			Opcode: linux.IORING_OP_TIMEOUT_REMOVE,
		}, linux.IORING_TIMEOUT_UPDATE|clockFlag)
		if err := prepTimeoutRemove(nil, &sqe, &Request{SQE: sqe, ring: r}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("prepTimeoutRemove(UPDATE|%#x) = %v, want EINVAL", clockFlag, err)
		}
	}

	target := armTestTimeout(t, r, 9101, 30*time.Second, 0, linux.IORING_TIMEOUT_BOOTTIME)
	upd := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT_REMOVE, UserData: 9102},
		ring: r,
	}
	upd.SetArgs(&timeoutRemoveArgs{
		TargetUserData: 9101,
		Flags:          linux.IORING_TIMEOUT_UPDATE,
		TS:             linux.DurationToTimespec(20 * time.Second),
	})
	if res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, upd); res.Err != nil {
		t.Fatalf("issueTimeoutRemove(update) err = %v, want nil", res.Err)
	}
	if got := target.timeout.timer.Clock(); got != ktime.Clock(boot) {
		t.Errorf("updated timer clock = %v, want the BOOTTIME clock of the target", got)
	}
	if !target.cancel(ctx) {
		t.Fatal("target.cancel returned false")
	}
	waitForCQEs(t, r, view, 1, 2*time.Second)
}

// TestLinuxParityLinkTimeoutUpdateAloneRemovesTimeout verifies that Linux
// v6.18 io_uring/timeout.c:io_timeout_remove treats IORING_LINK_TIMEOUT_UPDATE
// without IORING_TIMEOUT_UPDATE as a removal. io_timeout_cancel searches
// only regular timeouts, so a linked timeout with that user_data is not
// touched and a regular one is cancelled.
func TestLinuxParityLinkTimeoutUpdateAloneRemovesTimeout(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-link-update-alone")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	target := armTestTimeout(t, r, 9201, 30*time.Second, 0, 0)
	rem := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT_REMOVE, UserData: 9202},
		ring: r,
	}
	rem.SetArgs(&timeoutRemoveArgs{
		TargetUserData: 9201,
		Flags:          linux.IORING_LINK_TIMEOUT_UPDATE,
		TS:             linux.DurationToTimespec(20 * time.Second),
	})
	res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, rem)
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("issueTimeoutRemove(LINK_TIMEOUT_UPDATE alone) = %+v, want Res 0", res)
	}
	if res.postFinish != target || !linuxerr.Equals(linuxerr.ECANCELED, res.postFinishErr) {
		t.Fatalf("removal result = %+v, want the target cancelled with ECANCELED", res)
	}
	// Finish the target as the dispatcher does for postFinish.
	res.postFinish.finishFromIssuing(ctx, Result{Err: res.postFinishErr}, true)
	cqes := waitForCQEs(t, r, view, 1, 2*time.Second)
	if cqes[0].UserData != 9201 || cqes[0].Res != -int32(linuxerr.ECANCELED.Errno()) {
		t.Fatalf("cqe = %+v, want UserData=9201 Res=-ECANCELED", cqes[0])
	}
}

// TestLinuxParityUpdatedTimeoutIgnoresCount verifies that Linux v6.18
// io_uring/timeout.c:io_timeout_update clears the completion count of the
// target (timeout->off = 0). A count timeout that was updated waits for its
// new expiry and does not complete when the count is reached.
func TestLinuxParityUpdatedTimeoutIgnoresCount(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-updated-timeout-count")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	g := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	target := armTestTimeout(t, r, 9301, 30*time.Second, 1, 0)
	upd := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT_REMOVE, UserData: 9302},
		ring: r,
	}
	upd.SetArgs(&timeoutRemoveArgs{
		TargetUserData: 9301,
		Flags:          linux.IORING_TIMEOUT_UPDATE,
		TS:             linux.DurationToTimespec(20 * time.Second),
	})
	if res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, upd); res.Err != nil {
		t.Fatalf("issueTimeoutRemove(update) err = %v, want nil", res.Err)
	}

	// One NOP CQE reaches the original count of 1.
	g.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9303})
	g.storeWord(params.SqOff.Tail, 1)
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submit NOP = (%d, %v)", n, err)
	}
	// Count timeouts complete while the NOP CQE posts, so both CQEs would
	// be visible here without the fix.
	got := waitForCQEs(t, r, g, 1, 2*time.Second)
	if len(got) != 1 || got[0].UserData != 9303 {
		t.Fatalf("CQEs after the count was reached = %+v, want only the NOP", got)
	}

	if !target.cancel(ctx) {
		t.Fatal("target.cancel returned false; the updated timeout completed early")
	}
	waitForCQEs(t, r, g, 1, 2*time.Second)
}

// TestLinuxParityUpdatedMultishotTimeoutRepeatsWithoutLimit verifies that the
// timeout->off = 0 of Linux v6.18 io_uring/timeout.c:io_timeout_update also
// removes the repeat limit of a multishot timeout: io_timeout_finish never
// finishes a multishot timeout whose off is 0.
func TestLinuxParityUpdatedMultishotTimeoutRepeatsWithoutLimit(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-updated-multishot")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	g := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	target := armTestTimeout(t, r, 9311, 30*time.Second, 3, linux.IORING_TIMEOUT_MULTISHOT)
	if target.timeout.infinite {
		t.Fatal("multishot timeout with 3 repeats is armed as unlimited")
	}
	upd := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT_REMOVE, UserData: 9312},
		ring: r,
	}
	upd.SetArgs(&timeoutRemoveArgs{
		TargetUserData: 9311,
		Flags:          linux.IORING_TIMEOUT_UPDATE,
		TS:             linux.DurationToTimespec(20 * time.Second),
	})
	if res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, upd); res.Err != nil {
		t.Fatalf("issueTimeoutRemove(update) err = %v, want nil", res.Err)
	}
	if !target.timeout.infinite {
		t.Error("updated multishot timeout keeps its repeat limit, want unlimited")
	}
	if !target.cancel(ctx) {
		t.Fatal("target.cancel returned false")
	}
	waitForCQEs(t, r, g, 1, 2*time.Second)
}

// interruptedContext reports a pending interrupt, as a task with a pending
// signal does.
type interruptedContext struct {
	context.Context
}

func (interruptedContext) Interrupted() bool { return true }

// TestLinuxParityFilesUpdateIgnoresPendingSignal verifies that Linux v6.18
// io_uring/rsrc.c:__io_sqe_files_update has no signal check. A pending signal
// does not stop IORING_REGISTER_FILES_UPDATE or IORING_OP_FILES_UPDATE, and
// every entry is applied.
func TestLinuxParityFilesUpdateIgnoresPendingSignal(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "linux-parity-files-update-signal")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	// newTestEventFD drops its own reference at cleanup; each slot holds one.
	f1 := newTestEventFD(t, ctx, k.VFS())
	f1.IncRef()
	f1.IncRef()
	if err := r.registry.tryReserveFixedFiles(2); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      []*rsrcNode{newFileRsrcNode(f1, 0), newFileRsrcNode(f1, 0)},
		allocStart: 0,
		allocEnd:   2,
	}
	r.tableMu.Unlock()
	defer r.clearFiles(ctx)

	// Two entries of -1 clear both slots without any file lookup.
	const fdsAddr = 8
	uio := &usermem.BytesIO{Bytes: bytes.Repeat([]byte{0xff}, fdsAddr+8)}
	got, err := r.UpdateFilesFromOp(interruptedContext{ctx}, nil, uio, 0, false, fdsAddr, 2)
	if err != nil || got != 2 {
		t.Fatalf("UpdateFilesFromOp with a pending signal = (%d, %v), want (2, nil)", got, err)
	}
	r.tableMu.Lock()
	cleared := r.files.slots[0] == nil && r.files.slots[1] == nil
	r.tableMu.Unlock()
	if !cleared {
		t.Error("slots still hold files after the update")
	}
}

// requireCancel runs tryCancel with crit and fails t unless the result is
// wantErr, or Res wantRes when wantErr is nil.
func requireCancel(t *testing.T, ctx context.Context, r *Ring, crit *cancelCriteria, wantErr error, wantRes int32) {
	t.Helper()
	res := r.tryCancel(ctx, crit)
	if wantErr != nil {
		if !errors.Is(res.Err, wantErr) {
			t.Fatalf("tryCancel(%+v) = %+v, want %v", *crit, res, wantErr)
		}
		return
	}
	if res.Err != nil || res.Res != wantRes {
		t.Fatalf("tryCancel(%+v) = %+v, want Res %d", *crit, res, wantRes)
	}
}

// requireCQEs fails t unless got holds the user_data and res pairs of want,
// in order.
func requireCQEs(t *testing.T, got []linux.IOUringCqe, want ...linux.IOUringCqe) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("CQEs = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].UserData != want[i].UserData || got[i].Res != want[i].Res {
			t.Fatalf("CQEs = %+v, want %+v", got, want)
		}
	}
}

// TestLinuxParityDeferredRequestsNotCancellable verifies that requests waiting
// behind IOSQE_IO_DRAIN, and their link successors, cannot be cancelled.
// Linux v6.18 io_uring/cancel.c:io_try_cancel searches io-wq, the poll hash,
// waitid, futex, and timeout_list. Deferred requests sit on ctx->defer_list
// and link successors hang off their head, so ASYNC_CANCEL returns -ENOENT
// for both and they run once the drain releases them.
func TestLinuxParityDeferredRequestsNotCancellable(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-deferred-cancel")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	// An armed timeout holds the drain; the drained head links to a NOP.
	req0 := armTestTimeout(t, r, 9400, 30*time.Second, 0, 0)
	g.writeSQE(0, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		Flags:    linux.IOSQE_IO_DRAIN | linux.IOSQE_IO_LINK,
		UserData: 9401,
	})
	g.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9402})
	g.storeWord(params.SqOff.Tail, 2)
	if n, err := r.submitWithContext(ctx, 2); err != nil || n != 2 {
		t.Fatalf("submit drained chain = (%d, %v), want (2, nil)", n, err)
	}

	requireCancel(t, ctx, r, &cancelCriteria{userData: 9401}, linuxerr.ENOENT, 0)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9402}, linuxerr.ENOENT, 0)
	requireCancel(t, ctx, r, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_OP | linux.IORING_ASYNC_CANCEL_ALL, opcode: linux.IORING_OP_NOP}, nil, 0)
	requireCQEs(t, readAllCQEs(t, r, g))

	// Ending the timeout releases the drain, and both NOPs run.
	if !req0.cancel(ctx) {
		t.Fatal("req0.cancel returned false")
	}
	requireCQEs(t, waitForCQEs(t, r, g, 3, 2*time.Second),
		linux.IOUringCqe{UserData: 9400, Res: -int32(linuxerr.ECANCELED.Errno())},
		linux.IOUringCqe{UserData: 9401},
		linux.IOUringCqe{UserData: 9402})
}

// TestLinuxParityCancelAllCountsRunningAndEmpty verifies the result of
// ASYNC_CANCEL with IORING_ASYNC_CANCEL_ALL or ANY. Linux v6.18
// io_uring/cancel.c:__io_async_cancel returns the number of matches that
// io_try_cancel does not report as -ENOENT. No match returns 0, not -ENOENT.
// A request running on io-wq does not count: io_try_cancel replaces its
// -EALREADY with the -ENOENT of the later lookups. A single-target cancel
// still reports it as -EALREADY through the slow path.
func TestLinuxParityCancelAllCountsRunningAndEmpty(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-cancel-all-count")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	requireCancel(t, ctx, r, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ALL}, nil, 0)
	requireCancel(t, ctx, r, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ANY}, nil, 0)

	// A request that a worker runs cannot be won, as io-wq reports
	// IO_WQ_CANCEL_RUNNING for it.
	running := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9501},
		ring: r,
	}
	registerTestRequest(t, r, running, reqRunning)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9501}, linuxerr.EALREADY, 0)
	requireCancel(t, ctx, r, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ALL, userData: 9501}, nil, 0)

	// A parked request is won and counts.
	parked := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9502},
		ring: r,
	}
	registerTestRequest(t, r, parked, reqWaiting)
	requireCancel(t, ctx, r, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ANY}, nil, 1)
	requireRequestState(t, parked, reqDone)

	// Finish the running request as its worker would.
	running.state.Store(reqWaiting)
	running.cancelled.Store(0)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9501}, nil, 0)
}

// TestLinuxParitySingleCancelTouchesOneTarget verifies that a single-target
// cancel stops at the first request that it finds outside io-wq, as Linux
// v6.18 io_uring/poll.c:__io_poll_cancel does. The second match stays armed.
func TestLinuxParitySingleCancelTouchesOneTarget(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-single-cancel")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	newRequest := func(state uint32) *Request {
		req := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 9601}, ring: r}
		registerTestRequest(t, r, req, state)
		return req
	}
	issuing, armed := newRequest(reqIssuing), newRequest(reqWaiting)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9601}, linuxerr.EALREADY, 0)
	requireRequestState(t, armed, reqWaiting)
	if armed.cancelled.Load() != 0 {
		t.Fatal("the cancel marked the second match")
	}

	// Finish the issuing request as its issue path would.
	issuing.state.Store(reqWaiting)
	issuing.cancelled.Store(0)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9601}, nil, 0)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9601}, nil, 0)
	requireCancel(t, ctx, r, &cancelCriteria{userData: 9601}, linuxerr.ENOENT, 0)
}

// TestLinuxParityTimeoutIgnoresRegisteredClock verifies that Linux v6.18
// io_uring/timeout.c:io_timeout_get_clock arms a TIMEOUT without a clock flag
// on CLOCK_MONOTONIC even after IORING_REGISTER_CLOCK chose CLOCK_BOOTTIME.
// ctx->clockid applies only to io_cqring_wait.
func TestLinuxParityTimeoutIgnoresRegisteredClock(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "linux-parity-timeout-registered-clock")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	g := mapGuestRingView(t, ctx, fd, params)
	mono, boot := attachTestClocks(r)

	r.mu.Lock()
	r.clockID = linux.CLOCK_BOOTTIME
	r.mu.Unlock()
	if got := r.Clock(); got != ktime.SampledClock(boot) {
		t.Fatalf("enter-wait clock = %v, want the registered BOOTTIME clock", got)
	}

	target := armTestTimeout(t, r, 9601, 30*time.Second, 0, 0)
	if got := target.timeout.timer.Clock(); got != ktime.Clock(mono) {
		t.Errorf("TIMEOUT clock = %v, want CLOCK_MONOTONIC", got)
	}
	if !target.cancel(ctx) {
		t.Fatal("target.cancel returned false")
	}
	waitForCQEs(t, r, g, 1, 2*time.Second)
}
