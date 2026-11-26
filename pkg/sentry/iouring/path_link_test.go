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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

func TestClassifyPathOpAlwaysSelectsWorker(t *testing.T) {
	pathDesc := OpDesc{
		Name:  "PATH_TEST",
		Class: ClassWorker,
		Caps:  OpCapNeedPath | OpCapNeedFDTable,
	}
	if got := classifyTarget(linux.S_IFREG, "tmpfs", pathDesc, false); got != siteWorker {
		t.Errorf("classifyTarget(tmpfs, OpCapNeedPath) = %v, want siteWorker", got)
	}
	if got := classifyTarget(0, "", pathDesc, false); got != siteWorker {
		t.Errorf("classifyTarget(nil file, OpCapNeedPath) = %v, want siteWorker", got)
	}
	if got, isReg := classify(nil, nil, pathDesc, false); got != siteWorker || isReg {
		t.Errorf("classify(nil file, OpCapNeedPath) = (%v, %v), want (siteWorker, false)", got, isReg)
	}
}

func TestInstallDirectFileForRequestDefersReplacedFileDrop(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-install-direct-defer")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, ok := FromFile(fd)
	if !ok {
		t.Fatal("FromFile failed")
	}

	f1 := newTestEventFD(t, ctx, k.VFS())
	f2 := newTestEventFD(t, ctx, k.VFS())

	// Install sparse 2-slot table directly into r.files.
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      make([]*rsrcNode, 2),
		allocStart: 0,
		allocEnd:   2,
	}
	r.tableMu.Unlock()
	defer r.clearFiles(ctx)

	// Explicit slot 0 (fileIndex=1) returns 0 and populates slot 0.
	req := &Request{ring: r}
	res, err := r.InstallDirectFileForRequest(ctx, req, f1, 1)
	if err != nil || res != 0 {
		t.Fatalf("InstallDirectFileForRequest(slot 0) = (%d, %v), want (0, nil)", res, err)
	}

	// Replacing slot 0 defers f1's drop onto req.extraFiles instead of dropping synchronously.
	res, err = r.InstallDirectFileForRequest(ctx, req, f2, 1)
	if err != nil || res != 0 {
		t.Fatalf("InstallDirectFileForRequest(replace slot 0) = (%d, %v), want (0, nil)", res, err)
	}
	if len(req.extraFiles) != 1 || req.extraFiles[0] != f1 {
		t.Fatalf("req.extraFiles = %v, want [f1]", req.extraFiles)
	}
	// Release deferred drop cleanly.
	req.extraFiles[0].DecRef(ctx)
	req.extraFiles = nil

	// IORING_FILE_INDEX_ALLOC allocates slot 1 (slot 0 is occupied).
	slot, err := r.InstallDirectFileForRequest(ctx, req, f1, linux.IORING_FILE_INDEX_ALLOC)
	if err != nil || slot != 1 {
		t.Fatalf("InstallDirectFileForRequest(ALLOC) = (%d, %v), want (1, nil)", slot, err)
	}

	// Table full returns ENFILE without touching req.extraFiles.
	if _, err := r.InstallDirectFileForRequest(ctx, req, f2, linux.IORING_FILE_INDEX_ALLOC); !linuxerr.Equals(linuxerr.ENFILE, err) {
		t.Fatalf("InstallDirectFileForRequest(full ALLOC) err = %v, want ENFILE", err)
	}

	// Out-of-range slot returns EINVAL.
	if _, err := r.InstallDirectFileForRequest(ctx, req, f2, 3); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("InstallDirectFileForRequest(out-of-range) err = %v, want EINVAL", err)
	}

	// Installing a ring file returns EBADF.
	if _, err := r.InstallDirectFileForRequest(ctx, req, fd, 1); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Fatalf("InstallDirectFileForRequest(ring fd) err = %v, want EBADF", err)
	}

	// Verify resolveRequestFile resolves the installed fixed slot at issue time.
	useReq := &Request{
		SQE: linux.IOUringSqe{
			Flags: linux.IOSQE_FIXED_FILE,
			Fd:    0,
		},
		ring: r,
		desc: OpDesc{Caps: OpCapNeedFile},
	}
	if err := r.resolveRequestFile(ctx, nil, nil, useReq, true); err != nil {
		t.Fatalf("resolveRequestFile(fixed slot 0): %v", err)
	}
	if useReq.File() != f2 {
		t.Fatalf("resolved file = %p, want f2 (%p)", useReq.File(), f2)
	}
	useReq.releaseFile(ctx)
}

func TestAsyncCancelFDMatchesUnresolvedDeferredRequest(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-cancel-unresolved-fd")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, ok := FromFile(fd)
	if !ok {
		t.Fatal("FromFile failed")
	}

	f1 := newTestEventFD(t, ctx, k.VFS())
	f2 := newTestEventFD(t, ctx, k.VFS())

	k.MaxFDLimit.Store(1024)
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 64, Max: 64})
	limCtx := newWorkerContext(&capturedIdentity{k: k, limits: ls})
	fdt := k.NewFDTable()
	defer fdt.DecRef(ctx)
	fd1, err := fdt.NewFD(limCtx, 0, f1, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("fdt.NewFD: %v", err)
	}

	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      []*rsrcNode{newFileRsrcNode(f2, 0)},
		allocStart: 0,
		allocEnd:   1,
	}
	f2.IncRef()
	r.tableMu.Unlock()
	defer r.clearFiles(ctx)

	// Register two unresolved deferred requests in Ring.inflight (file == nil):
	// one regular fd via captured id.fdTable, one fixed slot 0.
	fdt.IncRef()
	regReq := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_READ, Fd: fd1, UserData: 701},
		ring: r,
		desc: OpDesc{Caps: OpCapNeedFile},
		id:   capturedIdentity{fdTable: fdt, hasFD: true},
	}
	regReq.idCaptured = true
	regReq.state.Store(reqDeferred)
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(reg): %v", err)
	}
	if !r.registerInflight(regReq) {
		t.Fatal("registerInflight(regReq) failed")
	}

	fixReq := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_FIXED_FILE, Fd: 0, UserData: 702},
		ring: r,
		desc: OpDesc{Caps: OpCapNeedFile},
	}
	fixReq.state.Store(reqDeferred)
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(fix): %v", err)
	}
	if !r.registerInflight(fixReq) {
		t.Fatal("registerInflight(fixReq) failed")
	}

	// Matching Linux v6.12 io_uring/cancel.c:io_cancel_req_match, CANCEL_FD
	// only matches requests whose req.file has already been assigned and never
	// inspects req.id.fdTable of unresolved deferred requests.
	res := r.tryCancel(ctx, nil, &cancelCriteria{
		flags: linux.IORING_ASYNC_CANCEL_FD,
		file:  f1,
	})
	if !linuxerr.Equals(linuxerr.ENOENT, res.Err) {
		t.Fatalf("tryCancel(FD regular unresolved) = %+v, want -ENOENT", res)
	}
	if got := regReq.state.Load(); got != reqDeferred {
		t.Fatalf("regReq state = %d, want reqDeferred", got)
	}

	res = r.tryCancel(ctx, nil, &cancelCriteria{
		flags: linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
		file:  f2,
	})
	if !linuxerr.Equals(linuxerr.ENOENT, res.Err) {
		t.Fatalf("tryCancel(FD_FIXED unresolved) = %+v, want -ENOENT", res)
	}
	if got := fixReq.state.Load(); got != reqDeferred {
		t.Fatalf("fixReq state = %d, want reqDeferred", got)
	}

	// Once req.file is assigned (under r.mu), CANCEL_FD matches and cancels it.
	r.mu.Lock()
	f1.IncRef()
	regReq.file = f1
	r.mu.Unlock()

	res = r.tryCancel(ctx, nil, &cancelCriteria{
		flags: linux.IORING_ASYNC_CANCEL_FD,
		file:  f1,
	})
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("tryCancel(FD regular resolved) = %+v, want {Res:0 Err:nil}", res)
	}
	if got := regReq.state.Load(); got != reqDone {
		t.Fatalf("regReq state = %d, want reqDone", got)
	}

	// Cancel remaining fixReq by userdata so inflight drains cleanly.
	res = r.tryCancel(ctx, nil, &cancelCriteria{
		flags:    linux.IORING_ASYNC_CANCEL_USERDATA,
		userData: 702,
	})
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("tryCancel(USERDATA unresolved) = %+v, want {Res:0 Err:nil}", res)
	}
	if got := fixReq.state.Load(); got != reqDone {
		t.Fatalf("fixReq state = %d, want reqDone", got)
	}
}
