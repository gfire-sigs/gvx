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
)

func TestIsLinkBreakWithSendZCNotifReportUsage(t *testing.T) {
	// IORING_NOTIF_USAGE_ZC_COPIED sets bit 31, which is negative as int32.
	// A successful notification CQE must not break an IOSQE_IO_LINK chain
	// unless ShortIO or Err is set.
	zcCopied := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
	notifRes := int32(zcCopied)
	resOK := Result{Res: notifRes, Flags: linux.IORING_CQE_F_NOTIF}
	cqeOK := resultToCQE(1, resOK)
	if isLinkBreak(resOK, cqeOK) {
		t.Fatalf("isLinkBreak(F_NOTIF|ZC_COPIED) = true, want false")
	}

	resShort := Result{Res: notifRes, Flags: linux.IORING_CQE_F_NOTIF, ShortIO: true}
	cqeShort := resultToCQE(2, resShort)
	if !isLinkBreak(resShort, cqeShort) {
		t.Fatalf("isLinkBreak(F_NOTIF|ShortIO) = false, want true")
	}

	resErr := Result{Err: linuxerr.EPIPE, Flags: linux.IORING_CQE_F_NOTIF}
	cqeErr := resultToCQE(3, resErr)
	if !isLinkBreak(resErr, cqeErr) {
		t.Fatalf("isLinkBreak(F_NOTIF|Err) = false, want true")
	}
}

// TestPostResultAuxCQEOrderUnderCQOverflow posts a SEND_ZC Result into a CQ
// with one free slot. The F_MORE AuxCQE fills the last slot and the F_NOTIF
// primary goes to overflow, so the pair still flushes in order.
func TestPostResultAuxCQEOrderUnderCQOverflow(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-send-zc-overflow")

	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: 2,
	}
	f, err := New(ctx, 2, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer f.DecRef(ctx)

	r, ok := FromFile(f)
	if !ok {
		t.Fatal("FromFile failed")
	}
	view := mapGuestRingView(t, ctx, f, params)

	// Fill 1 of 2 CQ slots.
	r.registry.addInflight(1)
	if !r.postCQE(linux.IOUringCqe{UserData: 10, Res: 1}) {
		t.Fatal("initial postCQE did not write directly to CQ")
	}

	req := &Request{
		SQE:  linux.IOUringSqe{UserData: 42},
		ring: r,
	}
	zcCopied := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
	notifRes := int32(zcCopied)
	res := Result{
		Res:       notifRes,
		Flags:     linux.IORING_CQE_F_NOTIF,
		HasAuxCQE: true,
		AuxCQE:    MoreCQE(req, 128, nil),
	}
	// One reservation for the request and one for its AuxCQE.
	r.registry.addInflight(2)
	r.mu.Lock()
	wrote, released, fired := r.postResultLocked(req, res, resultToCQE(42, res), false)
	r.mu.Unlock()
	r.registry.releaseInflight(released)
	if !wrote || released != 1 || len(fired) != 0 {
		t.Fatalf("postResultLocked = (wrote %v, released %d, fired %d), want (true, 1, 0)", wrote, released, len(fired))
	}

	// Drain first two CQEs, advance head, flush overflow, and verify strict order.
	c0 := view.readCQE(0)
	if c0.UserData != 10 {
		t.Fatalf("cqe[0] = %+v, want UserData=10", c0)
	}
	c1 := view.readCQE(1)
	if c1.UserData != 42 || c1.Res != 128 || c1.Flags != linux.IORING_CQE_F_MORE {
		t.Fatalf("cqe[1] = %+v, want {UserData:42 Res:128 Flags:F_MORE}", c1)
	}
	view.storeWord(params.CqOff.Head, 2)

	if flushed := r.FlushOverflow(ctx); flushed != 1 {
		t.Fatalf("FlushOverflow = %d, want 1", flushed)
	}
	c2 := view.readCQE(0)
	if c2.UserData != 42 || c2.Res != notifRes || c2.Flags != linux.IORING_CQE_F_NOTIF {
		t.Fatalf("cqe[2] = %+v, want {UserData:42 Res:ZC_COPIED Flags:F_NOTIF}", c2)
	}
	view.storeWord(params.CqOff.Head, 3)

	if inflight := r.registry.inflightCount(); inflight != 0 {
		t.Fatalf("registry inflight = %d, want 0", inflight)
	}
}
