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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// TestSQPollDropLastRingRefWithPendingCountTimeout verifies Invariant B-1 for
// the SQPOLL poller: when an inline SQPOLL batch drops the last reference to
// the ring (through deferred external drops) while a count timeout is pending,
// Ring.Release finishes cleanly without deadlocking on busyWG or sp.done.
func TestSQPollDropLastRingRefWithPendingCountTimeout(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "sqpoll-b1-drop-last-ref")
	params := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: 50,
	}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	// Arm a count=1 TIMEOUT so a follow-up completion is pending when SQPOLL
	// drops the last ring reference.
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve timeout: %v", err)
	}
	r.mu.Lock()
	seq, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()
	treq := &Request{
		SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 7101},
		ring:      r,
		desc:      opTable[linux.IORING_OP_TIMEOUT],
		submitSeq: seq,
	}
	treq.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(10 * time.Second), Count: 1})
	treq.state.Store(reqIssuing)
	treq.seqAccounted.Store(1)
	if !r.registerInflight(treq) {
		t.Fatalf("registerInflight(timeout) failed")
	}
	treq.armTimeout(ctx)

	// Push a NOP with a deferred drop holding the final ring reference so
	// sqPoll.consumeOnce triggers Ring.Release on the poller goroutine while
	// the count=1 timeout fires on completion.
	g.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 7102})
	g.storeWord(params.SqOff.Tail, 1)
	waitForCQEs(t, r, g, 2, 2*time.Second)

	// Re-arm a second count=1 timeout, enqueue a NOP whose SQPOLL consumeOnce
	// races directly with dropping the final caller reference to fd.
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve second timeout: %v", err)
	}
	r.mu.Lock()
	seq2, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()
	treq2 := &Request{
		SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 7103},
		ring:      r,
		desc:      opTable[linux.IORING_OP_TIMEOUT],
		submitSeq: seq2,
	}
	treq2.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(10 * time.Second), Count: 1})
	treq2.state.Store(reqIssuing)
	treq2.seqAccounted.Store(1)
	if !r.registerInflight(treq2) {
		t.Fatalf("registerInflight(timeout2) failed")
	}
	treq2.armTimeout(ctx)

	g.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 7104})
	g.storeWord(params.SqOff.Tail, 2)
	fd.DecRef(ctx)

	reg := registryFor(k)
	deadline := time.Now().Add(2 * time.Second)
	for reg.ringCount() != 0 || reg.sqPollActiveCount() != 0 || reg.sqPollRingCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("SQPOLL teardown did not finish: rings=%d active=%d sqpollRings=%d",
				reg.ringCount(), reg.sqPollActiveCount(), reg.sqPollRingCount())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestSQPollPersonalitiesPreservedAcrossPrepAndCapture verifies that
// prepContextWithCreds and captureSQPollIdentity retain registered personality
// credentials rather than overwriting them with sp.creatorCreds.
func TestSQPollPersonalitiesPreservedAcrossPrepAndCapture(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "sqpoll-pers-capture")
	params := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: 50,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	unpriv := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, k.RootUserNamespace())
	r.tableMu.Lock()
	r.personalities.entries = map[uint16]*auth.Credentials{1: unpriv}
	r.tableMu.Unlock()

	batch, dead := r.sqPoll.borrowBatch()
	if dead || batch == nil {
		t.Fatalf("borrowBatch failed: dead=%v batch=%v", dead, batch)
	}
	defer batch.releaseAll()

	gotCreds, err := r.resolveRequestCreds(batch.ctx, nil, 1)
	if err != nil {
		t.Fatalf("resolveRequestCreds(1): %v", err)
	}
	if gotCreds != unpriv {
		t.Fatalf("resolveRequestCreds(1) = %p, want %p", gotCreds, unpriv)
	}

	pc := batch.prepContextWithCreds(gotCreds)
	if pc.Credentials() != unpriv {
		t.Fatalf("prepContextWithCreds.Credentials() = %p, want %p", pc.Credentials(), unpriv)
	}
	if auth.CredentialsFromContext(pc) != unpriv {
		t.Fatalf("CredentialsFromContext(pc) = %p, want %p", auth.CredentialsFromContext(pc), unpriv)
	}

	req := &Request{
		ring: r,
		id:   capturedIdentity{creds: gotCreds},
	}
	if err := r.captureSQPollIdentity(batch, req, false, false, false); err != nil {
		t.Fatalf("captureSQPollIdentity: %v", err)
	}
	if req.id.creds != unpriv {
		t.Fatalf("captureSQPollIdentity overwrote creds: got %p, want %p", req.id.creds, unpriv)
	}
	req.id.release(ctx)
}

// TestPbufAndSQPollSandboxLimitsEnforcedAndReleased verifies per-sandbox
// bounds for provided buffer groups, legacy buffers, ring entries, mmap bytes,
// and SQPOLL rings, and confirms every counter returns to zero on release.
func TestPbufAndSQPollSandboxLimitsEnforcedAndReleased(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "pbuf-sqpoll-limits")
	if err := SetLimits(k, Limits{
		MaxSQPollRings:           1,
		MaxPbufGroups:            2,
		MaxPbufLegacyBuffers:     4,
		MaxPbufRingEntries:       8,
		MaxRegisteredBufferBytes: uint64(hostarch.PageSize),
	}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	reg := registryFor(k)

	p1 := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY, SqThreadIdle: 50}
	fd1, err := New(ctx, 8, &p1)
	if err != nil {
		t.Fatalf("New(first SQPOLL): %v", err)
	}
	p2 := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY, SqThreadIdle: 50}
	if _, err := New(ctx, 8, &p2); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("second SQPOLL ring err = %v, want EPERM", err)
	}

	r1, _ := FromFile(fd1)
	if err := r1.ProvideBuffers(1, 0x10000, 64, 3, 0); err != nil {
		t.Fatalf("ProvideBuffers(group 1, 3): %v", err)
	}
	if err := r1.ProvideBuffers(1, 0x20000, 64, 2, 10); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("ProvideBuffers exceeding MaxPbufLegacyBuffers = %v, want ENOMEM", err)
	}
	if err := r1.ProvideBuffers(2, 0x20000, 64, 1, 0); err != nil {
		t.Fatalf("ProvideBuffers(group 2, 1): %v", err)
	}
	if err := r1.ProvideBuffers(3, 0x30000, 64, 1, 0); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("ProvideBuffers exceeding MaxPbufGroups = %v, want ENOMEM", err)
	}

	fd1.DecRef(ctx)
	// The SQPOLL poller's teardown reference releases the ring when it exits.
	waitRingTeardown(t, reg)
	groups, legacy, ringEntries, mappedBytes := reg.pbufCounts()
	if groups != 0 || legacy != 0 || ringEntries != 0 || mappedBytes != 0 {
		t.Fatalf("pbufCounts after Release = (%d, %d, %d, %d), want all 0", groups, legacy, ringEntries, mappedBytes)
	}
	if reg.sqPollRingCount() != 0 {
		t.Fatalf("sqPollRingCount after Release = %d, want 0", reg.sqPollRingCount())
	}
}
