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
	"z.gfire.dev/gvx/pkg/context"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// wedgeDrops occupies every laneDrop worker of reg, as SO_LINGER closes can,
// and returns a function that releases them and waits for the pool.
func wedgeDrops(t *testing.T, reg *Registry) func() {
	t.Helper()
	release := make(chan struct{})
	started := make(chan struct{}, dropMaxWorkers)
	for range dropMaxWorkers {
		reg.pool.submitDrop(nil, func(context.Context) {
			started <- struct{}{}
			<-release
		})
	}
	for range dropMaxWorkers {
		recvWithin(t, started, poolTestWait, "wedged laneDrop job")
	}
	return func() {
		close(release)
		reg.pool.waitIdle(blocker{})
	}
}

// TestPostRemoteCQEFiresCountTimeoutWithLaneDropWedged posts a MSG_RING
// CQE into a ring that holds a count=1 TIMEOUT while every laneDrop worker
// is wedged. The fired TIMEOUT is a follow-up, so it completes on laneCont
// (F-1) and never waits behind the drops.
func TestPostRemoteCQEFiresCountTimeoutWithLaneDropWedged(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "remote-cqe-count-timeout")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)
	armTestTimeout(t, r, 701, 30*time.Second, 1, 0)

	release := wedgeDrops(t, r.registry)
	defer release()
	if err := r.postRemoteCQE(ctx, linux.IOUringCqe{UserData: 700}); err != nil {
		t.Fatalf("postRemoteCQE: %v", err)
	}
	cqes := waitForCQEs(t, r, g, 2, poolTestWait)
	if len(cqes) != 2 || cqes[0].UserData != 700 || cqes[1].UserData != 701 || cqes[1].Res != 0 {
		t.Fatalf("CQEs = %+v, want [700, 701(0)]", cqes)
	}
}

// TestSQPollChainPrepFailureFiresCountTimeoutWithLaneDropWedged makes a
// SQPOLL poller fail the prep of a linked chain while a count=2 TIMEOUT is
// armed and every laneDrop worker is wedged. The two chain CQEs fire the
// TIMEOUT, which completes on laneCont rather than behind the drops.
func TestSQPollChainPrepFailureFiresCountTimeoutWithLaneDropWedged(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "sqpoll-prep-fail-count-timeout")
	params := linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: 1000,
	}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New(SQPOLL): %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)
	armTestTimeout(t, r, 801, 30*time.Second, 2, 0)

	release := wedgeDrops(t, r.registry)
	defer release()
	g.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_IO_LINK, UserData: 800})
	g.writeSQE(1, linux.IOUringSqe{Opcode: 0xff, UserData: 802})
	g.storeWord(params.SqOff.Tail, 2)
	if _, err := r.EnterSQPoll(nil, 2, linux.IORING_ENTER_SQ_WAKEUP); err != nil {
		t.Fatalf("EnterSQPoll: %v", err)
	}
	cqes := waitForCQEs(t, r, g, 3, poolTestWait)
	got := map[uint64]int32{}
	for _, c := range cqes {
		got[c.UserData] = c.Res
	}
	if len(cqes) != 3 || got[801] != 0 || got[802] != -int32(linuxerr.EINVAL.Errno()) {
		t.Fatalf("CQEs = %+v, want the chain CQEs and 801(0)", cqes)
	}
}
