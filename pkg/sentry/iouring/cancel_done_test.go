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
	"math"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// cancelVerdict is the ASYNC_CANCEL result of Ring.tryCancelMode for one
// candidate and one tryCancel result.
func cancelVerdict(cand *Request, won, interrupted bool) error {
	switch {
	case won:
		return nil
	case cancelFoundRunning(cand, interrupted):
		return linuxerr.EALREADY
	default:
		return linuxerr.ENOENT
	}
}

// waitReqDone waits until req reaches reqDone.
func waitReqDone(t *testing.T, req *Request) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for req.state.Load() != reqDone {
		if time.Now().After(deadline) {
			t.Fatalf("request state = %v, want reqDone", req.state.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestTryCancelOnCompletedWorkerRequest pins the ASYNC_CANCEL result for a
// workerPool request that a cancel reaches at different points. Linux io-wq
// clears cur_work before it completes the work, so a completed target is
// not found (-ENOENT), and only a target that the cancel found running gives
// -EALREADY.
func TestTryCancelOnCompletedWorkerRequest(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-cancel-done")
	var params linux.IOUringParams
	rfd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	t.Run("after normal completion", func(t *testing.T) {
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result { return Result{} },
			},
		}
		req.workerCtx.Store(newRequestWorkerContext(req))
		req.state.Store(reqQueued)
		r.submitWorker(req)
		waitReqDone(t, req)
		waitWorkersIdle(r.registry)

		won, interrupted := req.tryCancel(ctx, false)
		if err := cancelVerdict(req, won, interrupted); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("tryCancel after completion = (won %v, interrupted %v), verdict %v, want ENOENT", won, interrupted, err)
		}
	})

	t.Run("after a won queued cancel", func(t *testing.T) {
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result {
					t.Error("a cancelled queued request ran its body")
					return Result{}
				},
			},
		}
		// dispatchWorker stores the worker context before it queues the
		// request. The request is never handed to the pool.
		req.workerCtx.Store(newRequestWorkerContext(req))
		req.state.Store(reqQueued)

		if won, _ := req.tryCancel(ctx, false); !won {
			t.Fatal("the first cancel did not win the queued request")
		}
		waitReqDone(t, req)
		won, interrupted := req.tryCancel(ctx, false)
		if err := cancelVerdict(req, won, interrupted); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("second tryCancel = (won %v, interrupted %v), verdict %v, want ENOENT", won, interrupted, err)
		}
	})

	t.Run("running body interrupted then completed", func(t *testing.T) {
		started := make(chan struct{})
		never := make(chan struct{})
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Class: ClassWorker,
				Issue: func(ic *IssueContext, _ *Request) Result {
					close(started)
					// The cancel ends this wait; the body then completes
					// before the cancel can win.
					return Result{Err: ic.Ctx.Block(never)}
				},
			},
		}
		req.workerCtx.Store(newRequestWorkerContext(req))
		req.state.Store(reqQueued)
		r.submitWorker(req)
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("the worker body never started")
		}

		won, interrupted := req.tryCancel(ctx, false)
		waitReqDone(t, req)
		if err := cancelVerdict(req, won, interrupted); !linuxerr.Equals(linuxerr.EALREADY, err) {
			t.Fatalf("tryCancel on a running body = (won %v, interrupted %v), verdict %v, want EALREADY", won, interrupted, err)
		}
	})
}

func TestSyncCancelTimeout(t *testing.T) {
	const maxDur = time.Duration(math.MaxInt64)
	tests := []struct {
		name string
		ts   linux.Timespec
		want time.Duration
	}{
		{name: "neg1_minInt64", ts: linux.Timespec{Sec: -1, Nsec: math.MinInt64}, want: 0},
		{name: "neg2_minInt64", ts: linux.Timespec{Sec: -2, Nsec: math.MinInt64}, want: 0},
		{name: "pos1_maxInt64", ts: linux.Timespec{Sec: 1, Nsec: math.MaxInt64}, want: maxDur},
		{name: "negMaxSec_maxInt64", ts: linux.Timespec{Sec: -9223372036, Nsec: math.MaxInt64}, want: 854_775_807 * time.Nanosecond},
		{name: "negMaxSecMinus1_maxInt64", ts: linux.Timespec{Sec: -9223372037, Nsec: math.MaxInt64}, want: 0},
		{name: "pos1_neg2e9", ts: linux.Timespec{Sec: 1, Nsec: -2_000_000_000}, want: 0},
		{name: "neg1_pos2e9", ts: linux.Timespec{Sec: -1, Nsec: 2_000_000_000}, want: time.Second},
		{name: "zero_zero", ts: linux.Timespec{Sec: 0, Nsec: 0}, want: 0},
		{name: "zero_neg1", ts: linux.Timespec{Sec: 0, Nsec: -1}, want: 0},
		{name: "minInt64_maxInt64", ts: linux.Timespec{Sec: math.MinInt64, Nsec: math.MaxInt64}, want: 0},
		{name: "maxInt64_minInt64", ts: linux.Timespec{Sec: math.MaxInt64, Nsec: math.MinInt64}, want: maxDur},
		{name: "maxInt64_maxInt64", ts: linux.Timespec{Sec: math.MaxInt64, Nsec: math.MaxInt64}, want: maxDur},
		{name: "minInt64_minInt64", ts: linux.Timespec{Sec: math.MinInt64, Nsec: math.MinInt64}, want: 0},
		{name: "zero_maxInt64", ts: linux.Timespec{Sec: 0, Nsec: math.MaxInt64}, want: maxDur},
		{name: "nearMax_minus1", ts: linux.Timespec{Sec: 9223372037, Nsec: -145_224_194}, want: maxDur - 1},
		{name: "nearMax_exact", ts: linux.Timespec{Sec: 9223372037, Nsec: -145_224_193}, want: maxDur},
		{name: "nearMax_plus1", ts: linux.Timespec{Sec: 9223372037, Nsec: -145_224_192}, want: maxDur},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := syncCancelTimeout(tc.ts); got != tc.want {
				t.Fatalf("syncCancelTimeout(%+v) = %d (%v), want %d (%v)", tc.ts, got, got, tc.want, tc.want)
			}
		})
	}
}
