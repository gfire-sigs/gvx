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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// partner is a request whose CQE must follow the CQEs of targets that
// publish from their futex watchers (Section 2.4): an ASYNC_CANCEL that won
// parked futexes, a LINK_TIMEOUT whose master is a parked futex, or the
// LINK_TIMEOUT_UPDATE behind that LINK_TIMEOUT. The last target to publish
// posts the partner's CQE in its own Ring.mu section, right after its own
// CQE, and then finishes the partner without a second CQE.
//
// All fields after req change only under Ring.mu.
type partner struct {
	req *Request
	res Result
	// pending counts the targets that have not published yet, plus one
	// while the issuer of req still holds it (the collection bias).
	pending int32
	// lost counts the targets that a FUTEX_WAKE had taken before the cancel
	// claimed them (W-2). applyLost removes them from res.
	lost int32
}

// applyLost corrects the cancel result of p for its lost targets. ALL and ANY
// return the number of cancelled requests. A cancel of one target gives
// -ENOENT, as Linux v6.18 io_uring/cancel.c:io_cancel_remove does when
// __io_futex_cancel fails, and LINK_TIMEOUT posts the same result.
//
// Precondition: the caller owns p.req, and no target is pending.
func (p *partner) applyLost() {
	if p.lost == 0 {
		return
	}
	args, ok := p.req.args.(*cancelArgs)
	if ok && args.Flags&(linux.IORING_ASYNC_CANCEL_ALL|linux.IORING_ASYNC_CANCEL_ANY) != 0 {
		p.res.Res -= p.lost
	} else {
		p.res = Result{Err: linuxerr.ENOENT}
	}
	p.lost = 0
}

// loseCancel records that a FUTEX_WAKE had taken req before the cancel that
// claimed it. The futex watcher of req calls it before it publishes req.
//
// +checklocksexclude:r.mu
func (r *Ring) loseCancel(req *Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := req.partner; p != nil {
		p.lost++
	}
}

// claim moves p.req to reqCompleting. A parked partner waits in
// reqWaiting; a LINK_TIMEOUT partner stays in reqIssuing, owned by the
// expiry or update that attached it. It fails if a lifecycle cancel
// already completed a parked partner.
func (p *partner) claim() bool {
	return p.req.state.CompareAndSwap(reqWaiting, reqCompleting) ||
		p.req.state.CompareAndSwap(reqIssuing, reqCompleting)
}

// attachPartner makes p the partner of req if req publishes from its futex
// watcher, and reports whether it did. The caller owns req's state.
//
// +checklocksexclude:r.mu
func (r *Ring) attachPartner(req *Request, p *partner) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if req.futexWS == nil {
		return false
	}
	req.partner = p
	p.pending++
	// A fired LINK_TIMEOUT leaves the list, so TIMEOUT_REMOVE no longer
	// matches it (Linux io_link_timeout_fn). Its finalizeCollect destroys
	// the spent timer.
	if ts := p.req.timeout; ts != nil && ts.isLink {
		r.removeLinkTimeoutLocked(p.req)
	}
	return true
}

// postPartnersLocked releases req's hold on its partner. If req was the last
// pending target, it claims the partner and posts its CQE right after req's
// CQE, and does the same for the partner's own partner. The caller finishes
// the returned partners with finishPartners after it unlocks Ring.mu.
//
// +checklocks:r.mu
func (r *Ring) postPartnersLocked(req *Request) (done []*partner, wroteToCQ bool, released int, fired []*Request) {
	p := req.partner
	req.partner = nil
	for p != nil {
		p.pending--
		if p.pending > 0 || !p.claim() {
			break
		}
		p.applyLost()
		pr := p.req
		cqe := resultToCQE(pr.SQE.UserData, p.res)
		wrote, rel, f := r.postResultLocked(pr, p.res, cqe, shouldSkipCQE(pr, p.res, cqe))
		pr.partnerPosted = true
		wroteToCQ = wroteToCQ || wrote
		released += rel
		fired = append(fired, f...)
		done = append(done, p)
		p = pr.partner
		pr.partner = nil
	}
	return done, wroteToCQ, released, fired
}

// finishPartners finishes the partners that postPartnersLocked posted. Each
// finalizeCollect posts no CQE (partnerPosted) and queues its follow-ups and
// drops on out.
func finishPartners(ctx context.Context, done []*partner, fromTimer bool, out *followUpQueue) {
	for _, p := range done {
		p.req.finalizeCollect(ctx, p.res, true, fromTimer, out)
	}
}

// parkedPartnerResult returns res, or a Parked result that hands res to the
// targets of p when some target publishes from its futex watcher.
func parkedPartnerResult(p *partner, res Result) Result {
	if p == nil {
		return res
	}
	p.res = res
	return Result{Parked: true, partner: p}
}

// resolveIssue returns res and true while the issuer still owns req. For
// a partner result it parks req through releaseParked. When armLT is set,
// it first arms req's attached LINK_TIMEOUT, as Linux does for a request
// that goes async; the issuer then completes a taken-back req through
// finalizeCollect, which disarms that timer.
func (req *Request) resolveIssue(ctx context.Context, t *kernel.Task, res Result, armLT bool) (Result, bool) {
	if res.partner == nil {
		return res, true
	}
	if lt := req.linkTimeout; armLT && lt != nil {
		// req already ran. Mark it before arming, so an immediate or early
		// expiry of lt sees a parked partner and posts -EALREADY instead
		// of cancelling req (cancelFromLinkTimeout).
		req.markPartnerParked()
		req.ring.armLinkTimeout(ctx, lt)
	}
	return req.releaseParked(t, res)
}

// markPartnerParked sets partnerParked while the issuer still holds req in
// reqIssuing. Guest cancellation and a LINK_TIMEOUT expiry then skip req,
// which already ran. releaseParked keeps the mark.
//
// +checklocksexclude:req.ring.mu
func (req *Request) markPartnerParked() {
	r := req.ring
	r.mu.Lock()
	req.partnerParked = true
	r.mu.Unlock()
}

// releaseParked drops the issuer's hold on the partner that req's inline
// Issue returned, after the issuer has finished with req. If every target
// already published, the issuer keeps req and completes it with the
// partner's result. Otherwise req parks in reqWaiting on Ring.inflight in
// the same Ring.mu section, and the last target completes it. Guest
// cancellation skips a parked partner, which already ran; lifecycle
// cancellation (task exit, exec, Ring.Release) still completes it.
//
// +checklocksexclude:req.ring.mu
func (req *Request) releaseParked(t *kernel.Task, res Result) (Result, bool) {
	p := res.partner
	r := req.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	p.pending--
	if p.pending == 0 {
		p.applyLost()
		return p.res, true
	}
	if !req.state.CompareAndSwap(reqIssuing, reqWaiting) {
		req.state.CompareAndSwap(reqRunning, reqWaiting)
	}
	req.partnerParked = true
	if req.inRingList.Load() == 0 && !r.closed {
		r.insertInflightLocked(req)
	}
	if t != nil && req.ownerTask == nil {
		req.ownerTask = t
	}
	return Result{}, false
}

// parkedAsPartner reports whether req waits as a parked partner.
//
// +checklocksexclude:req.ring.mu
func (req *Request) parkedAsPartner() bool {
	r := req.ring
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return req.partnerParked
}
