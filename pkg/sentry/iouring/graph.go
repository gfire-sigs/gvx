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

// Request graph edges (LC-5).
//
// Once a request is published on Ring.inflight, sweeps and checkpoint scans
// read its linkNext, linkTimeout, futexWS, and futexPaused fields under
// Ring.mu. Every write of these fields after publication therefore holds
// Ring.mu, through the helpers below or inside an existing Ring.mu section.
// Only the goroutine that owns req's state (the issuer, the claim winner, or
// the futex watcher after tryWinCompletionFromWaiting) writes them, so that
// goroutine may read them without Ring.mu.

// takeLinkTimeout detaches and returns req's LINK_TIMEOUT. The caller owns
// req's state.
//
// +checklocksexclude:r.mu
func (r *Ring) takeLinkTimeout(req *Request) *Request {
	lt := req.linkTimeout
	if lt == nil {
		return nil
	}
	r.mu.Lock()
	req.linkTimeout = nil
	r.mu.Unlock()
	return lt
}

// setFutexWatch sets req's futex watcher and pause flag. The caller owns
// req's state. r is nil only for a request without a ring (package tests).
//
// +checklocksexclude:r.mu
func (r *Ring) setFutexWatch(req *Request, ws *futexWatchState, paused bool) {
	if r == nil {
		req.futexWS, req.futexPaused = ws, paused
		return
	}
	r.mu.Lock()
	req.futexWS, req.futexPaused = ws, paused
	r.mu.Unlock()
}

// pauseFutexIfQuiescing detaches req's futex watcher and, while a checkpoint
// quiesce lasts, moves req from reqIssuing to reqWaiting as futexPaused. The
// caller owns req in reqIssuing. paused reports the quiesce read; waited
// reports the state move.
//
// Invariant R-2: the quiesce read, the field writes, and the move to
// reqWaiting share one Ring.mu section. ResumeAfterSave clears the quiesce
// bit before resumeRingActive scans futexPaused under Ring.mu. So either
// that scan runs first and this call sees no quiesce and re-arms req, or
// the scan finds req futexPaused in reqWaiting and claims it. Without the
// shared section, the scan could find req futexPaused in reqIssuing, fail
// its claim, and leave req waiting with no watcher.
//
// +checklocksexclude:r.mu
func (r *Ring) pauseFutexIfQuiescing(req *Request) (paused, waited bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	paused = r.registry != nil && (r.registry.isQuiescing() || r.registry.pool.isAbortingDrops())
	req.futexWS, req.futexPaused = nil, paused
	if paused {
		waited = req.tryWaitFromIssuing()
	}
	return paused, waited
}

// takeFutexWatch detaches req's futex watcher and clears its pause flag,
// and returns the watcher. The caller owns req's state.
//
// +checklocksexclude:r.mu
func (r *Ring) takeFutexWatch(req *Request) *futexWatchState {
	if req.futexWS == nil && !req.futexPaused {
		return nil
	}
	if r == nil {
		ws := req.futexWS
		req.futexWS, req.futexPaused = nil, false
		return ws
	}
	r.mu.Lock()
	ws := req.futexWS
	req.futexWS, req.futexPaused = nil, false
	r.mu.Unlock()
	return ws
}
