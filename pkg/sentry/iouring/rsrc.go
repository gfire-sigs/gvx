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
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// rsrcNode owns one registered file or fixed-buffer entry and tracks its active
// references plus an optional release CQE tag.
//
// +stateify savable
type rsrcNode struct {
	file *vfs.FileDescription
	buf  *fixedBuf
	tag  uint64
	refs atomicbitops.Int64
}

func newFileRsrcNode(file *vfs.FileDescription, tag uint64) *rsrcNode {
	return &rsrcNode{
		file: file,
		tag:  tag,
		refs: atomicbitops.FromInt64(1),
	}
}

func newBufRsrcNode(buf *fixedBuf, tag uint64) *rsrcNode {
	return &rsrcNode{
		buf:  buf,
		tag:  tag,
		refs: atomicbitops.FromInt64(1),
	}
}

func (n *rsrcNode) incRef() {
	n.refs.Add(1)
}

// decRef decrements the reference count and reports whether it reached zero.
func (n *rsrcNode) decRef() bool {
	return n.refs.Add(-1) == 0
}

// postTagCQE posts one zero-result release CQE with UserData set to tag.
//
// A tag CQE has no request, so it reserves its own inflight unit and may then
// wait in the overflow list. MaxInflight therefore bounds the overflow list,
// however often the guest replaces tagged resources without reaping. Without
// a reservation, the CQE goes only into free CQ space. Otherwise the ring
// drops it, as Linux drops a CQE it cannot allocate: cq_overflow counts it,
// and the next blocking wait returns EBADR.
//
// +checklocksexclude:r.mu
func (r *Ring) postTagCQE(tag uint64) bool {
	cqe := linux.IOUringCqe{UserData: tag}
	if r.registry.tryReserveInflight() == nil {
		return r.postCQE(cqe)
	}
	posted, _ := r.postMultishotCQE(cqe)
	if !posted {
		r.noteDroppedCQE()
	}
	return posted
}

// noteDroppedCQE records one dropped CQE in cq_overflow and arms EBADR for
// the next blocking wait.
//
// +checklocksexclude:r.mu
func (r *Ring) noteDroppedCQE() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.cqDropped = true
	r.mem.incCQOverflow()
}

// detachRsrcNode drops one reference on node. When that reference was the
// last, it posts any non-zero tag CQE on r and returns the owned file so the
// caller drops the file reference after releasing ring state.
//
// +checklocksexclude:r.mu
func (r *Ring) detachRsrcNode(node *rsrcNode) (*vfs.FileDescription, bool) {
	if node == nil || !node.decRef() {
		return nil, false
	}
	postedTag := false
	if node.tag != 0 && r != nil {
		postedTag = r.postTagCQE(node.tag)
	}
	f := node.file
	node.file = nil
	if b := node.buf; b != nil {
		node.buf = nil
		b.decRef()
	}
	return f, postedTag
}

// releaseRsrcNodes drops table references on nodes outside all engine locks,
// posting any resulting tag CQEs, waking waiters once, and releasing file
// descriptions through releaseDroppedOne.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) releaseRsrcNodes(ctx context.Context, nodes []*rsrcNode) {
	if len(nodes) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		dropFiles []*vfs.FileDescription
		postedAny bool
	)
	for _, node := range nodes {
		f, posted := r.detachRsrcNode(node)
		if posted {
			postedAny = true
		}
		if f != nil {
			dropFiles = append(dropFiles, f)
		}
	}
	if postedAny {
		r.wakeCQWaiters()
		r.flushEventFDSignal(ctx, false)
	}
	// A dropped file can be the last reference of a lingering socket. Route
	// the drops by the caller's capability: a task drops them inline, and a
	// SQPOLL poller or laneCont caller queues them on laneDrop (LC-7).
	if len(dropFiles) > 0 {
		releaseDroppedOne(ctx, r.registry, poolBase{k: r.k}, droppedRefs{extraFiles: dropFiles})
	}
}
