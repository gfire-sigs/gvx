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

package bcore

import (
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// Item is one step of a read. The glue writes its bytes, or it finishes its
// delivery.
type Item struct {
	Bytes    []byte    // complete return commands; empty when Delivery is set
	Delivery *Delivery // a transaction that the glue must finish
	Stop     bool      // the read ends after this item
}

// newNodeLocked creates a node of p and stores it in p.nodes. It expects the lock.
func newNodeLocked(p *Proc, ptr, cookie uint64, flags uint32) *node {
	n := &node{
		d:         p.d,
		p:         p,
		ptr:       ptr,
		cookie:    cookie,
		refs:      make(map[*ref]struct{}),
		acceptFDs: flags&linux.FLAT_BINDER_FLAG_ACCEPTS_FDS != 0,
		txnSecCtx: flags&linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX != 0,
	}
	p.nodes[ptr] = n
	if i, found := slices.BinarySearch(p.nodePtrs, ptr); !found {
		p.nodePtrs = slices.Insert(p.nodePtrs, i, ptr)
	}
	return n
}

// inc adds one count. target gets the node work, or it is nil.
func (n *node) inc(strong, internal bool, target func(work)) error {
	if strong {
		if internal {
			if target == nil && n.internalStrong == 0 && !(n == n.d.mgr && n.hasStrong) {
				return linuxerr.EINVAL
			}
			n.internalStrong++
		} else {
			n.localStrong++
		}
		if !n.hasStrong && target != nil {
			n.unqueue()
			target(work{kind: workNode, node: n})
		}
		return nil
	}
	tell := !n.hasWeak && n.q == nil
	if tell && target == nil {
		return linuxerr.EINVAL
	}
	if !internal {
		n.localWeak++
	}
	if tell {
		target(work{kind: workNode, node: n})
	}
	return nil
}

// dec removes one count. A count never goes below 0.
func (n *node) dec(strong, internal bool) {
	if strong {
		c := &n.localStrong
		if internal {
			c = &n.internalStrong
		}
		if *c > 0 {
			*c--
		}
		if n.internalStrong > 0 || n.localStrong > 0 {
			return
		}
	} else {
		if !internal && n.localWeak > 0 {
			n.localWeak--
		}
		if n.localWeak > 0 || len(n.refs) > 0 {
			return
		}
	}
	n.settle()
}

// settle tells the owner about the change, or frees the node.
func (n *node) settle() {
	if n.p != nil && (n.hasStrong || n.hasWeak) {
		if n.q == nil {
			n.p.enqueue(work{kind: workNode, node: n})
		}
		return
	}
	if len(n.refs) == 0 && n.internalStrong == 0 && n.localStrong == 0 && n.localWeak == 0 {
		n.unqueue()
		n.forget()
	}
}

// forget removes n from its process. Another node can have the same pointer,
// so the entry is removed only when it still names n.
func (n *node) forget() {
	if n.p != nil && n.p.nodes[n.ptr] == n {
		delete(n.p.nodes, n.ptr)
		if i, found := slices.BinarySearch(n.p.nodePtrs, n.ptr); found {
			n.p.nodePtrs = slices.Delete(n.p.nodePtrs, i, i+1)
		}
	}
}

// unqueue removes the node work of n from its queue, if it has one.
func (n *node) unqueue() {
	if n.q != nil {
		n.q.removeNode(n)
	}
}

// refForLocked returns the reference of p to n, and creates it when none
// exists. The handle is 0 when n is the context manager and p.refs[0] is
// free. Any other handle is the lowest free number above 0. It expects the
// lock.
func (p *Proc) refForLocked(n *node) *ref {
	if r, ok := p.refByNode[n]; ok {
		return r
	}
	var h uint32
	if n != p.d.mgr || p.refs[0] != nil {
		h = p.handles.take()
	}
	r := &ref{p: p, n: n, handle: h}
	p.refs[h] = r
	p.refByNode[n] = r
	n.refs[r] = struct{}{}
	return r
}

// incRefForNodeLocked returns the reference of p to n, and adds one count of
// the given kind. When that count is 0, it calls n.inc with target. A
// reference that this call creates is removed again when n.inc fails. It
// expects the lock.
func (p *Proc) incRefForNodeLocked(n *node, strong bool, target func(work)) (*ref, error) {
	_, existed := p.refByNode[n]
	r := p.refForLocked(n)
	count := &r.weak
	if strong {
		count = &r.strong
	}
	if *count == 0 {
		if err := n.inc(strong, true, target); err != nil {
			if !existed {
				delete(p.refs, r.handle)
				delete(p.refByNode, n)
				delete(n.refs, r)
				if r.handle != 0 {
					p.handles.put(r.handle)
				}
			}
			return nil, err
		}
	}
	*count++
	return r, nil
}

// incRefLocked adds one count of the given kind to the existing reference r.
// When that count is 0, it calls r.n.inc with no target. It expects the lock.
func (p *Proc) incRefLocked(r *ref, strong bool) error {
	count := &r.weak
	if strong {
		count = &r.strong
	}
	if *count == 0 {
		if err := r.n.inc(strong, true, nil); err != nil {
			return err
		}
	}
	*count++
	return nil
}

// decRefLocked removes one count of the given kind from the reference with
// the handle. It does nothing without a reference or with a count of 0. It
// expects the lock.
func (p *Proc) decRefLocked(handle uint32, strong bool) {
	r, ok := p.refs[handle]
	if !ok {
		return
	}
	if strong {
		if r.strong == 0 {
			return
		}
		r.strong--
		if r.strong == 0 {
			r.n.dec(true, true)
		}
	} else {
		if r.weak == 0 {
			return
		}
		r.weak--
	}
	if r.strong == 0 && r.weak == 0 {
		p.dropRefLocked(r)
	}
}

// dropRefLocked removes the reference r from p and from its node. It gives
// the handle of r back, unless the handle is 0. It removes the counts of r,
// and it removes the death of r from its queue and from p.delivered. It
// expects the lock.
func (p *Proc) dropRefLocked(r *ref) {
	if p.refs[r.handle] != r {
		return
	}
	delete(p.refs, r.handle)
	delete(p.refByNode, r.n)
	delete(r.n.refs, r)
	if r.handle != 0 {
		p.handles.put(r.handle)
	}
	if r.strong > 0 {
		r.n.dec(true, true)
	}
	r.n.dec(false, true)
	r.strong, r.weak = 0, 0
	if dt := r.death; dt != nil {
		if dt.q != nil {
			dt.q.removeDeath(dt)
		}
		if i := slices.Index(p.delivered, dt); i >= 0 {
			p.delivered = slices.Delete(p.delivered, i, i+1)
		}
		r.death = nil
	}
}

// nodeItemLocked returns the commands that tell the owner of n about the new
// state of n. It returns nil when no command is necessary. It expects the lock.
func (t *Thread) nodeItemLocked(n *node) *Item {
	c := n.updateOwnerLocked()
	var b []byte
	if c.gainWeak {
		b = append(b, encodePtrCookie(uint32(linux.BR_INCREFS), n.ptr, n.cookie)...)
	}
	if c.gainStrong {
		b = append(b, encodePtrCookie(uint32(linux.BR_ACQUIRE), n.ptr, n.cookie)...)
	}
	if c.loseStrong {
		b = append(b, encodePtrCookie(uint32(linux.BR_RELEASE), n.ptr, n.cookie)...)
	}
	if c.loseWeak {
		b = append(b, encodePtrCookie(uint32(linux.BR_DECREFS), n.ptr, n.cookie)...)
	}
	if len(b) == 0 {
		return nil
	}
	return &Item{Bytes: b}
}

// ownerChange says which references the owner of a node gains and loses.
type ownerChange struct {
	gainWeak, gainStrong bool
	loseStrong, loseWeak bool
}

// updateOwnerLocked compares the counts of n with the references that the owner
// has. It records the new references of the owner in n, and it returns the
// difference. A gained reference holds one local count until the owner confirms
// it. A node without a count leaves its process. It expects the lock.
func (n *node) updateOwnerLocked() ownerChange {
	strong := n.internalStrong > 0 || n.localStrong > 0
	weak := len(n.refs) > 0 || n.localWeak > 0 || strong
	c := ownerChange{
		gainWeak:   weak && !n.hasWeak,
		gainStrong: strong && !n.hasStrong,
		loseStrong: !strong && n.hasStrong,
		loseWeak:   !weak && n.hasWeak,
	}
	if c.gainWeak {
		n.hasWeak, n.pendingWeak = true, true
		n.localWeak++
	}
	if c.gainStrong {
		n.hasStrong, n.pendingStrong = true, true
		n.localStrong++
	}
	if c.loseStrong {
		n.hasStrong = false
	}
	if c.loseWeak {
		n.hasWeak = false
	}
	if !weak && !strong {
		n.forget()
	}
	return c
}
