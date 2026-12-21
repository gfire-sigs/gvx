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

package virtgpu

import (
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sync"
)

// sharedResource is the device record of one virgl resource on a device whose
// renderer shares resources. The GEM handles of any DRM file and the DMA buffer
// files name the record. It exists only when Device.sharer is set. Without a
// sharing renderer, each handle owns its resource, as before.
//
// Invariants:
//
//   - refs counts the GEM handles in every file and the DMA buffer files. An
//     import adds its reference after the attach request succeeded, and before
//     the new handle is visible. A failed import gives it back. The renderer
//     gets RES_UNREF once, when refs is 0.
//   - holders[c] counts the handles of context c. The renderer has the resource
//     attached to c exactly while holders[c] is above 0. The creating context
//     starts with one handle, because RES_CREATE attached the resource to it.
//   - Every request about the resource goes out while mu is held. So the order
//     of the requests on the wire is the order of the changes of the counts.
//
// Lock order: mu comes before renderFD.gemMu. Code that holds gemMu never takes mu.
type sharedResource struct {
	dev     *Device
	id      uint32
	creator uint32 // context ID of the file that made the resource; RES_UNREF names it
	size    uint64 // guest size
	blob    *blob

	refs atomicbitops.Int64

	mu sync.Mutex
	// +checklocks:mu
	holders map[uint32]int

	// fenceMu guards fences. It is a leaf lock: no code takes another lock
	// while it holds fenceMu.
	fenceMu sync.Mutex
	// fences maps a context ID to the newest fence of an EXECBUFFER of that
	// context that listed a handle of the resource. A WAIT on a handle of any
	// file waits for each fence in it that is not signaled. One context
	// signals its fences in ID order, but two contexts can signal in any order.
	// So one fence for the whole record is not sufficient. A signaled fence
	// leaves the map at the next access, so the map holds at most one fence
	// for each open context.
	// +checklocks:fenceMu
	fences map[uint32]*fence
}

// noteFence records f, the fence of context ctxID, when it is newer than the
// fence on record for that context.
func (r *sharedResource) noteFence(ctxID uint32, f *fence) {
	r.fenceMu.Lock()
	defer r.fenceMu.Unlock()
	r.dropSignaledLocked()
	if old, ok := r.fences[ctxID]; ok && old.id >= f.id {
		return
	}
	if r.fences == nil {
		r.fences = make(map[uint32]*fence)
	}
	r.fences[ctxID] = f
}

// pendingFences returns the fences on record that are not signaled.
func (r *sharedResource) pendingFences() []*fence {
	r.fenceMu.Lock()
	defer r.fenceMu.Unlock()
	r.dropSignaledLocked()
	var out []*fence
	for _, f := range r.fences {
		out = append(out, f)
	}
	return out
}

// dropSignaledLocked removes the signaled fences from the record.
//
// +checklocks:r.fenceMu
func (r *sharedResource) dropSignaledLocked() {
	for c, f := range r.fences {
		if f.signaled.Load() {
			delete(r.fences, c)
		}
	}
}

// newSharedResource returns the record of a resource that creator just made. It
// has one reference, which is the first handle of creator.
func (d *Device) newSharedResource(creator uint32, resID uint32, b *blob, size uint64) *sharedResource {
	r := &sharedResource{
		dev:     d,
		id:      resID,
		creator: creator,
		size:    size,
		blob:    b,
		holders: map[uint32]int{creator: 1},
	}
	r.refs.Store(1)
	return r
}

// ref adds a reference. The caller holds a reference, so the count is above 0.
func (r *sharedResource) ref() {
	r.refs.Add(1)
}

// drop gives back one reference. ctxID is the context of the file whose handle
// is closing, or 0 for a DMA buffer file. The last reference sends RES_UNREF in
// the name of the creator. The last handle of a context sends RES_DETACH while
// other references remain.
func (r *sharedResource) drop(ctxID uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()

	detach := false
	if ctxID != 0 {
		switch n := r.holders[ctxID]; {
		case n <= 0:
			log.Warningf("virtgpu: context %d has no handle of resource %d", ctxID, r.id)
		case n == 1:
			delete(r.holders, ctxID)
			detach = true
		default:
			r.holders[ctxID] = n - 1
		}
	}
	switch n := r.refs.Add(-1); {
	case n < 0:
		// A count below 0 means a bug. Undo the change, so the count never stays negative.
		r.refs.Add(1)
		log.Warningf("virtgpu: resource %d has no reference to drop", r.id)
	case n == 0:
		r.dev.unrefResource(r.creator, r.id)
	case detach:
		r.dev.detachResource(ctxID, r.id)
	}
}

// detachResource sends RES_DETACH and logs any error at debug level only.
func (d *Device) detachResource(ctxID, resID uint32) {
	if err := d.sharer.DetachResource(ctxID, resID); err != nil {
		log.Debugf("virtgpu: detach resource %d from context %d: %v", resID, ctxID, err)
	}
}
