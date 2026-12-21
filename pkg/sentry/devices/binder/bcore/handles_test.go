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
	"errors"
	"math/rand"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// TestHandleModel compares handleSet with a naive search for the lowest free
// handle above 0.
func TestHandleModel(t *testing.T) {
	rnd := rand.New(rand.NewSource(4))
	var s handleSet
	used := make(map[uint32]bool)
	var held []uint32
	for i := range 20000 {
		if len(held) == 0 || rnd.Intn(2) == 0 {
			want := uint32(1)
			for used[want] {
				want++
			}
			got := s.take()
			if got != want {
				t.Fatalf("operation %d: take() = %d, want %d", i, got, want)
			}
			used[got] = true
			held = append(held, got)
			continue
		}
		j := rnd.Intn(len(held))
		h := held[j]
		held[j] = held[len(held)-1]
		held = held[:len(held)-1]
		delete(used, h)
		s.put(h)
	}
}

// TestHandleCost takes 200000 handles, puts them back in random order, and
// takes them again. Each take must return the lowest free handle.
func TestHandleCost(t *testing.T) {
	const count = 200000
	start := time.Now()
	var s handleSet
	for i := uint32(1); i <= count; i++ {
		if got := s.take(); got != i {
			t.Fatalf("take() #%d = %d, want %d", i, got, i)
		}
	}
	for _, i := range rand.New(rand.NewSource(5)).Perm(count) {
		s.put(uint32(i + 1))
	}
	for i := uint32(1); i <= count; i++ {
		if got := s.take(); got != i {
			t.Fatalf("second take() #%d = %d, want %d", i, got, i)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("taking and putting %d handles took %v, want less than 5s", count, d)
	}
}

// TestHandleReuseLowest checks the numbers of the references through the API.
func TestHandleReuseLowest(t *testing.T) {
	e := newNodeEnv()
	n2 := e.addNode(0x300, 0x400)
	n3 := e.addNode(0x500, 0x600)
	for i, n := range []*node{e.n, n2, n3} {
		if r := e.refTo(t, n, true); r.handle != uint32(i+1) {
			t.Fatalf("reference %d has handle %d, want %d", i+1, r.handle, i+1)
		}
	}

	e.d.lock()
	e.client.decRefLocked(2, true)
	e.client.decRefLocked(1, true)
	e.d.unlock()

	for _, want := range []uint32{1, 2, 4} {
		ptr := 0x700 + uint64(want)*0x100
		n := e.addNode(ptr, ptr+1)
		if r := e.refTo(t, n, true); r.handle != want {
			t.Fatalf("new reference has handle %d, want %d", r.handle, want)
		}
	}
}

// TestHandleRollback checks that a reference which fails to start gives its
// number back, and that the manager handle 0 is never put back.
func TestHandleRollback(t *testing.T) {
	e := newNodeEnv()
	// A new node has no weak count and no queued work. A weak reference
	// without a target fails, so the new reference is rolled back.
	fresh := e.addNode(0x300, 0x400)
	e.d.lock()
	r, err := e.client.incRefForNodeLocked(fresh, false, nil)
	e.d.unlock()
	if r != nil || !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("weak reference without target = %v, %v; want nil, EINVAL", r, err)
	}
	if r := e.refTo(t, e.n, true); r.handle != 1 {
		t.Fatalf("reference after the rollback has handle %d, want 1 (the given back number)", r.handle)
	}

	// The manager handle 0 has the same rollback. The next normal reference
	// must still get handle 1, not 0.
	m := newNodeEnv()
	m.d.lock()
	m.d.mgr = m.n
	r, err = m.client.incRefForNodeLocked(m.n, false, nil)
	m.d.unlock()
	if r != nil || !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("manager weak reference without target = %v, %v; want nil, EINVAL", r, err)
	}
	other := m.addNode(0x300, 0x400)
	if r := m.refTo(t, other, true); r.handle != 1 {
		t.Fatalf("reference after the manager rollback has handle %d, want 1", r.handle)
	}
}

// TestHandleManagerZeroDrop checks that dropping the manager handle 0 does not
// put 0 back, so that the next normal reference gets handle 1.
func TestHandleManagerZeroDrop(t *testing.T) {
	e := newNodeEnv()
	e.d.lock()
	e.d.mgr = e.n
	e.d.unlock()
	if r := e.refTo(t, e.n, true); r.handle != 0 {
		t.Fatalf("reference to the manager has handle %d, want 0", r.handle)
	}
	e.d.lock()
	e.client.decRefLocked(0, true)
	e.d.unlock()

	other := e.addNode(0x300, 0x400)
	if r := e.refTo(t, other, true); r.handle != 1 {
		t.Fatalf("reference after the manager drop has handle %d, want 1", r.handle)
	}
}
