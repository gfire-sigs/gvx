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

package whpx

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegBatchRemoveInPlace(t *testing.T) {
	b := newRegBatch(8)
	b.add64(x64RegRip, 0x1111)
	b.add64(x64RegInternalActivity, 0)
	b.add64(x64RegCr3, 0x2222)
	b.add64(x64RegInternalActivity, 0)

	if !b.remove(x64RegInternalActivity) {
		t.Fatal("remove(InternalActivity) = false, want true")
	}
	if b.remove(x64RegInternalActivity) {
		t.Fatal("second remove(InternalActivity) = true, want false")
	}
	names, _ := b.view()
	if len(names) != 2 || names[0] != x64RegRip || names[1] != x64RegCr3 {
		t.Fatalf("remaining names = %#x, want [Rip Cr3]", names)
	}
	if b.u64(0) != 0x1111 || b.u64(1) != 0x2222 {
		t.Fatalf("remaining values = (%#x, %#x), want (0x1111, 0x2222)", b.u64(0), b.u64(1))
	}
}

func TestPickIdlePrefersMatchingASID(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 2)

	v0, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	v0.st.valid, v0.st.asID = true, 10
	v1.st.valid, v1.st.asID = true, 20
	p.release(v0)
	p.release(v1)

	got, err := p.acquireForAS(newContext(p), 20)
	if err != nil {
		t.Fatal(err)
	}
	if got != v1 {
		t.Errorf("acquireForAS(20) = VP %d (asID %d), want VP %d (asID 20)", got.index, got.st.asID, v1.index)
	}
	p.release(got)
}

func TestEvictRunsOutsidePlatformMutex(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 2)

	owner := newContext(p)
	thief := newContext(p)
	bystander := newContext(p)

	v0, err := p.acquire(owner)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := p.acquire(bystander)
	if err != nil {
		t.Fatal(err)
	}
	// Put owner's FP state on v0 and mark v0 idle while v1 is also idle.
	owner.fpVP.Store(v0)
	owner.fpWhere.Store(uint32(fpOnVP))
	p.mu.Lock()
	v0.fpOwner = owner
	p.mu.Unlock()
	p.release(v0)
	p.release(v1)

	// Make owner.evictLocked(v0) block inside readFP by stalling getXsave / getRegs.
	inEvict := make(chan struct{})
	releaseEvict := make(chan struct{})
	var blockedOnce atomic.Bool
	blockHook := func(index uint32) error {
		if index == v0.index && blockedOnce.CompareAndSwap(false, true) {
			close(inEvict)
			<-releaseEvict
		}
		return nil
	}
	if p.arm64 {
		fb.getErr = blockHook
	} else {
		// On amd64, v0.xsaveCurrent is false so readFP calls getXsave.
		v0.xsaveCurrent = false
		fb.onGetXsave = blockHook
	}

	// Force thief to pick v0 by giving thief affinity for v0.
	thief.lastVP = v0

	thiefDone := make(chan *vcpu, 1)
	go func() {
		v, err := p.acquire(thief)
		if err != nil {
			t.Errorf("thief acquire: %v", err)
			thiefDone <- nil
			return
		}
		thiefDone <- v
	}()

	select {
	case <-inEvict:
	case <-time.After(5 * time.Second):
		t.Fatal("thief did not enter owner.evictLocked(v0)")
	}

	// While thief is blocked inside readFP(v0), bystander must acquire v1
	// without waiting for p.mu.
	bystanderDone := make(chan *vcpu, 1)
	go func() {
		v, err := p.acquire(bystander)
		if err != nil {
			t.Errorf("bystander acquire: %v", err)
			bystanderDone <- nil
			return
		}
		bystanderDone <- v
	}()

	var gotBystander *vcpu
	select {
	case gotBystander = <-bystanderDone:
	case <-time.After(5 * time.Second):
		close(releaseEvict)
		t.Fatal("bystander blocked on Platform.mu while thief ran evictLocked")
	}
	if gotBystander != v1 {
		t.Errorf("bystander got VP %d, want %d", gotBystander.index, v1.index)
	}
	p.release(gotBystander)

	close(releaseEvict)
	gotThief := <-thiefDone
	if gotThief != v0 {
		t.Fatalf("thief got VP %d, want %d", gotThief.index, v0.index)
	}
	if fpWhere(owner.fpWhere.Load()) != fpSaved {
		t.Errorf("owner fpWhere = %d, want fpSaved", owner.fpWhere.Load())
	}
	p.release(gotThief)
}

func TestKickAndWaitLockFreeEnterLeave(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	v, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(v)

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			v.enter()
			v.leave()
		}
	}()
	for range 200 {
		v.kickAndWait()
	}
	stop.Store(true)
	wg.Wait()
}
