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

package ext4lite

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

// heldSyncFile is an auFile that can hold one host flush. The flush that
// finds armed set reports its start on entered and waits for release.
type heldSyncFile struct {
	*auFile
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newHeldSyncFile() *heldSyncFile {
	return &heldSyncFile{auFile: newAuFile(nil), entered: make(chan struct{}), release: make(chan struct{})}
}

// Sync implements hostFile.
func (h *heldSyncFile) Sync() error {
	if h.armed.CompareAndSwap(true, false) {
		close(h.entered)
		<-h.release
	}
	return h.auFile.Sync()
}

// TestConcurrentFsyncCallsShareHostFlushes checks the group commit of the
// volume. A snapshot takes every dirty node, so a sync call that waits for the
// flush of another call finds its change in the transaction of the next call.
// The test holds the host flush of the first call until 15 more files are
// dirty. The 16 sync calls then need 2 host flushes: the held one and one for
// the 15 files. The image that a power failure leaves after the last flush
// must hold every file.
func TestConcurrentFsyncCallsShareHostFlushes(t *testing.T) {
	const files = 16
	f := newHeldSyncFile()
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	root := mustRoot(t, v)
	name := func(i int) string { return fmt.Sprintf("f%02d", i) }
	data := func(i int) []byte { return pattern(byte(i+1), blockSize+100*i) }
	create := func(i int) {
		writeAll(t, createChild(t, v, root, name(i), modeRegular|0o644), 0, data(i))
	}
	if err := v.sync(); err != nil {
		t.Fatalf("sync of the empty volume: %v", err)
	}
	f.mu.Lock()
	mark := len(f.log)
	f.mu.Unlock()

	errs := make(chan error, files)
	var calls sync.WaitGroup
	sync1 := func() {
		defer calls.Done()
		errs <- v.sync()
	}
	create(0)
	f.armed.Store(true)
	calls.Add(1)
	go sync1()
	<-f.entered
	// The first call holds flushMu inside its host flush. The other files
	// become dirty now, so no transaction holds them yet.
	for i := 1; i < files; i++ {
		create(i)
	}
	calls.Add(files - 1)
	for i := 1; i < files; i++ {
		go sync1()
	}
	close(f.release)
	calls.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	if n := f.syncsSince(mark); n != 2 {
		t.Errorf("%d sync calls flushed the host file %d times, want 2", files, n)
	}

	f.mu.Lock()
	img := newAuPages()
	last := -1
	for i, op := range f.log {
		if op.kind == auSync {
			last = i
		}
	}
	for i := 0; i <= last; i++ {
		f.log[i].apply(img)
	}
	f.mu.Unlock()
	after, err := mountHostFile(newAuFile(img), VolumeOptions{})
	if err != nil {
		t.Fatalf("mount after the power failure: %v", err)
	}
	afterRoot := mustRoot(t, after)
	for i := range files {
		wantBytes(t, name(i)+" after the power failure", readAll(t, lookupNode(t, after, afterRoot, name(i))), data(i))
	}
}
