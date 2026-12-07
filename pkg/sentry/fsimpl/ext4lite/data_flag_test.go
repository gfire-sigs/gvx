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
	"errors"
	"testing"
)

// writeHeldFile is a hostFile that holds a write inside the host call.
type writeHeldFile struct {
	*auFile
	entered chan struct{}
	release chan struct{}
}

// WriteAt implements io.WriterAt.
func (w *writeHeldFile) WriteAt(p []byte, off int64) (int, error) {
	close(w.entered)
	<-w.release
	return w.auFile.WriteAt(p, off)
}

// TestDataFlagSurvivesAFlushThatRacesWithTheWrite checks the flag that tells a
// sync call that file data waits for a host flush. A host flush starts and
// ends while a write is inside its host call. The flush does not cover the
// write, so the flag must be set when the write returns. Without the flag, a
// sync call after the write skips the host flush.
func TestDataFlagSurvivesAFlushThatRacesWithTheWrite(t *testing.T) {
	inner := &writeHeldFile{auFile: newAuFile(nil), entered: make(chan struct{}), release: make(chan struct{})}
	tf := &trackedFile{hostFile: inner, v: &volume{}}
	done := make(chan error, 1)
	go func() {
		_, err := tf.WriteAt(make([]byte, blockSize), 0)
		done <- err
	}()
	<-inner.entered
	if err := tf.Sync(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	close(inner.release)
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !tf.dataDirty.Load() {
		t.Errorf("the data flag is clear after a write that no host flush covers")
	}
}

// TestSyncAfterAFailedHostFlushFlushesAgain checks the sync call that follows
// a failed host flush of file data. The failed flush covers no write, so the
// next call must flush the host file. A call that returns without a flush
// would report data as durable that the host never flushed.
func TestSyncAfterAFailedHostFlushFlushesAgain(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	n := createChild(t, v, mustRoot(t, v), "data", modeRegular|0o644)
	writeAll(t, n, 0, pattern(1, blockSize))
	if err := v.sync(); err != nil {
		t.Fatalf("sync of the new file: %v", err)
	}
	// The write goes to a block that the file already owns, so no metadata
	// changes and the next sync call has no transaction.
	n.mu.RLock()
	off := int64(n.exts[0].pblk) * blockSize
	n.mu.RUnlock()
	if _, err := v.hf.WriteAt(pattern(2, blockSize), off); err != nil {
		t.Fatalf("write of file data: %v", err)
	}

	f.mu.Lock()
	mark := len(f.log)
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync {
			return errAuInjected
		}
		return nil
	}
	f.mu.Unlock()
	if err := v.sync(); !errors.Is(err, errAuInjected) {
		t.Fatalf("sync with a failing host flush = %v, want the injected failure", err)
	}
	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	if err := v.sync(); err != nil {
		t.Fatalf("sync after the failure: %v", err)
	}
	if got := f.syncsSince(mark); got != 1 {
		t.Errorf("the sync call after a failed host flush flushed the host file %d times, want 1", got)
	}
}
