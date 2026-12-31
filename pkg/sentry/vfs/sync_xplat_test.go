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

package vfs

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
)

// syncCounter is a file system that counts its Sync calls.
type syncCounter struct {
	FilesystemImpl
	n int
}

func (f *syncCounter) Sync(context.Context) error { f.n++; return nil }

// skippingCounter also implements SyncSkipper.
type skippingCounter struct {
	syncCounter
	skip bool
}

func (f *skippingCounter) SkipSync() bool { return f.skip }

func TestSyncAllFilesystemsLeavesOutSkippers(t *testing.T) {
	ctx := context.Background()
	var vfsObj VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	disk, overlay, other := &syncCounter{}, &skippingCounter{skip: true}, &skippingCounter{}
	for _, impl := range []FilesystemImpl{disk, overlay, other} {
		new(Filesystem).Init(&vfsObj, nil, impl)
	}
	if err := vfsObj.SyncAllFilesystems(ctx); err != nil {
		t.Fatal(err)
	}
	if disk.n != 1 || overlay.n != 0 || other.n != 1 {
		t.Errorf("Sync calls: disk %d, skipped %d, not skipped %d; want 1, 0, 1", disk.n, overlay.n, other.n)
	}
}
