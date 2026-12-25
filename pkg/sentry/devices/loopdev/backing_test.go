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

package loopdev

import (
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/usermem"
)

// lpShortEOF is a fake backing whose ReadAt returns three bytes together with io.EOF.
type lpShortEOF struct {
	*fakeBacking
}

// ReadAt implements Backing.ReadAt. It copies "abc" and returns 3 with io.EOF.
func (b *lpShortEOF) ReadAt(ctx context.Context, dst usermem.IOSequence, off int64) (int64, error) {
	n, err := dst.CopyOut(ctx, []byte("abc"))
	if err != nil {
		return int64(n), err
	}
	return int64(n), io.EOF
}

// TestLoopShortReadWithEOF verifies that a read keeps the bytes that the backing returns with
// io.EOF, and that the offset of Read moves by those bytes.
func TestLoopShortReadWithEOF(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	fake := &lpShortEOF{fakeBacking: newFakeBacking(4096, true)}
	if err := reg.Device(0).Configure(f.sctx, fake, Info{}, 0); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	blk := lpBlock(t, f, w, 0)

	got, err := lpPRead(w, blk, 0, 8)
	lpWant(t, "PRead", err, nil)
	if string(got) != "abc" {
		t.Fatalf("PRead returned %q, want \"abc\"", got)
	}

	got, err = lpRead(w, blk, 8)
	lpWant(t, "Read", err, nil)
	if string(got) != "abc" {
		t.Fatalf("Read returned %q, want \"abc\"", got)
	}
	pos, err := lpSeek(w, blk, 0, linux.SEEK_CUR)
	lpWant(t, "SEEK_CUR", err, nil)
	if pos != 3 {
		t.Fatalf("offset after a read of 3 bytes = %d, want 3", pos)
	}

	if err := reg.Device(0).Clear(f.sctx); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if n := fake.releaseCount(); n != 1 {
		t.Fatalf("backing released %d times, want 1", n)
	}
}

// TestLoopConfigureRemoved verifies that a direct Configure of a removed device returns ENXIO,
// and that the caller keeps the backing.
func TestLoopConfigureRemoved(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	ctl := lpControl(t, f, w)

	_, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(8))
	lpWant(t, "ADD 8", err, nil)
	dev := reg.Device(8)
	if dev == nil {
		t.Fatalf("Device(8) is nil after ADD 8")
	}
	_, err = w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(8))
	lpWant(t, "REMOVE 8", err, nil)

	fake := newFakeBacking(4096, true)
	lpWant(t, "Configure of a removed device", dev.Configure(f.sctx, fake, Info{}, 0), linuxerr.ENXIO)
	if dev.Bound() {
		t.Fatalf("a removed device is bound after Configure")
	}
	if n := fake.releaseCount(); n != 0 {
		t.Fatalf("Configure released the backing %d times; the caller keeps it", n)
	}
}
