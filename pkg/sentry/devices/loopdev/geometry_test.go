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
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// lpStatus runs LOOP_GET_STATUS64 on blk and returns the status that it reports.
func lpStatus(t *testing.T, w *lpWorker, blk *vfs.FileDescription) Info {
	t.Helper()
	out := w.scratch + 1024
	_, err := w.ioctl(blk, LOOP_GET_STATUS64, out)
	lpWant(t, "LOOP_GET_STATUS64", err, nil)
	info, err := ParseInfo(w.get(t, out, InfoSize))
	lpWant(t, "ParseInfo of LOOP_GET_STATUS64", err, nil)
	return info
}

// TestLoopSetDirectIO verifies that LOOP_SET_DIRECT_IO sets and clears the direct I/O flag that
// LOOP_GET_STATUS64 reports, and that the data stays the same, because gvx always does
// buffered I/O.
func TestLoopSetDirectIO(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	data := lpPattern()
	bfd := lpInstall(t, w, lpFile(t, f, "/direct", data))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	_, err := w.ioctl(blk, LOOP_SET_DIRECT_IO, 1)
	lpWant(t, "LOOP_SET_DIRECT_IO 1", err, nil)
	if lpStatus(t, w, blk).Flags&LO_FLAGS_DIRECT_IO == 0 {
		t.Fatalf("LOOP_SET_DIRECT_IO 1 did not set LO_FLAGS_DIRECT_IO in the status")
	}
	got, err := lpPRead(w, blk, 0, 4096)
	lpWant(t, "read with direct I/O set", err, nil)
	if !bytes.Equal(got, data) {
		t.Fatalf("read with direct I/O set returned different bytes")
	}

	_, err = w.ioctl(blk, LOOP_SET_DIRECT_IO, 0)
	lpWant(t, "LOOP_SET_DIRECT_IO 0", err, nil)
	if lpStatus(t, w, blk).Flags&LO_FLAGS_DIRECT_IO != 0 {
		t.Fatalf("LOOP_SET_DIRECT_IO 0 did not clear LO_FLAGS_DIRECT_IO in the status")
	}

	// Any non-zero value sets the flag.
	_, err = w.ioctl(blk, LOOP_SET_DIRECT_IO, 2)
	lpWant(t, "LOOP_SET_DIRECT_IO 2", err, nil)
	if lpStatus(t, w, blk).Flags&LO_FLAGS_DIRECT_IO == 0 {
		t.Fatalf("LOOP_SET_DIRECT_IO 2 did not set LO_FLAGS_DIRECT_IO in the status")
	}

	// A status update keeps the flag.
	lpWant(t, "LOOP_SET_STATUS64", lpSetStatus(t, w, blk, Info{SizeLimit: 2048}), nil)
	if lpStatus(t, w, blk).Flags&LO_FLAGS_DIRECT_IO == 0 {
		t.Fatalf("LOOP_SET_STATUS64 cleared LO_FLAGS_DIRECT_IO")
	}

	// An unbound device gives ENXIO.
	_, err = w.ioctl(blk, LOOP_CLR_FD, 0)
	lpWant(t, "LOOP_CLR_FD", err, nil)
	_, err = w.ioctl(blk, LOOP_SET_DIRECT_IO, 1)
	lpWant(t, "LOOP_SET_DIRECT_IO on an unbound device", err, linuxerr.ENXIO)
}

// TestLoopCopyWidth verifies that a 32-bit result writes only 4 bytes of guest memory.
func TestLoopCopyWidth(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/width", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	for _, c := range []struct {
		name string
		cmd  uint32
		want uint32
	}{
		{"BLKSSZGET", BLKSSZGET, 512},
		{"BLKPBSZGET", BLKPBSZGET, 512},
		{"BLKROGET", BLKROGET, 0},
	} {
		out := w.scratch + 1024
		w.put(t, out, bytes.Repeat([]byte{0xff}, 8))
		_, err := w.ioctl(blk, c.cmd, out)
		lpWant(t, c.name, err, nil)
		got := w.get(t, out, 8)
		if v := binary.LittleEndian.Uint32(got[:4]); v != c.want {
			t.Fatalf("%s wrote %d, want %d", c.name, v, c.want)
		}
		if !bytes.Equal(got[4:], []byte{0xff, 0xff, 0xff, 0xff}) {
			t.Fatalf("%s wrote beyond 4 bytes: % x", c.name, got)
		}
	}
}
