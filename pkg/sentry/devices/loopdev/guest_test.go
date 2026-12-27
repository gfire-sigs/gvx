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
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
)

// TestLoopBadGuestAddress verifies that each ioctl that copies guest memory returns EFAULT
// for an unmapped address, and that the failed call changes no state.
func TestLoopBadGuestAddress(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	// The fixture maps only its scratch pages, so address 0 is not mapped.
	const bad = hostarch.Addr(0)
	bfd := lpInstall(t, w, lpFile(t, f, "/bad", lpPattern()))
	blk := lpBlock(t, f, w, 0)

	// LOOP_CONFIGURE reads loop_config at bad. The device stays unbound.
	_, err := w.ioctl(blk, LOOP_CONFIGURE, bad)
	lpWant(t, "LOOP_CONFIGURE at an unmapped address", err, linuxerr.EFAULT)
	if reg.Device(0).Bound() {
		t.Fatalf("LOOP_CONFIGURE at an unmapped address bound device 0")
	}

	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{Offset: 512}), nil)

	// LOOP_GET_STATUS64 writes loop_info64 at bad.
	_, err = w.ioctl(blk, LOOP_GET_STATUS64, bad)
	lpWant(t, "LOOP_GET_STATUS64 at an unmapped address", err, linuxerr.EFAULT)

	// LOOP_SET_STATUS64 reads loop_info64 at bad. The offset stays 512.
	_, err = w.ioctl(blk, LOOP_SET_STATUS64, bad)
	lpWant(t, "LOOP_SET_STATUS64 at an unmapped address", err, linuxerr.EFAULT)
	st, err := reg.Device(0).Status(f.sctx)
	lpWant(t, "Status", err, nil)
	if st.Offset != 512 {
		t.Fatalf("LOOP_SET_STATUS64 at an unmapped address changed the offset to %d", st.Offset)
	}

	// The geometry ioctls write their results at bad.
	for _, c := range []struct {
		name string
		cmd  uint32
	}{
		{"BLKGETSIZE", BLKGETSIZE},
		{"BLKGETSIZE64", BLKGETSIZE64},
		{"BLKROGET", BLKROGET},
		{"BLKSSZGET", BLKSSZGET},
		{"BLKPBSZGET", BLKPBSZGET},
		{"BLKRAGET", BLKRAGET},
	} {
		_, err := w.ioctl(blk, c.cmd, bad)
		lpWant(t, c.name+" at an unmapped address", err, linuxerr.EFAULT)
	}

	// BLKROSET reads an integer at bad. The read-only state stays unchanged.
	_, err = w.ioctl(blk, BLKROSET, bad)
	lpWant(t, "BLKROSET at an unmapped address", err, linuxerr.EFAULT)
	if reg.Device(0).ReadOnly() {
		t.Fatalf("BLKROSET at an unmapped address set the read-only state")
	}
}
