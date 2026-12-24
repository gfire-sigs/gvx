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

package vfs_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func assertSerializedInotifyEvent(t *testing.T, raw []byte, wantWD int32, wantMask uint32, wantName string) {
	t.Helper()
	if len(raw) < 16 {
		t.Fatalf("serialized event length = %d, want >= 16", len(raw))
	}
	gotWD := int32(binary.LittleEndian.Uint32(raw[0:4]))
	gotMask := binary.LittleEndian.Uint32(raw[4:8])
	gotCookie := binary.LittleEndian.Uint32(raw[8:12])
	nameLen := int(binary.LittleEndian.Uint32(raw[12:16]))
	if 16+nameLen != len(raw) {
		t.Fatalf("event header nameLen=%d + 16 != slice len %d", nameLen, len(raw))
	}
	gotName := string(bytes.TrimRight(raw[16:16+nameLen], "\x00"))
	if gotWD != wantWD || gotMask != wantMask || gotCookie != 0 || gotName != wantName {
		t.Fatalf("event = (wd=%d, mask=%#x, cookie=%d, name=%q), want (wd=%d, mask=%#x, cookie=0, name=%q)",
			gotWD, gotMask, gotCookie, gotName, wantWD, wantMask, wantName)
	}
}

func TestInotifyReadSmallBufferOnEmptyAndQueuedEvents(t *testing.T) {
	env := newPropTestEnv(t)
	fd, err := vfs.NewInotifyFD(env.ctx, env.vfsObj, linux.O_NONBLOCK)
	if err != nil {
		t.Fatalf("NewInotifyFD: %v", err)
	}
	defer fd.DecRef(env.ctx)

	in, ok := fd.Impl().(*vfs.Inotify)
	if !ok {
		t.Fatalf("fd.Impl() = %T, want *vfs.Inotify", fd.Impl())
	}

	rootVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.popNoFollow("/"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/): %v", err)
	}
	defer rootVD.DecRef(env.ctx)

	wd, err := in.AddWatch(rootVD.Dentry(), linux.IN_CREATE)
	if err != nil || wd <= 0 {
		t.Fatalf("AddWatch(/) = (%d, %v), want (> 0, nil)", wd, err)
	}

	// On an empty queue, any buffer smaller than struct inotify_event must
	// return ErrWouldBlock instead of EINVAL.
	if got := fd.Readiness(linux.EPOLLIN); got != 0 {
		t.Fatalf("empty queue Readiness(EPOLLIN) = %#x, want 0", got)
	}
	for _, size := range []int{0, 1, 4, 15} {
		buf := make([]byte, size)
		n, rErr := fd.Read(env.ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n != 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, rErr) {
			t.Fatalf("empty queue Read(len=%d) = (%d, %v), want (0, ErrWouldBlock)", size, n, rErr)
		}
	}

	createFiles := func(names ...string) {
		t.Helper()
		for _, name := range names {
			f, oErr := env.vfsObj.OpenAt(env.ctx, env.creds, env.popNoFollow("/"+name), &vfs.OpenOptions{
				Flags: linux.O_CREAT | linux.O_RDWR,
				Mode:  0o644,
			})
			if oErr != nil {
				t.Fatalf("OpenAt(%q): %v", name, oErr)
			}
			f.DecRef(env.ctx)
		}
	}

	// Queue two 32-byte events (16-byte header + 16-byte padded name).
	createFiles("alpha", "beta")

	// With events queued, buffers smaller than the first event (32 bytes) must
	// return EINVAL without removing the event or clearing EPOLLIN readiness.
	for _, size := range []int{0, 1, 15, 16, 31} {
		buf := make([]byte, size)
		n, rErr := fd.Read(env.ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n != 0 || !linuxerr.Equals(linuxerr.EINVAL, rErr) {
			t.Fatalf("queued event Read(len=%d) = (%d, %v), want (0, EINVAL)", size, n, rErr)
		}
		if got := fd.Readiness(linux.EPOLLIN); got&linux.EPOLLIN == 0 {
			t.Fatalf("Readiness(EPOLLIN) after EINVAL(len=%d) = %#x, want EPOLLIN set", size, got)
		}
	}

	// A 48-byte buffer fits event 1 (32 bytes) with 16 bytes left over.
	// Read must return event 1 and leave event 2 queued.
	buf1 := make([]byte, 48)
	n1, err := fd.Read(env.ctx, usermem.BytesIOSequence(buf1), vfs.ReadOptions{})
	if err != nil || n1 != 32 {
		t.Fatalf("partial-fit Read(len=48) = (%d, %v), want (32, nil)", n1, err)
	}
	assertSerializedInotifyEvent(t, buf1[:n1], wd, linux.IN_CREATE, "alpha")

	// Event 2 must still trigger EINVAL on a 0-byte read, then drain cleanly.
	if n, rErr := fd.Read(env.ctx, usermem.BytesIOSequence(nil), vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, rErr) {
		t.Fatalf("second queued event Read(len=0) = (%d, %v), want (0, EINVAL)", n, rErr)
	}
	buf2 := make([]byte, 64)
	n2, err := fd.Read(env.ctx, usermem.BytesIOSequence(buf2), vfs.ReadOptions{})
	if err != nil || n2 != 32 {
		t.Fatalf("second event Read(len=64) = (%d, %v), want (32, nil)", n2, err)
	}
	assertSerializedInotifyEvent(t, buf2[:n2], wd, linux.IN_CREATE, "beta")

	// Reading two queued events in a single call returns both (64 bytes).
	createFiles("gamma", "delta")
	batchBuf := make([]byte, 64)
	nb, err := fd.Read(env.ctx, usermem.BytesIOSequence(batchBuf), vfs.ReadOptions{})
	if err != nil || nb != 64 {
		t.Fatalf("batch Read(len=64) = (%d, %v), want (64, nil)", nb, err)
	}
	assertSerializedInotifyEvent(t, batchBuf[0:32], wd, linux.IN_CREATE, "gamma")
	assertSerializedInotifyEvent(t, batchBuf[32:64], wd, linux.IN_CREATE, "delta")

	// Queue is empty again: Readiness is 0 and a 0-byte read returns ErrWouldBlock.
	if got := fd.Readiness(linux.EPOLLIN); got != 0 {
		t.Fatalf("drained queue Readiness(EPOLLIN) = %#x, want 0", got)
	}
	if n, rErr := fd.Read(env.ctx, usermem.BytesIOSequence(nil), vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, rErr) {
		t.Fatalf("drained queue Read(len=0) = (%d, %v), want (0, ErrWouldBlock)", n, rErr)
	}

	// Removing the watch queues a 16-byte nameless IN_IGNORED event.
	// That exercises the exact 15-byte EINVAL vs 16-byte success boundary.
	if err := in.RmWatch(env.ctx, wd); err != nil {
		t.Fatalf("RmWatch(%d): %v", wd, err)
	}
	for _, size := range []int{0, 1, 15} {
		buf := make([]byte, size)
		if n, rErr := fd.Read(env.ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, rErr) {
			t.Fatalf("IN_IGNORED Read(len=%d) = (%d, %v), want (0, EINVAL)", size, n, rErr)
		}
	}
	ignBuf := make([]byte, 16)
	ni, err := fd.Read(env.ctx, usermem.BytesIOSequence(ignBuf), vfs.ReadOptions{})
	if err != nil || ni != 16 {
		t.Fatalf("IN_IGNORED Read(len=16) = (%d, %v), want (16, nil)", ni, err)
	}
	assertSerializedInotifyEvent(t, ignBuf[:ni], wd, linux.IN_IGNORED, "")
}
