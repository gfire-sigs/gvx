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

package gvx

import (
	"bytes"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// seqnumOf returns the SEQNUM field of an event payload. It returns false when
// the field is missing or is not a decimal number.
func seqnumOf(payload []byte) (uint64, bool) {
	for f := range bytes.SplitSeq(payload, []byte{0}) {
		if v, ok := bytes.CutPrefix(f, []byte("SEQNUM=")); ok {
			n, err := strconv.ParseUint(string(v), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// TestUeventSenderSeqnumRisesUnderConcurrency sends add and remove events from
// eight goroutines. The payloads reach the emit function in the order of their
// sequence numbers, and the numbers run from 1001 without a gap.
func TestUeventSenderSeqnumRisesUnderConcurrency(t *testing.T) {
	vfsObj, sctx, _ := newAndroidTestVFS(t)
	if _, err := loopdev.Register(vfsObj); err != nil {
		t.Fatalf("loopdev.Register: %v", err)
	}
	d := blockdev.Of(vfsObj).Find("loop0")
	if d == nil {
		t.Fatal("loop0 is not a named disk after loopdev.Register")
	}

	var mu sync.Mutex
	var payloads [][]byte
	var calls atomic.Int64
	s := newUeventSenderEmit(func(_ gvcontext.Context, payload []byte) func(gvcontext.Context) {
		// Yield on every other call. A sender that delivers outside its mutex lets
		// another goroutine record first.
		if calls.Add(1)%2 == 1 {
			runtime.Gosched()
		}
		mu.Lock()
		defer mu.Unlock()
		payloads = append(payloads, payload)
		return nil
	})

	const procs, rounds = 8, 100
	var wg sync.WaitGroup
	for range procs {
		wg.Go(func() {
			for range rounds {
				s.send(sctx, d, "add")
				s.send(sctx, d, "remove")
			}
		})
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if want := procs * rounds * 2; len(payloads) != want {
		t.Fatalf("emitted %d events, want %d", len(payloads), want)
	}
	for i, p := range payloads {
		seq, ok := seqnumOf(p)
		if !ok {
			t.Fatalf("event %d (%q) has no decimal SEQNUM", i, p)
		}
		if want := uint64(ueventSeqnumBase + 1 + i); seq != want {
			t.Fatalf("event %d has SEQNUM %d, want %d", i, seq, want)
		}
	}
}

// TestBlockUeventAddAndRemove verifies the exact bytes of the kernel event of
// loop8 for the actions add and remove.
func TestBlockUeventAddAndRemove(t *testing.T) {
	const devpath = "/devices/virtual/block/loop8"
	for _, tc := range []struct {
		action string
		want   string
	}{
		{
			action: "add",
			want: "add@" + devpath + "\x00" +
				"ACTION=add\x00" +
				"DEVPATH=" + devpath + "\x00" +
				"SUBSYSTEM=block\x00" +
				"MAJOR=7\x00" +
				"MINOR=8\x00" +
				"DEVNAME=loop8\x00" +
				"DEVTYPE=disk\x00" +
				"SEQNUM=1001\x00",
		},
		{
			action: "remove",
			want: "remove@" + devpath + "\x00" +
				"ACTION=remove\x00" +
				"DEVPATH=" + devpath + "\x00" +
				"SUBSYSTEM=block\x00" +
				"MAJOR=7\x00" +
				"MINOR=8\x00" +
				"DEVNAME=loop8\x00" +
				"DEVTYPE=disk\x00" +
				"SEQNUM=1001\x00",
		},
	} {
		t.Run(tc.action, func(t *testing.T) {
			got := buildBlockUevent(tc.action, "loop8", 7, 8, 1001)
			if !bytes.Equal(got, []byte(tc.want)) {
				t.Errorf("buildBlockUevent(%q):\n got %q\nwant %q", tc.action, got, tc.want)
			}
		})
	}
}

// TestUeventSenderSeqnumStartsAt1001 verifies that the first event of a sandbox
// has sequence number 1001, and that each sandbox counts on its own.
func TestUeventSenderSeqnumStartsAt1001(t *testing.T) {
	s := newUeventSender(nil)
	if got := s.nextSeqnum(); got != 1001 {
		t.Fatalf("first sequence number = %d, want 1001", got)
	}
	if got := s.nextSeqnum(); got != 1002 {
		t.Fatalf("second sequence number = %d, want 1002", got)
	}
	if got := newUeventSender(nil).nextSeqnum(); got != 1001 {
		t.Fatalf("the first event of a second sandbox = %d, want 1001", got)
	}
}

// TestUeventSenderNilNamespaceSendsNothing verifies that an event of a sandbox
// without a network namespace does nothing and does not panic.
func TestUeventSenderNilNamespaceSendsNothing(t *testing.T) {
	vfsObj, sctx, _ := newAndroidTestVFS(t)
	if _, err := loopdev.Register(vfsObj); err != nil {
		t.Fatalf("loopdev.Register: %v", err)
	}
	d := blockdev.Of(vfsObj).Find("loop0")
	if d == nil {
		t.Fatal("loop0 is not a named disk after loopdev.Register")
	}
	newUeventSender(nil).send(sctx, d, "add")
}

// TestUeventAndroidRegistrationOfLoopDevices verifies that the loop devices and
// the event sender exist only with the Android devices.
func TestUeventAndroidRegistrationOfLoopDevices(t *testing.T) {
	for _, tc := range []struct {
		name           string
		androidDevices bool
	}{
		{"option on registers the loop devices", true},
		{"option off registers no loop device", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj, _, _ := newAndroidTestVFS(t)
			if err := registerKernelVFS(vfsObj, nil, tc.androidDevices); err != nil {
				t.Fatalf("registerKernelVFS: %v", err)
			}
			attachAndroidTestExtension(t, vfsObj, tc.androidDevices)
			if got := loopdev.Of(vfsObj) != nil; got != tc.androidDevices {
				t.Errorf("loop control is registered: %v, want %v", got, tc.androidDevices)
			}
			// Register adds the minors 0 to 7, so the minor 7 shows the loop devices.
			if got := vfsObj.IsDeviceRegistered(vfs.BlockDevice, 7, 7); got != tc.androidDevices {
				t.Errorf("/dev/loop7 is registered: %v, want %v", got, tc.androidDevices)
			}
		})
	}
}
