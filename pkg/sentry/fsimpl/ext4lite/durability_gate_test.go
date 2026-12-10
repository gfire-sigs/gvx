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
	"context"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/outputgate"
)

// TestOutputAtTheGateStartsTheFlushOfTheVolume connects the output gate of a
// sandbox to a volume, as pkg/gvx does. The promises of the volume get no
// host flush until an output waits at the gate. One flush then covers them
// and releases the output.
func TestOutputAtTheGateStartsTheFlushOfTheVolume(t *testing.T) {
	durabilityLag.Store(int64(time.Hour))
	t.Cleanup(func() { durabilityLag.Store(int64(durabilityMaxLag)) })
	var gate outputgate.Gate
	f := newAuFile(newAuPages())
	v, err := mountHostFile(f, VolumeOptions{Durability: gate.NewSource("data")})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	t.Cleanup(v.stopDurabilityFlusher)
	if v.dur == nil || !v.dur.onDemand {
		t.Fatalf("the volume does not take a source of the gate as an observer that reports outputs")
	}
	root := mustRoot(t, v)
	mark := auMark(f)
	for _, name := range []string{"a", "b", "c"} {
		writeAll(t, createChild(t, v, root, name, modeRegular|0o644), 0, pattern(3, blockSize))
		if err := v.syncGuest(); err != nil {
			t.Fatalf("syncGuest: %v", err)
		}
	}
	time.Sleep(quiet)
	if n := f.syncsSince(mark); n != 0 {
		t.Fatalf("the volume flushed the host file %d times while no output waited", n)
	}
	if gate.Idle() {
		t.Fatalf("the gate is idle while three promises wait")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := gate.WaitNow(ctx); err != nil {
		t.Fatalf("the output got no flush: %v", err)
	}
	if n := f.syncsSince(mark); n != 1 {
		t.Fatalf("the output needed %d host flushes, want 1", n)
	}
	if !gate.Idle() {
		t.Fatalf("the gate is not idle after the flush")
	}
}
