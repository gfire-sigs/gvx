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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
)

// TestLoopEventOrder runs eight workers that add and remove the devices 8 to
// 10 at the same time. The recorded events of each device must alternate between
// add and remove, starting with add. So every remove follows its add, and every
// successful call sends exactly one event.
func TestLoopEventOrder(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)

	var mu sync.Mutex
	var events []string
	blockdev.Of(f.vfsObj).SetEventSender(func(_ context.Context, d *blockdev.Device, action string) {
		if action == "add" {
			// Yield before the add is recorded, so that a remove of another worker
			// can record first when no lock orders the events.
			runtime.Gosched()
		}
		mu.Lock()
		defer mu.Unlock()
		events = append(events, action+" "+d.Name)
	})

	const procs, rounds = 8, 60
	ctl := lpControl(t, f, f.a)
	workers := make([]*lpWorker, procs)
	for i := range workers {
		workers[i] = f.newWorker(t)
	}
	var adds, removes atomic.Int64
	var wg sync.WaitGroup
	for i, w := range workers {
		wg.Go(func() {
			for k := range rounds {
				n := int64(8 + (i+k)%3)
				if _, err := w.ioctl(ctl, LOOP_CTL_ADD, lpVal(n)); err == nil {
					adds.Add(1)
				}
				if _, err := w.ioctl(ctl, LOOP_CTL_REMOVE, lpVal(n)); err == nil {
					removes.Add(1)
				}
			}
		})
	}
	wg.Wait()

	if adds.Load() == 0 || removes.Load() == 0 {
		t.Fatalf("adds = %d, removes = %d; the test needs both", adds.Load(), removes.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if want := adds.Load() + removes.Load(); int64(len(events)) != want {
		t.Fatalf("recorded %d events, want %d (one per successful add or remove)", len(events), want)
	}
	present := make(map[string]bool)
	for i, e := range events {
		action, name, _ := strings.Cut(e, " ")
		switch action {
		case "add":
			if present[name] {
				t.Fatalf("event %d: %q while the device is present", i, e)
			}
			present[name] = true
		case "remove":
			if !present[name] {
				t.Fatalf("event %d: %q before its add", i, e)
			}
			present[name] = false
		default:
			t.Fatalf("event %d: unexpected event %q", i, e)
		}
	}
}
