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

//go:build darwin && arm64

package gvx

import (
	"os"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/platform/hvf"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
)

func TestHVFRealPlatformBootClocksMatchGuestCounterDomain(t *testing.T) {
	plat, err := hvf.New()
	if err != nil {
		if os.Getenv("GVX_ALLOW_NO_HYPERVISOR") == "1" {
			t.Skipf("no hypervisor on this host: %v", err)
		}
		t.Fatalf("hvf.New: %v", err)
	}
	defer func() {
		if err := plat.Close(); err != nil {
			t.Errorf("hvf.Close: %v", err)
		}
	}()

	if !plat.SupportsHostVDSO() {
		t.Fatal("hvf.Platform.SupportsHostVDSO() = false on real host, want true")
	}
	if _, ok := any(plat).(sentrytime.GuestCounterDomain); !ok {
		t.Fatal("hvf.Platform does not implement sentrytime.GuestCounterDomain")
	}
	if _, ok := any(plat).(sentrytime.GuestCounterReader); !ok {
		t.Fatal("hvf.Platform does not implement sentrytime.GuestCounterReader")
	}

	sb := &Sandbox{plat: plat}
	clocks := sb.clocksForPlatform(sb.newBootClocks())
	if _, isNoVDSO := clocks.(noVDSOClocks); isNoVDSO {
		t.Fatal("clocksForPlatform suppressed VDSO for calibrated hvf.Platform")
	}

	guestBefore, ok := plat.GuestCycles()
	if !ok {
		t.Fatal("plat.GuestCycles() = false before Update")
	}
	res := clocks.Update(true)
	guestAfter, ok := plat.GuestCycles()
	if !ok {
		t.Fatal("plat.GuestCycles() = false after Update")
	}
	if !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("Update(true) not ready on arm64 HVF: %+v", res)
	}
	// Published BaseCycles must match the guest CNTVCT_EL0 domain (mach_absolute_time),
	// never host CNTPCT_EL0 ahead by host sleep duration.
	const slack = 24_000 // 1 ms at 24 MHz.
	if int64(res.Monotonic.BaseCycles) < guestBefore-slack || int64(res.Monotonic.BaseCycles) > guestAfter+slack {
		t.Fatalf("Monotonic BaseCycles = %d, outside GuestCycles [%d, %d]",
			res.Monotonic.BaseCycles, guestBefore, guestAfter)
	}
	if int64(res.Realtime.BaseCycles) < guestBefore-slack || int64(res.Realtime.BaseCycles) > guestAfter+slack {
		t.Fatalf("Realtime BaseCycles = %d, outside GuestCycles [%d, %d]",
			res.Realtime.BaseCycles, guestBefore, guestAfter)
	}

	refBefore := sentrytime.MonotonicNanoseconds()
	gotMono, err := clocks.GetTime(sentrytime.Monotonic)
	refAfter := sentrytime.MonotonicNanoseconds()
	if err != nil {
		t.Fatalf("GetTime(Monotonic): %v", err)
	}
	const timeTol = int64(25 * time.Millisecond)
	if gotMono < refBefore-timeTol || gotMono > refAfter+timeTol {
		t.Fatalf("GetTime(Monotonic) = %d, outside host CLOCK_UPTIME_RAW [%d, %d]",
			gotMono, refBefore, refAfter)
	}
}
