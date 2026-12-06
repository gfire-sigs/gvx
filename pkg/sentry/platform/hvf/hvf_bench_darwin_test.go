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

package hvf

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkSwitchSyscall measures one guest SVC round trip through Switch.
// The guest runs SVC and branches back, so every iteration is one exit and
// one entry.
func BenchmarkSwitchSyscall(b *testing.B) {
	plat := newTestPlatform(b)
	g := newGuest(b, plat, insnSVC0, 0x17ffffff) // SVC #0; B .-4
	b.ResetTimer()
	for range b.N {
		sig, _, err := g.switchOnce()
		if err != nil || sig != nil {
			b.Fatalf("Switch = (%v, %v)", sig, err)
		}
	}
}

// BenchmarkSwitchSyscallAfterSentryWork measures one guest SVC round trip when
// the caller works between two Switch calls, as a system call handler does.
// The switch-ns/op metric excludes that work.
func BenchmarkSwitchSyscallAfterSentryWork(b *testing.B) {
	for _, work := range []time.Duration{2 * time.Microsecond, 10 * time.Microsecond, 80 * time.Microsecond} {
		b.Run(fmt.Sprintf("work=%dus", work.Microseconds()), func(b *testing.B) {
			plat := newTestPlatform(b)
			g := newGuest(b, plat, insnSVC0, 0x17ffffff) // SVC #0; B .-4
			freq := readCounterFreq()
			var inSwitch uint64
			b.ResetTimer()
			for range b.N {
				start := readSystemCounter()
				sig, _, err := g.switchOnce()
				inSwitch += readSystemCounter() - start
				if err != nil || sig != nil {
					b.Fatalf("Switch = (%v, %v)", sig, err)
				}
				spinDelay(work)
			}
			b.StopTimer()
			b.ReportMetric(float64(inSwitch)/float64(freq)*1e9/float64(b.N), "switch-ns/op")
		})
	}
}
