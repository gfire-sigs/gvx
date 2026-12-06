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

//go:build windows

package systrap

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
)

// The two sides of the handoff poll the handoff word for a while before they
// sleep on an event. A sleep costs a kernel call and a wake-up of a thread, which
// takes 10 to 30 microseconds. A window in time keeps that choice the same on
// every host. A window in loop counts did not: one poll of the stub took 18 ns
// on amd64 with a pause instruction and 0.15 ns on arm64 with a yield
// instruction, so the arm64 stub gave up after 0.2 microseconds and nearly every
// round trip used the events (docs/systrap-windows.md, 3.9).

const (
	// defaultStubSpinNs and defaultSentrySpinNs are the windows in nanoseconds.
	// The micro-benchmarks chose them on both hosted runners. A window of 16
	// and 1 microseconds, the time of the first version on amd64, left 5 percent
	// of the round trips on the events. A window of 64 and 8 microseconds left
	// 0.2 percent, and a pipe round trip took 6 times less time on amd64. A
	// window of 256 and 32 microseconds did not improve on it.
	defaultStubSpinNs   = 64_000
	defaultSentrySpinNs = 8_000
	// defaultYieldIntervalNs bounds how long a hot fast-path Sentry goroutine
	// stays on the polling path without passing through the Go scheduler.
	defaultYieldIntervalNs = 1_000_000

	// spinEnv sets both windows in microseconds, as "stub,sentry". A window of
	// 0 means that the side never polls. Tests and the spin sweep use it.
	spinEnv = "GVX_SYSTRAP_SPIN_US"
)

// spinWindows holds the spin and scheduler-yield windows in ticks of the cycle
// counter.
type spinWindows struct {
	stub, sentry, yield uint64
}

// spinTicksPerUs returns the ticks of the cycle counter in one microsecond. The
// stub reads the same counter: the TSC on amd64, and CNTVCT_EL0 on arm64. The
// value comes from three samples of one millisecond against the performance
// counter. The first call takes about three milliseconds.
var spinTicksPerUs = sync.OnceValue(func() float64 {
	freq := float64(sentrytime.CounterFrequencyHz())
	window := uint64(freq / 1000)
	var rates [3]float64
	for i := range rates {
		q0 := sentrytime.ReadCounterTicks()
		c0 := uint64(sentrytime.Rdtsc())
		var q1 uint64
		for q1 = sentrytime.ReadCounterTicks(); q1-q0 < window; q1 = sentrytime.ReadCounterTicks() {
		}
		c1 := uint64(sentrytime.Rdtsc())
		us := float64(q1-q0) * 1e6 / freq
		rates[i] = float64(c1-c0) / us
	}
	slices.Sort(rates[:])
	return rates[1]
})

// spinNow reads the counter that the Sentry window uses.
func spinNow() uint64 { return uint64(sentrytime.Rdtsc()) }

// parseSpinEnv parses "stub,sentry" in microseconds.
func parseSpinEnv(v string) (stubUs, sentryUs float64, err error) {
	parts := strings.Split(v, ",")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%s=%q is not \"stub,sentry\" in microseconds", spinEnv, v)
	}
	var out [2]float64
	for i, part := range parts {
		out[i], err = strconv.ParseFloat(strings.TrimSpace(part), 64)
		if err != nil || out[i] < 0 {
			return 0, 0, fmt.Errorf("%s=%q: %q is not a non-negative number", spinEnv, v, part)
		}
	}
	return out[0], out[1], nil
}

// newSpinWindows returns the windows in ticks for the host CPU count. perUs is
// the tick rate.
func newSpinWindows(perUs float64) (spinWindows, error) {
	return newSpinWindowsForCPUs(perUs, runtime.NumCPU())
}

// newSpinWindowsForCPUs converts the spin and yield windows into ticks for a
// host with numCPU CPUs. One CPU never runs the stub process and the Sentry
// concurrently, so the default spin windows are zero unless GVX_SYSTRAP_SPIN_US
// overrides them explicitly.
func newSpinWindowsForCPUs(perUs float64, numCPU int) (spinWindows, error) {
	var stubUs, sentryUs float64
	if v := os.Getenv(spinEnv); v != "" {
		var err error
		if stubUs, sentryUs, err = parseSpinEnv(v); err != nil {
			return spinWindows{}, err
		}
	} else if numCPU >= 2 {
		stubUs = float64(defaultStubSpinNs) / 1000
		sentryUs = float64(defaultSentrySpinNs) / 1000
	}
	var yieldTicks uint64
	if perUs > 0 {
		yieldTicks = max(uint64(float64(defaultYieldIntervalNs)/1000*perUs), 1)
	}
	return spinWindows{
		stub:   uint64(stubUs * perUs),
		sentry: uint64(sentryUs * perUs),
		yield:  yieldTicks,
	}, nil
}
