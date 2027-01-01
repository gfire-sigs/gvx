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
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// MinMemoryLimit is the smallest memory limit that ParseMemory accepts. Docker
// uses the same minimum.
const MinMemoryLimit = 6 << 20

// ErrMemoryLimit reports that the guest passed its memory limit and that the
// sandbox killed it.
var ErrMemoryLimit = errors.New("gvx: the guest passed its memory limit")

// memoryUnits maps a unit suffix to its binary multiple, as Docker does.
var memoryUnits = map[string]float64{
	"": 1, "b": 1,
	"k": 1 << 10, "kb": 1 << 10,
	"m": 1 << 20, "mb": 1 << 20,
	"g": 1 << 30, "gb": 1 << 30,
	"t": 1 << 40, "tb": 1 << 40,
}

// ParseMemory parses a memory size such as "512m", "1.5g", or "4194304". The
// units are binary and case-insensitive. A size of zero means no limit and
// returns 0. Any other size below MinMemoryLimit is an error.
func ParseMemory(s string) (int64, error) {
	raw := strings.ToLower(strings.TrimSpace(s))
	if raw == "" {
		return 0, fmt.Errorf("%w: empty memory size", ErrInvalidConfig)
	}
	split := strings.IndexFunc(raw, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	num, unit := raw, ""
	if split >= 0 {
		num, unit = raw[:split], raw[split:]
	}
	mult, ok := memoryUnits[unit]
	if !ok {
		return 0, fmt.Errorf("%w: unknown unit %q in memory size %q (want b, k, m, g, or t)", ErrInvalidConfig, unit, s)
	}
	n, err := strconv.ParseFloat(num, 64)
	if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("%w: invalid memory size %q", ErrInvalidConfig, s)
	}
	bytes := n * mult
	if bytes >= math.MaxInt64 {
		return 0, fmt.Errorf("%w: memory size %q is too large", ErrInvalidConfig, s)
	}
	if n == 0 && !strings.ContainsAny(num, "123456789") {
		return 0, nil
	}
	limit := int64(bytes)
	if limit < MinMemoryLimit {
		return 0, fmt.Errorf("%w: memory size %q is below the minimum of 6m", ErrInvalidConfig, s)
	}
	return limit, nil
}

// ParseCPUs parses a CPU quota such as "1.5" and returns it in thousandths of a
// CPU. A "0" means no limit and returns 0. Any other value must be at least
// 0.001 and at most hostCPUs.
func ParseCPUs(s string, hostCPUs int) (int64, error) {
	raw := strings.TrimSpace(s)
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || f < 0 || math.Signbit(f) || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%w: invalid CPU quota %q", ErrInvalidConfig, s)
	}
	if f == 0 {
		return 0, nil
	}
	if f < 0.001 {
		return 0, fmt.Errorf("%w: CPU quota %q is below 0.001", ErrInvalidConfig, s)
	}
	if hostCPUs <= 0 {
		return 0, fmt.Errorf("%w: CPU quota %q exceeds the %d CPUs of the host", ErrInvalidConfig, s, hostCPUs)
	}
	maxMillis := min(int64(hostCPUs), math.MaxInt64/1000) * 1000
	rounded := math.Round(f * 1000)
	if rounded >= float64(math.MaxInt64) || rounded > float64(maxMillis) {
		return 0, fmt.Errorf("%w: CPU quota %q exceeds the %d CPUs of the host", ErrInvalidConfig, s, hostCPUs)
	}
	millis := int64(rounded)
	if millis <= 0 || millis > maxMillis {
		return 0, fmt.Errorf("%w: CPU quota %q exceeds the %d CPUs of the host", ErrInvalidConfig, s, hostCPUs)
	}
	return millis, nil
}

// guestCPUs returns the number of CPUs that the guest sees for a CPU quota in
// thousandths. A zero quota means every host CPU. The guest sees whole CPUs,
// rounded up, and at least one.
func guestCPUs(quotaMillis int64, hostCPUs int) int {
	hostCPUs = max(1, hostCPUs)
	if quotaMillis <= 0 {
		return hostCPUs
	}
	return min(hostCPUs, max(1, int((quotaMillis+999)/1000)))
}

// memoryGuard stops the guest when its memory use passes a limit. The Sentry
// keeps guest memory in a memory file, and no host mechanism counts that memory
// on every host OS, so the guard compares the Sentry accounting with the limit.
type memoryGuard struct {
	// limit is the largest allowed use in bytes. It must be above zero unless
	// limitFn is set.
	limit uint64
	// limitFn optionally overrides limit dynamically for live resource updates.
	limitFn func() uint64
	// used returns the current use in bytes.
	used func() uint64
	// maxUsed optionally returns an upper bound of the value that used returns
	// after a complete scan. It must be cheap. While the bound does not pass
	// the limit, the guest cannot be over the limit, and the guard replaces its
	// scans with a call of refresh every refreshInterval. Both must be set too.
	maxUsed func() uint64
	// refresh returns the updated total and whether it completed the scan. It
	// can fail for a while, because scans have a rate limit. Readers of the
	// accounting that do not scan, such as sysinfo(2), depend on it.
	refresh func() (uint64, bool)
	// refreshInterval returns the live time between two refreshes.
	refreshInterval func() time.Duration
	// flushScan clears the commit-scan rate limit before the final scan that
	// precedes an idle wait.
	flushScan func()
	// flushDelay reports the remaining commit-scan throttle window before
	// flushScan should run during an idle transition. Deferring the unthrottled
	// flush until the guest stays continuously idle for this window stops
	// periodic timers from bypassing commitScanIntervalRatio.
	flushDelay func() time.Duration
	// idleActivity reports whether all guest tasks are asleep and returns the
	// channel that closes when a task becomes runnable again.
	idleActivity func() (<-chan struct{}, bool)
	// interval is the time between two readings.
	interval time.Duration
	// intervalFn optionally overrides interval dynamically for live tuning updates.
	intervalFn func() time.Duration
	// wakeCh wakes run immediately when the live limit or poll interval changes.
	wakeCh <-chan struct{}
	// kill stops the guest. The guard calls it once.
	kill func()
}

func (g memoryGuard) currentLimit() uint64 {
	if g.limitFn != nil {
		return g.limitFn()
	}
	return g.limit
}

func (g memoryGuard) currentInterval() time.Duration {
	if g.intervalFn != nil {
		if d := g.intervalFn(); d > 0 {
			return d
		}
	}
	if g.interval > 0 {
		return g.interval
	}
	return 250 * time.Millisecond
}

// nextCheck also covers the first poll and live tuning changes, when the
// refresh deadline can precede the regular limit check.
func (g memoryGuard) nextCheck(last time.Time) time.Duration {
	d := g.currentInterval()
	if g.maxUsed != nil {
		until := g.refreshInterval()
		if !last.IsZero() {
			until = max(0, until-time.Since(last))
		}
		d = min(d, until)
	}
	return d
}

// maxUsedPauseRatio limits the CPU share of maxUsed, whose cost grows with the
// number of allocations. The guard waits this many times the duration of a call
// before the next one, as the residency scan of pgalloc does, but not longer than
// maxUsedPauseLimit. A host that stalls during a call then delays the guard only
// for a short time.
const (
	maxUsedPauseRatio = 8
	maxUsedPauseLimit = 100 * time.Millisecond
)

// flushAndCheck completes an unthrottled scan and reports whether the use
// passes the limit.
func (g memoryGuard) flushAndCheck() bool {
	lim := g.currentLimit()
	if lim == 0 {
		return false
	}
	if g.flushScan != nil {
		g.flushScan()
	}
	return g.used() > lim
}

// boundedPoll handles one poll of a guest that cannot be over the limit. It
// refreshes the accounting when lastRefresh is older than refreshInterval. It
// parks while every task is asleep, but without a time limit only after a
// refresh that started in that state, so the accounting of a parked guest is
// complete. The caller must read idleCh and idle before maxUsed: a task that
// allocates later then closes idleCh.
//
// It returns the time until the next poll and whether to kill the guest.
func (g memoryGuard) boundedPoll(ctx context.Context, lastRefresh *time.Time, idleCh <-chan struct{}, idle bool) (next time.Duration, exceeded bool) {
	wait := g.refreshInterval() - time.Since(*lastRefresh)
	refreshed := false
	if wait <= 0 {
		var total uint64
		if total, refreshed = g.refresh(); refreshed {
			// A worker can allocate after maxUsed even while all guest
			// tasks sleep. Don't park with a newly observed overrun.
			if limit := g.currentLimit(); limit != 0 && total > limit {
				return 0, true
			}
			*lastRefresh = time.Now()
		}
		// A throttled scan has no future deadline. Retry at the next
		// polling interval rather than spinning on the expired deadline.
		wait = g.nextCheck(time.Time{})
	}
	if !idle {
		return min(wait, g.currentInterval()), false
	}
	var again <-chan time.Time
	if !refreshed {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		again = timer.C
	}
	select {
	case <-ctx.Done():
		return 0, false
	case <-g.wakeCh:
		exceeded := g.flushAndCheck()
		return g.nextCheck(*lastRefresh), exceeded
	case <-idleCh:
		return g.nextCheck(*lastRefresh), false
	case <-again:
		return 0, false
	}
}

// run reads the use every interval until ctx ends or the use passes the limit.
// It calls kill and returns true in the second case. When every guest task is
// asleep, run completes one unthrottled scan and parks until a task wakes.
// While maxUsed does not pass the limit, boundedPoll replaces these scans.
func (g memoryGuard) run(ctx context.Context) bool {
	timer := time.NewTimer(g.nextCheck(time.Time{}))
	defer timer.Stop()
	var (
		lastRefresh time.Time
		boundPause  time.Duration // The shortest time until the next poll.
	)
	var flushTimer *time.Timer
	defer func() {
		if flushTimer != nil {
			flushTimer.Stop()
		}
	}()
	for {
		lim := g.currentLimit()
		if lim == 0 {
			if g.wakeCh == nil {
				return false
			}
			select {
			case <-ctx.Done():
				return false
			case <-g.wakeCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(0)
				continue
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-g.wakeCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if curLim := g.currentLimit(); curLim > 0 {
				if g.flushScan != nil {
					g.flushScan()
				}
				if g.used() > curLim {
					g.kill()
					return true
				}
			}
			timer.Reset(g.nextCheck(lastRefresh))
		case <-timer.C:
			var (
				idleCh     <-chan struct{}
				wasIdle    bool
				deferFlush time.Duration
			)
			if g.idleActivity != nil {
				idleCh, wasIdle = g.idleActivity()
			}
			var bounded bool
			boundPause = 0
			if g.maxUsed != nil {
				start := time.Now()
				bounded = g.maxUsed() <= g.currentLimit()
				boundPause = min(maxUsedPauseRatio*time.Since(start), maxUsedPauseLimit)
			}
			if bounded {
				next, exceeded := g.boundedPoll(ctx, &lastRefresh, idleCh, wasIdle)
				if exceeded {
					g.kill()
					return true
				}
				timer.Reset(max(next, boundPause))
				continue
			}
			if wasIdle && g.flushScan != nil {
				if g.flushDelay != nil {
					deferFlush = g.flushDelay()
				}
				if deferFlush <= 0 {
					g.flushScan()
				}
			}
			if curLim := g.currentLimit(); curLim > 0 && g.used() > curLim {
				g.kill()
				return true
			}
			if wasIdle {
				if deferFlush > 0 {
					if flushTimer == nil {
						flushTimer = time.NewTimer(deferFlush)
					} else {
						flushTimer.Reset(deferFlush)
					}
					select {
					case <-ctx.Done():
						flushTimer.Stop()
						return false
					case <-g.wakeCh:
						flushTimer.Stop()
						if curLim := g.currentLimit(); curLim > 0 {
							if g.flushScan != nil {
								g.flushScan()
							}
							if g.used() > curLim {
								g.kill()
								return true
							}
						}
						timer.Reset(max(g.nextCheck(lastRefresh), boundPause))
						continue
					case <-idleCh:
						flushTimer.Stop()
						timer.Reset(max(g.nextCheck(lastRefresh), boundPause))
						continue
					case <-flushTimer.C:
						g.flushScan()
						if curLim := g.currentLimit(); curLim > 0 && g.used() > curLim {
							g.kill()
							return true
						}
					}
				}
				select {
				case <-ctx.Done():
					return false
				case <-g.wakeCh:
					if curLim := g.currentLimit(); curLim > 0 {
						if g.flushScan != nil {
							g.flushScan()
						}
						if g.used() > curLim {
							g.kill()
							return true
						}
					}
				case <-idleCh:
				}
				timer.Reset(max(g.nextCheck(lastRefresh), boundPause))
				continue
			}
			timer.Reset(max(g.currentInterval(), boundPause))
		}
	}
}
