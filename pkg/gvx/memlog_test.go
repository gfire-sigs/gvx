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
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMemoryLogFormatsFixedValues(t *testing.T) {
	const mib = 1 << 20
	// The file parts add up to FileTotal: 2500 + 10 + 80 + 5 + 3 + 2 = 2600.
	s := memoryLogSample{
		HeapInUse:     100 * mib,
		HeapReleased:  0,
		Stacks:        mib + mib/2,
		Sys:           200 * mib,
		FileTotal:     2600 * mib,
		FileAnonymous: 2500 * mib,
		FileTmpfs:     10 * mib,
		FilePageCache: 80 * mib,
		FileMapped:    5 * mib,
		FileSystem:    3 * mib,
		FileRamdiskfs: 2 * mib,
		// The pgalloc usage is 50 MiB above the file total in this fixture.
		PgallocUsage: 2650 * mib,
	}
	if parts := s.FileAnonymous + s.FileTmpfs + s.FilePageCache + s.FileMapped + s.FileSystem + s.FileRamdiskfs; parts != s.FileTotal {
		t.Fatalf("fixed file parts sum to %d, want FileTotal %d", parts, s.FileTotal)
	}
	const prefix = "gvx memory: go heap in use 100.0 MiB, go heap released 0.0 MiB, go stacks 1.5 MiB, go sys 200.0 MiB; memory file 2600.0 MiB (anonymous 2500.0 MiB, tmpfs 10.0 MiB, page cache 80.0 MiB, mapped 5.0 MiB, system 3.0 MiB, ramdiskfs 2.0 MiB), pgalloc usage "
	for _, tc := range []struct {
		name    string
		unknown bool
		want    string
	}{
		{name: "known", unknown: false, want: prefix + "2650.0 MiB"},
		// The value is ignored when TotalUsage failed.
		{name: "unknown", unknown: true, want: prefix + "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.PgallocUsageUnknown = tc.unknown
			if got := formatMemoryLine(s); got != tc.want {
				t.Errorf("formatMemoryLine() =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

func TestMemoryLogWritesOneLinePerTick(t *testing.T) {
	const mib = 1 << 20
	sample := memoryLogSample{Sys: mib}
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var samples atomic.Int32
	var mu sync.Mutex
	var lines []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		runMemoryLog(ctx, ticks, func() memoryLogSample {
			samples.Add(1)
			return sample
		}, func(line string) {
			mu.Lock()
			lines = append(lines, line)
			mu.Unlock()
		})
	}()

	for range 3 {
		ticks <- time.Time{}
	}
	cancel()
	<-done

	if got := samples.Load(); got != 3 {
		t.Errorf("sample called %d times, want 3", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3", len(lines))
	}
	for i, line := range lines {
		if want := formatMemoryLine(sample); line != want {
			t.Errorf("line %d = %q, want %q", i, line, want)
		}
	}
	select {
	case ticks <- time.Time{}:
		t.Error("the loop still receives ticks after the stop")
	default:
	}
}

func TestMemoryLogStartsNothingBelowDebugLevel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var samples atomic.Int32
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop := startMemoryLog(ctx, false, time.Second, func() memoryLogSample {
			samples.Add(1)
			return memoryLogSample{}
		})
		time.Sleep(10 * time.Second)
		synctest.Wait()
		stop()
		if got := samples.Load(); got != 0 {
			t.Errorf("sample called %d times below the debug level, want 0", got)
		}
	})
}

func TestMemoryLogRunsAtDebugLevelUntilStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var samples atomic.Int32
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop := startMemoryLog(ctx, true, time.Second, func() memoryLogSample {
			samples.Add(1)
			return memoryLogSample{}
		})
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if got := samples.Load(); got != 3 {
			t.Errorf("sample called %d times in 3 s, want 3", got)
		}
		stop()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if got := samples.Load(); got != 3 {
			t.Errorf("sample called %d times in total, want 3: the log ran after stop", got)
		}
	})
}

// TestMemoryLogStopWaitsForSample verifies that the stop function waits for a
// sample in progress. The sandbox destroys the memory file after the stop, so no
// sample may still read it when the stop returns.
func TestMemoryLogStopWaitsForSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(release) })
		defer releaseOnce()
		sample := func() memoryLogSample {
			entered <- struct{}{}
			<-release
			return memoryLogSample{}
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop := startMemoryLog(ctx, true, time.Second, sample)

		time.Sleep(time.Second) // The first tick starts one sample.
		synctest.Wait()
		select {
		case <-entered:
		default:
			t.Fatal("no sample started after the first tick")
		}

		stopped := make(chan struct{})
		go func() {
			stop()
			close(stopped)
		}()
		synctest.Wait()
		select {
		case <-stopped:
			t.Fatal("stop returned while a sample was in progress")
		default:
		}

		releaseOnce()
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("stop did not return after the sample ended")
		}
	})
}

func TestMemoryLogMetricNamesExist(t *testing.T) {
	samples := make([]metrics.Sample, metricCount)
	for i, name := range memoryLogMetricNames {
		samples[i].Name = name
	}
	metrics.Read(samples)
	for i, s := range samples {
		if s.Value.Kind() != metrics.KindUint64 {
			t.Errorf("metric %q has kind %v, want uint64", memoryLogMetricNames[i], s.Value.Kind())
		}
	}
}

func TestMemoryLogFormatsHostValues(t *testing.T) {
	const mib = 1 << 20
	s := memoryLogSample{
		HeapInUse:         100 * mib,
		HeapReleased:      0,
		Stacks:            mib + mib/2,
		Sys:               200 * mib,
		FileTotal:         2600 * mib,
		FileAnonymous:     2500 * mib,
		FileTmpfs:         10 * mib,
		FilePageCache:     80 * mib,
		FileMapped:        5 * mib,
		FileSystem:        3 * mib,
		FileRamdiskfs:     2 * mib,
		PgallocUsage:      2650 * mib,
		HostKnown:         true,
		HostCommitted:     2700 * mib,
		ProcessPrivate:    300 * mib,
		ProcessWorkingSet: 250*mib + mib/2,
	}
	const prefix = "gvx memory: go heap in use 100.0 MiB, go heap released 0.0 MiB, go stacks 1.5 MiB, go sys 200.0 MiB; memory file 2600.0 MiB (anonymous 2500.0 MiB, tmpfs 10.0 MiB, page cache 80.0 MiB, mapped 5.0 MiB, system 3.0 MiB, ramdiskfs 2.0 MiB), pgalloc usage 2650.0 MiB"
	const hostPart = "; host: memory file committed 2700.0 MiB, process private 300.0 MiB, working set 250.5 MiB"
	if got, want := formatMemoryLine(s), prefix+hostPart; got != want {
		t.Errorf("formatMemoryLine() with host values =\n%q\nwant\n%q", got, want)
	}
	// Without host values, the line has no host part.
	s.HostKnown = false
	if got, want := formatMemoryLine(s), prefix; got != want {
		t.Errorf("formatMemoryLine() without host values =\n%q\nwant\n%q", got, want)
	}
}
