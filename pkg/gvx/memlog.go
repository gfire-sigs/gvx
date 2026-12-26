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
	"fmt"
	"runtime/metrics"
	"time"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// memoryLogInterval is the time between two memory lines of the Sentry log.
const memoryLogInterval = 30 * time.Second

// Indexes of the runtime metrics that one memory line reads.
const (
	metricHeapObjects = iota
	metricHeapReleased
	metricHeapStacks
	metricOSStacks
	metricTotal
	metricCount
)

// memoryLogMetricNames names the runtime metrics of one memory line. Each
// index is one of the metric constants. See runtime/metrics for each meaning.
var memoryLogMetricNames = [metricCount]string{
	metricHeapObjects:  "/memory/classes/heap/objects:bytes",
	metricHeapReleased: "/memory/classes/heap/released:bytes",
	metricHeapStacks:   "/memory/classes/heap/stacks:bytes",
	metricOSStacks:     "/memory/classes/os-stacks:bytes",
	metricTotal:        "/memory/classes/total:bytes",
}

// memoryLogSample holds the values of one memory line. Each value is in bytes.
type memoryLogSample struct {
	// HeapInUse is the Go heap of live and not yet swept objects.
	HeapInUse uint64
	// HeapReleased is the Go heap memory returned to the operating system.
	HeapReleased uint64
	// Stacks is the Go stack memory, from the heap and from the operating system.
	Stacks uint64
	// Sys is all memory that the Go runtime maps.
	Sys uint64
	// FileTotal is the committed memory of the memory file of the kernel.
	FileTotal uint64
	// FileAnonymous is the anonymous part of FileTotal.
	FileAnonymous uint64
	// FileTmpfs is the tmpfs part of FileTotal.
	FileTmpfs uint64
	// FilePageCache is the page cache part of FileTotal.
	FilePageCache uint64
	// FileMapped is the mapped part of FileTotal.
	FileMapped uint64
	// FileSystem is the system part of FileTotal.
	FileSystem uint64
	// FileRamdiskfs is the ramdiskfs part of FileTotal.
	FileRamdiskfs uint64
	// PgallocUsage is the usage of the memory file from pgalloc TotalUsage. On
	// Linux and macOS it is the allocated blocks of the backing file, which is a
	// host measure. On Windows it is the known committed span of the accounting,
	// not a host query. The value is valid only when PgallocUsageUnknown is false.
	// HostCommitted gives the host value on Windows.
	PgallocUsage uint64
	// PgallocUsageUnknown reports that TotalUsage returned an error.
	PgallocUsageUnknown bool
	// HostKnown reports that HostCommitted, ProcessPrivate, and
	// ProcessWorkingSet hold host values. Only Windows sets it.
	HostKnown bool
	// HostCommitted is the memory of the memory file that the host reports as
	// committed. It includes reset pages that keep their commit charge.
	HostCommitted uint64
	// ProcessPrivate is the private commit charge of the host process.
	ProcessPrivate uint64
	// ProcessWorkingSet is the working set of the host process.
	ProcessWorkingSet uint64
}

// memoryLogSampler returns a function that reads one memory line for mf. The
// Go metrics do not stop the world. The function reuses its buffer, so call it
// from one goroutine only.
func memoryLogSampler(mf *pgalloc.MemoryFile) func() memoryLogSample {
	var rt [metricCount]metrics.Sample
	for i, name := range memoryLogMetricNames {
		rt[i].Name = name
	}
	return func() memoryLogSample {
		metrics.Read(rt[:])
		// The update is best effort, as in the memory guard.
		_ = mf.UpdateUsage(nil)
		stats, total := mf.Accounting().Copy()
		pgUsage, pgErr := mf.TotalUsage()
		s := memoryLogSample{
			HeapInUse:           metricBytes(rt[metricHeapObjects]),
			HeapReleased:        metricBytes(rt[metricHeapReleased]),
			Stacks:              metricBytes(rt[metricHeapStacks]) + metricBytes(rt[metricOSStacks]),
			Sys:                 metricBytes(rt[metricTotal]),
			FileTotal:           total,
			FileAnonymous:       stats.Anonymous,
			FileTmpfs:           stats.Tmpfs,
			FilePageCache:       stats.PageCache,
			FileMapped:          stats.Mapped,
			FileSystem:          stats.System,
			FileRamdiskfs:       stats.Ramdiskfs,
			PgallocUsage:        pgUsage,
			PgallocUsageUnknown: pgErr != nil,
		}
		if hostCommitted, hostPrivate, hostWorkingSet, hostOK := readHostMemory(mf); hostOK {
			s.HostKnown = true
			s.HostCommitted = hostCommitted
			s.ProcessPrivate = hostPrivate
			s.ProcessWorkingSet = hostWorkingSet
		}
		return s
	}
}

// metricBytes returns the value of s in bytes. It returns zero when s has no
// uint64 value, so a wrong metric name does not panic.
func metricBytes(s metrics.Sample) uint64 {
	if s.Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return s.Value.Uint64()
}

// formatMemoryLine returns one memory line for the Sentry log. Each value is
// in MiB with one decimal place.
func formatMemoryLine(s memoryLogSample) string {
	usage := mebibytes(s.PgallocUsage)
	if s.PgallocUsageUnknown {
		usage = "unknown"
	}
	line := fmt.Sprintf("gvx memory: go heap in use %s, go heap released %s, go stacks %s, go sys %s; memory file %s (anonymous %s, tmpfs %s, page cache %s, mapped %s, system %s, ramdiskfs %s), pgalloc usage %s",
		mebibytes(s.HeapInUse), mebibytes(s.HeapReleased), mebibytes(s.Stacks), mebibytes(s.Sys),
		mebibytes(s.FileTotal), mebibytes(s.FileAnonymous), mebibytes(s.FileTmpfs), mebibytes(s.FilePageCache), mebibytes(s.FileMapped),
		mebibytes(s.FileSystem), mebibytes(s.FileRamdiskfs), usage)
	if s.HostKnown {
		line += fmt.Sprintf("; host: memory file committed %s, process private %s, working set %s",
			mebibytes(s.HostCommitted), mebibytes(s.ProcessPrivate), mebibytes(s.ProcessWorkingSet))
	}
	return line
}

// mebibytes formats n bytes in MiB with one decimal place.
func mebibytes(n uint64) string {
	return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
}

// runMemoryLog calls sample and write once for each tick. It returns when ctx
// ends. Each line comes from the values of one call of sample.
func runMemoryLog(ctx context.Context, ticks <-chan time.Time, sample func() memoryLogSample, write func(line string)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			write(formatMemoryLine(sample()))
		}
	}
}

// startMemoryLog writes one memory line to the Sentry log every interval. It
// starts nothing when debug is false, so pass log.IsLogging(log.Debug). The
// returned function stops the log and waits until its goroutine ends.
func startMemoryLog(ctx context.Context, debug bool, interval time.Duration, sample func() memoryLogSample) func() {
	if !debug {
		return func() {}
	}
	ticker := time.NewTicker(interval)
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runMemoryLog(loopCtx, ticker.C, sample, func(line string) {
			log.Debugf("%s", line)
		})
	}()
	return func() {
		cancel()
		<-done
		ticker.Stop()
	}
}
