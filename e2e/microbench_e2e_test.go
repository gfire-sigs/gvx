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

//go:build darwin || windows || linux

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/internal/hvtest"
	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/pkg/gvx"
)

// The micro-benchmarks run one guest program on every backend and print the
// same numbers for each, so the backends can be compared. They cost minutes, so
// they run only when GVX_E2E_BENCH=1. GVX_E2E_BENCH_REPEAT sets the number of
// runs for each backend, which is 3 by default.
//
// Every result line starts with MBRESULT, so a script can collect them:
//
//	GVX_E2E_BENCH=1 go test -run TestE2EMicroBench -v ./e2e/ | grep MBRESULT
//
// The guest numbers come from internal/acceptprog/microbench. The guest
// calibrates the count of each benchmark, then prints MICROBENCH_WINDOW_START,
// runs the measured pass, and prints its result. The host CPU columns cover
// the time between those two lines, the same pass that ns_per_op covers. The
// cold-start numbers come from this file: they time gvx.New, Run, and Close of
// a guest that exits at once.
//
// Each backend runs twice: once with io_uring off (backend=hvf, for example)
// and once with io_uring on (backend=hvf+uring). Every MBRESULT, MBSUMMARY,
// MBSKIP, and MBDONE line also carries iouring=off or iouring=on, so a script
// can pair the rows. GVX_E2E_BENCH_IOURING=off, on, or both (the default)
// selects the configurations. The uring_ cases skip with io_uring off and must
// produce a result with io_uring on. MBDIAG lines carry the guest counts of
// io_uring_enter calls that returned before their batch completed. scripts/bench/iouring-compare.sh prints
// the ratios.

// benchTimeout is the time that one benchmark of the guest can take.
const benchTimeout = 60 * time.Second

const microBenchEnv = "GVX_E2E_BENCH"

// microBenchIOUringEnv selects the io_uring configurations: off, on, or both.
const microBenchIOUringEnv = "GVX_E2E_BENCH_IOURING"

// benchConfig is one backend with io_uring off or on.
type benchConfig struct {
	backend gateBackend
	iouring bool
}

// name returns the backend name of the configuration, for example hvf or
// hvf+uring.
func (c benchConfig) name() string {
	if c.iouring {
		return c.backend.name + "+uring"
	}
	return c.backend.name
}

// iouringField returns the value of the iouring field of a result line.
func (c benchConfig) iouringField() string {
	if c.iouring {
		return "on"
	}
	return "off"
}

// gvxConfig returns the sandbox configuration of c without the guest.
func (c benchConfig) gvxConfig() gvx.Config {
	return gvx.Config{
		Platform:            c.backend.plat,
		NetworkMode:         gvx.NetModeNone,
		DisableHostLockdown: true,
		IOUring:             gvx.IOUringConfig{Enabled: c.iouring},
	}
}

// benchIOUringModes returns the io_uring settings that GVX_E2E_BENCH_IOURING
// selects.
func benchIOUringModes(tb testing.TB) []bool {
	tb.Helper()
	switch v := os.Getenv(microBenchIOUringEnv); v {
	case "", "both":
		return []bool{false, true}
	case "off":
		return []bool{false}
	case "on":
		return []bool{true}
	default:
		tb.Fatalf("%s=%q is not off, on, or both", microBenchIOUringEnv, v)
		return nil
	}
}

// benchConfigs returns every backend in every io_uring setting.
func benchConfigs(tb testing.TB) []benchConfig {
	tb.Helper()
	var out []benchConfig
	for _, b := range fixedAddressBackends() {
		for _, on := range benchIOUringModes(tb) {
			out = append(out, benchConfig{backend: b, iouring: on})
		}
	}
	return out
}

// errBenchSkipped reports that the guest skipped a benchmark, which it does
// for a uring_ case when io_uring_setup returns ENOSYS.
var errBenchSkipped = errors.New("guest skipped the benchmark")

type benchLine struct {
	Name    string  `json:"name"`
	Iters   int     `json:"iters"`
	TotalNs int64   `json:"total_ns"`
	NsPerOp float64 `json:"ns_per_op"`
}

func benchRepeat(tb testing.TB) int {
	tb.Helper()
	if v := os.Getenv("GVX_E2E_BENCH_REPEAT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			tb.Fatalf("GVX_E2E_BENCH_REPEAT=%q is not a positive number", v)
		}
		return n
	}
	return 3
}

// benchOnly returns the benchmarks that GVX_E2E_BENCH_ONLY names, separated by
// commas, or nil for all of them.
func benchOnly() []string {
	if v := os.Getenv("GVX_E2E_BENCH_ONLY"); v != "" {
		return strings.Split(v, ",")
	}
	return nil
}

func median(v []float64) float64 {
	s := slices.Clone(v)
	slices.Sort(s)
	return s[len(s)/2]
}

func requireBenchBackend(tb testing.TB, backend gateBackend) {
	tb.Helper()
	switch backend.plat {
	case gvx.PlatformSystrap:
		systraptest.Require(tb)
	case gvx.PlatformHVF, gvx.PlatformWHPX:
		hvtest.Require(tb)
	}
}

func skipBenchWhenFixedAddressRefused(tb testing.TB, what string, err error) {
	tb.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), "not position-independent") {
		tb.Skipf("this engine cannot hold an executable that links at a fixed address: %v", err)
	}
	tb.Fatalf("%s: %v", what, err)
}

func TestE2EMicroBench(t *testing.T) {
	if os.Getenv(microBenchEnv) != "1" {
		t.Skipf("set %s=1 to run the micro-benchmarks", microBenchEnv)
	}
	repeat := benchRepeat(t)
	bin := acceptprog.BuildMicroBench(t, runtime.GOARCH)
	exitELF, err := testelf.BuildGuestELF64(runtime.GOARCH, 0, "")
	if err != nil {
		t.Fatalf("BuildGuestELF64: %v", err)
	}

	for _, c := range benchConfigs(t) {
		t.Run(c.name(), func(t *testing.T) {
			requireFixedAddressBackend(t, c.backend)
			benchHostColdStart(t, c, exitELF, max(repeat, 5))
			benchGuest(t, c, bin, repeat)
		})
	}
}

// BenchmarkE2EHostColdStart measures sandbox creation, guest execution, and
// teardown for a minimal guest that exits with status 0.
func BenchmarkE2EHostColdStart(b *testing.B) {
	exitELF, err := testelf.BuildGuestELF64(runtime.GOARCH, 0, "")
	if err != nil {
		b.Fatalf("BuildGuestELF64: %v", err)
	}
	for _, c := range benchConfigs(b) {
		b.Run(c.name(), func(b *testing.B) {
			requireBenchBackend(b, c.backend)
			cache := b.TempDir()
			var newTotal, runTotal, closeTotal time.Duration
			b.ResetTimer()
			for range b.N {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				cfg := c.gvxConfig()
				cfg.OCICacheDir = cache
				cfg.ELFBytes = exitELF
				t0 := time.Now()
				sb, err := gvx.New(ctx, cfg)
				t1 := time.Now()
				if err != nil {
					cancel()
					skipBenchWhenFixedAddressRefused(b, "New", err)
					return
				}
				code, err := sb.Run(ctx)
				t2 := time.Now()
				cerr := sb.Close()
				t3 := time.Now()
				cancel()
				if err != nil || code != 0 || cerr != nil {
					b.Fatalf("exit guest on %s: code %d, run error %v, close error %v", c.name(), code, err, cerr)
				}
				newTotal += t1.Sub(t0)
				runTotal += t2.Sub(t1)
				closeTotal += t3.Sub(t2)
			}
			b.StopTimer()
			n := float64(b.N)
			b.ReportMetric(float64(newTotal.Nanoseconds())/n, "host_new_ns/op")
			b.ReportMetric(float64(runTotal.Nanoseconds())/n, "host_run_ns/op")
			b.ReportMetric(float64(closeTotal.Nanoseconds())/n, "host_close_ns/op")
		})
	}
}

// BenchmarkE2EGuestMicroBench runs the guest micro-benchmarks across all
// supported backends and reports per-operation latency and host CPU metrics.
func BenchmarkE2EGuestMicroBench(b *testing.B) {
	bin := acceptprog.BuildMicroBench(b, runtime.GOARCH)
	names := benchNames
	if only := benchOnly(); only != nil {
		names = only
	}
	for _, c := range benchConfigs(b) {
		for _, name := range names {
			b.Run(c.name()+"/"+name, func(b *testing.B) {
				requireBenchBackend(b, c.backend)
				var nsPerOpSum, userMsSum, sysMsSum, cpuPctSum float64
				b.ResetTimer()
				for range b.N {
					sample, detail, err := runBenchOnce(c, bin, name)
					if errors.Is(err, errBenchSkipped) && !c.iouring {
						b.Skipf("%v", err)
					}
					if err != nil {
						if strings.Contains(err.Error(), "not position-independent") {
							b.Skipf("this engine cannot hold the guest: %v", err)
						}
						b.Fatalf("runBenchOnce(%s, %s): %v%s", c.name(), name, err, detail)
					}
					if sample.iters < 1 || sample.nsPerOp <= 0 {
						b.Fatalf("runBenchOnce(%s, %s) produced non-positive sample: %+v", c.name(), name, sample)
					}
					nsPerOpSum += sample.nsPerOp
					userMsSum += sample.userMs
					sysMsSum += sample.sysMs
					cpuPctSum += sample.cpuPct
				}
				b.StopTimer()
				n := float64(b.N)
				b.ReportMetric(nsPerOpSum/n, "guest_ns/op")
				b.ReportMetric(userMsSum/n, "host_user_ms/op")
				b.ReportMetric(sysMsSum/n, "host_sys_ms/op")
				b.ReportMetric(cpuPctSum/n, "cpu_pct")
			})
		}
	}
}

// benchHostColdStart times the three steps of a sandbox that runs a guest which
// exits at once.
func benchHostColdStart(t *testing.T, c benchConfig, elfData []byte, reps int) {
	t.Helper()
	var newNs, runNs, closeNs []float64
	for range reps {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cfg := c.gvxConfig()
		cfg.OCICacheDir = sharedCacheDir(t)
		cfg.ELFBytes = elfData
		t0 := time.Now()
		sb, err := gvx.New(ctx, cfg)
		t1 := time.Now()
		if err != nil {
			cancel()
			skipWhenFixedAddressRefused(t, "New", err)
			return
		}
		code, err := sb.Run(ctx)
		t2 := time.Now()
		cerr := sb.Close()
		t3 := time.Now()
		cancel()
		if err != nil || code != 0 || cerr != nil {
			t.Fatalf("exit guest on %s: code %d, run error %v, close error %v", c.name(), code, err, cerr)
		}
		newNs = append(newNs, float64(t1.Sub(t0)))
		runNs = append(runNs, float64(t2.Sub(t1)))
		closeNs = append(closeNs, float64(t3.Sub(t2)))
	}
	for _, r := range []struct {
		name string
		v    []float64
	}{{"host_new", newNs}, {"host_run_exit", runNs}, {"host_close", closeNs}} {
		if len(r.v) != reps {
			t.Fatalf("backend %s stage %s collected %d samples, want %d", c.name(), r.name, len(r.v), reps)
		}
		med := median(r.v)
		if med <= 0 {
			t.Fatalf("backend %s stage %s median_ns = %v, want > 0", c.name(), r.name, med)
		}
		t.Logf("MBRESULT backend=%s iouring=%s name=%s median_ns=%.0f runs=%d", c.name(), c.iouringField(), r.name, med, len(r.v))
	}
}

// benchNames lists the benchmarks of the guest. Each runs in its own sandbox,
// so a crash in one of them costs only that number. The uring_ cases measure
// io_uring; each has a plain system call baseline in the list (see
// ioURingBaselines).
var benchNames = []string{
	"getpid", "open_close", "pipe_pingpong", "futex_pingpong", "fork_wait", "fork_exec_true", "shm_sparse_idle",
	"pread4k", "pwrite4k",
	"uring_nop_b1", "uring_nop_b32",
	"uring_pread4k_qd1", "uring_pread4k_qd32", "uring_pwrite4k_qd1",
	"uring_sqpoll_pread4k_qd32", "uring_fixed_pread4k_qd32",
	"uring_pipe_pingpong",
}

// ioURingBaselines maps each uring_ case to the plain system call case that
// does the same work. The MBRESULT and MBSUMMARY lines of a uring_ case carry
// it as baseline=<name>, so scripts/bench/iouring-compare.sh needs no copy of
// this table.
var ioURingBaselines = map[string]string{
	"uring_nop_b1":              "getpid",
	"uring_nop_b32":             "getpid",
	"uring_pread4k_qd1":         "pread4k",
	"uring_pread4k_qd32":        "pread4k",
	"uring_pwrite4k_qd1":        "pwrite4k",
	"uring_sqpoll_pread4k_qd32": "pread4k",
	"uring_fixed_pread4k_qd32":  "pread4k",
	"uring_pipe_pingpong":       "pipe_pingpong",
}

type benchSample struct {
	// diag holds the MICROBENCH_DIAG lines of the guest: counts of
	// io_uring_enter returns that left the batch incomplete.
	diag    []string
	iters   int
	totalNs int64
	nsPerOp float64
	userMs  float64
	sysMs   float64
	cpuPct  float64
}

type benchOutputTap struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	hasStart  bool
	hasEnd    bool
	startWall time.Time
	startUser time.Duration
	startSys  time.Duration
	endWall   time.Time
	endUser   time.Duration
	endSys    time.Duration
}

func (w *benchOutputTap) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	s := w.buf.String()
	if !w.hasStart && strings.Contains(s, "MICROBENCH_WINDOW_START") {
		w.startWall = time.Now()
		w.startUser, w.startSys, _ = hostProcessCPUTime()
		w.hasStart = true
	}
	if !w.hasEnd && strings.Contains(s, "MICROBENCH {") {
		w.endWall = time.Now()
		w.endUser, w.endSys, _ = hostProcessCPUTime()
		w.hasEnd = true
	}
	return n, err
}

// benchTapState is a copy of the state of a benchOutputTap.
type benchTapState struct {
	output    string
	hasStart  bool
	hasEnd    bool
	startWall time.Time
	startUser time.Duration
	startSys  time.Duration
	endWall   time.Time
	endUser   time.Duration
	endSys    time.Duration
}

// snapshot returns the state of the tap. It holds the lock, so a guest write
// that still runs cannot race with the reader.
func (w *benchOutputTap) snapshot() benchTapState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return benchTapState{
		output:    w.buf.String(),
		hasStart:  w.hasStart,
		hasEnd:    w.hasEnd,
		startWall: w.startWall,
		startUser: w.startUser,
		startSys:  w.startSys,
		endWall:   w.endWall,
		endUser:   w.endUser,
		endSys:    w.endSys,
	}
}

// benchGuest runs each benchmark of the microbench guest repeat times and
// prints each result and the median of each benchmark.
func benchGuest(t *testing.T, c benchConfig, bin string, repeat int) {
	t.Helper()
	names := benchNames
	if only := benchOnly(); only != nil {
		names = only
	}
	backend, iouring := c.name(), c.iouringField()
	failures := 0
	for _, name := range names {
		var samples []float64
		var cpuSamples []float64
		skipped := false
		pair := ""
		if base, ok := ioURingBaselines[name]; ok {
			pair = " baseline=" + base
		}
		for rep := range repeat {
			sample, detail, err := runBenchOnce(c, bin, name)
			if errors.Is(err, errBenchSkipped) && !c.iouring {
				// A uring_ case without io_uring: one run is enough to know.
				t.Logf("MBSKIP backend=%s iouring=%s name=%s reason=%q", backend, iouring, name, err.Error())
				skipped = true
				break
			}
			if err != nil {
				if strings.Contains(err.Error(), "not position-independent") {
					t.Skipf("this engine cannot hold the guest: %v", err)
				}
				failures++
				t.Errorf("MBFAIL backend=%s iouring=%s name=%s rep=%d %v%s", backend, iouring, name, rep, err, detail)
				continue
			}
			if sample.iters < 1 || sample.nsPerOp <= 0 {
				failures++
				t.Errorf("MBFAIL backend=%s iouring=%s name=%s rep=%d invalid sample %+v", backend, iouring, name, rep, sample)
				continue
			}
			for _, d := range sample.diag {
				t.Logf("MBDIAG backend=%s iouring=%s name=%s rep=%d %s", backend, iouring, name, rep, d)
			}
			samples = append(samples, sample.nsPerOp)
			cpuSamples = append(cpuSamples, sample.cpuPct)
			t.Logf("MBRESULT backend=%s iouring=%s name=%s rep=%d ns_per_op=%.0f host_user_ms=%.2f host_sys_ms=%.2f cpu_pct=%.2f%s",
				backend, iouring, name, rep, sample.nsPerOp, sample.userMs, sample.sysMs, sample.cpuPct, pair)
		}
		if skipped {
			continue
		}
		if len(samples) == 0 {
			t.Errorf("backend %s benchmark %s produced 0 valid samples out of %d runs", backend, name, repeat)
			continue
		}
		med := median(samples)
		if med <= 0 {
			t.Errorf("backend %s benchmark %s median_ns_per_op = %v, want > 0", backend, name, med)
		}
		t.Logf("MBSUMMARY backend=%s iouring=%s name=%s median_ns_per_op=%.0f median_cpu_pct=%.2f runs=%d of %d%s",
			backend, iouring, name, med, median(cpuSamples), len(samples), repeat, pair)
	}
	t.Logf("MBDONE backend=%s iouring=%s failures=%d", backend, iouring, failures)
	if failures != 0 {
		t.Fatalf("backend %s had %d micro-benchmark failures", backend, failures)
	}
}

// runBenchOnce runs one benchmark of the guest in a new sandbox and returns its
// time for each operation. On failure, detail holds the head of the guest
// error output.
func runBenchOnce(c benchConfig, bin, name string) (sample benchSample, detail string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), benchTimeout)
	defer cancel()
	var outTap benchOutputTap
	var errBuf bytes.Buffer
	var memLimit int64
	if name == "shm_sparse_idle" {
		memLimit = 1 << 30
	}
	cfg := c.gvxConfig()
	cfg.OCICacheDir = os.TempDir()
	cfg.BinaryPath = bin
	cfg.Argv = []string{name}
	cfg.Stdout = &outTap
	cfg.Stderr = &errBuf
	cfg.Resources = gvx.Resources{MemoryBytes: memLimit}
	sb, err := gvx.New(ctx, cfg)
	if err != nil {
		return benchSample{}, "", err
	}
	// Run does not return when the guest hangs, even after the context ends, so
	// the benchmark waits for it in a goroutine and gives up when the time is
	// over. The sandbox of a hung guest stays open.
	type runResult struct {
		code     int
		runErr   error
		closeErr error
	}
	startWall := time.Now()
	startUser, startSys, _ := hostProcessCPUTime()
	done := make(chan runResult, 1)
	go func() {
		code, err := sb.Run(ctx)
		done <- runResult{code, err, sb.Close()}
	}()
	var rr runResult
	select {
	case rr = <-done:
	case <-time.After(benchTimeout + 10*time.Second):
		return benchSample{}, "", fmt.Errorf("hung: no result within %v", benchTimeout)
	}
	endWall := time.Now()
	endUser, endSys, _ := hostProcessCPUTime()
	tap := outTap.snapshot()
	if tap.hasStart {
		startWall, startUser, startSys = tap.startWall, tap.startUser, tap.startSys
	}
	if tap.hasEnd {
		endWall, endUser, endSys = tap.endWall, tap.endUser, tap.endSys
	}
	wallDur := endWall.Sub(startWall)
	userDur := max(endUser-startUser, 0)
	sysDur := max(endSys-startSys, 0)
	var cpuPct float64
	if wallDur > 0 {
		cpuPct = 100 * float64(userDur+sysDur) / float64(wallDur)
	}
	code, runErr, closeErr := rr.code, rr.runErr, rr.closeErr
	var diag []string
	for _, line := range strings.Split(tap.output, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "MICROBENCH_DIAG "); ok {
			diag = append(diag, rest)
		}
	}
	fail := func(format string, args ...any) (benchSample, string, error) {
		head := errBuf.String()
		if len(head) > 600 {
			head = head[:600]
		}
		detail := "\nstderr: " + strings.ReplaceAll(head, "\n", " | ")
		for _, d := range diag {
			detail += "\ndiag: " + d
		}
		return benchSample{}, detail, fmt.Errorf(format, args...)
	}
	if runErr != nil {
		return fail("run: %v", runErr)
	}
	if code != 0 {
		return fail("exit code %d", code)
	}
	if closeErr != nil {
		return fail("close: %v", closeErr)
	}
	for _, line := range strings.Split(tap.output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "MICROBENCH_ERR ") {
			return fail("%s", line)
		}
		if rest, ok := strings.CutPrefix(line, "MICROBENCH_SKIP "); ok {
			return benchSample{}, "", fmt.Errorf("%w: %s", errBenchSkipped, rest)
		}
		if rest, ok := strings.CutPrefix(line, "MICROBENCH "); ok && !strings.HasPrefix(line, "MICROBENCH_") {
			var r benchLine
			if err := json.Unmarshal([]byte(rest), &r); err != nil {
				return fail("parse %q: %v", line, err)
			}
			if r.Name != name || r.Iters < 1 || r.TotalNs <= 0 || r.NsPerOp <= 0 {
				return fail("invalid benchmark record %+v for %q", r, name)
			}
			// The host CPU columns must cover the run that the guest timed.
			if !tap.hasStart || !tap.hasEnd {
				return fail("result of %q without a MICROBENCH_WINDOW_START line", name)
			}
			return benchSample{
				diag:    diag,
				iters:   r.Iters,
				totalNs: r.TotalNs,
				nsPerOp: r.NsPerOp,
				userMs:  float64(userDur) / float64(time.Millisecond),
				sysMs:   float64(sysDur) / float64(time.Millisecond),
				cpuPct:  cpuPct,
			}, "", nil
		}
	}
	return fail("no result in the output %q", tap.output)
}
