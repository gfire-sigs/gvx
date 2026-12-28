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
	"fmt"
	"maps"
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
// The guest numbers come from internal/acceptprog/microbench. The host numbers
// come from this file: they time gvx.New, Run, and Close of a guest that exits
// at once.
//
// GVX_E2E_BENCH_IOURING=on or both adds a run of every backend with io_uring,
// named <backend>+uring, and the cases that compare io_uring with plain system
// calls. The default is off, so the regular runs keep their cases and their
// order. With both, the two settings take turns (see compareSettings).
// scripts/bench/iouring-compare.sh runs both and prints the ratios.

// benchTimeout is the time that one benchmark of the guest can take.
const benchTimeout = 60 * time.Second

const microBenchEnv = "GVX_E2E_BENCH"

// microBenchIOUringEnv selects the io_uring settings: off, on, or both.
const microBenchIOUringEnv = "GVX_E2E_BENCH_IOURING"

// benchConfig is a backend with io_uring off or on and the names of the
// benchmarks that it runs.
type benchConfig struct {
	gateBackend
	iouring bool
	names   []string
}

// sandboxConfig returns the sandbox configuration of c without the guest.
func (c benchConfig) sandboxConfig() gvx.Config {
	return gvx.Config{
		Platform:            c.plat,
		NetworkMode:         gvx.NetModeNone,
		IOUring:             gvx.IOUringConfig{Enabled: c.iouring},
		DisableHostLockdown: true,
	}
}

// benchConfigs returns the configurations that the environment selects, in one
// group for each backend. A group has the setting off, on, or first off and then
// on.
func benchConfigs(tb testing.TB) [][]benchConfig {
	tb.Helper()
	groups, err := selectBenchConfigs(os.Getenv(microBenchIOUringEnv), os.Getenv("GVX_E2E_BENCH_ONLY"))
	if err != nil {
		tb.Fatal(err)
	}
	return groups
}

// selectBenchConfigs implements benchConfigs for the io_uring setting mode and
// the comma-separated benchmarks only.
func selectBenchConfigs(mode, only string) ([][]benchConfig, error) {
	if !slices.Contains([]string{"", "off", "on", "both"}, mode) {
		return nil, fmt.Errorf("%s=%q is not off, on, or both", microBenchIOUringEnv, mode)
	}
	withURing := mode == "on" || mode == "both"
	names := slices.Clone(benchNames)
	if withURing {
		names = append(names, ioURingBaselineNames...)
		for _, c := range ioURingCases {
			names = append(names, c.name)
		}
	}
	if only != "" {
		names = withBaselines(strings.Split(only, ","))
	}
	plain := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return ioURingBaseline(name) != "" })
	if !withURing && len(plain) != len(names) {
		return nil, fmt.Errorf("GVX_E2E_BENCH_ONLY=%q names an io_uring case, which needs %s=on or both", only, microBenchIOUringEnv)
	}
	var groups [][]benchConfig
	for _, b := range fixedAddressBackends() {
		var group []benchConfig
		if mode != "on" {
			group = append(group, benchConfig{b, false, plain})
		}
		if withURing {
			b.name += "+uring"
			group = append(group, benchConfig{b, true, names})
		}
		groups = append(groups, group)
	}
	return groups, nil
}

// withBaselines adds the baseline of each io_uring case that names lacks.
func withBaselines(names []string) []string {
	// Each name identifies one sample series. Keep its first position.
	unique := names[:0]
	for _, name := range names {
		if !slices.Contains(unique, name) {
			unique = append(unique, name)
		}
	}
	names = unique
	for _, name := range names {
		if base := ioURingBaseline(name); base != "" && !slices.Contains(names, base) {
			names = append(names, base)
		}
	}
	return names
}

type benchLine struct {
	Name    string  `json:"name"`
	Iters   int     `json:"iters"`
	TotalNs int64   `json:"total_ns"`
	NsPerOp float64 `json:"ns_per_op"`
}

// TestMicroBenchConfigs verifies that a run without GVX_E2E_BENCH_IOURING keeps
// the names that the benchmark history uses, and that a sandbox without
// io_uring gets no io_uring case.
func TestMicroBenchConfigs(t *testing.T) {
	names := func(mode, only string) (map[bool]string, error) {
		groups, err := selectBenchConfigs(mode, only)
		got := map[bool]string{}
		for _, c := range slices.Concat(groups...) {
			if strings.HasSuffix(c.name, "+uring") != c.iouring {
				t.Errorf("mode %q: configuration %q has iouring=%t", mode, c.name, c.iouring)
			}
			got[c.iouring] = strings.Join(c.names, ",")
		}
		return got, err
	}
	const (
		history   = "getpid,open_close,pipe_pingpong,futex_pingpong,fork_wait,fork_exec_true,shm_sparse_idle"
		baselines = history + ",pread4k,pwrite4k,pipe_echo"
		all       = baselines + ",uring_nop_b1,uring_nop_b32,uring_pread4k_qd1,uring_pread4k_qd32,uring_pwrite4k_qd1," +
			"uring_sqpoll_pread4k_qd32,uring_fixed_pread4k_qd32,uring_pipe_echo"
	)
	for _, tc := range []struct {
		mode, only string
		want       map[bool]string
	}{
		{"", "", map[bool]string{false: history}},
		{"off", "", map[bool]string{false: history}},
		{"on", "", map[bool]string{true: all}},
		{"both", "", map[bool]string{false: baselines, true: all}},
		{"both", "getpid,uring_nop_b1", map[bool]string{false: "getpid", true: "getpid,uring_nop_b1"}},
		{"both", "uring_nop_b1", map[bool]string{false: "getpid", true: "uring_nop_b1,getpid"}},
		{"both", "uring_nop_b1,getpid,uring_nop_b1,getpid", map[bool]string{false: "getpid", true: "uring_nop_b1,getpid"}},
		{"off", "pread4k", map[bool]string{false: "pread4k"}},
	} {
		if got, err := names(tc.mode, tc.only); err != nil || !maps.Equal(got, tc.want) {
			t.Errorf("mode %q, only %q: benchmarks = (%v, %v), want %v", tc.mode, tc.only, got, err, tc.want)
		}
	}
	for _, tc := range [][2]string{{"", "getpid,uring_nop_b1"}, {"off", "uring_nop_b1"}, {"yes", ""}} {
		if got, err := names(tc[0], tc[1]); err == nil {
			t.Errorf("mode %q, only %q: benchmarks = %v, want an error", tc[0], tc[1], got)
		}
	}
}

type fakeBenchFatal struct{}

type fakeBenchReporter struct {
	logs   []string
	errors []string
	fatals []string
}

func (*fakeBenchReporter) Helper() {}

func (f *fakeBenchReporter) Logf(format string, args ...any) {
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
}

func (f *fakeBenchReporter) Errorf(format string, args ...any) {
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
}

func (f *fakeBenchReporter) Fatalf(format string, args ...any) {
	f.fatals = append(f.fatals, fmt.Sprintf(format, args...))
	panic(fakeBenchFatal{})
}

func runReportGuestGroup(group []benchConfig, series []map[string]*guestSeries, repeat int) (rec *fakeBenchReporter) {
	rec = &fakeBenchReporter{}
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(fakeBenchFatal); !ok {
				panic(v)
			}
		}
	}()
	reportGuestGroup(rec, group, series, repeat)
	return rec
}

// TestMicroBenchReportGuestGroup verifies that compareGuest reports every
// setting in a group before failing, so a failure on one setting does not hide
// the comparison lines of the other.
func TestMicroBenchReportGuestGroup(t *testing.T) {
	off := benchConfig{gateBackend{name: "hvf"}, false, []string{"getpid", "pread4k"}}
	on := benchConfig{gateBackend{name: "hvf+uring"}, true, []string{"getpid", "pread4k", "uring_nop_b1"}}
	group := []benchConfig{off, on}

	t.Run("first_setting_fails_second_still_reports", func(t *testing.T) {
		series := []map[string]*guestSeries{
			{
				"getpid":  {b: off, name: "getpid", samples: []float64{500}, cpu: []float64{95}, failures: 1},
				"pread4k": {b: off, name: "pread4k", failures: 2},
			},
			{
				"getpid":       {b: on, name: "getpid", samples: []float64{510, 520}, cpu: []float64{96, 97}},
				"pread4k":      {b: on, name: "pread4k", samples: []float64{900, 920}, cpu: []float64{88, 90}},
				"uring_nop_b1": {b: on, name: "uring_nop_b1", samples: []float64{400, 410}, cpu: []float64{80, 82}},
			},
		}
		rec := runReportGuestGroup(group, series, 2)
		joined := strings.Join(rec.logs, "\n")
		for _, want := range []string{
			"MBSUMMARY backend=hvf name=getpid ",
			"MBSPREAD backend=hvf name=getpid ",
			"MBDONE backend=hvf failures=3",
			"MBSUMMARY backend=hvf+uring name=getpid ",
			"MBSPREAD backend=hvf+uring name=getpid ",
			"MBSUMMARY backend=hvf+uring name=uring_nop_b1 ",
			" baseline=getpid",
			"MBSPREAD backend=hvf+uring name=uring_nop_b1 ",
			"MBDONE backend=hvf+uring failures=0",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("logs missing %q:\n%s", want, joined)
			}
		}
		if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "pread4k produced 0 valid samples") {
			t.Errorf("errors = %v, want 1 zero-sample error for pread4k", rec.errors)
		}
		if len(rec.fatals) != 1 || rec.fatals[0] != "backend hvf had 3 micro-benchmark failures" {
			t.Errorf("fatals = %v, want single fatal for hvf", rec.fatals)
		}
	})

	t.Run("both_settings_fail_both_report", func(t *testing.T) {
		series := []map[string]*guestSeries{
			{
				"getpid":  {b: off, name: "getpid", samples: []float64{500}, cpu: []float64{95}, failures: 1},
				"pread4k": {b: off, name: "pread4k", samples: []float64{900, 910}, cpu: []float64{88, 89}},
			},
			{
				"getpid":       {b: on, name: "getpid", samples: []float64{510, 520}, cpu: []float64{96, 97}},
				"pread4k":      {b: on, name: "pread4k", samples: []float64{900, 920}, cpu: []float64{88, 90}},
				"uring_nop_b1": {b: on, name: "uring_nop_b1", samples: []float64{400}, cpu: []float64{80}, failures: 2},
			},
		}
		rec := runReportGuestGroup(group, series, 2)
		joined := strings.Join(rec.logs, "\n")
		for _, want := range []string{
			"MBDONE backend=hvf failures=1",
			"MBDONE backend=hvf+uring failures=2",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("logs missing %q:\n%s", want, joined)
			}
		}
		if len(rec.fatals) != 1 || !strings.Contains(rec.fatals[0], "backend hvf had 1") || !strings.Contains(rec.fatals[0], "backend hvf+uring had 2") {
			t.Errorf("fatals = %v, want single fatal naming both backends", rec.fatals)
		}
	})

	t.Run("clean_group_does_not_fail", func(t *testing.T) {
		series := []map[string]*guestSeries{
			{
				"getpid":  {b: off, name: "getpid", samples: []float64{500, 510}, cpu: []float64{95, 96}},
				"pread4k": {b: off, name: "pread4k", samples: []float64{900, 910}, cpu: []float64{88, 89}},
			},
			{
				"getpid":       {b: on, name: "getpid", samples: []float64{510, 520}, cpu: []float64{96, 97}},
				"pread4k":      {b: on, name: "pread4k", samples: []float64{900, 920}, cpu: []float64{88, 90}},
				"uring_nop_b1": {b: on, name: "uring_nop_b1", samples: []float64{400, 410}, cpu: []float64{80, 82}},
			},
		}
		rec := runReportGuestGroup(group, series, 2)
		if len(rec.errors) != 0 || len(rec.fatals) != 0 {
			t.Errorf("clean group recorded errors=%v fatals=%v, want none", rec.errors, rec.fatals)
		}
		joined := strings.Join(rec.logs, "\n")
		for _, want := range []string{
			"MBDONE backend=hvf failures=0",
			"MBDONE backend=hvf+uring failures=0",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("logs missing %q:\n%s", want, joined)
			}
		}
	})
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

	for _, group := range benchConfigs(t) {
		t.Run(group[0].name, func(t *testing.T) {
			requireFixedAddressBackend(t, group[0].gateBackend)
			if len(group) > 1 {
				compareSettings(t, group, bin, exitELF, repeat)
				return
			}
			benchHostColdStart(t, group[0], exitELF, max(repeat, 5))
			benchGuest(t, group[0], bin, repeat)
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
	for _, backend := range slices.Concat(benchConfigs(b)...) {
		b.Run(backend.name, func(b *testing.B) {
			requireBenchBackend(b, backend.gateBackend)
			cache := b.TempDir()
			var newTotal, runTotal, closeTotal time.Duration
			b.ResetTimer()
			for range b.N {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				cfg := backend.sandboxConfig()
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
					b.Fatalf("exit guest on %s: code %d, run error %v, close error %v", backend.name, code, err, cerr)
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
	for _, backend := range slices.Concat(benchConfigs(b)...) {
		for _, name := range backend.names {
			b.Run(backend.name+"/"+name, func(b *testing.B) {
				requireBenchBackend(b, backend.gateBackend)
				var nsPerOpSum, userMsSum, sysMsSum, cpuPctSum float64
				b.ResetTimer()
				for range b.N {
					sample, detail, err := runBenchOnce(backend, bin, name)
					if err != nil {
						if strings.Contains(err.Error(), "not position-independent") {
							b.Skipf("this engine cannot hold the guest: %v", err)
						}
						b.Fatalf("runBenchOnce(%s, %s): %v%s", backend.name, name, err, detail)
					}
					if sample.iters < 1 || sample.nsPerOp <= 0 {
						b.Fatalf("runBenchOnce(%s, %s) produced non-positive sample: %+v", backend.name, name, sample)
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

// coldStartSeries collects the times of the three steps of a sandbox that runs a
// guest which exits at once.
type coldStartSeries struct {
	b                     benchConfig
	newNs, runNs, closeNs []float64
}

// run times one sandbox.
func (s *coldStartSeries) run(t *testing.T, elfData []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg := s.b.sandboxConfig()
	cfg.OCICacheDir = sharedCacheDir(t)
	cfg.ELFBytes = elfData
	t0 := time.Now()
	sb, err := gvx.New(ctx, cfg)
	t1 := time.Now()
	if err != nil {
		skipWhenFixedAddressRefused(t, "New", err)
	}
	code, err := sb.Run(ctx)
	t2 := time.Now()
	cerr := sb.Close()
	t3 := time.Now()
	if err != nil || code != 0 || cerr != nil {
		t.Fatalf("exit guest on %s: code %d, run error %v, close error %v", s.b.name, code, err, cerr)
	}
	s.newNs = append(s.newNs, float64(t1.Sub(t0)))
	s.runNs = append(s.runNs, float64(t2.Sub(t1)))
	s.closeNs = append(s.closeNs, float64(t3.Sub(t2)))
}

// report prints the median of each step.
func (s *coldStartSeries) report(t *testing.T, spread bool) {
	t.Helper()
	for _, r := range []struct {
		name string
		v    []float64
	}{{"host_new", s.newNs}, {"host_run_exit", s.runNs}, {"host_close", s.closeNs}} {
		med := median(r.v)
		if med <= 0 {
			t.Fatalf("backend %s stage %s median_ns = %v, want > 0", s.b.name, r.name, med)
		}
		t.Logf("MBRESULT backend=%s name=%s median_ns=%.0f runs=%d", s.b.name, r.name, med, len(r.v))
		if spread {
			logSpread(t, s.b.name, r.name, r.v)
		}
	}
}

// benchReporter is the subset of testing.TB used to log benchmark summaries and
// record failures.
type benchReporter interface {
	Helper()
	Logf(format string, args ...any)
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// logSpread prints the range of v for iouring-compare.sh.
func logSpread(t benchReporter, backend, name string, v []float64) {
	t.Helper()
	t.Logf("MBSPREAD backend=%s name=%s min=%.0f max=%.0f", backend, name, slices.Min(v), slices.Max(v))
}

func benchHostColdStart(t *testing.T, b benchConfig, elfData []byte, reps int) {
	t.Helper()
	s := &coldStartSeries{b: b}
	for range reps {
		s.run(t, elfData)
	}
	s.report(t, false)
}

// compareSettings measures the two configurations of group in turns, so a drift
// of the host does not look like an effect of io_uring. Each round runs every
// benchmark once, which spreads a drift over an io_uring case and its baseline
// too.
func compareSettings(t *testing.T, group []benchConfig, bin string, elfData []byte, repeat int) {
	t.Helper()
	compareColdStart(t, group, elfData, max(repeat, 5))
	compareGuest(t, group, bin, repeat)
}

// turns returns the order of the two settings in a round. Every second round
// swaps it.
func turns(round int) []int {
	if round%2 == 1 {
		return []int{1, 0}
	}
	return []int{0, 1}
}

// compareColdStart runs reps rounds. A cold start of each setting before the
// first round warms the host up and does not count.
func compareColdStart(t *testing.T, group []benchConfig, elfData []byte, reps int) {
	t.Helper()
	series := make([]coldStartSeries, len(group))
	for i, b := range group {
		(&coldStartSeries{b: b}).run(t, elfData)
		series[i].b = b
	}
	for round := range reps {
		for _, i := range turns(round) {
			series[i].run(t, elfData)
		}
	}
	for i := range series {
		series[i].report(t, true)
	}
}

func compareGuest(t *testing.T, group []benchConfig, bin string, repeat int) {
	t.Helper()
	series := make([]map[string]*guestSeries, len(group))
	for i, b := range group {
		series[i] = map[string]*guestSeries{}
		for _, name := range b.names {
			series[i][name] = &guestSeries{b: b, name: name}
		}
	}
	for round := range repeat {
		for _, name := range group[1].names {
			for _, i := range turns(round) {
				if s := series[i][name]; s != nil {
					s.run(t, bin, round)
				}
			}
		}
	}
	reportGuestGroup(t, group, series, repeat)
}

// reportGuestGroup logs the summaries, spreads, and MBDONE lines for every
// entry in group before failing, so a failure on one setting does not hide the
// comparison output of the other.
func reportGuestGroup(t benchReporter, group []benchConfig, series []map[string]*guestSeries, repeat int) {
	t.Helper()
	var failed []string
	for i, b := range group {
		failures := 0
		for _, name := range b.names {
			s := series[i][name]
			s.report(t, repeat, true)
			failures += s.failures
		}
		if msg := logBackendDone(t, b, failures); msg != "" {
			failed = append(failed, msg)
		}
	}
	if len(failed) != 0 {
		t.Fatalf("%s", strings.Join(failed, "; "))
	}
}

// benchNames lists the benchmarks of the guest. Each runs in its own sandbox,
// so a crash in one of them costs only that number.
var benchNames = []string{"getpid", "open_close", "pipe_pingpong", "futex_pingpong", "fork_wait", "fork_exec_true", "shm_sparse_idle"}

// ioURingBaselineNames lists the plain system call benchmarks that only the
// comparison with io_uring needs.
var ioURingBaselineNames = []string{"pread4k", "pwrite4k", "pipe_echo"}

// ioURingCases lists the io_uring benchmarks of the guest and, for each, the
// plain system call benchmark that does the same work.
var ioURingCases = []struct{ name, baseline string }{
	{"uring_nop_b1", "getpid"},
	{"uring_nop_b32", "getpid"},
	{"uring_pread4k_qd1", "pread4k"},
	{"uring_pread4k_qd32", "pread4k"},
	{"uring_pwrite4k_qd1", "pwrite4k"},
	{"uring_sqpoll_pread4k_qd32", "pread4k"},
	{"uring_fixed_pread4k_qd32", "pread4k"},
	{"uring_pipe_echo", "pipe_echo"},
}

// ioURingBaseline returns the baseline of the io_uring benchmark name, or an
// empty string for another benchmark.
func ioURingBaseline(name string) string {
	for _, c := range ioURingCases {
		if c.name == name {
			return c.baseline
		}
	}
	return ""
}

type benchSample struct {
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

// guestSeries collects the samples of one benchmark of the guest.
type guestSeries struct {
	b        benchConfig
	name     string
	samples  []float64
	cpu      []float64
	failures int
}

// run measures the benchmark once, as repetition rep, and prints the result.
func (s *guestSeries) run(t *testing.T, bin string, rep int) {
	t.Helper()
	sample, detail, err := runBenchOnce(s.b, bin, s.name)
	if err != nil {
		if strings.Contains(err.Error(), "not position-independent") {
			t.Skipf("this engine cannot hold the guest: %v", err)
		}
		s.failures++
		t.Errorf("MBFAIL backend=%s name=%s rep=%d %v%s", s.b.name, s.name, rep, err, detail)
		return
	}
	if sample.iters < 1 || sample.nsPerOp <= 0 {
		s.failures++
		t.Errorf("MBFAIL backend=%s name=%s rep=%d invalid sample %+v", s.b.name, s.name, rep, sample)
		return
	}
	s.samples = append(s.samples, sample.nsPerOp)
	s.cpu = append(s.cpu, sample.cpuPct)
	t.Logf("MBRESULT backend=%s name=%s rep=%d ns_per_op=%.0f host_user_ms=%.2f host_sys_ms=%.2f cpu_pct=%.2f",
		s.b.name, s.name, rep, sample.nsPerOp, sample.userMs, sample.sysMs, sample.cpuPct)
}

// report prints the medians of repeat repetitions.
func (s *guestSeries) report(t benchReporter, repeat int, spread bool) {
	t.Helper()
	if len(s.samples) == 0 {
		t.Errorf("backend %s benchmark %s produced 0 valid samples out of %d runs", s.b.name, s.name, repeat)
		return
	}
	med := median(s.samples)
	if med <= 0 {
		t.Errorf("backend %s benchmark %s median_ns_per_op = %v, want > 0", s.b.name, s.name, med)
	}
	var pair string
	if base := ioURingBaseline(s.name); base != "" {
		pair = " baseline=" + base
	}
	t.Logf("MBSUMMARY backend=%s name=%s median_ns_per_op=%.0f median_cpu_pct=%.2f runs=%d of %d%s",
		s.b.name, s.name, med, median(s.cpu), len(s.samples), repeat, pair)
	if spread {
		logSpread(t, s.b.name, s.name, s.samples)
	}
}

// benchGuest runs each benchmark of the microbench guest repeat times and
// prints each result and the median of each benchmark.
func benchGuest(t *testing.T, b benchConfig, bin string, repeat int) {
	t.Helper()
	failures := 0
	for _, name := range b.names {
		s := &guestSeries{b: b, name: name}
		for rep := range repeat {
			s.run(t, bin, rep)
		}
		s.report(t, repeat, false)
		failures += s.failures
	}
	reportFailures(t, b, failures)
}

func logBackendDone(t benchReporter, b benchConfig, failures int) string {
	t.Helper()
	t.Logf("MBDONE backend=%s failures=%d", b.name, failures)
	if failures != 0 {
		return fmt.Sprintf("backend %s had %d micro-benchmark failures", b.name, failures)
	}
	return ""
}

func reportFailures(t benchReporter, b benchConfig, failures int) {
	t.Helper()
	if msg := logBackendDone(t, b, failures); msg != "" {
		t.Fatalf("%s", msg)
	}
}

// runBenchOnce runs one benchmark of the guest in a new sandbox and returns its
// time for each operation. On failure, detail holds the head of the guest
// error output.
func runBenchOnce(b benchConfig, bin, name string) (sample benchSample, detail string, err error) {
	var memLimit int64
	limit := benchTimeout
	if name == "shm_sparse_idle" {
		// Faulting 4096 sparse pages can take a minute on a debug-event
		// backend. Budget setup separately from the two-second idle sample.
		memLimit = 1 << 30
		limit += time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var outTap benchOutputTap
	var errBuf bytes.Buffer
	cfg := b.sandboxConfig()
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
	case <-time.After(limit + 10*time.Second):
		return benchSample{}, "", fmt.Errorf("hung: no result within %v plus cleanup", limit)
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
	fail := func(format string, args ...any) (benchSample, string, error) {
		head := errBuf.String()
		if len(head) > 600 {
			head = head[:600]
		}
		return benchSample{}, "\nstderr: " + strings.ReplaceAll(head, "\n", " | "), fmt.Errorf(format, args...)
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
		if rest, ok := strings.CutPrefix(line, "MICROBENCH "); ok && !strings.HasPrefix(line, "MICROBENCH_") {
			var r benchLine
			if err := json.Unmarshal([]byte(rest), &r); err != nil {
				return fail("parse %q: %v", line, err)
			}
			if r.Name != name || r.Iters < 1 || r.TotalNs <= 0 || r.NsPerOp <= 0 {
				return fail("invalid benchmark record %+v for %q", r, name)
			}
			return benchSample{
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
