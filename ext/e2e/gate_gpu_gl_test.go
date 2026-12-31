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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/exttest"
)

const (
	g3Timeout = 15 * time.Minute

	// g3VirglRendererPrefix is the start of GL_RENDERER of Mesa virgl:
	// "virgl (<host renderer>)" (Mesa virgl_screen.c fixup_renderer).
	g3VirglRendererPrefix = "virgl ("
)

var g3ProbeChecks = []string{
	"check_fbo",
	"check_fill",
	"check_scissor",
	"check_texture",
	"check_readback",
	"check_glerror",
}

// g3RunRecord is the result of one G3 virgl backend run.
type g3RunRecord struct {
	Virgl         map[string]string `json:"virgl"`
	EGLInfo       map[string]string `json:"virgl_eglinfo_surfaceless"`
	RefusedIoctls []refusedIoctl    `json:"refused_ioctls"`
}

// g3Record is the result.json of gate G3.
type g3Record struct {
	Gate      string                  `json:"gate"` // "G3"
	Pass      bool                    `json:"pass"`
	Host      gpuHostRecord           `json:"host"`
	Image     string                  `json:"image"`
	Snapshot  string                  `json:"debian_snapshot"`
	Control   map[string]string       `json:"control_llvmpipe"`
	Runs      map[string]*g3RunRecord `json:"runs"`
	Status    map[string]string       `json:"status"`
	Skipped   map[string]string       `json:"skipped,omitempty"`
	KD1       map[string]kd1Counts    `json:"kd1"`
	KD1Report bool                    `json:"kd1_report_required"`
	Failures  []string                `json:"failures"`
	Files     map[string]string       `json:"files"`
}

// parseEGLInfo returns the "key: value" lines of the "Surfaceless platform:"
// section of eglinfo -B output, up to the next line that ends with
// "platform:". Keys keep their eglinfo text, such as
// "OpenGL ES profile renderer".
func parseEGLInfo(text string) map[string]string {
	out := map[string]string{}
	inSection := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if !inSection {
			if line == "Surfaceless platform:" {
				inSection = true
			}
			continue
		}
		if strings.HasSuffix(line, "platform:") {
			break
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			continue
		}
		if _, seen := out[key]; !seen {
			out[key] = val
		}
	}
	return out
}

// g3IsSaneVirglRendererName reports whether the guest GL_RENDERER value
// matches the expected Mesa virgl renderer-name pattern on goos. This is a
// renderer-name sanity check, not proof of hardware acceleration. Mesa virgl
// reports "virgl (<host renderer>)"; that prefix is required on every host,
// and the shared softwareRendererRE rejects known software Mesa/ANGLE renderer
// names (llvmpipe, softpipe, lavapipe, or SwiftShader), including a software
// virgl host whose name appears inside the parentheses. On darwin the host
// renderer name must contain "Apple"; on linux the virgl prefix and rejection
// of known software renderer names are the check. A software renderer with an
// unlisted name passes. Other hosts run no G3 gate and report false.
func g3IsSaneVirglRendererName(goos, renderer string) bool {
	if !strings.HasPrefix(renderer, g3VirglRendererPrefix) {
		return false
	}
	if softwareRendererRE.MatchString(renderer) {
		return false
	}
	switch goos {
	case "darwin":
		return strings.Contains(renderer, "Apple")
	case "linux":
		return true
	default:
		return false
	}
}

// g3RunOutput returns the guest standard output and the tail of the Sentry log
// for failure diagnostics.
func g3RunOutput(res gpuRunResult) string {
	logTail := ""
	if data, err := os.ReadFile(res.log); err != nil {
		logTail = fmt.Sprintf("read log: %v", err)
	} else {
		logTail = tail(string(data), 40)
	}
	return fmt.Sprintf("stdout:\n%s\nlog %s tail:\n%s", res.stdout, res.log, logTail)
}

// g3GuestExitError returns the failure message when a G3 guest run did not
// exit 0. Both the control and virgl guest runs require a zero exit even when
// every PASS marker is present. The message keeps the guest stdout and Sentry
// log tail for failure diagnostics.
func g3GuestExitError(name string, res gpuRunResult) string {
	if res.code == 0 {
		return ""
	}
	return fmt.Sprintf("%s guest exited %d, want 0; %s", name, res.code, g3RunOutput(res))
}

// g3CaseStatus returns the recorded status of a finished subtest.
func g3CaseStatus(t *testing.T) string {
	t.Helper()
	switch {
	case t.Failed():
		return "failed"
	case t.Skipped():
		return "skipped"
	default:
		return "passed"
	}
}

// g3RecordPass reports whether the control run and every applicable virgl
// backend completed successfully.
func g3RecordPass(status map[string]string, backends []g3BackendCase) bool {
	if status["control"] != "passed" {
		return false
	}
	applicable := 0
	for _, backend := range backends {
		if backend.skipReason != "" {
			continue
		}
		applicable++
		if status["virgl-"+backend.name] != "passed" {
			return false
		}
	}
	return applicable > 0
}

// g3ControlBackend returns the backend of the first available case for the
// llvmpipe control run. When the default backend is GPU-unavailable, control
// uses the next available backend instead of the default auto platform.
func g3ControlBackend(backends []g3BackendCase) string {
	for _, backend := range backends {
		if backend.skipReason == "" {
			return backend.backend
		}
	}
	return ""
}

// g3RecordFiles returns the artifact index for the files that the gate wrote.
// It checks file existence directly so failed attempts with logs but no parsed
// run record still appear in the index.
func g3RecordFiles(art string, backends []g3BackendCase) map[string]string {
	files := map[string]string{
		"refused_ioctls": "refused-ioctls.json",
		"kd1":            "kd1.json",
		"result":         "result.json",
	}
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(art, rel))
		return err == nil
	}
	if exists("control/stdout.txt") {
		if exists("control/out") {
			files["control"] = "control/stdout.txt, control/out/"
		} else {
			files["control"] = "control/stdout.txt"
		}
	}
	for _, backend := range backends {
		name := backend.name
		dir := "virgl-" + name
		for key, rel := range map[string]string{
			"virgl_" + name + "_stdout":  dir + "/stdout.txt",
			"virgl_" + name + "_log":     dir + "/sentry.log",
			"virgl_" + name + "_gpu_log": dir + "/sentry-gpu.log",
			"eglinfo_" + name:            dir + "/out/eglinfo.txt",
		} {
			if exists(rel) {
				files[key] = rel
			}
		}
	}
	return files
}

// g3IncompleteDiagnostic describes the case statuses when the gate did not
// complete every required case.
func g3IncompleteDiagnostic(status map[string]string, backends []g3BackendCase) string {
	parts := []string{"control=" + status["control"]}
	for _, backend := range backends {
		name := "virgl-" + backend.name
		state := status[name]
		if state == "" {
			state = "not_run"
		}
		if state == "skipped" && backend.skipReason != "" {
			state += ": " + backend.skipReason
		}
		parts = append(parts, name+"="+state)
	}
	return "G3 gate incomplete or failed: " + strings.Join(parts, ", ")
}

// g3BackendCase describes one G3 virgl run. An empty backend selects the
// default auto platform. skipReason explains why an unavailable backend was
// skipped on this host.
type g3BackendCase struct {
	name       string
	backend    string
	skipReason string
}

// g3BackendCases returns the virgl backends that G3 considers. Linux runs the
// default auto backend (systrap) and explicit kvm. Other eligible hosts run
// only their default auto backend.
func g3BackendCases() []g3BackendCase {
	if runtime.GOOS == "linux" {
		return []g3BackendCase{
			{name: string(gvx.PlatformSystrap)},
			{name: string(gvx.PlatformKVM), backend: string(gvx.PlatformKVM)},
		}
	}
	return []g3BackendCase{{name: string(autoPlatform())}}
}

// g3BackendSkipReason returns why backend cannot run the GPU VirGL gate in
// this build or returns an empty string when it can. An unavailable KVM
// backend fails the test when GVX_E2E_REQUIRE_KVM=1.
func g3BackendSkipReason(t *testing.T, backend g3BackendCase, rungvx string) string {
	t.Helper()
	switch backend.name {
	case string(gvx.PlatformSystrap):
		if runtime.GOOS != "linux" {
			return fmt.Sprintf("systrap GPU virgl needs linux, not %s", runtime.GOOS)
		}
		blockSize, err := exttest.SystrapHostBlockSize(t)
		if err != nil {
			return fmt.Sprintf("systrap engine unavailable: %v", err)
		}
		if blockSize != 0 {
			return fmt.Sprintf("systrap host block size is %d bytes; virgl needs 4 KiB host pages with sub-block mode off", blockSize)
		}
		return ""
	case string(gvx.PlatformKVM):
		info := probeRungvxSystemInfo(t, rungvx)
		available, detail := exttest.KVMBackendAvailable(t, info)
		if available {
			return ""
		}
		return fmt.Sprintf("KVM backend unavailable (%s)", detail)
	default:
		return ""
	}
}

// runG3 runs g3.sh once on backend and returns its GVX-G3 and GVX-GL values.
func runG3(t *testing.T, art, name, backend, mode, expect string) (g3, gl map[string]string, outDir string, res gpuRunResult) {
	t.Helper()
	runDir, out := newGPURunDir(t, art, name)
	res = runGPUGuest(t, runDir, gpuRun{
		mode:      mode,
		backend:   backend,
		image:     g1Image,
		net:       "nat",
		workspace: g1Workspace(t),
		out:       out,
		env:       []string{"GVX_G3_SNAPSHOT=" + g1Snapshot, "GVX_GL_EXPECT=" + expect},
		argv:      []string{"bash", "/workspace/gpu/g3.sh"},
		timeout:   g3Timeout,
	})
	g3 = keyValues(res.stdout, "GVX-G3 ")
	gl = keyValues(res.stdout, "GVX-GL ")
	for k, v := range gl {
		g3["gl_"+k] = v
	}
	g3["rungv_exit"] = strconv.Itoa(res.code)
	return g3, gl, out, res
}

// requireG3Host skips TestE2EGateGPUOpenGL on hosts that cannot run the G3
// virgl GL gate. G3 is the one hardware GPU gate that also runs on Linux:
// darwin/arm64 with hvf and linux/amd64 or linux/arm64 with systrap plus kvm
// when available. The rungvx run keeps host and Sentry lockdown at its default;
// this gate adds no lockdown-disabling flag.
func requireG3Host(t *testing.T) {
	t.Helper()
	switch {
	case runtime.GOOS == "darwin" && runtime.GOARCH == "arm64":
		requireAutoPlatform(t) // hvf
	case runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"):
		return
	default:
		t.Skipf("G3 needs darwin/arm64 or linux/{amd64,arm64}, not %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

// TestE2EGateGPUOpenGL is gate G3: unmodified Mesa virgl in a Debian trixie
// guest finds the virtual render node, reports the host GPU through eglinfo
// and GL_RENDERER, and passes surfaceless GLES 3.0 framebuffer, shader,
// scissor, texture, and readback checks. The control run uses llvmpipe with
// -gpu=off so a failure of the virgl run isolates the GPU path.
func TestE2EGateGPUOpenGL(t *testing.T) {
	requireGPUOptIn(t)
	if !gpuModeEnabled("virgl") {
		t.Skipf("virgl not in %s", gpuModesEnv)
	}
	requireG3Host(t)
	art := gpuArtifactDir(t, "g3")
	start := time.Now()
	rec := g3Record{
		Gate:     "G3",
		Image:    g1Image,
		Snapshot: g1Snapshot,
		Host:     newGPUHostRecord(start),
		Runs:     map[string]*g3RunRecord{},
		Status:   map[string]string{"control": "not_run"},
		Skipped:  map[string]string{},
		KD1:      map[string]kd1Counts{},
	}
	var backends []g3BackendCase
	defer func() {
		rec.Host.DurationSec = int(time.Since(start).Seconds())
		recordKD1(t, rec.KD1)
		for _, k := range rec.KD1 {
			rec.KD1Report = rec.KD1Report || k.ReportRequired()
		}
		rec.Files = g3RecordFiles(art, backends)
		rec.Pass = g3RecordPass(rec.Status, backends) && !t.Failed()
		if !rec.Pass {
			msg := g3IncompleteDiagnostic(rec.Status, backends)
			rec.Failures = append(rec.Failures, msg)
			if !t.Failed() && !t.Skipped() {
				t.Errorf("%s", msg)
			}
		}
		refused := map[string][]refusedIoctl{}
		for name, run := range rec.Runs {
			refused[name] = run.RefusedIoctls
		}
		writeJSON(t, filepath.Join(art, "refused-ioctls.json"), refused)
		writeJSON(t, filepath.Join(art, "kd1.json"), rec.KD1)
		writeJSON(t, filepath.Join(art, "result.json"), rec)
	}()
	rungvx := ""
	if runtime.GOOS == "linux" {
		rungvx = toolPath(t, rungvPkg)
	}
	backends = g3BackendCases()
	for _, backend := range backends {
		rec.Status["virgl-"+backend.name] = "not_run"
	}
	available := 0
	var skipped []string
	for i := range backends {
		backends[i].skipReason = g3BackendSkipReason(t, backends[i], rungvx)
		name := "virgl-" + backends[i].name
		if backends[i].skipReason == "" {
			available++
			continue
		}
		rec.Status[name] = "skipped"
		rec.Skipped[name] = backends[i].skipReason
		skipped = append(skipped, name+": "+backends[i].skipReason)
	}
	if available == 0 {
		t.Skipf("G3 has no available Linux virgl backend: %s", strings.Join(skipped, "; "))
	}
	requireGPURendererPath(t)
	requireRegistry(t)
	fail := func(t *testing.T, format string, args ...any) {
		t.Helper()
		t.Errorf(format, args...)
		rec.Failures = append(rec.Failures, t.Name()+": "+fmt.Sprintf(format, args...))
	}

	var control map[string]string
	controlBackend := g3ControlBackend(backends)
	t.Run("control-llvmpipe", func(t *testing.T) {
		defer func() { rec.Status["control"] = g3CaseStatus(t) }()
		g3, gl, _, res := runG3(t, art, "control", controlBackend, "off", "llvmpipe")
		rec.Control = g3
		control = g3
		rec.KD1["control"] = scanGPULog(t, res.log).KD1
		if msg := g3GuestExitError("control", res); msg != "" {
			fail(t, "%s", msg)
		}
		if !strings.Contains(res.stdout, "GVX-G3 step=apt") {
			fail(t, "control guest did not start (rungv exit %d): %s", res.code, rungvError(res.log))
			t.FailNow()
		}
		const diag = " (the probe or the packages are broken; the GPU path is not involved)"
		if g3["probe_exit"] != "0" {
			fail(t, "control probe_exit = %q, want 0%s", g3["probe_exit"], diag)
		}
		if gl["result"] != "PASS" {
			fail(t, "control result = %q, want PASS%s", gl["result"], diag)
		}
		for _, ck := range g3ProbeChecks {
			if gl[ck] != "PASS" {
				fail(t, "control %s = %q, want PASS%s", ck, gl[ck], diag)
			}
		}
		if !strings.Contains(gl["gl_renderer"], "llvmpipe") {
			fail(t, "control gl_renderer = %q, want substring llvmpipe%s", gl["gl_renderer"], diag)
		}
		if g3["sysfs_device"] != "" {
			fail(t, "control sysfs_device = %q, want empty: the GPU is off", g3["sysfs_device"])
		}
	})

	for _, backend := range backends {
		t.Run("virgl-"+backend.name, func(t *testing.T) {
			if backend.skipReason != "" {
				t.Skipf("%s", backend.skipReason)
				return
			}
			defer func() { rec.Status["virgl-"+backend.name] = g3CaseStatus(t) }()
			runName := "virgl-" + backend.name
			g3, gl, out, res := runG3(t, art, runName, backend.backend, "virgl", "virgl")
			scan := scanGPULog(t, res.log)
			runRec := &g3RunRecord{Virgl: g3, RefusedIoctls: scan.Refused}
			rec.Runs[backend.name] = runRec
			rec.KD1[runName] = scan.KD1
			for _, r := range scan.Refused {
				t.Logf("%s refused ioctl: %s nr %s cmd %s: %s (files %d)", backend.name, r.Name, r.Nr, r.Cmd, r.Error, r.Files)
			}
			if msg := g3GuestExitError(runName, res); msg != "" {
				fail(t, "%s", msg)
			}
			if !strings.Contains(res.stdout, "GVX-G3 step=apt") {
				fail(t, "%s guest did not start (rungv exit %d): %s", backend.name, res.code, rungvError(res.log))
				t.FailNow()
			}
			if !strings.Contains(res.stdout, "GVX-G3 done") {
				fail(t, "g3.sh did not finish on %s (rungv exit %d); %s", backend.name, res.code, g3RunOutput(res))
			}
			if g3["render_node"] != renderNodeStat {
				fail(t, "render_node = %q, want %q", g3["render_node"], renderNodeStat)
			}
			if g3["probe_exit"] != "0" {
				fail(t, "probe_exit = %q, want 0", g3["probe_exit"])
			}
			if gl["result"] != "PASS" {
				fail(t, "probe result = %q, want PASS", gl["result"])
			}
			for _, ck := range g3ProbeChecks {
				if gl[ck] != "PASS" {
					fail(t, "probe %s = %q, want PASS", ck, gl[ck])
				}
			}
			renderer := gl["gl_renderer"]
			if !g3IsSaneVirglRendererName(runtime.GOOS, renderer) {
				if runtime.GOOS == "darwin" {
					fail(t, "gl_renderer = %q, want renderer name with prefix %q containing Apple and no known software renderer", renderer, g3VirglRendererPrefix)
				} else {
					fail(t, "gl_renderer = %q, want renderer name with prefix %q and no known software renderer (sanity check, not a hardware guarantee)", renderer, g3VirglRendererPrefix)
				}
			}
			if !strings.HasPrefix(gl["gl_version"], "OpenGL ES 3.") {
				fail(t, "gl_version = %q, want prefix %q", gl["gl_version"], "OpenGL ES 3.")
			}
			if g3["eglinfo_exit"] != "0" {
				fail(t, "eglinfo_exit = %q, want 0 (see %s/out/eglinfo.txt)", g3["eglinfo_exit"], runName)
			}
			eglData, err := os.ReadFile(filepath.Join(out, "eglinfo.txt"))
			if err != nil {
				fail(t, "read %s/out/eglinfo.txt: %v", runName, err)
			} else {
				runRec.EGLInfo = parseEGLInfo(string(eglData))
				eglRenderer := runRec.EGLInfo["OpenGL ES profile renderer"]
				if !strings.Contains(eglRenderer, "virgl") {
					fail(t, "eglinfo Surfaceless OpenGL ES profile renderer = %q, want substring virgl", eglRenderer)
				}
			}
			for k, want := range control {
				if !strings.HasPrefix(k, "package_") {
					continue
				}
				if got := g3[k]; got != want {
					fail(t, "virgl %s = %q, control = %q (package versions differ)", k, got, want)
				}
			}
			for k, got := range g3 {
				if !strings.HasPrefix(k, "package_") {
					continue
				}
				if _, ok := control[k]; !ok {
					fail(t, "virgl %s = %q missing from control run", k, got)
				}
			}
		})
	}
}

// eglinfoFixture holds representative eglinfo -B output across GBM,
// Surfaceless, and Device platforms.
const eglinfoFixture = `GBM platform:
EGL API version: 1.5
EGL vendor string: Mesa Project
OpenGL ES profile renderer: gbm-should-not-appear

Surfaceless platform:
EGL API version: 1.5
EGL vendor string: Mesa Project
EGL version string: 1.5
EGL client APIs: OpenGL OpenGL_ES
OpenGL core profile vendor: Mesa
OpenGL core profile renderer: virgl (Apple M1 Ultra)
OpenGL ES profile vendor: Mesa
OpenGL ES profile renderer: virgl (Apple M1 Ultra)
OpenGL ES profile version: OpenGL ES 3.2 Mesa 25.0.7-2+deb13u1

Device platform:
Device #0:
OpenGL ES profile renderer: device-should-not-appear
`

func TestG3GuestExitErrorRejectsPassMarkerWithNonzeroExit(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "sentry.log")
	log := "outside tail\n" + strings.Repeat("earlier line\n", 40) + "sentry log tail\n"
	if err := os.WriteFile(logPath, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	res := gpuRunResult{code: 1, stdout: "GVX-GL result=PASS\nGVX-G3 done\n", log: logPath}
	msg := g3GuestExitError("virgl", res)
	for _, want := range []string{"virgl guest exited 1, want 0", res.stdout, logPath, "sentry log tail"} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure diagnostic = %q, want substring %q", msg, want)
		}
	}
	if strings.Contains(msg, "outside tail") {
		t.Errorf("failure diagnostic included log lines outside the tail: %q", msg)
	}
	res.code = 0
	if msg := g3GuestExitError("virgl", res); msg != "" {
		t.Errorf("diagnostic for successful guest exit = %q, want empty", msg)
	}
}

// TestG3FailureDiagnosticsIncludeStdoutAndLogTail verifies that g3RunOutput
// formats the guest output and the end of the Sentry log for a failed run.
func TestG3FailureDiagnosticsIncludeStdoutAndLogTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sentry.log")
	var log strings.Builder
	for i := range 50 {
		log.WriteString(fmt.Sprintf("log line %d\n", i))
	}
	if err := os.WriteFile(logPath, []byte(log.String()), 0o644); err != nil {
		t.Fatalf("write %s: %v", logPath, err)
	}
	got := g3RunOutput(gpuRunResult{code: 1, stdout: "GVX-G3 done\n", log: logPath})
	for _, want := range []string{
		"GVX-G3 done",
		"log " + logPath,
		"log line 49",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("g3RunOutput() = %q, want substring %q", got, want)
		}
	}
}

// TestG3GuestExitErrorRejectsCompleteMarkersWithNonzeroExit verifies that the
// shared guest exit validation used by both G3 guest cases rejects complete
// PASS markers when the process exit is nonzero and keeps failure diagnostics.
func TestG3GuestExitErrorRejectsCompleteMarkersWithNonzeroExit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sentry.log")
	if err := os.WriteFile(logPath, []byte("sentry log tail\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", logPath, err)
	}
	var stdout strings.Builder
	stdout.WriteString("GVX-G3 step=apt\n")
	stdout.WriteString("GVX-G3 probe_exit=0\n")
	for _, ck := range g3ProbeChecks {
		stdout.WriteString("GVX-GL " + ck + "=PASS\n")
	}
	stdout.WriteString("GVX-GL result=PASS\n")
	stdout.WriteString("GVX-G3 done\n")
	gl := keyValues(stdout.String(), "GVX-GL ")
	if gl["result"] != "PASS" {
		t.Fatalf("fixture result = %q, want PASS", gl["result"])
	}
	for _, ck := range g3ProbeChecks {
		if gl[ck] != "PASS" {
			t.Fatalf("fixture %s = %q, want PASS", ck, gl[ck])
		}
	}
	for _, name := range []string{"control", "virgl"} {
		msg := g3GuestExitError(name, gpuRunResult{code: 1, stdout: stdout.String(), log: logPath})
		if msg == "" {
			t.Errorf("g3GuestExitError(%q, complete PASS markers, exit 1) = empty, want rejection", name)
			continue
		}
		for _, want := range []string{
			fmt.Sprintf("%s guest exited 1, want 0", name),
			"GVX-GL result=PASS",
			"GVX-G3 done",
			"log " + logPath,
			"sentry log tail",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("g3GuestExitError(%q) = %q, want substring %q", name, msg, want)
			}
		}
	}
	if msg := g3GuestExitError("virgl", gpuRunResult{code: 0, stdout: stdout.String(), log: logPath}); msg != "" {
		t.Errorf("g3GuestExitError(virgl, exit 0) = %q, want empty", msg)
	}
}

// TestG3BackendCasesForRuntimeHost verifies the G3 backend matrix on Linux and
// other eligible hosts.
func TestG3BackendCasesForRuntimeHost(t *testing.T) {
	cases := g3BackendCases()
	if runtime.GOOS == "linux" {
		if len(cases) != 2 {
			t.Fatalf("g3BackendCases() = %v, want systrap and kvm", cases)
		}
		if cases[0].name != string(gvx.PlatformSystrap) || cases[0].backend != "" {
			t.Errorf("systrap case = %+v, want default auto backend", cases[0])
		}
		if cases[1].name != string(gvx.PlatformKVM) || cases[1].backend != string(gvx.PlatformKVM) {
			t.Errorf("kvm case = %+v, want explicit kvm", cases[1])
		}
		return
	}
	if len(cases) != 1 || cases[0].name != string(autoPlatform()) || cases[0].backend != "" {
		t.Fatalf("g3BackendCases() = %v, want one default %s case", cases, autoPlatform())
	}
}

// TestG3RecordPassRequiresControlAndApplicableBackends verifies the overall
// pass condition when subtests are missing, failed, or skipped.
func TestG3RecordPassRequiresControlAndApplicableBackends(t *testing.T) {
	linuxBackends := []g3BackendCase{
		{name: string(gvx.PlatformSystrap)},
		{name: string(gvx.PlatformKVM), backend: string(gvx.PlatformKVM)},
	}
	skippedBackend := []g3BackendCase{
		linuxBackends[0],
		{name: linuxBackends[1].name, backend: linuxBackends[1].backend, skipReason: "no /dev/kvm"},
	}
	allSkipped := []g3BackendCase{
		{name: linuxBackends[0].name, skipReason: "host blocks"},
		{name: linuxBackends[1].name, backend: linuxBackends[1].backend, skipReason: "no /dev/kvm"},
	}
	for _, tc := range []struct {
		name     string
		status   map[string]string
		backends []g3BackendCase
		want     bool
	}{
		{
			name:     "all passed",
			status:   map[string]string{"control": "passed", "virgl-systrap": "passed", "virgl-kvm": "passed"},
			backends: linuxBackends,
			want:     true,
		},
		{
			name:     "control not run",
			status:   map[string]string{"control": "not_run", "virgl-systrap": "passed", "virgl-kvm": "passed"},
			backends: linuxBackends,
			want:     false,
		},
		{
			name:     "filtered backend not run",
			status:   map[string]string{"control": "passed", "virgl-systrap": "passed", "virgl-kvm": "not_run"},
			backends: linuxBackends,
			want:     false,
		},
		{
			name:     "failed backend",
			status:   map[string]string{"control": "passed", "virgl-systrap": "passed", "virgl-kvm": "failed"},
			backends: linuxBackends,
			want:     false,
		},
		{
			name:     "unavailable backend skipped",
			status:   map[string]string{"control": "passed", "virgl-systrap": "passed", "virgl-kvm": "skipped"},
			backends: skippedBackend,
			want:     true,
		},
		{
			name:     "all backend skipped",
			status:   map[string]string{"control": "passed", "virgl-systrap": "skipped", "virgl-kvm": "skipped"},
			backends: allSkipped,
			want:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := g3RecordPass(tc.status, tc.backends); got != tc.want {
				t.Errorf("g3RecordPass(%v, %v) = %v, want %v", tc.status, tc.backends, got, tc.want)
			}
		})
	}
}

// TestG3ControlBackendUsesAvailableBackend verifies the control run does not
// stay on an unavailable default backend.
func TestG3ControlBackendUsesAvailableBackend(t *testing.T) {
	for _, tc := range []struct {
		name     string
		backends []g3BackendCase
		want     string
	}{
		{
			name: "default available",
			backends: []g3BackendCase{
				{name: string(gvx.PlatformSystrap)},
				{name: string(gvx.PlatformKVM), backend: string(gvx.PlatformKVM)},
			},
			want: "",
		},
		{
			name: "default unavailable falls back to kvm",
			backends: []g3BackendCase{
				{name: string(gvx.PlatformSystrap), skipReason: "host blocks"},
				{name: string(gvx.PlatformKVM), backend: string(gvx.PlatformKVM)},
			},
			want: string(gvx.PlatformKVM),
		},
		{
			name:     "no available backend",
			backends: []g3BackendCase{{name: string(gvx.PlatformSystrap), skipReason: "unavailable"}},
			want:     "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := g3ControlBackend(tc.backends); got != tc.want {
				t.Errorf("g3ControlBackend(%v) = %q, want %q", tc.backends, got, tc.want)
			}
		})
	}
}

// TestG3RecordFilesIndexesOnlyWrittenArtifacts verifies that the file index
// follows existing artifacts, including a failed attempt with logs but no
// parsed run record, and omits cases that did not create files.
func TestG3RecordFilesIndexesOnlyWrittenArtifacts(t *testing.T) {
	art := t.TempDir()
	if err := os.MkdirAll(filepath.Join(art, "control", "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art, "control", "stdout.txt"), []byte("control\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(art, "virgl-systrap"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art, "virgl-systrap", "stdout.txt"), []byte("virgl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A failed attempt can leave logs without a parsed run record.
	if err := os.MkdirAll(filepath.Join(art, "virgl-kvm"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stdout.txt", "sentry.log"} {
		if err := os.WriteFile(filepath.Join(art, "virgl-kvm", name), []byte("failed attempt\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	backends := []g3BackendCase{
		{name: string(gvx.PlatformSystrap)},
		{name: string(gvx.PlatformKVM), backend: string(gvx.PlatformKVM)},
	}
	files := g3RecordFiles(art, backends)
	for _, want := range []string{"control", "virgl_systrap_stdout", "virgl_kvm_stdout", "virgl_kvm_log", "refused_ioctls", "kd1", "result"} {
		if _, ok := files[want]; !ok {
			t.Errorf("files[%q] missing from %v", want, files)
		}
	}
	for _, absent := range []string{"virgl_kvm_gpu_log", "eglinfo_kvm", "virgl_systrap_log", "virgl_systrap_gpu_log", "eglinfo_systrap"} {
		if _, ok := files[absent]; ok {
			t.Errorf("files[%q] = %q indexes an unwritten artifact", absent, files[absent])
		}
	}
	if files["control"] != "control/stdout.txt, control/out/" {
		t.Errorf("files[control] = %q, want stdout and out directory", files["control"])
	}
}

// TestParseEGLInfoSurfaceless verifies that parseEGLInfo extracts only keys
// from the Surfaceless platform section and ignores GBM and Device sections.
func TestParseEGLInfoSurfaceless(t *testing.T) {
	got := parseEGLInfo(eglinfoFixture)
	want := map[string]string{
		"EGL API version":              "1.5",
		"EGL vendor string":            "Mesa Project",
		"EGL version string":           "1.5",
		"EGL client APIs":              "OpenGL OpenGL_ES",
		"OpenGL core profile vendor":   "Mesa",
		"OpenGL core profile renderer": "virgl (Apple M1 Ultra)",
		"OpenGL ES profile vendor":     "Mesa",
		"OpenGL ES profile renderer":   "virgl (Apple M1 Ultra)",
		"OpenGL ES profile version":    "OpenGL ES 3.2 Mesa 25.0.7-2+deb13u1",
	}
	if len(got) != len(want) {
		t.Fatalf("parseEGLInfo() returned %d keys (%v), want %d", len(got), got, len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("parseEGLInfo()[%q] = %q, want %q", k, got[k], v)
		}
	}
}

// TestParseEGLInfoMissingSection verifies that parseEGLInfo returns an empty
// map when the Surfaceless platform section is absent.
func TestParseEGLInfoMissingSection(t *testing.T) {
	got := parseEGLInfo("GBM platform:\nEGL API version: 1.5\n")
	if len(got) != 0 {
		t.Fatalf("parseEGLInfo(missing section) = %v, want empty map", got)
	}
}

// TestG3IsSaneVirglRendererName covers the platform-specific renderer-name
// sanity check of gate G3: Apple is required on darwin only, while linux
// accepts a virgl renderer name and rejects known software renderer names
// such as llvmpipe and softpipe.
func TestG3IsSaneVirglRendererName(t *testing.T) {
	tests := []struct {
		name     string
		goos     string
		renderer string
		want     bool
	}{
		{"darwin apple m1", "darwin", "virgl (Apple M1 Ultra)", true},
		{"darwin apple m3", "darwin", "virgl (Apple M3 Max)", true},
		{"darwin non-apple host", "darwin", "virgl (AMD Radeon Pro)", false},
		{"darwin llvmpipe host", "darwin", "virgl (llvmpipe (LLVM 19.1.7))", false},
		{"darwin softpipe host", "darwin", "virgl (softpipe)", false},
		{"darwin bare llvmpipe", "darwin", "llvmpipe (LLVM 19.1.7, 256 bits)", false},
		{"darwin empty", "darwin", "", false},
		{"linux amd host", "linux", "virgl (AMD Radeon RX 7900 XTX (radeonsi, navi31, LLVM 19.1.7))", true},
		{"linux intel host", "linux", "virgl (Intel(R) UHD Graphics 770 (ADL-S GT1))", true},
		{"linux llvmpipe host", "linux", "virgl (llvmpipe (LLVM 19.1.7, 256 bits))", false},
		{"linux softpipe host", "linux", "virgl (softpipe)", false},
		{"linux bare llvmpipe", "linux", "llvmpipe (LLVM 19.1.7, 256 bits)", false},
		{"linux no virgl prefix", "linux", "AMD Radeon RX 7900 XTX (radeonsi)", false},
		{"linux empty", "linux", "", false},
		{"windows virgl host", "windows", "virgl (some host GPU)", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := g3IsSaneVirglRendererName(tc.goos, tc.renderer); got != tc.want {
				t.Errorf("g3IsSaneVirglRendererName(%q, %q) = %v, want %v", tc.goos, tc.renderer, got, tc.want)
			}
		})
	}
}
