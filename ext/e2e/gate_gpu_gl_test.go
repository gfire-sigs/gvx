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

// g3Record is the result.json of gate G3.
type g3Record struct {
	Gate          string               `json:"gate"` // "G3"
	Pass          bool                 `json:"pass"`
	Host          gpuHostRecord        `json:"host"`
	Image         string               `json:"image"`
	Snapshot      string               `json:"debian_snapshot"`
	Control       map[string]string    `json:"control_llvmpipe"`
	Virgl         map[string]string    `json:"virgl"`
	EGLInfo       map[string]string    `json:"virgl_eglinfo_surfaceless"`
	RefusedIoctls []refusedIoctl       `json:"refused_ioctls"`
	KD1           map[string]kd1Counts `json:"kd1"`
	KD1Report     bool                 `json:"kd1_report_required"`
	Failures      []string             `json:"failures"`
	Files         map[string]string    `json:"files"`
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

// g3Backend returns the explicit rungv backend of a G3 run. Linux G3 selects
// kvm; darwin keeps the default auto resolution to hvf.
func g3Backend() string {
	if runtime.GOOS == "linux" {
		return string(gvx.PlatformKVM)
	}
	return ""
}

// runG3 runs g3.sh once and returns its GVX-G3 and GVX-GL values.
func runG3(t *testing.T, art, name, mode, expect string) (g3, gl map[string]string, outDir string, res gpuRunResult) {
	t.Helper()
	runDir, out := newGPURunDir(t, art, name)
	res = runGPUGuest(t, runDir, gpuRun{
		mode:      mode,
		backend:   g3Backend(),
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

// requireG3Gate skips TestE2EGateGPUOpenGL unless the user opted in and the
// host can run the G3 virgl GL gate. G3 is the one hardware GPU gate that also
// runs on Linux: darwin/arm64 with hvf (as before) and linux/amd64 or
// linux/arm64 with the explicit kvm backend, /dev/kvm access, and a host DRM
// render node. The Venus and macOS-only gates keep requireGPUGate. The rungvx
// run keeps the host and Sentry lockdown at its default (see runGPUGuest and
// rungvArgs); this gate adds no lockdown-disabling flag.
func requireG3Gate(t *testing.T) {
	t.Helper()
	requireGPUOptIn(t)
	if !gpuModeEnabled("virgl") {
		t.Skipf("virgl not in %s", gpuModesEnv)
	}
	switch {
	case runtime.GOOS == "darwin" && runtime.GOARCH == "arm64":
		requireAutoPlatform(t) // hvf
	case runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"):
		requireBackend(t, gateBackend{"kvm", gvx.PlatformKVM})
	default:
		t.Skipf("G3 needs darwin/arm64 or linux/{amd64,arm64}, not %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	requireGPURendererPath(t)
	requireRegistry(t)
}

// TestE2EGateGPUOpenGL is gate G3: unmodified Mesa virgl in a Debian trixie
// guest finds the virtual render node, reports the host GPU through eglinfo
// and GL_RENDERER, and passes surfaceless GLES 3.0 framebuffer, shader,
// scissor, texture, and readback checks. The control run uses llvmpipe with
// -gpu=off so a failure of the virgl run isolates the GPU path.
func TestE2EGateGPUOpenGL(t *testing.T) {
	requireG3Gate(t)
	art := gpuArtifactDir(t, "g3")
	start := time.Now()
	rec := g3Record{
		Gate:     "G3",
		Image:    g1Image,
		Snapshot: g1Snapshot,
		Host:     newGPUHostRecord(start),
		KD1:      map[string]kd1Counts{},
		Files: map[string]string{
			"control":        "control/stdout.txt, control/out/",
			"virgl_stdout":   "virgl/stdout.txt",
			"virgl_log":      "virgl/sentry.log",
			"virgl_gpu_log":  "virgl/sentry-gpu.log",
			"eglinfo":        "virgl/out/eglinfo.txt",
			"refused_ioctls": "refused-ioctls.json",
			"kd1":            "kd1.json",
			"result":         "result.json",
		},
	}
	defer func() {
		rec.Host.DurationSec = int(time.Since(start).Seconds())
		rec.Pass = !t.Failed()
		recordKD1(t, rec.KD1)
		for _, k := range rec.KD1 {
			rec.KD1Report = rec.KD1Report || k.ReportRequired()
		}
		writeJSON(t, filepath.Join(art, "kd1.json"), rec.KD1)
		writeJSON(t, filepath.Join(art, "result.json"), rec)
	}()
	fail := func(t *testing.T, format string, args ...any) {
		t.Helper()
		t.Errorf(format, args...)
		rec.Failures = append(rec.Failures, t.Name()+": "+fmt.Sprintf(format, args...))
	}

	var control map[string]string
	t.Run("control-llvmpipe", func(t *testing.T) {
		g3, gl, _, res := runG3(t, art, "control", "off", "llvmpipe")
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

	var virgl, virglGL map[string]string
	var virglOut string
	t.Run("virgl", func(t *testing.T) {
		g3, gl, out, res := runG3(t, art, "virgl", "virgl", "virgl")
		rec.Virgl = g3
		scan := scanGPULog(t, res.log)
		rec.RefusedIoctls = scan.Refused
		rec.KD1["virgl"] = scan.KD1
		writeJSON(t, filepath.Join(art, "refused-ioctls.json"), scan.Refused)
		for _, r := range scan.Refused {
			t.Logf("refused ioctl: %s nr %s cmd %s: %s (files %d)", r.Name, r.Nr, r.Cmd, r.Error, r.Files)
		}
		if msg := g3GuestExitError("virgl", res); msg != "" {
			fail(t, "%s", msg)
		}
		if !strings.Contains(res.stdout, "GVX-G3 step=apt") {
			fail(t, "virgl guest did not start (rungv exit %d): %s", res.code, rungvError(res.log))
			t.FailNow()
		}
		if !strings.Contains(res.stdout, "GVX-G3 done") {
			fail(t, "g3.sh did not finish (rungv exit %d); %s", res.code, g3RunOutput(res))
		}
		virgl, virglGL, virglOut = g3, gl, out
	})
	if virgl == nil {
		return
	}

	t.Run("verify-virgl", func(t *testing.T) {
		if virgl["render_node"] != renderNodeStat {
			fail(t, "render_node = %q, want %q", virgl["render_node"], renderNodeStat)
		}
		if virgl["probe_exit"] != "0" {
			fail(t, "probe_exit = %q, want 0", virgl["probe_exit"])
		}
		if virglGL["result"] != "PASS" {
			fail(t, "probe result = %q, want PASS", virglGL["result"])
		}
		for _, ck := range g3ProbeChecks {
			if virglGL[ck] != "PASS" {
				fail(t, "probe %s = %q, want PASS", ck, virglGL[ck])
			}
		}
		renderer := virglGL["gl_renderer"]
		if !g3IsSaneVirglRendererName(runtime.GOOS, renderer) {
			if runtime.GOOS == "darwin" {
				fail(t, "gl_renderer = %q, want renderer name with prefix %q containing Apple and no known software renderer", renderer, g3VirglRendererPrefix)
			} else {
				fail(t, "gl_renderer = %q, want renderer name with prefix %q and no known software renderer (sanity check, not a hardware guarantee)", renderer, g3VirglRendererPrefix)
			}
		}
		if !strings.HasPrefix(virglGL["gl_version"], "OpenGL ES 3.") {
			fail(t, "gl_version = %q, want prefix %q", virglGL["gl_version"], "OpenGL ES 3.")
		}
		if virgl["eglinfo_exit"] != "0" {
			fail(t, "eglinfo_exit = %q, want 0 (see virgl/out/eglinfo.txt)", virgl["eglinfo_exit"])
		}
		eglData, err := os.ReadFile(filepath.Join(virglOut, "eglinfo.txt"))
		if err != nil {
			fail(t, "read virgl/out/eglinfo.txt: %v", err)
		} else {
			rec.EGLInfo = parseEGLInfo(string(eglData))
			eglRenderer := rec.EGLInfo["OpenGL ES profile renderer"]
			if !strings.Contains(eglRenderer, "virgl") {
				fail(t, "eglinfo Surfaceless OpenGL ES profile renderer = %q, want substring virgl", eglRenderer)
			}
		}
		for k, want := range control {
			if !strings.HasPrefix(k, "package_") {
				continue
			}
			if got := virgl[k]; got != want {
				fail(t, "virgl %s = %q, control = %q (package versions differ)", k, got, want)
			}
		}
		for k, got := range virgl {
			if !strings.HasPrefix(k, "package_") {
				continue
			}
			if _, ok := control[k]; !ok {
				fail(t, "virgl %s = %q missing from control run", k, got)
			}
		}
	})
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
