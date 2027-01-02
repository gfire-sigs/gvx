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

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/panel"
)

// box returns a box of an MP4 file.
func box(kind string, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	return slices.Concat(binary.BigEndian.AppendUint32(nil, uint32(8+len(body))), []byte(kind), body)
}

// header returns the box mvhd in its first form, with the length of a video in milliseconds.
func header(length uint32) []byte {
	b := make([]byte, 100)
	binary.BigEndian.PutUint32(b[12:], 1000)
	binary.BigEndian.PutUint32(b[16:], length)
	return box("mvhd", b)
}

// video returns a complete MP4 file with the length in milliseconds.
func video(length uint32) []byte {
	return slices.Concat(box("ftyp", []byte("isom")), box("moov", header(length), box("trak")), box("mdat", make([]byte, 50)))
}

func TestVideoLength(t *testing.T) {
	long := make([]byte, 112) // the second form of mvhd with 64-bit numbers
	long[0] = 1
	binary.BigEndian.PutUint32(long[20:], 90000)
	binary.BigEndian.PutUint64(long[24:], 90000*4)
	big := slices.Concat([]byte("\x00\x00\x00\x01mdat"), binary.BigEndian.AppendUint64(nil, 20), []byte("data"))
	for _, tc := range []struct {
		name string
		data []byte
		want time.Duration // negative for an error
	}{
		{"complete", video(4220), 4220 * time.Millisecond},
		{"no change of the screen", video(0), 0},
		{"64-bit header and box", slices.Concat(box("ftyp"), big, box("moov", box("mvhd", long))), 4 * time.Second},
		{"empty", nil, -1},
		{"no moov", slices.Concat(box("ftyp"), box("mdat")), -1},
		{"no ftyp", slices.Concat(box("moov", header(4000)), box("mdat")), -1},
		{"no mdat", slices.Concat(box("ftyp"), box("moov", header(4000))), -1},
		{"no mvhd", slices.Concat(box("ftyp"), box("moov", box("trak")), box("mdat")), -1},
		{"short mvhd", slices.Concat(box("ftyp"), box("moov", box("mvhd", make([]byte, 10))), box("mdat")), -1},
		{"last byte is absent", video(4000)[:len(video(4000))-1], -1},
		{"a byte after the last box", append(video(4000), 0), -1},
		{"box without a size", append(video(4000), make([]byte, 20)...), -1},
	} {
		got, err := videoLength(tc.data)
		if tc.want < 0 && err == nil || tc.want >= 0 && (err != nil || got != tc.want) {
			t.Errorf("%s: videoLength = %v, %v, want %v (negative for an error)", tc.name, got, err, tc.want)
		}
	}
}

// archive returns a ZIP file with the parts, which are pairs of a name and a text.
func archive(parts ...string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i := 0; i < len(parts); i += 2 {
		w, _ := z.CreateHeader(&zip.FileHeader{Name: parts[i], Method: zip.Store})
		io.WriteString(w, parts[i+1])
	}
	z.Close()
	return b.Bytes()
}

func TestReportFile(t *testing.T) {
	good := archive("main_entry.txt", "bugreport-a.txt\n", "bugreport-a.txt", "text")
	damaged := bytes.Replace(good, []byte("textPK"), []byte("tex\x00PK"), 1)
	for _, tc := range []struct {
		name string
		data []byte
		want string // a part of the error, or empty for none
	}{
		{"complete", good, ""},
		{"empty", nil, "not a valid zip file"},
		{"cut", good[:len(good)-1], "not a valid zip file"},
		{"no text", archive("main_entry.txt", "bugreport-a.txt"), "has no text"},
		{"no main_entry.txt", archive("bugreport-a.txt", "text"), "has no text"},
		{"damaged", damaged, "bugreport-a.txt: "},
	} {
		if err := testReport(tc.data); tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: testReport = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// guest is a sandbox with Android.
type guest struct {
	fails string // the program that fails
	folds bool   // the device folds
	video []byte // the recording, or the bug report

	mu     sync.Mutex
	calls  []string // the requests without the reads of the state
	paused bool
}

// call notes a request. It gives the refusal of a paused sandbox.
func (g *guest) call(text string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if text != "getprop sys.boot_completed" {
		g.calls = append(g.calls, text)
	}
	if g.paused && text != "unpause" {
		return &ctrl.Error{Code: "ALREADY_PAUSED", Message: "the sandbox is paused"}
	}
	switch text {
	case "pause":
		g.paused = true
	case "unpause":
		g.paused = false
	}
	return nil
}

func (g *guest) Pause(context.Context) error   { return g.call("pause") }
func (g *guest) Unpause(context.Context) error { return g.call("unpause") }
func (g *guest) Close() error                  { return nil }
func (g *guest) SetNetwork(_ context.Context, up, down uint64, delay time.Duration) error {
	return g.call(fmt.Sprintf("network %d %d %v", up, down, delay))
}

// Exec runs a program of the guest.
func (g *guest) Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	if err := g.call(strings.Join(req.Argv, " ")); err != nil {
		return ctrl.ExecResult{}, err
	}
	var out string
	switch req.Argv[0] {
	case g.fails:
		return ctrl.ExecResult{ExitCode: 1, Stderr: []byte("no such thing\n")}, nil
	case "getprop":
		out = "1\n"
	case "dumpsys":
		out = "    mRotation=1 a\n"
	case "sh":
		if g.folds {
			out = "{identifier=6, name='OPENED'}, {identifier=7, name='CLOSED'}, {identifier=8, name='HALF_OPENED'}\n7\n"
		}
	case "screencap":
		out = "\x89PNG\r\n\x1a\n"
	case "bugreportz":
		out = "OK:/data/b.zip\n"
	case "cat":
		out = string(g.video)
	case "screenrecord":
		select {
		case <-req.Interrupt:
		case <-ctx.Done():
			return ctrl.ExecResult{}, ctx.Err()
		}
	}
	_, err := io.WriteString(req.Stdout, out)
	return ctrl.ExecResult{}, err
}

func TestRun(t *testing.T) {
	const reports = "bugreportz -p, cat /data/b.zip, sh -c rm \"$1\" && rm -f \"${1%.zip}\"-dumpstate_log-*.txt sh /data/b.zip"
	places := filepath.Join(t.TempDir(), "places.gpx")
	if err := os.WriteFile(places, []byte(`<gpx><wpt lat="37.5" lon="127.25"/></gpx>`), 0o600); err != nil {
		t.Fatal(err)
	}
	const lock = "cmd window fixed-to-user-rotation enabled, cmd window user-rotation lock "
	provider := func(name string) string {
		const c = "cmd location providers "
		return c + "remove-test-provider " + name + ", " + c + "add-test-provider " + name + ", " +
			c + "set-test-provider-enabled " + name + " true, " +
			c + "set-test-provider-location " + name + " --location 37.500000,127.250000"
	}
	for _, tc := range []struct {
		action string
		guest  *guest // nil for an empty one
		calls  string // the requests to the guest
		code   int
		out    string // a part of the output
		paused bool   // at the end
	}{
		{action: "key Volume up", calls: "input keyevent 24", out: "Volume up: done"},
		{action: "key Overview", calls: "input keyevent 187", out: "Overview: done"},
		{action: "rotate left", calls: "dumpsys window displays, " + lock + "2", out: "Rotate left: done"},
		{action: "rotate right", calls: "dumpsys window displays, " + lock + "0", out: "Rotate right: done"},
		{action: "rotate automatic", calls: "cmd window fixed-to-user-rotation default, cmd window user-rotation free", out: "Automatic: done"},
		{action: "profile Small phone", calls: "wm size 720x1280, wm density 320", out: "Profile: done"},
		{action: "profile Default", calls: "wm size reset, wm density reset", out: "Profile: done"},
		{action: "posture Half open", guest: &guest{folds: true}, calls: "cmd device_state state 8, wm size reset, wm density reset", out: "Posture: done"},
		{action: "location 37.5 127.25", calls: provider("gps") + ", " + provider("network"), out: "Location: done"},
		{action: "location clear", calls: "cmd location providers remove-test-provider gps, cmd location providers remove-test-provider network", out: "Location: done"},
		{action: "battery 37 Discharging", calls: "cmd battery set level 37, cmd battery set status 3, cmd battery unplug, cmd battery set present 1", out: "Battery: done"},
		{action: "battery reset", calls: "cmd battery reset", out: "Battery: done"},
		{action: "route " + places + " 1", calls: provider("gps") + ", " + provider("network"), out: "Route: done"},
		{action: "thermal Severe", calls: "cmd thermalservice override-status 3", out: "Thermal state: done"},
		{action: "thermal reset", calls: "cmd thermalservice reset", out: "Thermal state: done"},
		{action: "network GSM", calls: "network 14400 14400 350ms, ip link set eth0 up, cmd connectivity airplane-mode disable", out: "Network: done"},
		{action: "network Airplane mode", calls: "cmd connectivity airplane-mode enable, ip link set eth0 down", out: "Network: done"},
		{action: "network reset", calls: "network 0 0 0s, ip link set eth0 up, cmd connectivity airplane-mode disable", out: "Network: done"},
		{action: "report", guest: &guest{video: archive("main_entry.txt", "a.txt", "a.txt", "text")}, calls: reports, out: "Bug report: DIR"},
		{action: "screenshot", calls: "screencap -p", out: "Screenshot: DIR"},
		{action: "record", guest: &guest{video: video(4000)}, calls: "screenrecord --time-limit 180 FILE, cat FILE, rm FILE", out: "Recording: DIR"},
		{action: "pause", calls: "pause", out: "Pause: done", paused: true},
		{action: "continue", guest: &guest{paused: true}, calls: "unpause", out: "Continue: done"},
		{action: "start"},

		{action: "key Home", guest: &guest{fails: "input"}, calls: "input keyevent 3", code: 1, out: "Home: no such thing"},
		{action: "posture Closed", code: 1, out: "no posture in 1m0s"},
		{action: "location 37.5 200", calls: "", code: 1, out: "the longitude must be"},
		{action: "route main.go 1", code: 1, out: "Route: the file is not a GPX file"},
		{action: "route absent.gpx 1", code: 1, out: "absent.gpx"},
		{action: "report", guest: &guest{video: archive("a.txt", "text")}, calls: reports, code: 1, out: "has no text"},
		{action: "report", guest: &guest{fails: "bugreportz"}, calls: "bugreportz -p", code: 1, out: "no such thing"},
		{action: "screenshot", guest: &guest{fails: "screencap"}, calls: "screencap -p", code: 1, out: "no such thing"},
		{action: "record", guest: &guest{fails: "screenrecord"}, calls: "screenrecord --time-limit 180 FILE", code: 1, out: "no such thing"},
		{action: "record", guest: &guest{video: video(4000), fails: "rm"}, calls: "screenrecord --time-limit 180 FILE, cat FILE, rm FILE", code: 1, out: "no such thing"},
		{action: "record", guest: &guest{video: video(2900)}, calls: "screenrecord --time-limit 180 FILE, cat FILE, rm FILE", code: 1, out: "2.9s"},
		{action: "record", guest: &guest{video: video(6100)}, calls: "screenrecord --time-limit 180 FILE, cat FILE, rm FILE", code: 1, out: "6.1s"},
		{action: "record", guest: &guest{video: video(4000)[:90]}, calls: "screenrecord --time-limit 180 FILE, cat FILE, rm FILE", code: 1, out: "the boxes do not end"},
		{action: "continue", calls: "", code: 1, out: `"Pause"`},
		{action: "key Home", guest: &guest{paused: true}, calls: "", code: 1, out: `"Paused"`, paused: true},

		{action: "key", code: 2, out: "usage"},
		{action: "key Enter", code: 2, out: "usage"},
		{action: "rotate", code: 2, out: "usage"},
		{action: "profile Watch", code: 2, out: "usage"},
		{action: "posture Flat", code: 2, out: "usage"},
		{action: "location 37.5", code: 2, out: "usage"},
		{action: "battery 37 Broken", code: 2, out: "usage"},
		{action: "route " + places, code: 2, out: "usage"},
		{action: "route " + places + " 0", code: 2, out: "usage"},
		{action: "thermal Hot", code: 2, out: "usage"},
		{action: "network Fast", code: 2, out: "usage"},
		{action: "screenshot now", code: 2, out: "usage"},
		{action: "jump", code: 2, out: "usage"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			dir := t.TempDir()
			test := func(t *testing.T) {
				g := tc.guest
				if g == nil {
					g = &guest{}
				}
				dial := func(string) func(...string) (panel.Conn, error) {
					return func(...string) (panel.Conn, error) { return g, nil }
				}
				var out bytes.Buffer
				code := run(append([]string{"-control", "s", "-out", dir}, strings.Fields(tc.action)...), dial, &out, &out)
				g.mu.Lock()
				defer g.mu.Unlock()
				var calls []string
				cleaned := false
				for _, c := range g.calls {
					if strings.HasPrefix(c, "find ") {
						cleaned = true
						continue
					}
					if strings.HasPrefix(c, "sh -c cmd device_state ") {
						continue
					}
					if i := strings.Index(c, "/data/local/tmp/"); i >= 0 {
						c = c[:i] + "FILE"
					}
					calls = append(calls, c)
				}
				if got := strings.Join(calls, ", "); got != tc.calls {
					t.Errorf("the guest got %q, want %q", got, tc.calls)
				}
				if want := strings.ReplaceAll(tc.out, "DIR", dir+string(os.PathSeparator)); code != tc.code || !strings.Contains(out.String(), want) {
					t.Errorf("the exit code is %d with the output %q, want %d with %q", code, out.String(), tc.code, want)
				}
				if g.paused != tc.paused {
					t.Errorf("paused = %v at the end, want %v", g.paused, tc.paused)
				}
				if tc.action == "start" && !cleaned {
					t.Error("the panel removed no old recordings")
				}
			}
			if tc.action == "pause" { // the program leaves the panel open, so a bubble does not end
				test(t)
				return
			}
			synctest.Test(t, test)
		})
	}
}
