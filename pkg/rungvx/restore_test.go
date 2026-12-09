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

package rungvx

import (
	"bytes"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

func TestParseRestoreServeAndAttachBindFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	rc, code, done := parseRestoreArgs([]string{
		"-checkpoint-dir", t.TempDir(),
		"--serve", "/host/proj:/mnt/proj",
		"--serve", "/host/file.txt:/mnt/file.txt:ro",
		"--attach-bind", "/host/data:/mnt/data:ro",
	}, bytes.NewReader(nil), &stdout, &stderr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs failed: code=%d done=%v stderr=%s", code, done, stderr.String())
	}
	if len(rc.cfg.ServeMounts) != 2 {
		t.Fatalf("ServeMounts len = %d, want 2: %+v", len(rc.cfg.ServeMounts), rc.cfg.ServeMounts)
	}
	if rc.cfg.ServeMounts[0].HostPath != "/host/proj" || rc.cfg.ServeMounts[0].GuestPath != "/mnt/proj" || rc.cfg.ServeMounts[0].ReadOnly {
		t.Fatalf("ServeMounts[0] = %+v", rc.cfg.ServeMounts[0])
	}
	if rc.cfg.ServeMounts[1].HostPath != "/host/file.txt" || rc.cfg.ServeMounts[1].GuestPath != "/mnt/file.txt" || !rc.cfg.ServeMounts[1].ReadOnly {
		t.Fatalf("ServeMounts[1] = %+v", rc.cfg.ServeMounts[1])
	}
	if len(rc.cfg.Mounts) != 1 || rc.cfg.Mounts[0].Kind != gvx.MountBind || rc.cfg.Mounts[0].HostPath != "/host/data" || rc.cfg.Mounts[0].GuestPath != "/mnt/data" || !rc.cfg.Mounts[0].ReadOnly {
		t.Fatalf("Mounts = %+v, want 1 ro bind mount", rc.cfg.Mounts)
	}
}

func TestParseRestoreRejectsCPUProfileFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	_, code, done := parseRestoreArgs([]string{
		"-checkpoint-dir", t.TempDir(),
		"--cpu-profile", "portable",
	}, bytes.NewReader(nil), &stdout, &stderr)
	if !done || code != 2 || !strings.Contains(stderr.String(), "cpu-profile") {
		t.Fatalf("parseRestoreArgs = (code %d, done %v, stderr %q), want usage error 2: a restore keeps the CPU features of its bundle", code, done, stderr.String())
	}
}

// TestParseRestoreOpensBundleForWritingOnlyWithControl verifies that restore
// keeps Config.CheckpointDir only when a control listener can request a new
// checkpoint. A read-only bundle, such as one in a container image, must
// restore without write access.
func TestParseRestoreOpensBundleForWritingOnlyWithControl(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		args    []string
		wantDir string
	}{
		{name: "no control socket", args: []string{"-checkpoint-dir", dir}, wantDir: ""},
		{name: "control socket", args: []string{"-checkpoint-dir", dir, "-control-socket", "127.0.0.1:0"}, wantDir: dir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			rc, code, done := parseRestoreArgs(tc.args, bytes.NewReader(nil), &stdout, &stderr)
			if done || code != 0 {
				t.Fatalf("parseRestoreArgs failed: code=%d done=%v stderr=%s", code, done, stderr.String())
			}
			if rc.dir != dir {
				t.Errorf("restore source dir = %q, want %q", rc.dir, dir)
			}
			if rc.cfg.CheckpointDir != tc.wantDir {
				t.Errorf("Config.CheckpointDir = %q, want %q", rc.cfg.CheckpointDir, tc.wantDir)
			}
		})
	}
}

func TestParseRestoreHostUser(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	rc, code, done := parseRestoreArgs([]string{"-checkpoint-dir", dir, "--user=host"}, bytes.NewReader(nil), &stdout, &stderr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs(--user=host) failed: code=%d done=%v stderr=%s", code, done, stderr.String())
	}
	if !rc.cfg.HostIdentity || rc.cfg.User != "" {
		t.Fatalf("restore HostIdentity=%v User=%q, want true \"\"", rc.cfg.HostIdentity, rc.cfg.User)
	}
}

func TestParseRestoreMountNoAtime(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	rc, code, done := parseRestoreArgs([]string{
		"-checkpoint-dir", dir,
		"--mount", "type=volume,src=data,dst=/v,noatime",
	}, bytes.NewReader(nil), &stdout, &stderr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs failed: code=%d done=%v stderr=%s", code, done, stderr.String())
	}
	if len(rc.cfg.Mounts) != 1 || rc.cfg.Mounts[0].Kind != gvx.MountVolume || rc.cfg.Mounts[0].VolumeName != "data" || rc.cfg.Mounts[0].GuestPath != "/v" || !rc.cfg.Mounts[0].NoAtime {
		t.Fatalf("restore Mounts = %+v, want 1 ext4lite volume with NoAtime=true", rc.cfg.Mounts)
	}

	stdout.Reset()
	stderr.Reset()
	_, code, done = parseRestoreArgs([]string{
		"-checkpoint-dir", dir,
		"--mount", "type=bind,src=/tmp,dst=/g,noatime",
	}, bytes.NewReader(nil), &stdout, &stderr)
	if !done || code != 2 || !strings.Contains(stderr.String(), "noatime") {
		t.Fatalf("parseRestoreArgs(invalid noatime) = (code=%d, done=%v, stderr=%q), want code 2 naming noatime", code, done, stderr.String())
	}
}
