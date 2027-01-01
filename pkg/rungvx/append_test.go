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
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// inspectedImage has the fields of "inspect" that the append tests read.
type inspectedImage struct {
	ID     string `json:"Id"`
	Config struct{ Env, Cmd []string }
	RootFS struct{ Layers []string }
}

func (e *cliEnv) inspect(name string) inspectedImage {
	e.t.Helper()
	var images []inspectedImage
	out := e.run("inspect", name).mustSucceed(e.t, "inspect "+name).stdout
	if err := json.Unmarshal([]byte(out), &images); err != nil || len(images) != 1 {
		e.t.Fatalf("inspect %s gave %d images (%v):\n%s", name, len(images), err, out)
	}
	return images[0]
}

// appendImage executes "image append" with the cache of e.
func (e *cliEnv) appendImage(args ...string) cliResult {
	e.t.Helper()
	return runCLIArgs(e.t, nil, append([]string{"image", "append", "-cache-dir", e.cacheDir}, args...)...)
}

func TestImageAppendAddsOneLayerUnderANewName(t *testing.T) {
	reg := startRegistry(t, twoFiles()...)
	env := newCLIEnv(t)
	env.pull(reg.ref("v1"))
	before := env.inspect(reg.ref("v1"))
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "added"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := env.appendImage(reg.ref("v1"), folder, "mine:dev").mustSucceed(t, "image append").stdout
	if out != "Created image: mine:dev\n" {
		t.Errorf("image append printed %q", out)
	}
	after := env.inspect("mine:dev")
	if n := len(before.RootFS.Layers); len(after.RootFS.Layers) != n+1 || !slices.Equal(after.RootFS.Layers[:n], before.RootFS.Layers) {
		t.Errorf("layers = %v, want the layers %v and one more", after.RootFS.Layers, before.RootFS.Layers)
	}
	if after.ID == before.ID || !slices.Equal(after.Config.Env, before.Config.Env) || !slices.Equal(after.Config.Cmd, before.Config.Cmd) {
		t.Errorf("new image = %+v, want another ID and the config of %+v", after, before)
	}
	if again := env.inspect(reg.ref("v1")); again.ID != before.ID {
		t.Errorf("the base has the ID %s, want %s", again.ID, before.ID)
	}
}

func TestImageAppendKeepsBlobsForSave(t *testing.T) {
	reg := startRegistry(t, twoFiles()...)
	env := newCLIEnv(t)
	env.run("pull", "-keep-blobs", reg.ref("v1")).mustSucceed(t, "pull")
	env.appendImage("-keep-blobs", reg.ref("v1"), t.TempDir(), "mine:dev").mustSucceed(t, "image append")
	env.run("save", "-o", filepath.Join(t.TempDir(), "image.tar"), "mine:dev").mustSucceed(t, "save")
}

func TestImageAppendDoesNotCreateAMissingCacheDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent-cache")
	res := runCLIArgs(t, nil, "image", "append", "-cache-dir", missing, "alpine:3.20", t.TempDir(), "mine:dev")
	if res.code != 1 || !strings.Contains(res.stderr, "no such image: alpine:3.20") {
		t.Errorf("image append = (%d, %q, %q), want exit 1 and no-such-image error", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("image append created the cache folder (stat err = %v)", err)
	}
}

func TestImageAppendReportsErrors(t *testing.T) {
	reg := startRegistry(t, twoFiles()...)
	env := newCLIEnv(t)
	env.pull(reg.ref("v1"))
	folder := t.TempDir()
	notTar := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(notTar, []byte(strings.Repeat("no archive ", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"too few arguments", []string{reg.ref("v1"), folder}, 2, "want IMAGE, LAYER, and NEW_IMAGE arguments, got 2"},
		{"bad name", []string{reg.ref("v1"), folder, "Bad Name"}, 2, "Bad Name"},
		{"digest as name", []string{reg.ref("v1"), folder, "mine@sha256:" + strings.Repeat("a", 64)}, 2, "must not have a digest"},
		{"unknown image", []string{"absent:1", folder, "mine:dev"}, 1, "no such image: absent:1"},
		{"no layer", []string{reg.ref("v1"), filepath.Join(folder, "absent"), "mine:dev"}, 1, "open the layer"},
		{"not a tar archive", []string{reg.ref("v1"), notTar, "mine:dev"}, 1, "tar"},
		{"layer is the cache", []string{reg.ref("v1"), env.cacheDir, "mine:dev"}, 1, "overlaps the layer cache directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := env.appendImage(tc.args...)
			if res.code != tc.code || !strings.Contains(res.stderr, tc.want) || res.stdout != "" {
				t.Errorf("image append = (%d, %q, %q), want exit %d and %q", res.code, res.stdout, res.stderr, tc.code, tc.want)
			}
		})
	}
	if env.run("inspect", "mine:dev").code == 0 {
		t.Error("a failed append left the image mine:dev")
	}
}
