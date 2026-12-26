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

package gpurender

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRendererFileHasTheExeSuffixOnWindows(t *testing.T) {
	if got := rendererFile(); got != "gvx-gpu-renderer.exe" {
		t.Fatalf("rendererFile() = %q, want gvx-gpu-renderer.exe", got)
	}
}

// TestLocateSearchesForTheExeSuffix verifies that Locate finds the renderer as gvx-gpu-renderer.exe in
// the bundle next to the executable. The test binary stands for that executable.
func TestLocateSearchesForTheExeSuffix(t *testing.T) {
	t.Setenv(EnvRenderer, "")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	bundle := filepath.Join(filepath.Dir(self), "gvx-gpu-renderer")
	bin := filepath.Join(bundle, "bin")
	if _, err := os.Stat(bundle); err == nil {
		t.Fatalf("%s exists before the test", bundle)
	}
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(bundle) })

	// A file without the suffix is not the renderer.
	if err := os.WriteFile(filepath.Join(bin, "gvx-gpu-renderer"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = Locate("")
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), filepath.Join(bin, "gvx-gpu-renderer.exe")) {
		t.Fatalf("Locate with a file without the suffix = %v, want ErrNotFound that names gvx-gpu-renderer.exe", err)
	}

	want := filepath.Join(bin, "gvx-gpu-renderer.exe")
	if err := os.WriteFile(want, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := Locate("")
	if err != nil || got != want {
		t.Fatalf("Locate = %q, %v, want %q", got, err, want)
	}
}
