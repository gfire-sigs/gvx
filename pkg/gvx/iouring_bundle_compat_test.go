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
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// newBundleCompatConfig returns a config that restores a bundle of
// buildTestCatLayer.
func newBundleCompatConfig(t *testing.T, cacheDir string, ioUring bool) Config {
	t.Helper()
	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.NetworkMode = NetModeNone
	cfg.IOUring = IOUringConfig{Enabled: ioUring}
	return cfg
}

// readV1Manifest reads the manifest in dir. It must have version 1, which has
// no io_uring field.
func readV1Manifest(t *testing.T, dir string) CheckpointManifest {
	t.Helper()
	manifest, err := readAndParseManifest(dir)
	if err != nil {
		t.Fatalf("readAndParseManifest(%s): %v", dir, err)
	}
	if manifest.Version != CheckpointManifestVersion || manifest.IOUring {
		t.Fatalf("manifest = version %d with io_uring=%t, want version %d without io_uring", manifest.Version, manifest.IOUring, CheckpointManifestVersion)
	}
	return manifest
}

// expectRestoreError restores dir and returns the error. A successful restore
// fails the test.
func expectRestoreError(t *testing.T, cfg Config, dir string) error {
	t.Helper()
	sb, err := Restore(context.Background(), cfg, RestoreOptions{Dir: dir})
	if err == nil {
		_ = sb.Close()
		t.Fatalf("Restore(%s) with io_uring=%t succeeded, want an error", dir, cfg.IOUring.Enabled)
	}
	return err
}

// TestRestoreRejectsBundleBeforeIOUring restores a committed bundle that
// v0.40.10002026120704, the last release without io_uring, saved on
// darwin/arm64. The README.md beside it holds the command. A restore with
// io_uring fails on the manifest. A restore without io_uring passes the manifest
// and fails on the fingerprint of the saved types, before it decodes any object.
func TestRestoreRejectsBundleBeforeIOUring(t *testing.T) {
	dir := filepath.Join("testdata", "pre_iouring_v1_arm64")
	manifest := readV1Manifest(t, dir)
	if err := validateManifestIOUring(manifest, true); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateManifestIOUring(enabled) = %v, want ErrInvalidConfig", err)
	}
	if err := validateManifestIOUring(manifest, false); err != nil {
		t.Fatalf("validateManifestIOUring(disabled) = %v, want nil", err)
	}
	if runtime.GOOS != manifest.GOOS || runtime.GOARCH != manifest.GOARCH {
		t.Skipf("the manifest checks passed; the restore needs %s/%s, which saved the bundle", manifest.GOOS, manifest.GOARCH)
	}

	// Compile the layer that the manifest names into the cache.
	cacheDir := t.TempDir()
	prime := newBundleCompatConfig(t, cacheDir, false)
	prime.OCILayerTars = [][]byte{buildTestCatLayer(t)}
	prime.Argv = []string{"/bin/cat"}
	sb, err := New(context.Background(), prime)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := expectRestoreError(t, newBundleCompatConfig(t, cacheDir, true), dir); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Restore with io_uring = %v, want ErrInvalidConfig", err)
	}
	const want = "saved by a binary with different types (fingerprint "
	if err := expectRestoreError(t, newBundleCompatConfig(t, cacheDir, false), dir); !strings.Contains(err.Error(), want) {
		t.Fatalf("Restore without io_uring = %v, want an error with %q", err, want)
	}
}
