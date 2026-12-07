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
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/gvx"
)

const (
	snapshotImagePkg = "z.gfire.dev/gvx/tools/snapshotimage"

	warmHTTPImage     = "e2ewarmhttp:latest"
	warmHTTPGuestPort = "8080"
)

// warmHTTPStatus is the JSON body that the guest warmhttp serves at "/".
type warmHTTPStatus struct {
	BootID   string `json:"boot_id"`
	PID      int    `json:"pid"`
	Requests uint64 `json:"requests"`
}

var warmHTTPBootIDPattern = regexp.MustCompile(`LISTENING boot_id=([0-9a-f]{16}) `)

// snapshotBuild is the result of one run of tools/snapshotimage.
type snapshotBuild struct {
	// outDir holds the cache directory and the snapshot directory.
	outDir string
	// bootID is the boot ID that the guest printed before the checkpoint.
	bootID string
	// platformFlags select the backend of the build on rungvx restore.
	platformFlags []string
}

// newWarmHTTPRegistry serves an image that holds only the guest warmhttp and
// returns the registry URL.
func newWarmHTTPRegistry(t *testing.T) string {
	t.Helper()
	guest, err := os.ReadFile(acceptprog.BuildWarmHTTP(t, hostArch()))
	if err != nil {
		t.Fatalf("read the guest warmhttp: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "warmhttp", Data: guest, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	return testimage.NewRegistry(t, "e2ewarmhttp", "latest", testimage.Image{
		Arch:       hostArch(),
		Layers:     [][]byte{layer},
		Entrypoint: []string{"/warmhttp"},
	})
}

// buildWarmHTTPSnapshot runs tools/snapshotimage against the warmhttp image
// with the rungvx binary rungvxBin on backend b. extraFlags go to the tool.
func buildWarmHTTPSnapshot(t *testing.T, rungvxBin string, b gateBackend, extraFlags ...string) snapshotBuild {
	t.Helper()
	tool := toolPath(t, snapshotImagePkg)
	regURL := newWarmHTTPRegistry(t)
	build := snapshotBuild{
		outDir:        filepath.Join(t.TempDir(), "context"),
		platformFlags: []string{"-platform=" + string(b.plat)},
	}
	if runtime.GOOS == "windows" && b.plat == gvx.PlatformSystrap {
		build.platformFlags = append(build.platformFlags, "-allow-unconfined-systrap")
	}

	args := []string{
		"-rungvx=" + rungvxBin,
		"-out=" + build.outDir,
		"-publish=" + warmHTTPGuestPort,
		"-ready=http:" + warmHTTPGuestPort + "/healthz",
		"-run-arg=-registry-url=" + regURL,
	}
	for _, f := range build.platformFlags {
		args = append(args, "-run-arg="+f, "-restore-arg="+f)
	}
	args = append(args, extraFlags...)
	args = append(args, warmHTTPImage)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		skipWhenFixedAddressRefused(t, "snapshotimage", fmt.Errorf("%w: %s", err, stderr.String()))
		t.Fatalf("snapshotimage %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
	}
	m := warmHTTPBootIDPattern.FindStringSubmatch(stderr.String())
	if m == nil {
		t.Fatalf("the guest boot ID is missing from the output of snapshotimage: %s", stderr.String())
	}
	build.bootID = m[1]
	verifyCheckpointBundleFiles(t, filepath.Join(build.outDir, "snapshot"))
	return build
}

// copyTreeReadOnly copies the tree at src to dst and removes every write
// permission, as the layer of a container image on a read-only root does.
func copyTreeReadOnly(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatalf("copy %s to %s: %v", src, dst, err)
	}
	setTreeMode := func(dirMode, fileMode fs.FileMode) error {
		return filepath.WalkDir(dst, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return os.Chmod(path, dirMode)
			}
			return os.Chmod(path, fileMode)
		})
	}
	// The test directory cannot be removed while its directories are read-only.
	t.Cleanup(func() { _ = setTreeMode(0o700, 0o600) })
	if err := setTreeMode(0o500, 0o400); err != nil {
		t.Fatalf("make %s read-only: %v", dst, err)
	}
}

// startRestoredWarmHTTP starts rungvxBin with args, which restore a warmhttp
// snapshot that publishes the guest port at hostAddr. It stops the process
// when the test ends.
func startRestoredWarmHTTP(t *testing.T, rungvxBin string, args []string) *checkpointNotifyBuffer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	output := newCheckpointNotifyBuffer()
	cmd := exec.CommandContext(ctx, rungvxBin, args...)
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start rungvx %v: %v", args, err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	return output
}

// getWarmHTTPStatus requests "/" at hostAddr until the restored guest answers.
func getWarmHTTPStatus(t *testing.T, hostAddr string, output *checkpointNotifyBuffer) warmHTTPStatus {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	deadline := time.Now().Add(time.Minute)
	for {
		status, err := func() (warmHTTPStatus, error) {
			resp, err := client.Get("http://" + hostAddr + "/")
			if err != nil {
				return warmHTTPStatus{}, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return warmHTTPStatus{}, err
			}
			var status warmHTTPStatus
			if err := json.Unmarshal(body, &status); err != nil {
				return warmHTTPStatus{}, fmt.Errorf("decode %q: %w", body, err)
			}
			return status, nil
		}()
		if err == nil {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("the restored guest did not answer at %s: %v (rungvx output: %s)", hostAddr, err, output.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestE2ESnapshotImageRestoresWarmHTTPServer builds a snapshot of a Go HTTP
// server with tools/snapshotimage, moves the cache and the bundle to a
// read-only tree, and restores them in a new rungvx process. The restored
// server must be the process that the build warmed: it answers on its saved
// listener with the same boot ID, and it has counted no request yet.
func TestE2ESnapshotImageRestoresWarmHTTPServer(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("an Android app cannot bind the Unix control socket of the snapshot builder")
	}
	rungvxBin := toolPath(t, rungvxPkg)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			build := buildWarmHTTPSnapshot(t, rungvxBin, b, "-dockerfile=false")

			image := filepath.Join(t.TempDir(), "image")
			copyTreeReadOnly(t, build.outDir, image)
			hostAddr := freeLoopbackControlSocketAddr(t)
			args := []string{
				"restore",
				"--pull=never",
				"-cache-dir=" + filepath.Join(image, "cache"),
				"-checkpoint-dir=" + filepath.Join(image, "snapshot"),
				"--cpus=1",
				"-p=" + hostAddr + ":" + warmHTTPGuestPort,
			}
			args = append(args, build.platformFlags...)
			output := startRestoredWarmHTTP(t, rungvxBin, args)

			first := getWarmHTTPStatus(t, hostAddr, output)
			if first.BootID != build.bootID {
				t.Errorf("restored boot ID = %q, want %q of the warmed process", first.BootID, build.bootID)
			}
			// The build requested only /healthz, and the verification restore
			// of the build ran on a copy of the saved state.
			if first.Requests != 1 {
				t.Errorf("first restored response counts %d requests, want 1", first.Requests)
			}
			second := getWarmHTTPStatus(t, hostAddr, output)
			if second.BootID != build.bootID || second.Requests != 2 {
				t.Errorf("second restored response = %+v, want boot ID %q and 2 requests", second, build.bootID)
			}
		})
	}
}
