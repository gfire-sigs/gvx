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

//go:build linux

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// snapshotImageEntrypoint returns the ENTRYPOINT of the Dockerfile at path.
func snapshotImageEntrypoint(t *testing.T, path string) []string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the Dockerfile: %v", err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		array, ok := strings.CutPrefix(scanner.Text(), "ENTRYPOINT ")
		if !ok {
			continue
		}
		var entrypoint []string
		if err := json.Unmarshal([]byte(array), &entrypoint); err != nil {
			t.Fatalf("decode ENTRYPOINT %q: %v", array, err)
		}
		return entrypoint
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan the Dockerfile: %v", err)
	}
	t.Fatalf("the Dockerfile has no ENTRYPOINT:\n%s", content)
	return nil
}

// TestE2ESnapshotImageEntrypointRestores runs the ENTRYPOINT that
// tools/snapshotimage writes, with the image paths mapped back to the build
// context. The rungvx copy of the context must restore the warmed HTTP
// server from the flags of the image alone.
func TestE2ESnapshotImageEntrypointRestores(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("an Android app cannot bind the Unix control socket of the snapshot builder")
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			// The build verifies the restore flags itself in the other
			// snapshot test, so this build skips that step.
			build := buildWarmHTTPSnapshot(t, staticRungvx(t), b, "-verify=false")

			entrypoint := snapshotImageEntrypoint(t, filepath.Join(build.outDir, "Dockerfile"))
			if len(entrypoint) == 0 || entrypoint[0] != "/usr/local/bin/rungvx" {
				t.Fatalf("ENTRYPOINT = %q, want /usr/local/bin/rungvx first", entrypoint)
			}
			hostAddr := freeLoopbackControlSocketAddr(t)
			toHost := strings.NewReplacer(
				"=/cache", "="+filepath.Join(build.outDir, "cache"),
				"=/snapshot", "="+filepath.Join(build.outDir, "snapshot"),
				"=0.0.0.0:"+warmHTTPGuestPort+":", "="+hostAddr+":",
			)
			args := make([]string, 0, len(entrypoint)-1)
			for _, arg := range entrypoint[1:] {
				args = append(args, toHost.Replace(arg))
			}
			output := startRestoredWarmHTTP(t, filepath.Join(build.outDir, "rungvx"), args)

			status := getWarmHTTPStatus(t, hostAddr, output)
			if status.BootID != build.bootID || status.Requests != 1 {
				t.Errorf("restored response = %+v, want boot ID %q and 1 request", status, build.bootID)
			}
		})
	}
}
