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

package hostfs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestOpenSweepStatsOnlyEphemeralNames checks that the startup sweep of
// ephemeral files lists names only and stats just the ephemeral ones. A typed
// listing costs one lstat per entry on NFSv3, so a sweep that used it made
// workspace startup cost one host call per entry of the mount root.
func TestOpenSweepStatsOnlyEphemeralNames(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const plain = 200
	for i := 0; i < plain; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	staleFile := filepath.Join(dir, ephemeralTmpPrefix+"stale")
	if err := os.WriteFile(staleFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ephemeralDir := filepath.Join(dir, ephemeralTmpPrefix+"dir")
	if err := os.Mkdir(ephemeralDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleMetaTmp := filepath.Join(dir, MetaFileName+".tmp.stale")
	if err := os.WriteFile(staleMetaTmp, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}

	ch := &countingHost{}
	ws, err := openWorkspace(dir, false, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		wrapHost: func(b hostBackend) hostBackend {
			ch.hostBackend = b
			return ch
		},
	})
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	t.Cleanup(func() {
		if err := ws.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Errorf("stale ephemeral file survived the sweep (err=%v)", err)
	}
	if _, err := os.Stat(staleMetaTmp); !os.IsNotExist(err) {
		t.Errorf("stale meta temp file survived the sweep (err=%v)", err)
	}
	if _, err := os.Stat(ephemeralDir); err != nil {
		t.Errorf("sweep removed a directory with an ephemeral name: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f0000")); err != nil {
		t.Errorf("sweep removed a plain file: %v", err)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.calls["readDirNames"] == 0 || ch.calls["readDirNamesAt"] == 0 {
		t.Errorf("sweep did not list names via readDirNames and readDirNamesAt: calls=%v", ch.calls)
	}
	if n := ch.calls["readDir"] + ch.calls["readDirAt"]; n != 0 {
		t.Errorf("startup made %d typed listings, want 0: calls=%v", n, ch.calls)
	}
	if n := ch.calls["lstat"]; n > 4 {
		t.Errorf("startup made %d lstat calls for %d entries, want a few: calls=%v", n, plain+3, ch.calls)
	}
}
