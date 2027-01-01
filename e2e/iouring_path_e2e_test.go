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
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

func runIOUringPathProbe(t *testing.T, b gateBackend, bin string, workspaceDir string, env []string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var out, errOut bytes.Buffer
	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            b.plat,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         t.TempDir(),
		WorkspacePath:       workspaceDir,
		BinaryPath:          bin,
		Argv:                []string{"/bin/app", "path"},
		Envv:                env,
		IOUring:             gvx.IOUringConfig{Enabled: true},
		Stdout:              &out,
		Stderr:              &errOut,
		DisableHostLockdown: true,
	})
	skipWhenFixedAddressRefused(t, "New(iouringprobe path)", err)
	defer func() {
		if err := sb.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	code, err := sb.Run(ctx)
	skipWhenFixedAddressRefused(t, "Run(iouringprobe path)", err)
	if errOut.Len() > 0 {
		t.Logf("guest stderr:\n%s", errOut.String())
	}
	return code, out.String()
}

func TestE2EIOUringPath(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{
		"openat",
		"openat2-resolve-beneath",
		"openat-direct-linked-read",
		"statx",
		"renameat",
		"unlinkat",
		"mkdirat",
		"symlinkat",
		"linkat",
		"xattr",
		"path-personality",
		"path-proc-self",
		"path-sharer-cwd-root",
		"path-cancel-close-sqpoll",
		"openat-pty",
		"pty-background-read",
	}

	modes := []struct {
		name string
		ws   bool
		env  []string
	}{
		{name: "tmpfs"},
		{name: "hostfs", ws: true, env: []string{"GVX_IOURING_PATH_ROOT=/workspace"}},
	}

	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			for _, m := range modes {
				t.Run(m.name, func(t *testing.T) {
					wsDir := ""
					if m.ws {
						wsDir = t.TempDir()
					}
					code, out := runIOUringPathProbe(t, b, bin, wsDir, m.env)
					t.Logf("iouringprobe path (%s) output:\n%s", m.name, out)
					if code != 0 || !strings.Contains(out, "DONE") {
						t.Fatalf("iouringprobe path (%s) exited with %d\n%s", m.name, code, out)
					}
					for _, name := range want {
						if !strings.Contains(out, "PASS "+name+"\n") {
							t.Errorf("subtest %s (%s) did not pass\n%s", name, m.name, out)
						}
					}
					if strings.Contains(out, "FAIL ") {
						t.Errorf("failed subtests (%s):\n%s", m.name, out)
					}
				})
			}
		})
	}
}
