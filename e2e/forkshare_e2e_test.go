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
	"fmt"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

// TestE2EForkedProcessSharesMemory forks a guest process that writes one byte in
// each 2 MiB of 64 MiB. The WHPX backend copies 16 KiB for each write. The
// other backends have no copy unit, so they copy up to 2 MiB.
func TestE2EForkedProcessSharesMemory(t *testing.T) {
	bin := acceptprog.BuildCOWProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			var out, errOut bytes.Buffer
			sb, err := gvx.New(ctx, gvx.Config{
				Platform:            b.plat,
				NetworkMode:         gvx.NetModeNone,
				OCICacheDir:         sharedCacheDir(t),
				BinaryPath:          bin,
				Argv:                []string{"/bin/cowprobe", "fork-share"},
				Stdout:              &out,
				Stderr:              &errOut,
				DisableHostLockdown: true,
			})
			skipWhenFixedAddressRefused(t, "New(cowprobe)", err)
			if err != nil {
				t.Fatalf("New(cowprobe): %v", err)
			}
			defer func() {
				if err := sb.Close(); err != nil {
					t.Errorf("Close(%s): %v", b.name, err)
				}
			}()
			code, err := sb.Run(ctx)
			skipWhenFixedAddressRefused(t, "Run(cowprobe)", err)
			if err != nil || code != 0 {
				t.Fatalf("cowprobe on %s = (%d, %v)\nstdout:\n%s\nstderr:\n%s", b.name, code, err, out.String(), errOut.String())
			}
			_, rest, _ := strings.Cut(out.String(), "PASS fork-share:")
			var grown int64
			if _, err := fmt.Sscanf(rest, "%d\n", &grown); err != nil {
				t.Fatalf("no fork-share result in %q: %v", out.String(), err)
			}
			t.Logf("%s: the writes of the child took %d KiB", b.name, grown>>10)
			if b.plat == gvx.PlatformWHPX && grown > 8<<20 {
				t.Errorf("32 one-byte writes took %d MiB of guest memory, want at most 8 MiB", grown>>20)
			}
		})
	}
}
