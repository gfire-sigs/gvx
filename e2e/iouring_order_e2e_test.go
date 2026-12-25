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
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

func TestE2EIOUringOrder(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{
		"link-order",
		"link-break",
		"hardlink",
		"drain",
		"timeout-count",
		"timeout-abs",
		"timeout-update",
		"timeout-multishot",
		"link-timeout-fires",
		"link-timeout-cancelled",
		"cancel-userdata",
		"cancel-fd",
		"cancel-op",
		"cancel-any",
		"cqe-skip",
		"sync-cancel",
		"register-clock",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, "order")
			t.Logf("iouringprobe order output:\n%s", out)
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("iouringprobe order exited with %d\n%s", code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("subtest %s did not pass\n%s", name, out)
				}
			}
			if strings.Contains(out, "FAIL ") {
				t.Errorf("failed subtests:\n%s", out)
			}
		})
	}
}
