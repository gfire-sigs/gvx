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
	"context"
	"strings"
	"testing"
)

func TestMountAddRejectsNoAtimeForNonVolume(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"tmpfs", []string{"--type=tmpfs", "--dst=/t", "--noatime"}},
		{"bind", []string{"--type=bind", "--src=" + t.TempDir(), "--dst=/b", "--noatime"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := mountAddSubcommand(context.Background(), tc.args, &stdout, &stderr)
			if code != 2 || !strings.Contains(stderr.String(), "--noatime requires --type=volume") {
				t.Fatalf("mountAddSubcommand(%v) = (code=%d, stderr=%q), want code 2 with '--noatime requires --type=volume'", tc.args, code, stderr.String())
			}
		})
	}
}
