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
	"errors"
	"strings"
	"testing"
)

func TestCloseSandboxAndReport(t *testing.T) {
	closeErr := errors.New("hostfs: replace .gvx_meta: sharing violation")

	t.Run("zero exit with close error reports error and exits 1", func(t *testing.T) {
		var stderr bytes.Buffer
		got := closeSandboxAndReport(func() error { return closeErr }, "rungvx run", &stderr, 0)
		if got != 1 {
			t.Fatalf("exit code = %d, want 1", got)
		}
		if !strings.Contains(stderr.String(), "rungvx run: close sandbox:") || !strings.Contains(stderr.String(), closeErr.Error()) {
			t.Fatalf("stderr = %q, want close error message", stderr.String())
		}
	})

	t.Run("nonzero guest exit preserves exit code while reporting close error", func(t *testing.T) {
		var stderr bytes.Buffer
		got := closeSandboxAndReport(func() error { return closeErr }, "rungvx restore", &stderr, 7)
		if got != 7 {
			t.Fatalf("exit code = %d, want 7", got)
		}
		if !strings.Contains(stderr.String(), "rungvx restore: close sandbox:") {
			t.Fatalf("stderr = %q, want restore close error message", stderr.String())
		}
	})

	t.Run("clean close preserves exit code with no stderr", func(t *testing.T) {
		var stderr bytes.Buffer
		got := closeSandboxAndReport(func() error { return nil }, "rungvx run", &stderr, 0)
		if got != 0 || stderr.Len() != 0 {
			t.Fatalf("exit code = %d, stderr = %q; want 0, empty", got, stderr.String())
		}
	})

	t.Run("nonzero guest exit with clean close preserves exit code with no stderr", func(t *testing.T) {
		var stderr bytes.Buffer
		got := closeSandboxAndReport(func() error { return nil }, "rungvx run", &stderr, 42)
		if got != 42 || stderr.Len() != 0 {
			t.Fatalf("exit code = %d, stderr = %q; want 42, empty", got, stderr.String())
		}
	})
}
