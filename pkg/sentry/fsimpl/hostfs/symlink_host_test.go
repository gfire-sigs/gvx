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

import "testing"

func TestHostSymlinkVisibleRule(t *testing.T) {
	cases := []struct {
		rel, target string
		contained   bool // want for SymlinkVirtual and SymlinkContained
		host        bool // want for SymlinkHost
	}{
		{"l", "a", true, true},
		{"d/l", "../c", true, true},
		{"d/l", "../../c", false, true},
		{"l", "/abs", false, true},
		// validateSymlinkTarget accepts an empty target; Linux cannot store one.
		{"l", "", true, false},
	}
	for _, m := range []SymlinkMode{SymlinkVirtual, SymlinkContained, SymlinkHost} {
		w := &Workspace{symlinkMode: m}
		for _, c := range cases {
			want := c.contained
			if m == SymlinkHost {
				want = c.host
			}
			if got := w.hostSymlinkVisible(c.rel, c.target); got != want {
				t.Errorf("mode %s: hostSymlinkVisible(%q, %q) = %v, want %v", m, c.rel, c.target, got, want)
			}
		}
	}
}

func TestParseSymlinkModeAcceptsHost(t *testing.T) {
	got, err := parseSymlinkMode(SymlinkHost)
	if err != nil || got != SymlinkHost {
		t.Fatalf("parseSymlinkMode(%q) = (%q, %v), want (%q, nil)", SymlinkHost, got, err, SymlinkHost)
	}
	if _, err := parseSymlinkMode("Host"); err == nil {
		t.Fatalf("parseSymlinkMode(%q) succeeded, want error", "Host")
	}
}
