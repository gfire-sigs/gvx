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
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

func TestParseTHPOption(t *testing.T) {
	for in, want := range map[string]string{
		"always within_size advise [never] deny force\n": "never",
		"always defer defer+madvise [madvise] never\n":   "madvise",
		"[always] madvise never":                         "always",
		"always madvise never":                           "",
		"":                                               "",
		"[]":                                             "",
	} {
		if got := parseTHPOption(in); got != want {
			t.Errorf("parseTHPOption(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHugepageOpts(t *testing.T) {
	type want struct{ expect, advise, adviseNo bool }
	for _, tc := range []struct {
		mode, shmem, defrag string
		want                want
	}{
		{"", "never", "madvise", want{}},
		{"on", "never", "madvise", want{}},
		{"on", "deny", "always", want{}},
		{"", "", "", want{}},
		{"auto", "advise", "madvise", want{}},
		{"auto", "advise", "defer+madvise", want{}},
		{"auto", "advise", "", want{}},
		{"auto", "advise", "defer", want{true, true, false}},
		{"", "advise", "never", want{true, true, false}},
		{"on", "advise", "madvise", want{true, true, false}},
		{"on", "advise", "", want{true, true, false}},
		{"off", "advise", "never", want{}},
		{"off", "always", "always", want{}},
		{"bogus", "always", "always", want{}},
		{"", "always", "madvise", want{true, false, true}},
		{"", "within_size", "never", want{true, false, true}},
		{"", "force", "never", want{true, false, false}},
	} {
		var o pgalloc.MemoryFileOpts
		reason := hugepageOpts(tc.mode, hostTHP{tc.shmem, tc.defrag}, &o)
		got := want{o.ExpectHugepages, o.AdviseHugepage, o.AdviseNoHugepage}
		if got != tc.want {
			t.Errorf("mode=%q shmem=%q defrag=%q: got %+v (%s), want %+v", tc.mode, tc.shmem, tc.defrag, got, reason, tc.want)
		}
	}
}
