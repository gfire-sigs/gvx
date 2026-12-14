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
	"strings"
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
		"[always] [never]":                               "",
		"[[advise]]":                                     "",
		"[a]b[c]":                                        "",
		"[\x1b[31madvise\x1b[0m]":                        "",
		"[UPPER]":                                        "",
		"[" + strings.Repeat("a", maxTHPTokenLen+1) + "]": "",
	} {
		if got := parseTHPOption(in); got != want {
			t.Errorf("parseTHPOption(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHugepageOpts(t *testing.T) {
	type want struct {
		expect, advise, adviseNo, warn bool
	}
	for _, tc := range []struct {
		mode, shmem, defrag string
		want                want
		wantReasonSubstr    string
	}{
		{"", "never", "madvise", want{}, "shmem_enabled=never"},
		{"on", "never", "madvise", want{}, "shmem_enabled=never"},
		{"on", "deny", "always", want{}, "shmem_enabled=deny"},
		{"", "", "", want{}, "shmem_enabled unknown"},
		{"auto", "advise", "madvise", want{}, "defrag=madvise"},
		{"auto", "advise", "defer+madvise", want{}, "defrag=defer+madvise"},
		{"auto", "advise", "", want{}, "defrag unknown"},
		{"auto", "advise", "defer", want{true, true, false, false}, "defrag=defer"},
		{"", "advise", "never", want{true, true, false, false}, "defrag=never"},
		{"on", "advise", "madvise", want{true, true, false, false}, "defrag=madvise"},
		{" ON ", "advise", "madvise", want{true, true, false, false}, "defrag=madvise"},
		{"on", "advise", "", want{true, true, false, false}, "defrag=unknown"},
		{"off", "advise", "never", want{}, "GVX_HUGEPAGES=off"},
		{" OFF ", "always", "always", want{false, false, true, false}, "GVX_HUGEPAGES=off"},
		{"off", "within_size", "never", want{false, false, true, false}, "GVX_HUGEPAGES=off"},
		{"bogus", "always", "always", want{false, false, true, true}, `unknown GVX_HUGEPAGES value "bogus"`},
		{"", "always", "madvise", want{true, false, true, false}, "shmem_enabled=always"},
		{"", "within_size", "never", want{true, false, true, false}, "shmem_enabled=within_size"},
		{"", "force", "never", want{true, false, false, false}, "shmem_enabled=force"},
		{"", "weird\x1bvalue", "never", want{}, `shmem_enabled="weird\x1bvalue"`},
		{"on", "advise", "weird\x1bdefrag", want{true, true, false, false}, `defrag="weird\x1bdefrag"`},
	} {
		var o pgalloc.MemoryFileOpts
		reason, warn := hugepageOpts(tc.mode, hostTHP{tc.shmem, tc.defrag}, &o)
		got := want{o.ExpectHugepages, o.AdviseHugepage, o.AdviseNoHugepage, warn}
		if got != tc.want {
			t.Errorf("mode=%q shmem=%q defrag=%q: got %+v (%s), want %+v", tc.mode, tc.shmem, tc.defrag, got, reason, tc.want)
		}
		if tc.wantReasonSubstr != "" && !strings.Contains(reason, tc.wantReasonSubstr) {
			t.Errorf("mode=%q shmem=%q defrag=%q: reason %q does not contain %q", tc.mode, tc.shmem, tc.defrag, reason, tc.wantReasonSubstr)
		}
	}
}
