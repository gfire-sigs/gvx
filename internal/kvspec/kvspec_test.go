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

package kvspec

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []Field
	}{
		{
			name: "basic key value and bare flag",
			in:   "type=bind,src=/h,dst=/g,ro",
			want: []Field{
				{Key: "type", Value: "bind", HasValue: true, Pos: 0},
				{Key: "src", Value: "/h", HasValue: true, Pos: 10},
				{Key: "dst", Value: "/g", HasValue: true, Pos: 17},
				{Key: "ro", HasValue: false, Pos: 24},
			},
		},
		{
			name: "double quoted value with comma",
			in:   `link,layer=l3,socket="/tmp/a,b/link.sock"`,
			want: []Field{
				{Key: "link", HasValue: false, Pos: 0},
				{Key: "layer", Value: "l3", HasValue: true, Pos: 5},
				{Key: "socket", Value: "/tmp/a,b/link.sock", HasValue: true, Pos: 14},
			},
		},
		{
			name: "single quoted value with comma and spaces",
			in:   `link,layer=l3,socket=' /tmp/a, b/link.sock '`,
			want: []Field{
				{Key: "link", HasValue: false, Pos: 0},
				{Key: "layer", Value: "l3", HasValue: true, Pos: 5},
				{Key: "socket", Value: " /tmp/a, b/link.sock ", HasValue: true, Pos: 14},
			},
		},
		{
			name: "docker csv full field quote",
			in:   `type=bind,"src=/h,x",dst=/g`,
			want: []Field{
				{Key: "type", Value: "bind", HasValue: true, Pos: 0},
				{Key: "src", Value: "/h,x", HasValue: true, Pos: 10},
				{Key: "dst", Value: "/g", HasValue: true, Pos: 21},
			},
		},
		{
			name: "windows backslash and trailing slash preserved",
			in:   `type=bind,src=C:\My Dir\,dst=/g`,
			want: []Field{
				{Key: "type", Value: "bind", HasValue: true, Pos: 0},
				{Key: "src", Value: `C:\My Dir\`, HasValue: true, Pos: 10},
				{Key: "dst", Value: "/g", HasValue: true, Pos: 25},
			},
		},
		{
			name: "quoted windows path with comma and trailing backslash",
			in:   `src="C:\a, b\",dst=/g`,
			want: []Field{
				{Key: "src", Value: `C:\a, b\`, HasValue: true, Pos: 0},
				{Key: "dst", Value: "/g", HasValue: true, Pos: 15},
			},
		},
		{
			name: "doubled quote escape inside quotes",
			in:   `src="/tmp/a""b,c",dst='/tmp/d''e'`,
			want: []Field{
				{Key: "src", Value: `/tmp/a"b,c`, HasValue: true, Pos: 0},
				{Key: "dst", Value: `/tmp/d'e`, HasValue: true, Pos: 18},
			},
		},
		{
			name: "quoted key with equals and quoted value with comma",
			in:   `"/run/a=b.sock"="/tmp/c,d.sock",uid=1000`,
			want: []Field{
				{Key: "/run/a=b.sock", Value: "/tmp/c,d.sock", HasValue: true, Pos: 0},
				{Key: "uid", Value: "1000", HasValue: true, Pos: 32},
			},
		},
		{
			name: "extra equals inside value",
			in:   "socket=/tmp/a=b.sock",
			want: []Field{
				{Key: "socket", Value: "/tmp/a=b.sock", HasValue: true, Pos: 0},
			},
		},
		{
			name: "unquoted whitespace around separators trimmed",
			in:   "LINK, socket=/tmp/a.sock , LAYER=L3",
			want: []Field{
				{Key: "LINK", HasValue: false, Pos: 0},
				{Key: "socket", Value: "/tmp/a.sock", HasValue: true, Pos: 5},
				{Key: "LAYER", Value: "L3", HasValue: true, Pos: 26},
			},
		},
		{
			name: "unquoted whitespace around quoted value trimmed while inner spaces kept",
			in:   `link, socket = " /tmp/a, b/link.sock " , layer=l3`,
			want: []Field{
				{Key: "link", HasValue: false, Pos: 0},
				{Key: "socket", Value: " /tmp/a, b/link.sock ", HasValue: true, Pos: 5},
				{Key: "layer", Value: "l3", HasValue: true, Pos: 40},
			},
		},
		{
			name: "apostrophes inside unquoted paths kept verbatim",
			in:   `type=bind,src=/Users/O'Brien/work,dst=/tmp/alice's`,
			want: []Field{
				{Key: "type", Value: "bind", HasValue: true, Pos: 0},
				{Key: "src", Value: "/Users/O'Brien/work", HasValue: true, Pos: 10},
				{Key: "dst", Value: "/tmp/alice's", HasValue: true, Pos: 34},
			},
		},
		{
			name: "windows path with apostrophe kept verbatim",
			in:   `type=bind,src=C:\Users\O'Brien\work,dst=/g`,
			want: []Field{
				{Key: "type", Value: "bind", HasValue: true, Pos: 0},
				{Key: "src", Value: `C:\Users\O'Brien\work`, HasValue: true, Pos: 10},
				{Key: "dst", Value: "/g", HasValue: true, Pos: 36},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%q) error: %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Parse(%q) =\n  %+v\nwant:\n  %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", "empty specification"},
		{"   ", "empty specification"},
		{",a=1", "empty field"},
		{"a=1,", "empty field"},
		{"a=1,,b=2", "empty field"},
		{"a=1,   ,b=2", "empty field"},
		{`src="/tmp/unterminated`, `unterminated " quote`},
		{`src='/tmp/unterminated`, `unterminated ' quote`},
		{"=val", "empty key"},
		{`""=val`, "empty key"},
		{`"=val"`, "empty key"},
		{`""`, "empty field"},
		{`a=1,"",b=2`, "empty field"},
	} {
		got, err := Parse(tc.in)
		if err == nil {
			t.Errorf("Parse(%q) = %+v, want error mentioning %q", tc.in, got, tc.want)
			continue
		}
		var synErr *SyntaxError
		if !errors.As(err, &synErr) {
			t.Errorf("Parse(%q) error type = %T, want *SyntaxError", tc.in, err)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%q) error = %q, want %q", tc.in, err, tc.want)
		}
	}
}
