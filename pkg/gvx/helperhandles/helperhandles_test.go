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

package helperhandles

import (
	"slices"
	"testing"
)

func TestFormatJoinsDecimalValuesWithCommas(t *testing.T) {
	for _, tc := range []struct {
		handles []uintptr
		want    string
	}{
		{nil, ""},
		{[]uintptr{4}, "4"},
		{[]uintptr{288, 1024}, "288,1024"},
		{[]uintptr{4294967292, 8, 12}, "4294967292,8,12"},
	} {
		if got := Format(tc.handles); got != tc.want {
			t.Errorf("Format(%v) = %q, want %q", tc.handles, got, tc.want)
		}
	}
}

func TestParseReadsWhatFormatWrites(t *testing.T) {
	for _, handles := range [][]uintptr{{4}, {288, 1024}, {4294967292, 8, 12}} {
		got, err := Parse(Format(handles))
		if err != nil {
			t.Fatalf("Parse(Format(%v)): %v", handles, err)
		}
		if !slices.Equal(got, handles) {
			t.Fatalf("Parse(Format(%v)) = %v", handles, got)
		}
	}
}

func TestParseRefusesAMalformedList(t *testing.T) {
	for name, value := range map[string]string{
		"empty":            "",
		"only a separator": ",",
		"trailing comma":   "4,",
		"leading comma":    ",4",
		"empty entry":      "4,,8",
		"space before":     " 4",
		"space after":      "4 ",
		"space inside":     "4, 8",
		"plus sign":        "+4",
		"minus sign":       "-4",
		"hexadecimal":      "0x10",
		"leading zero":     "04",
		"zero handle":      "0",
		"zero in a list":   "4,0",
		"not a number":     "four",
		"overflow":         "99999999999999999999999999",
	} {
		if got, err := Parse(value); err == nil {
			t.Errorf("%s: Parse(%q) = %v, want an error", name, value, got)
		}
	}
}
