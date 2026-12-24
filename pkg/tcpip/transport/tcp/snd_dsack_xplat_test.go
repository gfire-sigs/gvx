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

package tcp

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip/header"
)

func TestDSACKRequiresDuplicateBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		blocks []header.SACKBlock
		want   bool
	}{
		{"empty", []header.SACKBlock{{Start: 3, End: 3}}, false},
		{"reversed", []header.SACKBlock{{Start: 4, End: 3}}, false},
		{"straddles ACK", []header.SACKBlock{{Start: 4, End: 6}}, false},
		{"one byte", []header.SACKBlock{{Start: 4, End: 5}}, true},
		{"wraparound", []header.SACKBlock{{Start: 0xfffffffe, End: 2}}, true},
		{"empty within second", []header.SACKBlock{{Start: 8, End: 8}, {Start: 7, End: 10}}, false},
		{"within second", []header.SACKBlock{{Start: 8, End: 9}, {Start: 7, End: 10}}, true},
	} {
		seg := segment{ackNumber: 5}
		seg.parsedOptions.SACKBlocks = tc.blocks
		if got := checkDSACK(&seg); got != tc.want {
			t.Errorf("%s: checkDSACK = %t, want %t", tc.name, got, tc.want)
		}
	}
}
