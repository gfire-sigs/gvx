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

package android

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// states returns the text of Android for device states, which are pairs of a number and a name.
func states(pairs ...string) string {
	text := "Supported states: [\n"
	for i := 0; i < len(pairs); i += 2 {
		text += fmt.Sprintf("  DeviceState{identifier=%s, name='%s', app_accessible=true, cancel_when_requester_not_on_top=false},\n", pairs[i], pairs[i+1])
	}
	return text + "]\n"
}

func TestParseFold(t *testing.T) {
	folds := states("0", "OPENED", "1", "HALF_OPENED", "2", "CLOSED")
	const size, closed = "Physical size: 2208x1840\n", "Override size: 1080x2092\n"
	for _, tt := range []struct {
		name, out string
		now       string // empty for a guest that does not fold
		again     string
	}{
		{"open", folds + "0\n" + size, "Open", ""},
		{"half open", folds + "1\r\n" + size, "Half open", ""},
		{"closed", folds + "2\n" + size + closed, "Closed", ""},
		{"closed before a restart", folds + "0\n" + size + closed, "Closed", "cmd device_state state 2"},
		{"closed with another size", folds + "2\n" + size + "Override size: 1080x20920\n", "Closed", ""},
		{"another state", states("0", "OPENED", "1", "HALF_OPENED", "2", "CLOSED", "3", "TENT") + "3\n" + size, "Open", ""},
		{"another device", states("0", "DEFAULT") + "0\n" + size, "", ""},
		{"no half open state", states("0", "CLOSED", "2", "OPENED") + "0\n" + size, "", ""},
		{"a long number", states("0", "OPENED", "1", "HALF_OPENED", "100000", "CLOSED") + "0\n" + size, "", ""},
		{"no answer", "", "", ""},
	} {
		_, now, again := ParseFold(tt.out)
		if got := strings.Join(lines(again), ", "); now.Name != tt.now || got != tt.again {
			t.Errorf("%s: the posture is %q with the commands %q, want %q with %q", tt.name, now.Name, got, tt.now, tt.again)
		}
	}
}

func TestFoldCommands(t *testing.T) {
	fold, _, _ := ParseFold(states("40", "CLOSED", "5", "HALF_OPENED", "6", "OPENED"))
	for i, want := range [][]string{
		{"cmd device_state state 40", "wm size 1080x2092", "wm density 420"},
		{"cmd device_state state 5", "wm size reset", "wm density reset"},
		{"cmd device_state state 6", "wm size reset", "wm density reset"},
	} {
		if got := lines(fold.Commands(Postures[i])); !slices.Equal(got, want) {
			t.Errorf("%s: the commands are %q, want %q", Postures[i].Name, got, want)
		}
	}
	if got := strings.Join(FoldCommand(), " "); got != "sh -c cmd device_state print-states; cmd device_state print-state; wm size" {
		t.Errorf("the question is %q", got)
	}
}
