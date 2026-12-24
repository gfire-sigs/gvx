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
	"slices"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	const script = `S=$$; T=$(($(date +%s) - 10)).0
{ logcat -T $T -v raw -e "Display id=0 rotation changed to" WindowManager:I "*:S"; kill -9 $S; } &
L=$!; cat > /dev/null
while kill -0 $L; do pkill -P $L; sleep 0.1; done 2> /dev/null
`
	for _, tt := range []struct {
		name      string
		got, want []string
	}{
		{"state", StateCommand(), []string{"getprop", "sys.boot_completed"}},
		{"displays", DisplaysCommand(), []string{"dumpsys", "window", "displays"}},
		{"rotation", RotationCommand(), []string{"sh", "-c", script}},
	} {
		if !slices.Equal(tt.got, tt.want) {
			t.Errorf("the command %s is %q, want %q", tt.name, tt.got, tt.want)
		}
	}
}

func TestParseState(t *testing.T) {
	for _, tt := range []struct {
		name, out, code string
		want            State
		message         string
	}{
		{"the boot is complete", "1\n", "", Ready, ""},
		{"no text", "\n", "", Starting, "Android starts"},
		{"another text", "0\n", "", Starting, "Android starts"},
		{"a longer number", "11\n", "", Starting, "Android starts"},
		{"no answer", "", "", Starting, "Android starts"},
		{"paused", "", "ALREADY_PAUSED", Paused, "Paused"},
		{"no getprop", "", "NOT_FOUND", NotAndroid, "The guest is not Android"},
		{"another refusal", "", "LIMIT_EXCEEDED", Starting, "Android starts"},
	} {
		got := ParseState(tt.out, tt.code)
		if got != tt.want || got.Message() != tt.message {
			t.Errorf("%s: ParseState(%q, %q) = %d with the message %q, want %d with %q", tt.name, tt.out, tt.code, got, got.Message(), tt.want, tt.message)
		}
	}
}

func TestParseRotation(t *testing.T) {
	const rest = ", lastOrientation=-1 userRotationMode=1 userRotation=2 lastSensorRotation=-1"
	for _, tt := range []struct {
		line string
		want int
		ok   bool
	}{
		// The next four lines come from the log of Android.
		{"Display id=0 rotation changed to 0 from 3, lastOrientation=-1 userRotationMode=1 userRotation=0 lastSensorRotation=-1", 0, true},
		{"Display id=0 rotation changed to 1 from 0, lastOrientation=-1 userRotationMode=1 userRotation=1 lastSensorRotation=-1", 1, true},
		{"Display id=0 rotation changed to 2 from 1, lastOrientation=-1 userRotationMode=1 userRotation=2 lastSensorRotation=-1", 2, true},
		{"Display id=0 rotation changed to 3 from 2, lastOrientation=-1 userRotationMode=1 userRotation=3 lastSensorRotation=-1", 3, true},
		{"--------- beginning of system", 0, false},
		{"", 0, false},
		{"Display id=0 rotation changed to ", 0, false},
		{"Display id=0 rotation changed to 4 from 0" + rest, 0, false},
		{"Display id=0 rotation changed to -1 from 0" + rest, 0, false},
		{"Display id=0 rotation changed to 12 from 0" + rest, 0, false},
		{"Display id=1 rotation changed to 1 from 0" + rest, 0, false},
		{"The Display id=0 rotation changed to 1 from 0" + rest, 0, false},
	} {
		if got, ok := ParseRotation(tt.line); got != tt.want || ok != tt.ok {
			t.Errorf("ParseRotation(%q) = %d, %v; want %d, %v", tt.line, got, ok, tt.want, tt.ok)
		}
	}
}

func TestParseDisplays(t *testing.T) {
	for _, tt := range []struct {
		name, out string
		want      int
		ok        bool
	}{
		{"the first field of a line", "WINDOW MANAGER DISPLAY CONTENTS\n  Display: mDisplayId=0\n    mRotation=2 mDeferredRotationPauseCount=0\n", 2, true},
		{"the first display counts", "  mRotation=3\n  mRotation=1\n", 3, true},
		{"a field inside a line has no effect", "  info: mRotation=1 x\n  mRotation=2\r\n", 2, true},
		{"another name has no effect", "  mRotationWatcher=1\n  xmRotation=1\n", 0, false},
		{"a value outside 0 to 3", "  mRotation=4 a\n", 0, false},
		{"no text", "", 0, false},
	} {
		if got, ok := ParseDisplays(tt.out); got != tt.want || ok != tt.ok {
			t.Errorf("%s: ParseDisplays(%q) = %d, %v; want %d, %v", tt.name, tt.out, got, ok, tt.want, tt.ok)
		}
	}
}

// korean returns n runes of Korean text. The bytes of the rune U+AC00 are written
// out, so that the source stays ASCII.
func korean(n int) string {
	return strings.Repeat("\xea\xb0\x80", n)
}

func TestCleanText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"NUL", "a\x00b", "ab"},
		{"newline", "a\nb", "ab"},
		{"escape", "a\x1bb", "ab"},
		{"next line U+0085", "a\xc2\x85b", "ab"},
		{"left-to-right mark U+200E", "a\xe2\x80\x8eb", "ab"},
		{"invalid UTF-8", "a\xffb", "ab"},
		{"empty", "", ""},
		{"100 runes stay", korean(100), korean(100)},
		{"101 runes are cut to 100", korean(101), korean(100)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CleanText(tt.in); got != tt.want {
				t.Errorf("CleanText(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
