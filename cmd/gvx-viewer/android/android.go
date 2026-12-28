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
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxTextRunes is the largest number of runes that CleanText returns.
const maxTextRunes = 100

// State is the state of the guest, as ParseState finds it.
type State int

// The states of the guest.
const (
	Starting   State = iota // Android starts, or its state is not known
	Ready                   // Android completed its boot
	Paused                  // the sandbox is paused
	NotAndroid              // the guest has no getprop
)

// Message returns the text that the user sees for the state. It is empty for Ready.
func (s State) Message() string {
	switch s {
	case Ready:
		return ""
	case Paused:
		return "Paused"
	case NotAndroid:
		return "The guest is not Android"
	}
	return "Android starts"
}

// StateCommand returns the command whose answer ParseState reads.
func StateCommand() []string { return []string{"getprop", "sys.boot_completed"} }

// ParseState returns the state of the guest from the answer to StateCommand. out
// is the standard output of the command. code is the error code of the control
// server when it refused the command, or empty.
func ParseState(out, code string) State {
	switch {
	case code == "NOT_FOUND":
		return NotAndroid
	case code == "ALREADY_PAUSED":
		return Paused
	case code == "" && strings.TrimSpace(out) == "1":
		return Ready
	}
	return Starting
}

// DisplaysCommand returns the command whose answer ParseDisplays reads.
func DisplaysCommand() []string { return []string{"dumpsys", "window", "displays"} }

// ParseDisplays returns the rotation of display 0 from the standard output of
// DisplaysCommand. It is the value of the first line that starts with the field
// mRotation. It reports false when no such line holds a value from 0 to 3.
func ParseDisplays(out string) (int, bool) {
	for line := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "mRotation="); ok {
			return rotationValue(v)
		}
	}
	return 0, false
}

// eventText is the start of a log line about a new rotation of display 0.
const eventText = "Display id=0 rotation changed to"

// RotationCommand returns the command that prints a line for each rotation of
// display 0, from 10 seconds before its start. The caller keeps the standard
// input open. The end of the standard input ends the command and its logcat.
func RotationCommand() []string {
	// The shell waits in cat for the end of the standard input, and logcat runs
	// beside it. When logcat ends first, the group stops the shell. The loop
	// repeats the signal until the group is gone, so it also ends a logcat that
	// starts late.
	return []string{"sh", "-c", `S=$$; T=$(($(date +%s) - 10)).0
{ logcat -T $T -v raw -e "` + eventText + `" WindowManager:I "*:S"; kill -9 $S; } &
L=$!; cat > /dev/null
while kill -0 $L; do pkill -P $L; sleep 0.1; done 2> /dev/null
`}
}

// ParseRotation returns the new rotation from a line of RotationCommand. It
// reports false for each other line.
func ParseRotation(line string) (int, bool) {
	v, ok := strings.CutPrefix(line, eventText+" ")
	if !ok {
		return 0, false
	}
	return rotationValue(v)
}

// rotationValue returns the number at the start of s. It reports false unless the
// number is one digit from 0 to 3, and a space or the end of s follows it.
func rotationValue(s string) (int, bool) {
	v, _, _ := strings.Cut(s, " ")
	if len(v) != 1 || v[0] < '0' || v[0] > '3' {
		return 0, false
	}
	return int(v[0] - '0'), true
}

// CleanText removes the control runes, the format runes, and the invalid UTF-8
// bytes from s. It keeps at most 100 runes. The text comes from the guest, so a
// window must not show it unchanged.
func CleanText(s string) string {
	var b strings.Builder
	n := 0
	for len(s) > 0 && n < maxTextRunes {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
