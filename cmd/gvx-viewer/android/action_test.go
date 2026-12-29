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
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// lines returns the commands c as text, one command in each string. A command whose
// exit code has no effect ends with " ?".
func lines(c []Command) []string {
	var s []string
	for _, c := range c {
		line := strings.Join(c.Argv, " ")
		if c.AnyExit {
			line += " ?"
		}
		s = append(s, line)
	}
	return s
}

// find returns the element of list with the name that name gives.
func find[T any](t *testing.T, list []T, want string, name func(T) string) T {
	t.Helper()
	i := slices.IndexFunc(list, func(e T) bool { return name(e) == want })
	if i < 0 {
		t.Fatalf("the name %q is absent", want)
	}
	return list[i]
}

func TestActionCommands(t *testing.T) {
	key := func(name string) []Command {
		return find(t, Keys[:], name, func(k Key) string { return k.Name }).Commands()
	}
	profile := func(name string) []Command {
		return find(t, Profiles[:], name, func(p Profile) string { return p.Name }).Commands()
	}
	battery := func(level int, name string) []Command {
		return SetBattery(level, find(t, Charges[:], name, func(c Charge) string { return c.Name }))
	}
	one := func(argv []string) []Command { return []Command{{Argv: argv}} }
	const hex = "[0-9a-f][0-9a-f][0-9a-f][0-9a-f]"
	for _, tt := range []struct {
		name string
		got  []Command
		want []string
	}{
		{"power", key("Power"), []string{"input keyevent 26"}},
		{"volume up", key("Volume up"), []string{"input keyevent 24"}},
		{"volume down", key("Volume down"), []string{"input keyevent 25"}},
		{"back", key("Back"), []string{"input keyevent 4"}},
		{"home", key("Home"), []string{"input keyevent 3"}},
		{"overview", key("Overview"), []string{"input keyevent 187"}},
		{"left from 0", TurnLeft.Commands(0), []string{"cmd window fixed-to-user-rotation enabled", "cmd window user-rotation lock 1"}},
		{"left from 3", TurnLeft.Commands(3), []string{"cmd window fixed-to-user-rotation enabled", "cmd window user-rotation lock 0"}},
		{"right from 0", TurnRight.Commands(0), []string{"cmd window fixed-to-user-rotation enabled", "cmd window user-rotation lock 3"}},
		{"right from 2", TurnRight.Commands(2), []string{"cmd window fixed-to-user-rotation enabled", "cmd window user-rotation lock 1"}},
		{"automatic", AutomaticRotation(), []string{"cmd window fixed-to-user-rotation default", "cmd window user-rotation free"}},
		{"screenshot", one(ScreenshotCommand()), []string{"screencap -p"}},
		{"record", one(RecordCommand("/f")), []string{"screenrecord --time-limit 180 /f"}},
		{"copy", one(CopyCommand("/f")), []string{"cat /f"}},
		{"remove", one(RemoveCommand("/f")), []string{"rm /f"}},
		{"old recordings", one(CleanRecordingsCommand()), []string{"find /data/local/tmp -maxdepth 1 -type f -name gvx-record-" + strings.Repeat("[0-9]", 8) + "-" + strings.Repeat("[0-9]", 6) + "-" + hex + hex + hex + hex + ".mp4 -mmin +1440 -delete"}},
		{"default profile", profile("Default"), []string{"wm size reset", "wm density reset"}},
		{"phone", profile("Phone"), []string{"wm size 1080x2400", "wm density 420"}},
		{"small phone", profile("Small phone"), []string{"wm size 720x1280", "wm density 320"}},
		{"tablet", profile("Tablet"), []string{"wm size 1600x2560", "wm density 320"}},
		{"foldable", profile("Foldable open"), []string{"wm size 2208x1840", "wm density 420"}},
		{"location", SetLocation(37.5, -127.25), []string{
			"cmd location providers remove-test-provider gps ?",
			"cmd location providers add-test-provider gps",
			"cmd location providers set-test-provider-enabled gps true",
			"cmd location providers set-test-provider-location gps --location 37.500000,-127.250000",
			"cmd location providers remove-test-provider network ?",
			"cmd location providers add-test-provider network",
			"cmd location providers set-test-provider-enabled network true",
			"cmd location providers set-test-provider-location network --location 37.500000,-127.250000",
		}},
		{"clear the location", ClearLocation(), []string{
			"cmd location providers remove-test-provider gps ?",
			"cmd location providers remove-test-provider network ?",
		}},
		{"charging", battery(37, "Charging"), []string{
			"cmd battery set level 37", "cmd battery set status 2", "cmd battery set ac 1", "cmd battery set present 1",
		}},
		{"discharging", battery(1, "Discharging"), []string{
			"cmd battery set level 1", "cmd battery set status 3", "cmd battery unplug", "cmd battery set present 1",
		}},
		{"full", battery(100, "Full"), []string{
			"cmd battery set level 100", "cmd battery set status 5", "cmd battery set ac 1", "cmd battery set present 1",
		}},
		{"reset the battery", ResetBattery(), []string{"cmd battery reset"}},
	} {
		if got := lines(tt.got); !slices.Equal(got, tt.want) {
			t.Errorf("%s: the commands are %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestSetBatteryKeepsAndroid replays the commands on a battery. Android shuts down when an
// empty battery is present and does not charge. So the battery must not be empty without a
// charger after any command.
func TestSetBatteryKeepsAndroid(t *testing.T) {
	type battery struct{ present, level, ac, status string }
	empty := battery{"0", "0", "0", "1"} // the battery after a start and after a reset
	apply := func(b battery, list []Command) battery {
		for _, c := range list {
			switch text := strings.Join(c.Argv, " "); {
			case text == "cmd battery unplug":
				b.ac = "0"
			case text == "cmd battery reset":
				b = empty
			case len(c.Argv) != 5:
				t.Fatalf("the command %q is not known", text)
			default:
				*map[string]*string{"present": &b.present, "level": &b.level, "ac": &b.ac, "status": &b.status}[c.Argv[3]] = c.Argv[4]
			}
			if b.present == "1" && b.level == "0" && b.ac == "0" {
				t.Errorf("Android shuts down after %q in %q", c.Argv, lines(list))
			}
		}
		return b
	}
	lowest := 0 // the lowest level that the user can type
	if _, err := ParseLevel("0"); err != nil {
		lowest = 1
	}
	for _, first := range Charges {
		b := apply(empty, SetBattery(lowest, first))
		for _, next := range Charges {
			apply(apply(b, SetBattery(lowest, next)), ResetBattery())
		}
	}
}

func TestRecordingFile(t *testing.T) {
	now := time.Date(2026, 12, 22, 20, 55, 0, 0, time.Local)
	file := RecordingFile(now)
	if !regexp.MustCompile(`^/data/local/tmp/gvx-record-20261222-205500-[0-9a-f]{16}\.mp4$`).MatchString(file) {
		t.Errorf("RecordingFile gives %q", file)
	}
	if again := RecordingFile(now); again == file {
		t.Errorf("two recordings have the name %q", file)
	}
	// The command for old recordings finds the name, and no name that is only similar.
	clean := CleanRecordingsCommand()
	pattern := ""
	if i := slices.Index(clean, "-name"); i >= 0 {
		pattern = clean[i+1]
	}
	for name, want := range map[string]bool{
		path.Base(file):                                   true,
		"my-" + path.Base(file):                           false,
		path.Base(file) + ".bak":                          false,
		"gvx-record-note.mp4":                             false,
		"gvx-record-20261222-205500-0123456789ABCDEF.mp4": false,
		"gvx-record-abcdefgh-ijklmn-0123456789abcdef.mp4": false,
	} {
		if got, err := path.Match(pattern, name); got != want || err != nil {
			t.Errorf("the pattern %q finds %q: %v, %v; want %v", pattern, name, got, err, want)
		}
	}
}

func TestParseInput(t *testing.T) {
	level := func(s string) (float64, error) {
		n, err := ParseLevel(s)
		return float64(n), err
	}
	const (
		latitude  = "the latitude must be a number from -90 to 90"
		longitude = "the longitude must be a number from -180 to 180"
		percent   = "the level must be a whole number from 1 to 100"
	)
	for _, tt := range []struct {
		name    string
		parse   func(string) (float64, error)
		in      string
		want    float64
		message string
	}{
		{"latitude", ParseLatitude, " 37.5 ", 37.5, ""},
		{"latitude", ParseLatitude, "-90", -90, ""},
		{"latitude", ParseLatitude, "90", 90, ""},
		{"latitude", ParseLatitude, "90.000001", 0, latitude},
		{"latitude", ParseLatitude, "-90.1", 0, latitude},
		{"latitude", ParseLatitude, "NaN", 0, latitude},
		{"latitude", ParseLatitude, "", 0, latitude},
		{"latitude", ParseLatitude, "1; reboot", 0, latitude},
		{"longitude", ParseLongitude, "-180", -180, ""},
		{"longitude", ParseLongitude, "180", 180, ""},
		{"longitude", ParseLongitude, "180.5", 0, longitude},
		{"longitude", ParseLongitude, "-Inf", 0, longitude},
		{"longitude", ParseLongitude, "12,5", 0, longitude},
		{"level", level, "1", 1, ""},
		{"level", level, " 100 ", 100, ""},
		{"level", level, "101", 0, percent},
		{"level", level, "-1", 0, percent},
		{"level", level, "0", 0, percent},
		{"level", level, "37.5", 0, percent},
		{"level", level, "abc", 0, percent},
	} {
		got, err := tt.parse(tt.in)
		message := ""
		if err != nil {
			message = err.Error()
		}
		if got != tt.want || message != tt.message {
			t.Errorf("%s %q gives %v and the message %q, want %v and %q", tt.name, tt.in, got, message, tt.want, tt.message)
		}
	}
}

func TestFailureText(t *testing.T) {
	for _, tt := range []struct {
		name           string
		stdout, stderr string
		want           string
	}{
		// The install and the battery write their text to standard output.
		{"install", "Failure [INSTALL_PARSE_FAILED_NOT_APK: Failed to parse the file]\n", "", "Failure [INSTALL_PARSE_FAILED_NOT_APK: Failed to parse the file]"},
		{"battery", "java.lang.NumberFormatException: abc\r\n", "\r\n \n", "java.lang.NumberFormatException: abc"},
		// These programs write to standard error. The text of the location starts with an
		// empty line.
		{"size", "", "Error: bad size abc\n", "Error: bad size abc"},
		{"location", "", "\nException occurred while executing\r\n\n  provider is not a test provider\n", "Exception occurred while executing provider is not a test provider"},
		{"copy", "", "cat: /f: No such file or directory\n", "cat: /f: No such file or directory"},
		{"both streams", "out\n", "err\n", "err"},
		{"no text", "", "", "exit code 7"},
		{"only runes that the user cannot see", "\x1b\n", "\xe2\x80\x8e\n", "exit code 7"},
		{"control and format runes", "", "a\x1b[31mb\xe2\x80\xaec\x07", "a[31mbc"},
		{"a long text", "", strings.Repeat("x", 300), strings.Repeat("x", 100)},
	} {
		if got := FailureText([]byte(tt.stdout), []byte(tt.stderr), 7); got != tt.want {
			t.Errorf("%s: FailureText gives %q, want %q", tt.name, got, tt.want)
		}
	}
}
