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
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Command is one command of an action.
type Command struct {
	Argv    []string
	AnyExit bool // each exit code counts as a success
}

// Key is a key of the phone.
type Key struct {
	Name string // the text for the user
	code int    // the key code of Android
}

// Keys are the keys of the control panel in their order.
var Keys = [...]Key{{"Power", 26}, {"Volume up", 24}, {"Volume down", 25}, {"Back", 4}, {"Home", 3}, {"Overview", 187}}

// Commands returns the command that presses and releases the key.
func (k Key) Commands() []Command {
	return []Command{{Argv: []string{"input", "keyevent", strconv.Itoa(k.code)}}}
}

// Turn is a turn of the screen as the number of steps of its rotation.
type Turn int

// The turns of the screen.
const (
	TurnLeft  Turn = 1
	TurnRight Turn = 3
)

// Commands returns the commands that turn the screen from the rotation now and hold
// it there. now comes from ParseDisplays.
func (t Turn) Commands(now int) []Command {
	return []Command{
		{Argv: []string{"cmd", "window", "fixed-to-user-rotation", "enabled"}},
		{Argv: []string{"cmd", "window", "user-rotation", "lock", strconv.Itoa((now + int(t)) % 4)}},
	}
}

// AutomaticRotation returns the commands that give the rotation back to Android.
func AutomaticRotation() []Command {
	return []Command{
		{Argv: []string{"cmd", "window", "fixed-to-user-rotation", "default"}},
		{Argv: []string{"cmd", "window", "user-rotation", "free"}},
	}
}

// ScreenshotCommand returns the command that writes the screen to its standard output
// as a PNG file.
func ScreenshotCommand() []string { return []string{"screencap", "-p"} }

// tempFolder is the folder of the guest for the temporary files of the viewer.
const tempFolder = "/data/local/tmp"

// recordingPrefix starts the name of each recording in the guest.
const recordingPrefix = "gvx-record-"

const idBytes = 8

// idPattern is a pattern of find for each result of newID.
var idPattern = strings.Repeat("[0-9a-f]", 2*idBytes)

// newID returns 16 random digits for the name of a temporary file.
func newID() string {
	var id [idBytes]byte
	rand.Read(id[:]) // it never fails
	return hex.EncodeToString(id[:])
}

// cleanCommand returns the command that removes the files of folder that have the name
// pattern and are older than one day.
func cleanCommand(folder, pattern string) []string {
	return []string{"find", folder, "-maxdepth", "1", "-type", "f", "-name", pattern, "-mmin", "+1440", "-delete"}
}

// RecordingFile returns a new file name in the guest for a recording that starts at now.
func RecordingFile(now time.Time) string {
	return tempFolder + "/" + recordingPrefix + now.Format("20060102-150405-") + newID() + ".mp4"
}

// RecordCommand returns the command that records the screen into file. SIGINT ends the
// recording. Without a signal, it ends after 180 seconds.
func RecordCommand(file string) []string {
	return []string{"screenrecord", "--time-limit", "180", file}
}

// CopyCommand returns the command that writes file to its standard output.
func CopyCommand(file string) []string { return []string{"cat", file} }

// RemoveCommand returns the command that removes file.
func RemoveCommand(file string) []string { return []string{"rm", file} }

// CleanRecordingsCommand returns the command that removes the recordings of
// RecordingFile that are older than one day.
func CleanRecordingsCommand() []string {
	stamp := strings.Repeat("[0-9]", 8) + "-" + strings.Repeat("[0-9]", 6)
	return cleanCommand(tempFolder, recordingPrefix+stamp+"-"+idPattern+".mp4")
}

// Profile is a size and a density of the screen.
type Profile struct {
	Name                   string // the text for the user
	width, height, density int    // all are 0 for the values of the device
}

// Profiles are the profiles of the control panel in their order.
var Profiles = [...]Profile{
	{Name: "Default"},
	{"Phone", 1080, 2400, 420},
	{"Small phone", 720, 1280, 320},
	{"Tablet", 1600, 2560, 320},
	{"Foldable open", 2208, 1840, 420},
}

// Screen returns the size and the density of p.
func (p Profile) Screen() (width, height, density int) { return p.width, p.height, p.density }

// Commands returns the commands that give the screen the profile.
func (p Profile) Commands() []Command {
	size, density := "reset", "reset"
	if p.width != 0 {
		size, density = fmt.Sprintf("%dx%d", p.width, p.height), strconv.Itoa(p.density)
	}
	return []Command{{Argv: []string{"wm", "size", size}}, {Argv: []string{"wm", "density", density}}}
}

// locationProviders are the location providers that the panel replaces.
var locationProviders = [...]string{"gps", "network"}

// locationCommand returns a command of cmd location providers.
func locationCommand(args ...string) []string {
	return append([]string{"cmd", "location", "providers"}, args...)
}

// SetLocation returns the commands that put the guest at a place. A provider of an
// earlier call goes away first.
func SetLocation(latitude, longitude float64) []Command {
	place := fmt.Sprintf("%.6f,%.6f", latitude, longitude)
	var c []Command
	for _, name := range locationProviders {
		c = append(c,
			Command{Argv: locationCommand("remove-test-provider", name), AnyExit: true},
			Command{Argv: locationCommand("add-test-provider", name)},
			Command{Argv: locationCommand("set-test-provider-enabled", name, "true")},
			Command{Argv: locationCommand("set-test-provider-location", name, "--location", place)})
	}
	return c
}

// MoveLocation returns the commands that move the guest to another place after SetLocation.
func MoveLocation(latitude, longitude float64) []Command {
	place := fmt.Sprintf("%.6f,%.6f", latitude, longitude)
	var c []Command
	for _, name := range locationProviders {
		c = append(c, Command{Argv: locationCommand("set-test-provider-location", name, "--location", place)})
	}
	return c
}

// ClearLocation returns the commands that undo SetLocation. A provider can be gone already,
// because an earlier call did not reach its end.
func ClearLocation() []Command {
	var c []Command
	for _, name := range locationProviders {
		c = append(c, Command{Argv: locationCommand("remove-test-provider", name), AnyExit: true})
	}
	return c
}

// Charge is a state of the battery.
type Charge struct {
	Name   string // the text for the user
	status int    // the battery status of Android
	ac     bool   // the charger is connected
}

// Charges are the states of the battery in the order of the control panel.
var Charges = [...]Charge{{"Charging", 2, true}, {"Discharging", 3, false}, {"Full", 5, true}}

// SetBattery returns the commands that give the battery a level from 1 to 100 and a
// state. Android has no battery before them, and its level is 0. The battery comes last,
// because Android shuts down at once with an empty battery that does not charge. The level
// comes before the charger, so Android shows no wrong level.
func SetBattery(level int, c Charge) []Command {
	charger := []string{"cmd", "battery", "unplug"}
	if c.ac {
		charger = []string{"cmd", "battery", "set", "ac", "1"}
	}
	return []Command{
		{Argv: []string{"cmd", "battery", "set", "level", strconv.Itoa(level)}},
		{Argv: []string{"cmd", "battery", "set", "status", strconv.Itoa(c.status)}},
		{Argv: charger},
		{Argv: []string{"cmd", "battery", "set", "present", "1"}},
	}
}

// ResetBattery returns the command that undoes SetBattery.
func ResetBattery() []Command {
	return []Command{{Argv: []string{"cmd", "battery", "reset"}}}
}

// Heat is a thermal state of the device.
type Heat struct {
	Name   string // the text for the user
	status int    // the thermal status of Android
}

// Heats are the thermal states in the order of the control panel. Android also has the status 6,
// which tells that the device shuts down.
var Heats = [...]Heat{{"None", 0}, {"Light", 1}, {"Moderate", 2}, {"Severe", 3}, {"Critical", 4}, {"Emergency", 5}}

// Commands returns the command that gives the device the state and holds it.
func (h Heat) Commands() []Command {
	return []Command{{Argv: []string{"cmd", "thermalservice", "override-status", strconv.Itoa(h.status)}}}
}

// ResetHeat returns the command that gives the thermal state back to Android.
func ResetHeat() []Command {
	return []Command{{Argv: []string{"cmd", "thermalservice", "reset"}}}
}

// Network is a state of the network of the device.
type Network struct {
	Name     string        // the text for the user
	Up, Down uint64        // the speeds in bits per second, or 0 for no limit
	Delay    time.Duration // the time that an answer comes later
	Airplane bool          // no network at all
}

// Networks are the networks in the order of the control panel, and the first one has no limit. The speeds
// are those of the official emulator. It gives a range for each delay, and the middle of it is here.
var Networks = [...]Network{
	{Name: "Full speed"},
	{Name: "LTE", Up: 58_000_000, Down: 173_000_000},
	{Name: "EV-DO", Up: 75_000_000, Down: 280_000_000},
	{Name: "HSDPA", Up: 5_760_000, Down: 13_980_000},
	{Name: "UMTS", Up: 384_000, Down: 384_000, Delay: 118 * time.Millisecond},
	{Name: "EDGE", Up: 473_600, Down: 473_600, Delay: 240 * time.Millisecond},
	{Name: "GPRS", Up: 28_800, Down: 57_600, Delay: 118 * time.Millisecond},
	{Name: "HSCSD", Up: 14_400, Down: 57_600, Delay: 240 * time.Millisecond},
	{Name: "GSM", Up: 14_400, Down: 14_400, Delay: 350 * time.Millisecond},
	{Name: "Airplane mode", Airplane: true},
}

// Unlimited reports whether n has no limit of the speed and no delay.
func (n Network) Unlimited() bool { return n.Up == 0 && n.Down == 0 && n.Delay == 0 }

// Commands returns the commands that turn the airplane mode of the device on or off. The setting of Android
// has no effect on the Ethernet link of the sandbox, so the link goes down too.
func (n Network) Commands() []Command {
	mode := []string{"cmd", "connectivity", "airplane-mode"}
	link := []string{"ip", "link", "set", "eth0"}
	if n.Airplane {
		return []Command{{Argv: append(mode, "enable")}, {Argv: append(link, "down")}}
	}
	return []Command{{Argv: append(link, "up")}, {Argv: append(mode, "disable")}}
}

// ReportCommand returns the command that writes a bug report in the guest. It prints a line for
// each step. See ParseReport.
func ReportCommand() []string { return []string{"bugreportz", "-p"} }

// ParseReport returns the file of a bug report in the guest from the output of ReportCommand.
// Without a file, it returns the reason.
func ParseReport(out string) (file string, err error) {
	for line := range strings.Lines(out) {
		word, text, _ := strings.Cut(strings.TrimSpace(line), ":")
		switch word {
		case "OK":
			if strings.HasPrefix(text, "/") && strings.HasSuffix(text, reportSuffix) {
				return text, nil
			}
		case "FAIL":
			err = errors.New(CleanText(text))
		}
	}
	if err == nil {
		err = errors.New("the guest gave no bug report")
	}
	return "", err
}

// reportSuffix ends the name of each bug report.
const reportSuffix = ".zip"

// RemoveReportCommand returns the command that removes the bug report file and the log of its
// making, which has a name with the same start.
func RemoveReportCommand(file string) []string {
	return []string{"sh", "-c", `rm "$1" && rm -f "${1%.zip}"-dumpstate_log-*.txt`, "sh", file}
}

// ParseLatitude returns the latitude in s.
func ParseLatitude(s string) (float64, error) { return parseDegrees(s, "latitude", 90) }

// ParseLongitude returns the longitude in s.
func ParseLongitude(s string) (float64, error) { return parseDegrees(s, "longitude", 180) }

// parseDegrees returns the number in s. The number is from -limit to limit.
func parseDegrees(s, name string, limit float64) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || !(v >= -limit && v <= limit) { // false for each limit when v is NaN
		return 0, fmt.Errorf("the %s must be a number from %g to %g", name, -limit, limit)
	}
	return v, nil
}

// ParseLevel returns the battery level in s. The level 0 is an error, because Android shuts
// down when an empty battery does not charge.
func ParseLevel(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 100 {
		return 0, errors.New("the level must be a whole number from 1 to 100")
	}
	return n, nil
}

// FailureText returns the reason of a command that ended with code, which is not 0. It
// is the text of stderr, or the text of stdout when stderr has none. The caller gives
// no stdout when it is a file. The text is safe for a window, see CleanText.
func FailureText(stdout, stderr []byte, code int) string {
	for _, out := range [][]byte{stderr, stdout} {
		var lines []string
		for line := range bytes.Lines(out) {
			if line = bytes.TrimSpace(line); len(line) > 0 {
				lines = append(lines, string(line))
			}
		}
		if text := CleanText(strings.Join(lines, " ")); text != "" {
			return text
		}
	}
	return fmt.Sprintf("exit code %d", code)
}
