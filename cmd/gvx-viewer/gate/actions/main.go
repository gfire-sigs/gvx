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

// Command actions runs one action of the control panel against a real sandbox with
// Android. It uses the runner of the package panel without a window. So each command, each
// time limit, and each file is the one of the panel.
//
// Usage: actions -control PATH -out FOLDER ACTION
//
// PATH is the control socket of the sandbox, and FOLDER gets the files. The actions are:
//
//	key NAME                 presses a key, for example "key Volume up"
//	rotate left              the button "Rotate left"
//	rotate right             the button "Rotate right"
//	rotate automatic         the button "Automatic"
//	profile NAME             applies a profile, for example "profile Small phone"
//	posture NAME             folds or unfolds the device, for example "posture Half open"
//	location LAT LON         sets the location
//	location clear           clears the location
//	route FILE SPEED         plays a GPX file or a KML file to its end, for example "route a.gpx 2"
//	battery LEVEL STATE      sets the battery, for example "battery 37 Discharging"
//	battery reset            resets the battery
//	thermal NAME             sets the thermal state, for example "thermal Severe"
//	thermal reset            resets the thermal state
//	network NAME             sets the network, for example "network Airplane mode"
//	network reset            resets the network
//	screenshot               writes a PNG file
//	record                   records for 5 seconds and tests the MP4 file
//	report                   writes a bug report and tests the ZIP file
//	pause                    pauses the sandbox, which stays paused
//	continue                 continues the sandbox
//	start                    only starts the panel and ends it after 10 seconds
//
// The command prints the status line of the panel. The exit code is 0 when the action
// is done, 1 when it fails, and 2 for wrong arguments.
package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/panel"
)

const (
	// stepLimit is the longest wait for a button, and the longest wait for the end of its
	// action.
	stepLimit = time.Minute
	// reportLimit is the longest wait for the end of a bug report.
	reportLimit = 10 * time.Minute
	// recordTime is the time between the presses on Record and on Stop.
	recordTime = 5 * time.Second
	// cleanTime is the time for the removal of the old recordings.
	cleanTime = 10 * time.Second
	// minVideo and maxVideo are the limits for the length of the recording. Android
	// writes a frame only after a change of the screen.
	minVideo, maxVideo = 3 * time.Second, 6 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], panel.Dialer, os.Stdout, os.Stderr))
}

// dialer returns the function that connects a runner to the control socket at path.
type dialer func(path string) func(capabilities ...string) (panel.Conn, error)

// run runs the action in args and returns the exit code.
func run(args []string, dial dialer, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("actions", flag.ContinueOnError)
	flags.SetOutput(stderr)
	control := flags.String("control", "", "the control `socket` of the sandbox")
	out := flags.String("out", "", "the `folder` for the files")
	err := flags.Parse(args)
	act := find(flags.Args())
	if err != nil || *control == "" || *out == "" || act == nil {
		fmt.Fprintln(stderr, "usage: actions -control PATH -out FOLDER ACTION")
		return 2
	}
	s := session{changed: make(chan struct{}, 1)}
	s.r = panel.Start(dial(*control), *out, func() {
		select {
		case s.changed <- struct{}{}:
		default:
		}
	})
	if flags.Arg(0) != "pause" { // a close of the panel continues its pause
		defer s.r.Finish()
	}
	if err := act(s); err != nil {
		fmt.Fprintf(stderr, "actions: %s: %v\n", strings.Join(flags.Args(), " "), err)
		return 1
	}
	if text := s.r.View().Status; text != "" {
		fmt.Fprintln(stdout, text)
	}
	return 0
}

// session is a control panel without a window.
type session struct {
	r       *panel.Runner
	changed chan struct{} // gets a signal after a change of the view
}

// wait waits until ok accepts the view of the panel, for at most stepLimit. what names the wait
// for an error.
func (s session) wait(what string, ok func(v panel.View) bool) (panel.View, error) {
	return s.waitFor(stepLimit, what, ok)
}

// waitFor is wait with another limit.
func (s session) waitFor(limit time.Duration, what string, ok func(v panel.View) bool) (panel.View, error) {
	end := time.NewTimer(limit)
	defer end.Stop()
	for {
		v := s.r.View()
		if ok(v) {
			return v, nil
		}
		select {
		case <-s.changed:
		case <-end.C:
			return v, fmt.Errorf("no %s in %v: the panel shows %q and %q", what, limit, v.State, v.Status)
		}
	}
}

// press presses a button of the group c, waits for the end of its action, and returns
// the text of the status line after name.
func (s session) press(c panel.Control, name string, press func()) (string, error) {
	return s.pressFor(stepLimit, c, name, press)
}

// pressFor is press with the limit for the end of the action.
func (s session) pressFor(limit time.Duration, c panel.Control, name string, press func()) (string, error) {
	if _, err := s.wait("button", func(v panel.View) bool { return v.On[c] }); err != nil {
		return "", err
	}
	press()
	v, err := s.waitFor(limit, "end of the action", func(v panel.View) bool { return strings.HasPrefix(v.Status, name+": ") })
	return strings.TrimPrefix(v.Status, name+": "), err
}

// action uses the panel as a user does it.
type action func(s session) error

// button returns the action that presses one button of the group c. The panel must then
// show that the action name is done.
func button(c panel.Control, name string, press func(r *panel.Runner)) action {
	return func(s session) error {
		text, err := s.press(c, name, func() { press(s.r) })
		if err == nil && text != "done" {
			err = errors.New(name + ": " + text)
		}
		return err
	}
}

// screenshot writes a PNG file.
func screenshot(s session) error {
	path, err := s.press(panel.ControlScreenshot, "Screenshot", s.r.Screenshot)
	if err == nil {
		_, err = readFile(path)
	}
	return err
}

// record records the screen for recordTime, and it tests the file.
func record(s session) error {
	if _, err := s.wait("button", func(v panel.View) bool { return v.On[panel.ControlRecord] }); err != nil {
		return err
	}
	s.r.Record()
	time.Sleep(recordTime)
	if v := s.r.View(); v.Record != "Stop" {
		return fmt.Errorf("the recording ended before the press on Stop: %s", v.Status)
	}
	path, err := s.press(panel.ControlRecord, "Recording", s.r.Record)
	if err != nil {
		return err
	}
	data, err := readFile(path)
	if err != nil {
		return err
	}
	length, err := videoLength(data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if length < minVideo || length > maxVideo {
		return fmt.Errorf("%s: the video has a length of %v, want %v to %v", path, length, minVideo, maxVideo)
	}
	return nil
}

// report writes a bug report, and it reads each part of the ZIP file to its end.
func report(s session) error {
	path, err := s.pressFor(reportLimit, panel.ControlReport, "Bug report", s.r.Report)
	if err != nil {
		return err
	}
	data, err := readFile(path)
	if err != nil {
		return err
	}
	if err := testReport(data); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// testReport reads each part of the ZIP file data. The part main_entry.txt names the part with the
// text of the bug report.
func testReport(data []byte) error {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	parts := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		part, err := io.ReadAll(r)
		if err := errors.Join(err, r.Close()); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		parts[f.Name] = part
	}
	name := strings.TrimSpace(string(parts["main_entry.txt"]))
	if len(parts[name]) == 0 {
		return fmt.Errorf("the bug report has no text: main_entry.txt names %q", name)
	}
	return nil
}

// readFile reads the file that the status line names as path. The text is the reason
// of a failure when it names no file.
func readFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the status line names no file: %s", path)
	}
	return data, nil
}

// sandbox returns the action that presses the button of the sandbox. The button must
// have the text name.
func sandbox(name string) action {
	press := button(panel.ControlSandbox, name, (*panel.Runner).Sandbox)
	return func(s session) error {
		v, err := s.wait("button", func(v panel.View) bool { return v.On[panel.ControlSandbox] })
		if err == nil && v.Sandbox != name {
			err = fmt.Errorf("the button has the text %q", v.Sandbox)
		}
		if err != nil {
			return err
		}
		return press(s)
	}
}

// start waits until Android is ready. The panel then removes the old recordings.
func start(s session) error {
	_, err := s.wait("state", func(v panel.View) bool { return v.State == "" && v.On[panel.ControlKeys] })
	if err == nil {
		time.Sleep(cleanTime)
	}
	return err
}

// find returns the action of the words of the command line, or nil.
func find(words []string) action {
	if len(words) == 0 {
		return nil
	}
	name, words := words[0], words[1:]
	text := strings.Join(words, " ")
	switch name {
	case "key":
		return key(text)
	case "rotate":
		return rotate(text)
	case "profile":
		return profile(text)
	case "posture":
		return posture(text)
	case "location":
		return location(words)
	case "route":
		return route(words)
	case "battery":
		return battery(words)
	case "thermal":
		return thermal(text)
	case "network":
		return network(text)
	}
	if text != "" {
		return nil
	}
	return map[string]action{
		"screenshot": screenshot,
		"record":     record,
		"report":     report,
		"pause":      sandbox("Pause"),
		"continue":   sandbox("Continue"),
		"start":      start,
	}[name]
}

// key returns the action for the key name, or nil.
func key(name string) action {
	for _, k := range android.Keys {
		if k.Name == name {
			return button(panel.ControlKeys, name, func(r *panel.Runner) { r.Key(k) })
		}
	}
	return nil
}

// rotate returns the action for the rotation button how, or nil.
func rotate(how string) action {
	turn := func(name string, t android.Turn) action {
		return button(panel.ControlRotation, name, func(r *panel.Runner) { r.Turn(name, t) })
	}
	switch how {
	case "left":
		return turn("Rotate left", android.TurnLeft)
	case "right":
		return turn("Rotate right", android.TurnRight)
	case "automatic":
		return button(panel.ControlRotation, "Automatic", (*panel.Runner).Automatic)
	}
	return nil
}

// profile returns the action for the profile name, or nil.
func profile(name string) action {
	for _, p := range android.Profiles {
		if p.Name == name {
			return button(panel.ControlProfile, "Profile", func(r *panel.Runner) { r.SetProfile(p) })
		}
	}
	return nil
}

// posture returns the action for the posture name, or nil. It first waits until the panel knows that the
// device folds.
func posture(name string) action {
	for _, p := range android.Postures {
		if p.Name == name {
			press := button(panel.ControlProfile, "Posture", func(r *panel.Runner) { r.SetPosture(p) })
			return func(s session) error {
				if _, err := s.wait("posture", func(v panel.View) bool { return v.Posture != "" }); err != nil {
					return err
				}
				return press(s)
			}
		}
	}
	return nil
}

// location returns the action for LAT LON or for clear, or nil.
func location(words []string) action {
	switch {
	case len(words) == 2:
		return button(panel.ControlLocation, "Location", func(r *panel.Runner) { r.SetLocation(words[0], words[1]) })
	case len(words) == 1 && words[0] == "clear":
		return button(panel.ControlLocation, "Location", (*panel.Runner).ClearLocation)
	}
	return nil
}

// route returns the action for FILE SPEED, or nil.
func route(words []string) action {
	if len(words) != 2 {
		return nil
	}
	speed, err := strconv.Atoi(words[1])
	if err != nil || speed < 1 {
		return nil
	}
	return func(s session) error {
		file, err := os.Open(words[0])
		if err != nil {
			return err
		}
		defer file.Close()
		return button(panel.ControlRoute, "Route", func(r *panel.Runner) { r.PlayRoute(file, speed) })(s)
	}
}

// thermal returns the action for the thermal state name or for reset, or nil.
func thermal(name string) action {
	if name == "reset" {
		return button(panel.ControlHeat, "Thermal state", (*panel.Runner).ResetHeat)
	}
	for _, h := range android.Heats {
		if h.Name == name {
			return button(panel.ControlHeat, "Thermal state", func(r *panel.Runner) { r.SetHeat(h) })
		}
	}
	return nil
}

// network returns the action for the network name or for reset, or nil.
func network(name string) action {
	if name == "reset" {
		name = android.Networks[0].Name
	}
	for _, n := range android.Networks {
		if n.Name == name {
			return button(panel.ControlNetwork, "Network", func(r *panel.Runner) { r.SetNetwork(n) })
		}
	}
	return nil
}

// battery returns the action for LEVEL STATE or for reset, or nil.
func battery(words []string) action {
	if len(words) == 1 && words[0] == "reset" {
		return button(panel.ControlBattery, "Battery", (*panel.Runner).ResetBattery)
	}
	for _, c := range android.Charges {
		if len(words) == 2 && c.Name == words[1] {
			return button(panel.ControlBattery, "Battery", func(r *panel.Runner) { r.SetBattery(words[0], c) })
		}
	}
	return nil
}
