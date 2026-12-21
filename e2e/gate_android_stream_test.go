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

//go:build darwin || windows || linux

package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

// androidStreamArgs are the boot arguments of the stream mode of the image. The
// mode starts uinputd, which creates its input device through /dev/uinput, and
// the VNC server of the image on port 5900.
var androidStreamArgs = []string{
	"androidboot.use_memfd=true",
	"androidboot.use_redroid_stream=1",
	"androidboot.use_redroid_vnc=1",
}

// androidStreamDevice is the name of the input device that uinputd creates.
const androidStreamDevice = "redroid vinput"

// androidTouchDevice is the name of the touch screen that the first input.touch
// request makes.
const androidTouchDevice = "gvx touchscreen"

const (
	// androidTouchBusyWait is the longest wait for the guest to open the touch screen.
	androidTouchBusyWait = 10 * time.Second
	// androidTouchRetry is the wait between two requests that BUSY refused.
	androidTouchRetry = 100 * time.Millisecond
	// androidTouchRowWait is the longest wait for a row of a guest command to hold.
	androidTouchRowWait = 15 * time.Second
	// androidTouchRowPoll is the wait between two probes of such a row.
	androidTouchRowPoll = time.Second
	// androidTouchProcWait is the longest wait for getevent to run in the guest.
	androidTouchProcWait = 30 * time.Second
	// androidTouchProcPoll is the wait between two lists of the guest processes.
	androidTouchProcPoll = 200 * time.Millisecond
	// androidTouchFDWait is the longest wait for getevent to open the event file.
	androidTouchFDWait = 10 * time.Second
	// androidTouchFDPoll is the wait between two lists of the descriptors of getevent.
	androidTouchFDPoll = 300 * time.Millisecond
	// androidTouchFrameGap is the wait between the two frames of the events row.
	androidTouchFrameGap = 300 * time.Millisecond
	// androidTouchEventsLimit is the number of seconds that the guest command
	// timeout lets getevent run. It is longer than androidTouchFDWait, because
	// getevent ends by itself after androidTouchEventsCount events.
	androidTouchEventsLimit = "20"
	// androidTouchEventsCount is the number of events after which getevent ends
	// by itself: 9 events for the first frame and 6 events for the second frame.
	androidTouchEventsCount = "15"
	// androidTouchEventNode is the node of the touch screen.
	androidTouchEventNode = "/dev/input/event1"
	// androidTouchTotal is the longest time of the touch rows.
	androidTouchTotal = 5 * time.Minute
)

// androidStreamBootRows are the rows of the boot gate that the stream gate also
// runs.
var androidStreamBootRows = []string{"packages", "services", "crashes"}

// androidStreamChecks returns the rows of the stream gate: the rows
// androidStreamBootRows of the boot gate, and the rows of the input chain. The
// values come from a stream boot of the image on 2026-11-30. The test fails
// when the boot gate has no row of one of those names.
func androidStreamChecks(t *testing.T) []bootCheck {
	t.Helper()
	byName := map[string]bootCheck{}
	for _, bc := range androidBootChecks() {
		byName[bc.name] = bc
	}
	var checks []bootCheck
	for _, name := range androidStreamBootRows {
		bc, ok := byName[name]
		if !ok {
			t.Fatalf("the boot gate has no row %q", name)
		}
		checks = append(checks, bc)
	}
	return append(
		checks,
		bootCheck{
			name: "uinputd",
			cmd:  []string{"/system/bin/getprop", "init.svc.vendor.uinputd"},
			holds: func(out string) error {
				if got := strings.TrimSpace(out); got != "running" {
					return fmt.Errorf("init.svc.vendor.uinputd = %q, want running", got)
				}
				return nil
			},
		},
		bootCheck{
			name:  "node",
			cmd:   []string{"/system/bin/ls", "-l", "/dev/input"},
			holds: inputNodeHolds("event0", "64"),
		},
		bootCheck{
			name: "sysfs",
			cmd: []string{
				"/system/bin/sh", "-c",
				"/system/bin/cat /sys/devices/virtual/input/input0/name; /system/bin/readlink /sys/dev/char/13:64",
			},
			holds: func(out string) error {
				want := androidStreamDevice + "\n../../devices/virtual/input/input0/event0"
				if got := strings.TrimSpace(out); got != want {
					return fmt.Errorf("the name and the link are %q, want %q", got, want)
				}
				return nil
			},
		},
		bootCheck{
			name: "getevent",
			cmd:  []string{"/system/bin/getevent", "-p", "/dev/input/event0"},
			holds: func(out string) error {
				if lineContaining(out, `name:     "`+androidStreamDevice+`"`) == "" {
					return fmt.Errorf("event0 is not the device %q", androidStreamDevice)
				}
				for line := range strings.SplitSeq(out, "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "ABS (0003)") {
						return nil
					}
				}
				return errors.New("event0 has no line that starts with ABS (0003)")
			},
		},
		bootCheck{
			name:  "input",
			cmd:   []string{"/system/bin/dumpsys", "input"},
			holds: dumpsysInputHolds(androidStreamDevice),
		},
		bootCheck{
			name: "vnc",
			cmd: []string{
				"/system/bin/sh", "-c",
				"/system/bin/cat /proc/net/tcp; /system/bin/cat /proc/net/tcp6 2>/dev/null; true",
			},
			holds: func(out string) error {
				// Field 1 is the local address and field 3 is the state.
				// 0x170C is port 5900, and 0A is LISTEN.
				for line := range strings.SplitSeq(out, "\n") {
					f := strings.Fields(line)
					if len(f) >= 4 && strings.HasSuffix(f[1], ":170C") && f[3] == "0A" {
						return nil
					}
				}
				return errors.New("no socket listens on port 5900")
			},
		},
	)
}

// inputNodeHolds returns the function of a row that lists /dev/input with ls -l.
// The node name must be a character device of the group input with the major 13
// and the given minor.
func inputNodeHolds(name, minor string) func(out string) error {
	return func(out string) error {
		for line := range strings.SplitSeq(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 6 && f[len(f)-1] == name {
				if f[0] != "crw-rw----" || f[2] != "root" || f[3] != "input" || f[4] != "13," || f[5] != minor {
					return fmt.Errorf("the node %s is %q, want crw-rw---- root input 13, %s", name, line, minor)
				}
				return nil
			}
		}
		return fmt.Errorf("/dev/input has no node %s", name)
	}
}

// dumpsysInputHolds returns the function of a row that runs dumpsys input. The
// output must name the device, and the first Classes line after the name must
// have TOUCH_MT.
func dumpsysInputHolds(device string) func(out string) error {
	return func(out string) error {
		// The device blocks of the event hub state come first. The first
		// Classes line after the name of a device belongs to that device.
		lines := strings.Split(out, "\n")
		for i, line := range lines {
			if !strings.Contains(line, device) {
				continue
			}
			for _, next := range lines[i+1:] {
				if strings.Contains(next, "Classes:") {
					if !strings.Contains(next, "TOUCH_MT") {
						return fmt.Errorf("the classes of %q are %q, want TOUCH_MT", device, strings.TrimSpace(next))
					}
					return nil
				}
			}
			return fmt.Errorf("no Classes line follows %q", device)
		}
		return fmt.Errorf("dumpsys input does not name %q", device)
	}
}

// androidTouchChecks returns the rows of the touch screen that run a command in
// the guest. The row touch-open has made the touch screen before they run.
func androidTouchChecks() []bootCheck {
	return []bootCheck{
		{
			name:  "touch-node",
			cmd:   []string{"/system/bin/ls", "-l", "/dev/input"},
			holds: inputNodeHolds("event1", "65"),
		},
		{
			name:  "touch-input",
			cmd:   []string{"/system/bin/dumpsys", "input"},
			holds: dumpsysInputHolds(androidTouchDevice),
		},
	}
}

// touchEventsHold verifies the output of getevent -l for the two frames of the
// touch-events row: two contacts down, and then no contacts. Each event line ends
// with the name of the code and its value. The slot 1 selects the second contact.
// The tracking IDs are 0 and 1 and then -1 two times. The key goes down and up.
func touchEventsHold(out string) error {
	var slots, ids, keys []string
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name, value := f[len(f)-2], f[len(f)-1]
		switch name {
		case "ABS_MT_SLOT":
			slots = append(slots, value)
		case "ABS_MT_TRACKING_ID":
			ids = append(ids, value)
		case "BTN_TOUCH":
			keys = append(keys, value)
		}
	}
	if !slices.Contains(slots, "00000001") {
		return fmt.Errorf("no ABS_MT_SLOT line has the value 00000001, the values are %q", slots)
	}
	if want := []string{"00000000", "00000001", "ffffffff", "ffffffff"}; !slices.Equal(ids, want) {
		return fmt.Errorf("the ABS_MT_TRACKING_ID values are %q, want %q", ids, want)
	}
	if want := []string{"DOWN", "UP"}; !slices.Equal(keys, want) {
		return fmt.Errorf("the BTN_TOUCH values are %q, want %q", keys, want)
	}
	return nil
}

// sendTouchFrame sends one input.touch request with contacts. It sends the
// request again every androidTouchRetry while the guest has not opened the touch
// screen, which the sandbox reports as a retryable BUSY. It waits at most
// androidTouchBusyWait for that.
func sendTouchFrame(ctx context.Context, client *control.Client, contacts []control.TouchContact) error {
	deadline := time.Now().Add(androidTouchBusyWait)
	retry := time.NewTimer(androidTouchRetry)
	defer retry.Stop()
	for {
		err := client.Call(ctx, control.MethodInputTouch, control.InputTouchRequest{Contacts: contacts}, nil)
		if err == nil {
			return nil
		}
		var pe *control.ProtoError
		if !errors.As(err, &pe) || pe.Code != control.CodeBusy || !pe.Retryable {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the guest did not open the touch screen within %s: %w", androidTouchBusyWait, err)
		}
		retry.Reset(androidTouchRetry)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
		}
	}
}

// runGateCheckUntil runs the command of bc in the sandbox of sock until bc.holds
// accepts its output, or until wait has passed. It reports the last failure then.
func runGateCheckUntil(t *testing.T, rungvx, sock string, bc bootCheck, wait time.Duration) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		out, errS, code := runTool(t, rungvx, append([]string{"exec", "-S", sock, "--"}, bc.cmd...)...)
		var err error
		if code != 0 && !bc.anyExit {
			err = fmt.Errorf("exec exit %d, stderr:\n%s", code, errS)
		} else {
			err = bc.holds(out)
		}
		if err == nil {
			t.Logf("gate %s: holds", bc.name)
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("gate %s failed: %v\noutput:\n%s", bc.name, err, out)
			return
		}
		time.Sleep(androidTouchRowPoll)
	}
}

// waitGuestProcess waits until the guest runs a process with the name comm, and
// it returns the PID of that process. It lists the guest processes through the
// control client. It stops with an error when exited closes first, because the
// command that starts the process ended.
func waitGuestProcess(ctx context.Context, client *control.Client, comm string, exited <-chan struct{}) (int32, error) {
	deadline := time.Now().Add(androidTouchProcWait)
	poll := time.NewTimer(androidTouchProcPoll)
	defer poll.Stop()
	for {
		var list control.ProcListResponse
		if err := client.Call(ctx, control.MethodProcList, nil, &list); err != nil {
			return 0, fmt.Errorf("proc.list: %w", err)
		}
		for _, p := range list.Processes {
			if p.Comm == comm || (len(p.Cmdline) > 0 && path.Base(p.Cmdline[0]) == comm) {
				return p.PID, nil
			}
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("the guest ran no process %q within %s", comm, androidTouchProcWait)
		}
		poll.Reset(androidTouchProcPoll)
		select {
		case <-exited:
			return 0, fmt.Errorf("the exec command ended before the guest ran %q", comm)
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-poll.C:
		}
	}
}

// fdListLinksTo reports whether out, the output of ls -l on a /proc/PID/fd
// folder, has a link to target. A link line has the field -> and the target
// after it. The target must match whole, so event10 is not event1.
func fdListLinksTo(out, target string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "->" && f[i+1] == target {
				return true
			}
		}
	}
	return false
}

// guestFile names a file that the guest process pid opens.
type guestFile struct {
	pid  int32
	path string
}

// waitGuestFD waits until the guest process of file has a descriptor that links
// to the path of file. It lists /proc/PID/fd with ls -l through rungvx exec. Such
// a link means that the open call of the process has ended, so the device has the
// client and a frame reaches it. It stops with an error when exited closes first.
func waitGuestFD(ctx context.Context, t *testing.T, rungvx, sock string, file guestFile, exited <-chan struct{}) error {
	t.Helper()
	deadline := time.Now().Add(androidTouchFDWait)
	dir := fmt.Sprintf("/proc/%d/fd", file.pid)
	poll := time.NewTimer(androidTouchFDPoll)
	defer poll.Stop()
	for {
		out, errS, code := runTool(t, rungvx, "exec", "-S", sock, "--", "/system/bin/ls", "-l", dir)
		if code == 0 && fdListLinksTo(out, file.path) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the guest process %d has no descriptor for %s within %s; the last listing of %s (exit %d, stderr %q):\n%s",
				file.pid, file.path, androidTouchFDWait, dir, code, errS, out)
		}
		poll.Reset(androidTouchFDPoll)
		select {
		case <-exited:
			return fmt.Errorf("the exec command ended before the guest process %d opened %s", file.pid, file.path)
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

// touchEventsCommand returns the guest command of the touch-events row. getevent
// prints labels with -l and ends by itself after androidTouchEventsCount events.
// The guest command timeout ends it after androidTouchEventsLimit seconds when an
// event is missing.
func touchEventsCommand() []string {
	return []string{"/system/bin/timeout", androidTouchEventsLimit, "/system/bin/getevent", "-l", "-c", androidTouchEventsCount, androidTouchEventNode}
}

// runTouchEventsRow runs getevent in the guest on the event file of the touch
// screen. It waits until getevent has opened the file. Then the row sends two
// frames: two contacts down, and then no contacts. getevent ends by itself after
// the 15 events of the two frames, and the guest command timeout is a limit. Any
// exit code is accepted. The row verifies the output with touchEventsHold.
func runTouchEventsRow(ctx context.Context, t *testing.T, rungvx, sock string, client *control.Client) {
	t.Helper()
	cmd := exec.CommandContext(ctx, rungvx, append([]string{"exec", "-S", sock, "--"}, touchEventsCommand()...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Errorf("gate touch-events failed: start rungvx exec: %v", err)
		return
	}
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()

	pid, err := waitGuestProcess(ctx, client, "getevent", exited)
	if err == nil {
		err = waitGuestFD(ctx, t, rungvx, sock, guestFile{pid: pid, path: androidTouchEventNode}, exited)
	}
	if err == nil {
		err = sendTouchFrame(ctx, client, []control.TouchContact{{ID: 1, X: 8000, Y: 9000}, {ID: 2, X: 20000, Y: 15000}})
	}
	if err == nil {
		time.Sleep(androidTouchFrameGap)
		err = sendTouchFrame(ctx, client, nil)
	}
	// The exec command ends by itself after the last event, and at the latest
	// androidTouchEventsLimit seconds after getevent starts. The context ends it too.
	<-exited
	out := stdout.String()
	var exitErr *exec.ExitError
	switch {
	case err != nil:
		t.Errorf("gate touch-events failed: %v\noutput:\n%s\nstderr:\n%s", err, out, stderr.String())
	case waitErr != nil && !errors.As(waitErr, &exitErr):
		t.Errorf("gate touch-events failed: rungvx exec: %v\nstderr:\n%s", waitErr, stderr.String())
	default:
		if holdErr := touchEventsHold(out); holdErr != nil {
			t.Errorf("gate touch-events failed: %v\noutput:\n%s", holdErr, out)
			return
		}
		t.Logf("gate touch-events: holds")
	}
}

// runTouchRows runs the rows of the touch screen: touch-open, touch-node,
// touch-input, and touch-events. The first request of touch-open makes the touch
// screen and its node, and it waits until the guest opens the device. The other
// rows need that device, so they do not run when touch-open fails.
func runTouchRows(t *testing.T, rungvx, sock string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), androidTouchTotal)
	defer cancel()
	client, err := control.Dial(ctx, control.DialOptions{Endpoint: sock})
	if err != nil {
		t.Errorf("gate touch-open failed: dial the control socket: %v", err)
		return
	}
	defer client.Close()

	if err := sendTouchFrame(ctx, client, nil); err != nil {
		t.Errorf("gate touch-open failed: %v", err)
		return
	}
	t.Logf("gate touch-open: holds")

	for _, bc := range androidTouchChecks() {
		runGateCheckUntil(t, rungvx, sock, bc, androidTouchRowWait)
	}
	runTouchEventsRow(ctx, t, rungvx, sock, client)
}

// TestE2EGateAndroidStream boots the Android image in its stream mode. The
// rows verify the node, the sysfs entries, and the input reader entry of the
// device that uinputd creates. The row vnc verifies that the VNC server of the
// image listens. The touch rows then send input.touch requests through the
// control socket. They verify the node, the input reader entry, and the events
// of the touch screen that the first request makes.
func TestE2EGateAndroidStream(t *testing.T) {
	plat := skipUnlessAndroidGate(t)
	checks := androidStreamChecks(t)
	rungvx, sock := bootAndroidGate(t, plat, "e2e-android-stream", androidStreamArgs...)
	runGateChecks(t, rungvx, sock, checks)
	runTouchRows(t, rungvx, sock)
}

// touchEventsSample is the output of getevent -l for the two frames of the
// touch-events row: 9 events for two contacts down, and 6 events for the lift.
const touchEventsSample = `EV_ABS       ABS_MT_TRACKING_ID   00000000
EV_ABS       ABS_MT_POSITION_X    00001f40
EV_ABS       ABS_MT_POSITION_Y    00002328
EV_ABS       ABS_MT_SLOT          00000001
EV_ABS       ABS_MT_TRACKING_ID   00000001
EV_ABS       ABS_MT_POSITION_X    00004e20
EV_ABS       ABS_MT_POSITION_Y    00003a98
EV_KEY       BTN_TOUCH            DOWN
EV_SYN       SYN_REPORT           00000000
EV_ABS       ABS_MT_SLOT          00000000
EV_ABS       ABS_MT_TRACKING_ID   ffffffff
EV_ABS       ABS_MT_SLOT          00000001
EV_ABS       ABS_MT_TRACKING_ID   ffffffff
EV_KEY       BTN_TOUCH            UP
EV_SYN       SYN_REPORT           00000000
`

// TestGateTouchEventsHold verifies touchEventsHold on sample output of
// getevent -l. The events row runs only in the Android gate. Each bad row
// differs from the good output in one detail that touchEventsHold must find.
func TestGateTouchEventsHold(t *testing.T) {
	const good = touchEventsSample
	if err := touchEventsHold(good); err != nil {
		t.Fatalf("the good output is refused: %v", err)
	}
	// The device name before each line, as getevent prints it for several devices.
	prefixed := strings.ReplaceAll(good, "EV_", "/dev/input/event1: EV_")
	if err := touchEventsHold(prefixed); err != nil {
		t.Errorf("the output with a device prefix is refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		out  string
	}{
		{"no output", ""},
		{"no slot 1", strings.ReplaceAll(good, "ABS_MT_SLOT          00000001", "ABS_MT_SLOT          00000002")},
		{"no key up", strings.Replace(good, "BTN_TOUCH            UP", "BTN_TOUCH            DOWN", 1)},
		{"no key down", strings.Replace(good, "BTN_TOUCH            DOWN", "BTN_TOUCH            UP", 1)},
		{"the first ID is 5", strings.Replace(good, "ABS_MT_TRACKING_ID   00000000", "ABS_MT_TRACKING_ID   00000005", 1)},
		{"one lift only", strings.Replace(good, "EV_ABS       ABS_MT_TRACKING_ID   ffffffff\n", "", 1)},
		{"an extra ID", good + "EV_ABS       ABS_MT_TRACKING_ID   00000002\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := touchEventsHold(tc.out); err == nil {
				t.Errorf("the output is accepted, want a failure:\n%s", tc.out)
			}
		})
	}
}

// TestGateFDListLinksTo verifies fdListLinksTo on sample output of ls -l on a
// /proc/PID/fd folder. The touch-events row runs only in the Android gate.
func TestGateFDListLinksTo(t *testing.T) {
	const listing = `total 0
lrwx------ 1 root root 64 2026-12-03 12:00 0 -> /dev/null
l-wx------ 1 root root 64 2026-12-03 12:00 1 -> pipe:[1234]
lrwx------ 1 root root 64 2026-12-03 12:00 3 -> /dev/input/event10
`
	for _, tc := range []struct {
		name string
		out  string
		want bool
	}{
		{"no listing", "", false},
		{"other descriptors", listing, false},
		{"a longer name does not match", listing, false},
		{"the device", listing + "lrwx------ 1 root root 64 2026-12-03 12:00 4 -> /dev/input/event1\n", true},
		{"the device on the first line", "lrwx------ 1 root root 64 2026-12-03 12:00 3 -> /dev/input/event1\n", true},
		{"a name that holds the device name", "lrwx------ 1 root root 64 2026-12-03 12:00 3 -> /tmp/dev/input/event1\n", false},
		{"no link, the name only", "event1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fdListLinksTo(tc.out, "/dev/input/event1"); got != tc.want {
				t.Errorf("fdListLinksTo = %v, want %v for:\n%s", got, tc.want, tc.out)
			}
		})
	}
}

// TestGateTouchEventsCommand verifies the guest command of the touch-events row.
// getevent must end by itself after the events of the two frames, so its event
// count equals the number of events in the sample output. The guest command
// timeout stays as a limit for a missing event.
func TestGateTouchEventsCommand(t *testing.T) {
	want := []string{"/system/bin/timeout", "20", "/system/bin/getevent", "-l", "-c", "15", "/dev/input/event1"}
	if got := touchEventsCommand(); !slices.Equal(got, want) {
		t.Errorf("touchEventsCommand() = %q, want %q", got, want)
	}
	lines := strings.Count(strings.TrimSpace(touchEventsSample), "\n") + 1
	if got := strconv.Itoa(lines); got != androidTouchEventsCount {
		t.Errorf("the sample has %s events, the command stops getevent after %s", got, androidTouchEventsCount)
	}
}
