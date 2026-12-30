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

// Command bluetooth joins the Bluetooth of two real sandboxes with Android, without a window.
//
// Usage: bluetooth -control PATH -other PATH
//
// The paths are the control sockets of the sandboxes. The first Android gets a radio near the one of
// the other Android. The command prints one line for each step. It exits with 0 when each step gave
// the expected result, and with 1 after the first step that failed. It pairs nothing, because Android
// has no command that pairs.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

const (
	// stepLimit is the time limit of each step.
	stepLimit = 2 * time.Minute
	// tick is the time between two questions to Android.
	tick = time.Second

	// showState prints the state and the address of the Bluetooth, the number of its crashes, and the
	// state of the service of the image. It also prints each process of the program, and the folders
	// for its file.
	showState = `dumpsys bluetooth_manager | grep -E '^  (state|address): |^Bluetooth crashed'
echo "service: $(getprop init.svc.vendor.bluetooth-1-1)"
ps -A -o ARGS | grep -o '[g]vx.viewer.Bluetooth'
ls /data/local /data/local/tmp`
	// Android shows only the end of an address. The first one is that of the image, and the other
	// one is that of the first radio that the other Android gives.
	ownAddress    = ":02:03"
	joinedAddress = ":17:"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run runs the steps on the sandboxes that args names and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("bluetooth", flag.ContinueOnError)
	flags.SetOutput(stderr)
	control := flags.String("control", "", "the control `socket` of the sandbox that gets the radio")
	other := flags.String("other", "", "the control `socket` of the other sandbox")
	if err := flags.Parse(args); err != nil || *control == "" || *other == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: bluetooth -control PATH -other PATH")
		return 2
	}
	p := &pair{guest: sandbox(*control), other: sandbox(*other)}
	defer p.close()
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"join", p.join},
		{"search", p.search},
		{"off and on", p.offAndOn},
		{"new viewer", p.newViewer},
		{"end", p.end},
		{"early end", p.earlyEnd},
	} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), stepLimit)
		err := step.run(ctx)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "bluetooth: %s: %v\n", step.name, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: ok after %.1f s\n", step.name, time.Since(start).Seconds())
	}
	return 0
}

// pair is two sandboxes.
type pair struct {
	guest, other sandbox // guest gets a radio near the one of other
	b            *helper.Bluetooth
	problems     chan string // the problems of b
	program      atomic.Pointer[ctrl.Client]
	crashes      [2]string // the lines of both sandboxes at the start
}

func (p *pair) close() {
	if p.b != nil {
		p.b.Close()
	}
}

// start starts the join.
func (p *pair) start() {
	problems := make(chan string, 8)
	p.problems = problems
	p.b = helper.StartBluetooth(helper.BluetoothConfig{
		Dial: func(ctx context.Context) (helper.Conn, error) {
			c, err := ctrl.DialContext(ctx, string(p.guest), ctrl.CapExec)
			p.program.Store(c)
			return c, err
		},
		Other: func(ctx context.Context) (helper.Peer, error) {
			return ctrl.DialContext(ctx, string(p.other), ctrl.CapDial, ctrl.CapExec)
		},
		Problem: func(line string) {
			select {
			case problems <- line:
			default:
			}
		},
	})
}

// join starts the join. The other Android must give a radio at once.
func (p *pair) join(ctx context.Context) error {
	for i, s := range []sandbox{p.guest, p.other} {
		out, err := s.until(ctx, nil, isAlone, showState)
		if err != nil {
			return err
		}
		p.crashes[i] = crashes(out)
	}
	p.start()
	_, err := p.guest.until(ctx, p.problems, isJoined, showState)
	return err
}

// search opens the page in both guests that makes the guest visible and starts a search. Each guest
// must find the other one.
func (p *pair) search(ctx context.Context) error {
	for _, s := range []sandbox{p.guest, p.other} {
		if _, err := s.command(ctx, "logcat -c; am start -W -a android.settings.BLUETOOTH_PAIRING_SETTINGS"); err != nil {
			return err
		}
	}
	for s, address := range map[sandbox]string{p.guest: ownAddress, p.other: joinedAddress} {
		found := func(out string) bool { return strings.Contains(out, address) }
		_, err := s.until(ctx, p.problems, found, "logcat -d -s BluetoothRemoteDevices | grep -o 'deviceFoundCallback.*'; true")
		if err != nil {
			return err
		}
	}
	return nil
}

// offAndOn turns the Bluetooth of the other Android off and on. The guest must use the radio of its
// own image during that time. The image does not open its port again at this start.
func (p *pair) offAndOn(ctx context.Context) error {
	if _, err := p.other.command(ctx, "cmd bluetooth_manager disable"); err != nil {
		return err
	}
	if _, err := p.guest.until(ctx, nil, isAlone, showState); err != nil {
		return err
	}
	select {
	case <-p.problems:
	case <-ctx.Done():
		return fmt.Errorf("the join reported no problem without the radio")
	}
	if _, err := p.other.command(ctx, "cmd bluetooth_manager enable"); err != nil {
		return err
	}
	_, err := p.guest.until(ctx, nil, isJoined, showState)
	return err
}

// newViewer ends the connection of the program as the end of a viewer that the system stops. A new join
// starts at the same time.
func (p *pair) newViewer(ctx context.Context) error {
	old := p.b
	p.program.Load().Close()
	p.start()
	old.Close()
	for _, done := range []func(string) bool{func(state string) bool { return !isJoined(state) }, isJoined} {
		if _, err := p.guest.until(ctx, p.problems, done, showState); err != nil {
			return err
		}
	}
	return nil
}

// end ends the join. Both guests must then be as at the start. The setting of the user must be there
// directly, because the sandbox of a saved device ends at this time.
func (p *pair) end(ctx context.Context) error {
	p.b.Close()
	p.b = nil
	on, err := p.guest.command(ctx, "settings get global bluetooth_on")
	if err != nil {
		return err
	}
	if on != "1\n" {
		return fmt.Errorf("the setting of the Bluetooth is %q, want 1", on)
	}
	for i, s := range []sandbox{p.guest, p.other} {
		out, err := s.until(ctx, nil, isAlone, showState)
		if err != nil {
			return err
		}
		if now := crashes(out); now != p.crashes[i] {
			return fmt.Errorf("%s: %q, and before the join %q", s, now, p.crashes[i])
		}
	}
	return nil
}

// earlyEnd ends a new join while the program starts.
func (p *pair) earlyEnd(ctx context.Context) error {
	p.start()
	if _, err := p.guest.until(ctx, p.problems, func(state string) bool { return !isAlone(state) }, showState); err != nil {
		return err
	}
	return p.end(ctx)
}

// isJoined tells that a guest uses the radio of the other one.
func isJoined(state string) bool {
	return strings.Contains(state, "state: ON\n") && strings.Contains(state, joinedAddress) &&
		strings.Contains(state, "service: stopped\n")
}

// isAlone tells that a guest uses the radio of its own image, and that it has no part of the program.
func isAlone(state string) bool {
	return strings.Contains(state, "state: ON\n") && strings.Contains(state, ownAddress) &&
		strings.Contains(state, "service: running\n") && crashes(state) != "" && !strings.Contains(state, "gvx")
}

// crashes returns the line of showState with the number of the crashes.
func crashes(state string) string {
	_, line, _ := strings.Cut(state, "Bluetooth crashed ")
	line, _, _ = strings.Cut(line, "\n")
	return line
}

// sandbox is the path of a control socket.
type sandbox string

// command runs a shell line in Android and returns its output.
func (s sandbox) command(ctx context.Context, line string) (string, error) {
	c, err := ctrl.DialContext(ctx, string(s), ctrl.CapExec)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return request.Command(ctx, c, []string{"/system/bin/sh", "-c", line}, stepLimit, 1<<20)
}

// until runs a shell line until its output satisfies done, and it returns that output. A problem ends
// it earlier.
func (s sandbox) until(ctx context.Context, problems <-chan string, done func(out string) bool, line string) (string, error) {
	again := time.NewTicker(tick)
	defer again.Stop()
	last := ""
	for {
		out, err := s.command(ctx, line)
		if ctx.Err() != nil {
			return "", fmt.Errorf("%s: the last state is %q", s, last)
		}
		if err != nil {
			return "", err
		}
		if done(out) {
			return out, nil
		}
		last = out
		select {
		case problem := <-problems:
			return "", fmt.Errorf("the join reported: %s", problem)
		case <-again.C:
		}
	}
}
