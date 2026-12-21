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

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxTitleRunes is the largest number of runes in a window title.
const maxTitleRunes = 100

// defaultSnapshotAfter is the delay of the snapshot after the start of the session.
const defaultSnapshotAfter = 5 * time.Second

// config holds the settings from the command line.
type config struct {
	addr          string
	allowRemote   bool
	clipboard     bool
	title         string
	snapshot      string        // PNG file of the snapshot; empty turns the snapshot off
	snapshotAfter time.Duration // delay of the snapshot after the start of the session
	control       string        // control socket of the sandbox; empty turns the touch input off
}

// parseFlags parses the command line arguments args and returns the settings. The
// flag package writes nothing, because run prints each error. For -h, parseFlags
// writes the usage to stderr and returns flag.ErrHelp.
func parseFlags(args []string, stderr io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("gvx-viewer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.addr, "connect", "", "address of the RFB server, HOST:PORT")
	fs.BoolVar(&c.allowRemote, "allow-remote", false, "allow an address that is not on this machine")
	fs.BoolVar(&c.clipboard, "clipboard", false, "share the clipboard text with the server")
	fs.StringVar(&c.title, "title", "", "window title; the default is the name of the desktop")
	fs.StringVar(&c.snapshot, "snapshot", "", "write a PNG of the screen to FILE, then exit")
	fs.DurationVar(&c.snapshotAfter, "snapshot-after", defaultSnapshotAfter, "delay of the snapshot after the start")
	fs.StringVar(&c.control, "control", "", "send the touches to the control socket PATH of the sandbox; the token is in PATH.token")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "usage: gvx-viewer -connect HOST:PORT [flags]")
			fs.SetOutput(stderr)
			fs.PrintDefaults()
		}
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if err := c.validate(set); err != nil {
		return config{}, err
	}
	return c, nil
}

// validate returns an error when the settings do not agree. The map set holds the
// name of each flag that the command line gives.
func (c *config) validate(set map[string]bool) error {
	if c.snapshotAfter < 0 {
		return errors.New("the flag -snapshot-after must not be negative")
	}
	if set["snapshot-after"] && !set["snapshot"] {
		return errors.New("the flag -snapshot-after needs -snapshot")
	}
	if set["snapshot"] && c.snapshot == "" {
		return errors.New("the flag -snapshot needs a file name")
	}
	if set["control"] && c.control == "" {
		return errors.New("the flag -control needs the path of a socket")
	}
	if c.addr == "" {
		return errors.New("the flag -connect is required")
	}
	if err := checkAddress(c.addr, c.allowRemote); err != nil {
		return err
	}
	if c.snapshot != "" {
		if fi, err := os.Stat(filepath.Dir(c.snapshot)); err != nil || !fi.IsDir() {
			return fmt.Errorf("the flag -snapshot needs a file in an existing directory: %q", c.snapshot)
		}
	}
	return nil
}

// checkAddress returns an error when hostport is not a valid address of the
// viewer. The port is from 1 to 65535. A host that is not on this machine needs
// allowRemote.
func checkAddress(hostport string, allowRemote bool) error {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return fmt.Errorf("the address %q is not HOST:PORT", hostport)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("the port %q is not a number from 1 to 65535", port)
	}
	if host == "" {
		return fmt.Errorf("the address %q has no host", hostport)
	}
	if allowRemote || isLocal(host) {
		return nil
	}
	return fmt.Errorf("the host %q is not this machine; -allow-remote allows it", host)
}

// isLocal reports whether host names this machine: the IPv4 loopback address,
// the IPv6 loopback address, or localhost in lower case.
func isLocal(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// cleanTitle removes the control runes, the format runes, and the invalid UTF-8
// bytes from s. It keeps at most maxTitleRunes runes. The text comes from the
// guest, so the window must not show it unchanged.
func cleanTitle(s string) string {
	var b strings.Builder
	n := 0
	for len(s) > 0 && n < maxTitleRunes {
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
