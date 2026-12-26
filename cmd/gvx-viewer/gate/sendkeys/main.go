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

// Command sendkeys sends pointer and key events to an RFB server.
//
// Usage: sendkeys HOST:PORT
//
// The command moves the pointer, waits 500 ms, presses and releases the key a,
// clicks the pointer, and then requests one full frame. It prints "sent" when
// the server answers with a frame update. The whole run has a deadline of 20
// seconds. The answer proves that the server read the input before it.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/rfb"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// timeout is the deadline of the whole run.
const timeout = 20 * time.Second

// keyA is the X key symbol of the letter a.
const keyA = 0x61

// pointerX and pointerY are the position of the pointer. The test window of the
// gate covers this point.
const (
	pointerX = 100
	pointerY = 60
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run sends the events to the address in args and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: sendkeys HOST:PORT")
		return 2
	}
	if err := send(args[0]); err != nil {
		fmt.Fprintf(stderr, "sendkeys: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "sent")
	return 0
}

// send sends the events to the server at addr. The pointer moves first, because
// without a window manager the keyboard focus follows the pointer.
func send(addr string) error {
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Deadline: deadline}
	nc, err := d.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer nc.Close()
	if err := nc.SetDeadline(deadline); err != nil {
		return err
	}
	c, err := rfb.Handshake(nc)
	if err != nil {
		return err
	}
	w, h := c.Size()
	if err := c.SendPointer(0, pointerX, pointerY); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	if err := c.SendKey(keyA, true); err != nil {
		return err
	}
	if err := c.SendKey(keyA, false); err != nil {
		return err
	}
	if err := c.SendPointer(1, pointerX, pointerY); err != nil {
		return err
	}
	if err := c.SendPointer(0, pointerX, pointerY); err != nil {
		return err
	}
	return waitFrame(c, w, h)
}

// waitFrame requests one full update of a w x h frame and reads the reply. The
// reply must be a frame update, because the server answers in order.
func waitFrame(c *rfb.Conn, w, h int) error {
	f, err := screen.NewFrame(w, h)
	if err != nil {
		return err
	}
	if err := c.RequestUpdate(false, f.Bounds()); err != nil {
		return err
	}
	ev, _, err := c.ReadMessage(f)
	if err != nil {
		return err
	}
	if ev != rfb.EventUpdate {
		return fmt.Errorf("the server sent event %d, want a frame update", ev)
	}
	return nil
}
