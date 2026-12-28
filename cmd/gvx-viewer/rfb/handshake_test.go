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

package rfb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// testTimeout bounds each end of a test connection.
const testTimeout = 2 * time.Second

// wantStep9 holds the SetPixelFormat and SetEncodings messages of step 9.
var wantStep9 = []byte{
	// SetPixelFormat: type 0, 3 padding bytes, then the 16-byte format.
	0, 0, 0, 0,
	0x20, 0x18, 0x00, 0x01, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0x08, 0x10, 0x00, 0x00, 0x00,
	// SetEncodings: type 2, 1 padding byte, count 4, then 16, 1, 0, and -223.
	2, 0, 0, 4,
	0, 0, 0, 16,
	0, 0, 0, 1,
	0, 0, 0, 0,
	0xff, 0xff, 0xff, 0x21,
}

// be32 returns v as four big-endian bytes.
func be32(v uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, v)
}

// lenText returns a u32 length followed by s.
func lenText(s string) []byte {
	return append(be32(uint32(len(s))), s...)
}

// serverInitHead returns the ServerInit bytes before the name. n is the name length.
func serverInitHead(w, h int, n uint32) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(w))
	b = binary.BigEndian.AppendUint16(b, uint16(h))
	b = append(b, bytes.Repeat([]byte{0x77}, 16)...) // server pixel format, unused
	return binary.BigEndian.AppendUint32(b, n)
}

// serverInitBytes returns the whole ServerInit message for a desktop with the name.
func serverInitBytes(w, h int, name string) []byte {
	return append(serverInitHead(w, h, uint32(len(name))), name...)
}

// serverBytes returns every byte that the server sends in a handshake that succeeds.
func serverBytes(minor int) []byte {
	b := []byte(fmt.Sprintf("RFB 003.%03d\n", minor))
	if minor == 3 {
		b = append(b, be32(1)...)
	} else {
		b = append(b, 1, 1) // one security type: 1
		if minor == 8 {
			b = append(b, be32(0)...)
		}
	}
	return append(b, serverInitBytes(640, 480, "desk")...)
}

// send writes b to the server end of the pipe.
func send(srv net.Conn, b []byte) error {
	_, err := srv.Write(b)
	return err
}

// expectClient reads the next len(want) client bytes and compares them with want.
func expectClient(srv net.Conn, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(srv, got); err != nil {
		return fmt.Errorf("read the client bytes: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("client sent % x, want % x", got, want)
	}
	return nil
}

// expectSilence checks that the client sends no byte within 50 ms.
func expectSilence(srv net.Conn) error {
	if err := srv.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		return err
	}
	var b [1]byte
	n, err := srv.Read(b[:])
	if n > 0 {
		return fmt.Errorf("client sent an extra byte % x", b[:n])
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("read after the client was done: %w, want a timeout", err)
	}
	return nil
}

// serveVersion sends serverText and checks that the client answers the version of minor.
func serveVersion(srv net.Conn, serverText string, minor int) error {
	if err := send(srv, []byte(serverText)); err != nil {
		return err
	}
	return expectClient(srv, []byte(fmt.Sprintf("RFB 003.%03d\n", minor)))
}

// serveSecurity plays a server whose security exchange succeeds with type 1.
// minor is the minor version that the client must answer.
func serveSecurity(srv net.Conn, serverText string, minor int) error {
	if err := serveVersion(srv, serverText, minor); err != nil {
		return err
	}
	if minor == 3 {
		return send(srv, be32(1))
	}
	if err := send(srv, []byte{1, 1}); err != nil {
		return err
	}
	if err := expectClient(srv, []byte{1}); err != nil {
		return fmt.Errorf("security choice: %w", err)
	}
	if minor == 8 {
		return send(srv, be32(0))
	}
	return nil
}

// serveInit reads ClientInit and then sends init.
func serveInit(srv net.Conn, init []byte) error {
	if err := expectClient(srv, []byte{1}); err != nil {
		return fmt.Errorf("ClientInit: %w", err)
	}
	return send(srv, init)
}

// serveAccept plays a server that accepts the client up to the end of step 9.
func serveAccept(srv net.Conn, serverText string, minor, w, h int, name string) error {
	if err := serveSecurity(srv, serverText, minor); err != nil {
		return err
	}
	if err := serveInit(srv, serverInitBytes(w, h, name)); err != nil {
		return err
	}
	return expectClient(srv, wantStep9)
}

// runHandshake runs Handshake on one end of a pipe and script on the other end.
// Both ends stop after testTimeout. It returns the connection, the error of
// Handshake, and the error of script.
func runHandshake(t *testing.T, script func(srv net.Conn) error) (*Conn, error, error) {
	t.Helper()
	cli, srv := net.Pipe()
	t.Cleanup(func() {
		cli.Close()
		srv.Close()
	})
	deadline := time.Now().Add(testTimeout)
	if err := cli.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := srv.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- script(srv) }()
	c, err := Handshake(cli)
	return c, err, <-done
}

// checkRFBError checks that err starts with "rfb: " and is not a timeout.
// A timeout means that the client waited for bytes that the server did not send.
func checkRFBError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("Handshake returned no error")
	}
	if !strings.HasPrefix(err.Error(), "rfb: ") {
		t.Errorf("error %q does not start with %q", err.Error(), "rfb: ")
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Handshake waited for bytes that the server did not send: %v", err.Error())
	}
}

func TestHandshakeVersions(t *testing.T) {
	for _, tc := range []struct {
		server string // version text of the server
		minor  int    // minor version that the client must answer: 3, 7, or 8
	}{
		{"RFB 003.003\n", 3},
		{"RFB 003.007\n", 7},
		{"RFB 003.008\n", 8},
		{"RFB 003.889\n", 8},
		{"RFB 004.001\n", 8},
	} {
		t.Run(strings.TrimSpace(tc.server), func(t *testing.T) {
			c, herr, serr := runHandshake(t, func(srv net.Conn) error {
				if err := serveAccept(srv, tc.server, tc.minor, 640, 480, "gvx desk"); err != nil {
					return err
				}
				return expectSilence(srv)
			})
			if herr != nil {
				t.Fatalf("Handshake: %v", herr)
			}
			if serr != nil {
				t.Fatalf("server: %v", serr)
			}
			if c.Name != "gvx desk" {
				t.Errorf("Name = %q, want %q", c.Name, "gvx desk")
			}
			if w, h := c.Size(); w != 640 || h != 480 {
				t.Errorf("Size() = %dx%d, want 640x480", w, h)
			}
			if c.version != tc.minor {
				t.Errorf("version = %d, want %d", c.version, tc.minor)
			}
		})
	}
}

func TestHandshakeVersionText(t *testing.T) {
	for _, text := range []string{
		"RFB 003.000\n",
		"RFB 003.004\n",
		"RFB 003.005\n",
		"RFB 003.006\n",
		"RFB 002.008\n",
		"RFB +03.008\n",
		"RFB 003.00a\n",
		"RFB 003.008\r",
		"HTTP/1.1 400",
	} {
		t.Run(fmt.Sprintf("%q", text), func(t *testing.T) {
			c, herr, serr := runHandshake(t, func(srv net.Conn) error {
				if err := send(srv, []byte(text)); err != nil {
					return err
				}
				// A bad version gets no answer from the client.
				return expectSilence(srv)
			})
			if c != nil {
				t.Error("Handshake returned a connection")
			}
			checkRFBError(t, herr)
			if serr != nil {
				t.Errorf("server: %v", serr)
			}
		})
	}
}

func TestHandshakeSecurity(t *testing.T) {
	for _, tc := range []struct {
		name     string
		server   string // version text of the server
		minor    int    // minor version that the client answers
		sec      []byte // server bytes after the version answer
		wantSec  bool   // the error must be ErrSecurity
		wantText string // the exact error text, when wantSec is false
	}{
		{
			name:    "3.3 type 2",
			server:  "RFB 003.003\n",
			minor:   3,
			sec:     be32(2),
			wantSec: true,
		},
		{
			name:     "3.3 type 0 with a reason",
			server:   "RFB 003.003\n",
			minor:    3,
			sec:      append(be32(0), lenText("too many\nclients")...),
			wantText: `rfb: the server refused the connection: "too many\nclients"`,
		},
		{
			name:    "3.7 types 2 and 16",
			server:  "RFB 003.007\n",
			minor:   7,
			sec:     []byte{2, 2, 16},
			wantSec: true,
		},
		{
			name:     "3.8 count 0 with a reason",
			server:   "RFB 003.008\n",
			minor:    8,
			sec:      append([]byte{0}, lenText("busy")...),
			wantText: `rfb: the server refused the connection: "busy"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, herr, serr := runHandshake(t, func(srv net.Conn) error {
				if err := serveVersion(srv, tc.server, tc.minor); err != nil {
					return err
				}
				return send(srv, tc.sec)
			})
			if c != nil {
				t.Error("Handshake returned a connection")
			}
			checkRFBError(t, herr)
			if tc.wantSec && !errors.Is(herr, ErrSecurity) {
				t.Errorf("error = %v, want ErrSecurity", herr)
			}
			if !tc.wantSec && herr.Error() != tc.wantText {
				t.Errorf("error = %q, want %q", herr.Error(), tc.wantText)
			}
			if serr != nil {
				t.Errorf("server: %v", serr)
			}
		})
	}

	t.Run("3.8 selects type 1 from 2 and 1", func(t *testing.T) {
		c, herr, serr := runHandshake(t, func(srv net.Conn) error {
			if err := serveVersion(srv, "RFB 003.008\n", 8); err != nil {
				return err
			}
			if err := send(srv, []byte{2, 2, 1}); err != nil {
				return err
			}
			if err := expectClient(srv, []byte{1}); err != nil {
				return fmt.Errorf("security choice: %w", err)
			}
			if err := send(srv, be32(0)); err != nil {
				return err
			}
			if err := serveInit(srv, serverInitBytes(640, 480, "d")); err != nil {
				return err
			}
			return expectClient(srv, wantStep9)
		})
		if herr != nil {
			t.Fatalf("Handshake: %v", herr)
		}
		if serr != nil {
			t.Fatalf("server: %v", serr)
		}
		if c.Name != "d" {
			t.Errorf("Name = %q, want %q", c.Name, "d")
		}
	})

	t.Run("3.8 security result 1 with a reason", func(t *testing.T) {
		c, herr, serr := runHandshake(t, func(srv net.Conn) error {
			if err := serveVersion(srv, "RFB 003.008\n", 8); err != nil {
				return err
			}
			if err := send(srv, []byte{1, 1}); err != nil {
				return err
			}
			if err := expectClient(srv, []byte{1}); err != nil {
				return fmt.Errorf("security choice: %w", err)
			}
			return send(srv, append(be32(1), lenText("denied")...))
		})
		if c != nil {
			t.Error("Handshake returned a connection")
		}
		checkRFBError(t, herr)
		if want := `rfb: the server refused the connection: "denied"`; herr.Error() != want {
			t.Errorf("error = %q, want %q", herr.Error(), want)
		}
		if serr != nil {
			t.Errorf("server: %v", serr)
		}
	})
}

func TestHandshakeSizes(t *testing.T) {
	for _, tc := range []struct {
		w, h int
		ok   bool
	}{
		{0, 480, false},
		{640, 0, false},
		{8193, 1, false},
		{1, 8193, false},
		{8192, 8192, true},
		{1, 1, true},
	} {
		t.Run(fmt.Sprintf("%dx%d", tc.w, tc.h), func(t *testing.T) {
			c, herr, serr := runHandshake(t, func(srv net.Conn) error {
				if tc.ok {
					return serveAccept(srv, "RFB 003.003\n", 3, tc.w, tc.h, "d")
				}
				if err := serveSecurity(srv, "RFB 003.003\n", 3); err != nil {
					return err
				}
				return serveInit(srv, serverInitBytes(tc.w, tc.h, "d"))
			})
			if serr != nil {
				t.Errorf("server: %v", serr)
			}
			if !tc.ok {
				if c != nil {
					t.Error("Handshake returned a connection")
				}
				checkRFBError(t, herr)
				return
			}
			if herr != nil {
				t.Fatalf("Handshake: %v", herr)
			}
			if w, h := c.Size(); w != tc.w || h != tc.h {
				t.Errorf("Size() = %dx%d, want %dx%d", w, h, tc.w, tc.h)
			}
		})
	}
}

func TestHandshakeNameLimit(t *testing.T) {
	const limit = 1 << 20

	t.Run("name of 1 MiB plus 1", func(t *testing.T) {
		c, herr, serr := runHandshake(t, func(srv net.Conn) error {
			if err := serveSecurity(srv, "RFB 003.003\n", 3); err != nil {
				return err
			}
			// The server sends only the header. The client must refuse before it reads the name.
			return serveInit(srv, serverInitHead(640, 480, limit+1))
		})
		if c != nil {
			t.Error("Handshake returned a connection")
		}
		checkRFBError(t, herr)
		if serr != nil {
			t.Errorf("server: %v", serr)
		}
	})

	t.Run("name of 1 MiB", func(t *testing.T) {
		name := strings.Repeat("n", limit)
		c, herr, serr := runHandshake(t, func(srv net.Conn) error {
			return serveAccept(srv, "RFB 003.003\n", 3, 640, 480, name)
		})
		if herr != nil {
			t.Fatalf("Handshake: %v", herr)
		}
		if serr != nil {
			t.Fatalf("server: %v", serr)
		}
		if c.Name != name {
			t.Errorf("Name has %d bytes, want %d", len(c.Name), limit)
		}
	})

	t.Run("reason of 1 MiB gives a short error", func(t *testing.T) {
		reason := strings.Repeat("r", limit)
		c, herr, serr := runHandshake(t, func(srv net.Conn) error {
			if err := serveVersion(srv, "RFB 003.008\n", 8); err != nil {
				return err
			}
			if err := send(srv, []byte{1, 1}); err != nil {
				return err
			}
			if err := expectClient(srv, []byte{1}); err != nil {
				return fmt.Errorf("security choice: %w", err)
			}
			return send(srv, append(be32(1), lenText(reason)...))
		})
		if c != nil {
			t.Error("Handshake returned a connection")
		}
		checkRFBError(t, herr)
		if n := len(herr.Error()); n >= 2048 {
			t.Errorf("error has %d bytes, want fewer than 2048", n)
		}
		if serr != nil {
			t.Errorf("server: %v", serr)
		}
	})

	t.Run("reason of 2 MiB", func(t *testing.T) {
		c, herr, serr := runHandshake(t, func(srv net.Conn) error {
			if err := serveVersion(srv, "RFB 003.003\n", 3); err != nil {
				return err
			}
			// Result 0 starts a refusal. The reason length is 2 MiB, and no reason follows.
			return send(srv, append(be32(0), be32(2*limit)...))
		})
		if c != nil {
			t.Error("Handshake returned a connection")
		}
		checkRFBError(t, herr)
		if serr != nil {
			t.Errorf("server: %v", serr)
		}
	})
}

func TestHandshakeTruncated(t *testing.T) {
	for _, minor := range []int{3, 7, 8} {
		full := serverBytes(minor)
		for n := range len(full) {
			t.Run(fmt.Sprintf("minor%d/%d", minor, n), func(t *testing.T) {
				c, herr, serr := runHandshake(t, func(srv net.Conn) error {
					go io.Copy(io.Discard, srv) // the client writes must not block
					if n > 0 {
						if err := send(srv, full[:n]); err != nil {
							return err
						}
					}
					return srv.Close()
				})
				if c != nil {
					t.Error("Handshake returned a connection")
				}
				checkRFBError(t, herr)
				if serr != nil {
					t.Errorf("server: %v", serr)
				}
			})
		}
		t.Run(fmt.Sprintf("minor%d/full", minor), func(t *testing.T) {
			c, herr, serr := runHandshake(t, func(srv net.Conn) error {
				go io.Copy(io.Discard, srv) // the client writes must not block
				return send(srv, full)
			})
			if herr != nil {
				t.Fatalf("Handshake: %v", herr)
			}
			if serr != nil {
				t.Fatalf("server: %v", serr)
			}
			if c.Name != "desk" {
				t.Errorf("Name = %q, want %q", c.Name, "desk")
			}
		})
	}
}

// failWriter is a ReadWriter. Reads come from r. The write number fail fails
// with err, or returns a short count when short is set. Zero means no failure.
type failWriter struct {
	r     io.Reader
	fail  int
	err   error
	short bool
	calls int
}

func (w *failWriter) Read(p []byte) (int, error) {
	return w.r.Read(p)
}

func (w *failWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls != w.fail {
		return len(p), nil
	}
	if w.short {
		return len(p) - 1, nil
	}
	return 0, w.err
}

func TestHandshakeWriteError(t *testing.T) {
	cause := errors.New("write cause")
	for _, tc := range []struct {
		minor  int
		writes int // version answer, security choice, ClientInit, SetPixelFormat, SetEncodings
	}{
		{3, 4},
		{7, 5},
		{8, 5},
	} {
		full := serverBytes(tc.minor)
		t.Run(fmt.Sprintf("minor%d", tc.minor), func(t *testing.T) {
			ok := &failWriter{r: bytes.NewReader(full)}
			if _, err := Handshake(ok); err != nil {
				t.Fatalf("Handshake: %v", err)
			}
			if ok.calls != tc.writes {
				t.Fatalf("Handshake wrote %d times, want %d", ok.calls, tc.writes)
			}
			for k := 1; k <= tc.writes; k++ {
				rw := &failWriter{r: bytes.NewReader(full), fail: k, err: cause}
				c, err := Handshake(rw)
				if c != nil || err == nil || !errors.Is(err, cause) {
					t.Errorf("write %d fails: connection nil = %v, error %v, want the cause", k, c == nil, err)
				}
				short := &failWriter{r: bytes.NewReader(full), fail: k, short: true}
				c, err = Handshake(short)
				if c != nil || err == nil || !errors.Is(err, io.ErrShortWrite) {
					t.Errorf("write %d is short: connection nil = %v, error %v, want io.ErrShortWrite", k, c == nil, err)
				}
			}
		})
	}
}
