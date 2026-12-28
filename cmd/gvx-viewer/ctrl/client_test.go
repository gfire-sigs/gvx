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

package ctrl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The files in testdata hold the bytes of real exchanges. A recorder ran the
// server code of the gvx control package with a scripted touch reply. It ran
// this client against that server over a Unix socket, and it saved the bytes of
// each direction. The token file is the file that the server wrote for the socket.
//
// The main session sends the lists of recordedLists in order. The server
// replies ok, BUSY, INVALID_ARGUMENT, and LIMIT_EXCEEDED. A second session sends
// the first two lists. For the first list, the server sends PING, EVENT, DATA,
// RESPONSE, and then CANCEL. The client answered the PING with the bytes of
// client-pong.bin. For the second list, the server sends GOAWAY and RESPONSE,
// and then it closes the connection.
var recordedLists = [][]Contact{
	{{ID: 0, X: 0, Y: 0}, {ID: 1, X: MaxCoordinate, Y: MaxCoordinate}},
	{{ID: 2, X: 16384, Y: 100}},
	{{ID: 3, X: 1, Y: 2}},
	{},
}

// recordedToken is the socket path whose token file the recorder saved.
const recordedToken = "testdata/t.sock"

// readTestdata returns the bytes of the file name in testdata.
func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read the recorded file: %v", err)
	}
	return b
}

// step is one exchange of a fake server. The server reads the client bytes in
// the file want. Then it writes the server bytes of each file in reply.
type step struct {
	want  string
	reply []string
}

// st returns a step.
func st(want string, reply ...string) step {
	return step{want: want, reply: reply}
}

// replay runs a fake server on nc. For each step, it reads the bytes that the
// client must write and verifies them, then it writes the recorded replies.
// After the last step, it closes nc. It sends the result on done.
func replay(t *testing.T, nc net.Conn, steps []step) <-chan error {
	t.Helper()
	type file struct {
		want    []byte
		replies [][]byte
	}
	files := make([]file, len(steps))
	for i, s := range steps {
		files[i].want = readTestdata(t, s.want)
		for _, r := range s.reply {
			files[i].replies = append(files[i].replies, readTestdata(t, r))
		}
	}
	done := make(chan error, 1)
	go func() {
		defer nc.Close()
		for i, f := range files {
			got := make([]byte, len(f.want))
			if n, err := io.ReadFull(nc, got); err != nil {
				done <- fmt.Errorf("read the client bytes of %s: %w after %d of %d bytes:\n got %q\nwant %q", steps[i].want, err, n, len(got), got[:n], f.want)
				return
			}
			if !bytes.Equal(got, f.want) {
				done <- fmt.Errorf("the client bytes of %s differ:\n got %q\nwant %q", steps[i].want, got, f.want)
				return
			}
			for _, r := range f.replies {
				if _, err := nc.Write(r); err != nil {
					done <- err
					return
				}
			}
		}
		done <- nil
	}()
	return done
}

// failDial ends the test after a failed dial. It closes the server end first, so
// a fake server that waits for client bytes returns and reports.
func failDial(t *testing.T, err error, server net.Conn, done <-chan error) {
	t.Helper()
	server.Close()
	t.Fatalf("dial: %v; fake server: %v", err, <-done)
}

// pipeDialer returns a dial function that gives the client end of a pipe, and
// the server end.
func pipeDialer() (func(string) (net.Conn, error), net.Conn) {
	client, server := net.Pipe()
	return func(string) (net.Conn, error) { return client, nil }, server
}

// wantCode reports an error unless err is an *Error with code and retryable.
func wantCode(t *testing.T, err error, code string, retryable bool) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error = %v, want an *Error with the code %s", err, code)
	}
	if e.Code != code || e.Retryable != retryable || e.Message == "" {
		t.Errorf("error = %+v, want the code %s, retryable %v, and a message", e, code, retryable)
	}
}

// wantFailure reports an error unless err is not nil, is not an *Error, and
// contains text.
func wantFailure(t *testing.T, err error, text string) {
	t.Helper()
	var e *Error
	if err == nil || errors.As(err, &e) || !strings.Contains(err.Error(), text) {
		t.Errorf("error = %v, want an error of the client with %q", err, text)
	}
}

func TestWireReadToken(t *testing.T) {
	t.Run("recorded token file", func(t *testing.T) {
		raw := readTestdata(t, "t.sock.token")
		token, err := ReadToken(recordedToken)
		if err != nil {
			t.Fatalf("ReadToken: %v", err)
		}
		if want := strings.TrimRight(string(raw), "\r\n"); token != want || token == "" {
			t.Errorf("ReadToken = %q, want %q", token, want)
		}
		if strings.ContainsAny(token, "\r\n") {
			t.Errorf("ReadToken = %q keeps the line end", token)
		}
	})
	t.Run("no token file", func(t *testing.T) {
		token, err := ReadToken(filepath.Join(t.TempDir(), "x.sock"))
		if err != nil || token != "" {
			t.Errorf("ReadToken without a file = %q, %v; want empty and nil", token, err)
		}
	})
	t.Run("token file above the limit", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "x.sock")
		if err := os.WriteFile(path+".token", bytes.Repeat([]byte{'a'}, maxTokenBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadToken(path); err == nil {
			t.Error("ReadToken of a large file succeeded, want an error")
		}
	})
}

// The replay tests run in a bubble, so a client that writes the wrong bytes
// fails at once and not after the real timeout.

func TestWireRecordedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dial, server := pipeDialer()
		done := replay(t, server, []step{
			st("client-hello.bin", "server-hello.bin"),
			st("client-touch-1.bin", "server-ok.bin"),
			st("client-touch-2.bin", "server-busy.bin"),
			st("client-touch-3.bin", "server-invalid.bin"),
			st("client-touch-4.bin", "server-limit.bin"),
		})
		c, err := dialWith(recordedToken, dial)
		if err != nil {
			failDial(t, err, server, done)
		}
		defer c.Close()
		if err := c.Touch(recordedLists[0]); err != nil {
			t.Errorf("Touch of the first list = %v, want nil", err)
		}
		wantCode(t, c.Touch(recordedLists[1]), "BUSY", true)
		wantCode(t, c.Touch(recordedLists[2]), "INVALID_ARGUMENT", false)
		wantCode(t, c.Touch(recordedLists[3]), "LIMIT_EXCEEDED", true)
		if err := <-done; err != nil {
			t.Errorf("fake server: %v", err)
		}
	})
}

func TestWireRecordedRefusals(t *testing.T) {
	t.Run("no token gives UNAUTHORIZED", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, server := pipeDialer()
			done := replay(t, server, []step{st("client-hello-notoken.bin", "server-hello-unauthorized.bin")})
			_, err := dialWith(filepath.Join(t.TempDir(), "x.sock"), dial)
			wantCode(t, err, "UNAUTHORIZED", false)
			if err := <-done; err != nil {
				t.Errorf("fake server: %v", err)
			}
		})
	})
	t.Run("a HELLO without input.touch fails the dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, server := pipeDialer()
			done := replay(t, server, []step{st("client-hello.bin", "server-hello-nocaps.bin")})
			c, err := dialWith(recordedToken, dial)
			if err == nil {
				c.Close()
			}
			wantFailure(t, err, "does not allow input.touch")
			if err := <-done; err != nil {
				t.Errorf("fake server: %v", err)
			}
		})
	})
	t.Run("a HELLO of another version fails the dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// The recorded HELLO with the version 3 in place of 2. The real server
			// always sends 2, so no recording can hold another version.
			hello := readTestdata(t, "server-hello.bin")
			other := bytes.Replace(hello, []byte(`"version":2,`), []byte(`"version":3,`), 1)
			if bytes.Equal(other, hello) {
				t.Fatal("the recorded HELLO has no version 2")
			}
			dial, server := pipeDialer()
			serveRequest(server, len(readTestdata(t, "client-hello.bin")), other)
			c, err := dialWith(recordedToken, dial)
			if err == nil {
				c.Close()
			}
			wantFailure(t, err, "version 3")
		})
	})
}

func TestWireRecordedFrames(t *testing.T) {
	t.Run("PING, EVENT, DATA, CANCEL, and GOAWAY during the requests", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, server := pipeDialer()
			done := replay(t, server, []step{
				st("client-hello.bin", "server-hello.bin"),
				st("client-touch-1.bin", "server-ping.bin"),
				st("client-pong.bin", "server-event.bin", "server-data.bin", "server-ok.bin"),
				st("client-touch-2.bin", "server-cancel.bin", "server-goaway.bin", "server-ok-3.bin"),
			})
			c, err := dialWith(recordedToken, dial)
			if err != nil {
				failDial(t, err, server, done)
			}
			defer c.Close()
			if err := c.Touch(recordedLists[0]); err != nil {
				t.Errorf("Touch with PING, EVENT, and DATA = %v, want nil", err)
			}
			if err := c.Touch(recordedLists[1]); err != nil {
				t.Errorf("Touch with the CANCEL of stream 1 and GOAWAY = %v, want nil", err)
			}
			if err := <-done; err != nil {
				t.Errorf("fake server: %v", err)
			}
			// The server closed the connection after GOAWAY.
			wantFailure(t, c.Touch(recordedLists[2]), "ctrl: ")
		})
	})
	t.Run("a CANCEL of the request ends it with an error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, server := pipeDialer()
			done := replay(t, server, []step{
				st("client-hello.bin", "server-hello.bin"),
				st("client-touch-1.bin", "server-cancel.bin"),
			})
			c, err := dialWith(recordedToken, dial)
			if err != nil {
				failDial(t, err, server, done)
			}
			defer c.Close()
			start := time.Now()
			wantFailure(t, c.Touch(recordedLists[0]), "canceled")
			if d := time.Since(start); d != 0 {
				t.Errorf("Touch returned after %v, want at once", d)
			}
		})
	})
	t.Run("a RESPONSE of an earlier stream is skipped", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, server := pipeDialer()
			done := replay(t, server, []step{
				st("client-hello.bin", "server-hello.bin"),
				st("client-touch-1.bin", "server-ok.bin"),
				st("client-touch-2.bin", "server-ok.bin", "server-busy.bin"),
			})
			c, err := dialWith(recordedToken, dial)
			if err != nil {
				failDial(t, err, server, done)
			}
			defer c.Close()
			if err := c.Touch(recordedLists[0]); err != nil {
				t.Errorf("Touch of the first list = %v, want nil", err)
			}
			wantCode(t, c.Touch(recordedLists[1]), "BUSY", true)
			if err := <-done; err != nil {
				t.Errorf("fake server: %v", err)
			}
		})
	})
}

// serveRequest runs a fake server on nc that reads one request of n bytes and
// then writes each reply.
func serveRequest(nc net.Conn, n int, replies ...[]byte) {
	go func() {
		if _, err := io.ReadFull(nc, make([]byte, n)); err != nil {
			return
		}
		for _, r := range replies {
			if _, err := nc.Write(r); err != nil {
				return
			}
		}
	}()
}

// helloSession returns a client after the recorded handshake, the server end,
// and the size of the recorded request of the first list.
func helloSession(t *testing.T) (*Client, net.Conn, int) {
	t.Helper()
	dial, server := pipeDialer()
	serveRequest(server, len(readTestdata(t, "client-hello.bin")), readTestdata(t, "server-hello.bin"))
	c, err := dialWith(recordedToken, dial)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return c, server, len(readTestdata(t, "client-touch-1.bin"))
}

func TestWireLimits(t *testing.T) {
	t.Run("a frame above the length limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, server, n := helloSession(t)
			defer c.Close()
			hdr := bytes.Clone(readTestdata(t, "server-ok.bin")[:headerSize])
			binary.BigEndian.PutUint32(hdr[offLength:headerSize], maxPayload+1)
			serveRequest(server, n, hdr)
			err := c.Touch(recordedLists[0])
			if err == nil || !strings.Contains(err.Error(), "limit") {
				t.Errorf("Touch with a large reply = %v, want an error about the limit", err)
			}
		})
	})
	t.Run("a silent server", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, server, _ := helloSession(t)
			defer c.Close()
			go io.Copy(io.Discard, server)
			start := time.Now()
			if err := c.Touch(recordedLists[0]); err == nil {
				t.Error("Touch with a silent server succeeded")
			}
			if d := time.Since(start); d != Timeout {
				t.Errorf("Touch returned after %v, want %v", d, Timeout)
			}
		})
	})
	t.Run("a silent server in the handshake", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, server := pipeDialer()
			defer server.Close()
			go io.Copy(io.Discard, server)
			start := time.Now()
			if _, err := dialWith(recordedToken, dial); err == nil {
				t.Error("dial with a silent server succeeded")
			}
			if d := time.Since(start); d != Timeout {
				t.Errorf("dial returned after %v, want %v", d, Timeout)
			}
		})
	})
	t.Run("a HELLO during a request is an error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, server, n := helloSession(t)
			defer c.Close()
			serveRequest(server, n, readTestdata(t, "server-hello.bin"))
			start := time.Now()
			wantFailure(t, c.Touch(recordedLists[0]), "frame type 0x1 ")
			if d := time.Since(start); d != 0 {
				t.Errorf("Touch returned after %v, want at once", d)
			}
		})
	})
	t.Run("a PING on another stream is an error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, server, n := helloSession(t)
			defer c.Close()
			// The recorded PING on stream 1. The protocol sends PING on stream 0
			// only, so the client sends no PONG.
			f := bytes.Clone(readTestdata(t, "server-ping.bin"))
			binary.BigEndian.PutUint32(f[offStream:offLength], 1)
			serveRequest(server, n, f)
			start := time.Now()
			wantFailure(t, c.Touch(recordedLists[0]), "frame type 0x8 on stream 1 ")
			if d := time.Since(start); d != 0 {
				t.Errorf("Touch returned after %v, want at once", d)
			}
		})
	})
	t.Run("an unknown frame type is an error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, server, n := helloSession(t)
			defer c.Close()
			// The recorded RESPONSE with the type after GOAWAY, which the protocol
			// does not define.
			f := bytes.Clone(readTestdata(t, "server-ok.bin"))
			f[offType] = frameGoAway + 1
			serveRequest(server, n, f)
			start := time.Now()
			wantFailure(t, c.Touch(recordedLists[0]), "frame type 0xb ")
			if d := time.Since(start); d != 0 {
				t.Errorf("Touch returned after %v, want at once", d)
			}
		})
	})
}

func TestWireRefusesBadLists(t *testing.T) {
	eleven := make([]Contact, MaxContacts+1)
	for i := range eleven {
		eleven[i].ID = uint32(i)
	}
	bad := map[string][]Contact{
		"11 contacts":   eleven,
		"a repeated ID": {{ID: 4}, {ID: 4, X: 1}},
		"x of -1":       {{ID: 1, X: -1}},
		"y of 32768":    {{ID: 1, Y: MaxCoordinate + 1}},
	}
	for name, list := range bad {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				// The reader takes each byte that the client writes, so a write
				// cannot block and hide a missing validation.
				sent := make(chan int64, 1)
				go func() {
					n, _ := io.Copy(io.Discard, server)
					sent <- n
				}()
				c := &Client{nc: client, timeout: Timeout, next: 1}
				err := c.Touch(list)
				var ne net.Error
				if !errors.Is(err, errBadList) || errors.As(err, &ne) {
					t.Errorf("Touch = %v, want the error of a bad list", err)
				}
				c.Close()
				if n := <-sent; n != 0 {
					t.Errorf("the client sent %d bytes for a bad list, want none", n)
				}
			})
		})
	}
}

func TestWireSocketPath(t *testing.T) {
	for _, prefix := range []string{"", "unix://", "unix:"} {
		t.Run("prefix "+prefix, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				var dialed string
				dial := func(p string) (net.Conn, error) {
					dialed = p
					return client, nil
				}
				// The recorded HELLO holds the token, so the client read the token
				// file of the path without the prefix.
				done := replay(t, server, []step{st("client-hello.bin", "server-hello.bin")})
				c, err := dialWith(prefix+recordedToken, dial)
				if err != nil {
					failDial(t, err, server, done)
				}
				c.Close()
				if dialed != recordedToken {
					t.Errorf("the client connected to %q, want %q", dialed, recordedToken)
				}
				if err := <-done; err != nil {
					t.Errorf("fake server: %v", err)
				}
			})
		})
	}
	t.Run("a prefix without a path", func(t *testing.T) {
		dial, server := pipeDialer()
		defer server.Close()
		if _, err := dialWith("unix://", dial); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("dial of unix:// = %v, want an error about the empty path", err)
		}
	})
}

func TestWireErrorText(t *testing.T) {
	e := &Error{Code: "BUSY\n", Message: "line one\nline two\x1b[31m"}
	got := e.Error()
	if strings.ContainsAny(got, "\n\x1b") {
		t.Errorf("Error() = %q holds a control character of the server", got)
	}
	if want := `"line one\nline two\x1b[31m"`; !strings.Contains(got, want) {
		t.Errorf("Error() = %q, want the quoted message %s", got, want)
	}
}

// TestLiveControlInterop exercises Client against live pkg/gvx/control servers
// started by pkg/gvx/control/viewer_interop_test.go. It skips when the test
// socket environment variable is unset.
func TestLiveControlInterop(t *testing.T) {
	sock := os.Getenv("GVX_TEST_CONTROL_SOCKET")
	if sock == "" {
		t.Skip("GVX_TEST_CONTROL_SOCKET is not set")
	}

	t.Run("authenticated input.touch exchange", func(t *testing.T) {
		c, err := Dial(sock)
		if err != nil {
			t.Fatalf("Dial(%q): %v", sock, err)
		}
		defer c.Close()

		if err := c.Touch([]Contact{}); err != nil {
			t.Fatalf("Touch(empty) = %v, want nil", err)
		}
		if err := c.Touch([]Contact{{ID: 0, X: 0, Y: 0}, {ID: 1, X: MaxCoordinate, Y: MaxCoordinate}}); err != nil {
			t.Fatalf("Touch(two contacts) = %v, want nil", err)
		}
		wantCode(t, c.Touch([]Contact{{ID: 2, X: 16384, Y: 100}}), CodeBusy, true)
		wantCode(t, c.Touch([]Contact{{ID: 3, X: 1, Y: 2}}), CodeLimitExceeded, true)
		wantCode(t, c.Touch([]Contact{{ID: 4, X: 500, Y: 600}}), "INVALID_ARGUMENT", false)
	})

	if nocap := os.Getenv("GVX_TEST_CONTROL_NOCAPS_SOCKET"); nocap != "" {
		t.Run("socket without input.touch is refused", func(t *testing.T) {
			c, err := Dial(nocap)
			if err == nil {
				c.Close()
			}
			wantFailure(t, err, "does not allow input.touch")
		})
	}

	if noauth := os.Getenv("GVX_TEST_CONTROL_NOAUTH_SOCKET"); noauth != "" {
		t.Run("missing token fails with UNAUTHORIZED", func(t *testing.T) {
			c, err := Dial(noauth)
			if err == nil {
				c.Close()
			}
			wantCode(t, err, "UNAUTHORIZED", false)
		})
	}
}
