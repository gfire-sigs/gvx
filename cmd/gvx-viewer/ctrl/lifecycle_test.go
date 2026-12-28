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
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestRequestRetiresInFlightWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		typ     byte
		flags   byte
		channel uint16
	}{
		{"stdin data", frameData, 0, channelStdin},
		{"stdin end", frameData, flagEndStream, channelStdin},
		{"interrupt", frameEvent, 0, 0},
		{"import data", frameData, 0, channelGeneric},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, drain := range []bool{true, false} {
				name := "peer stops reading"
				if drain {
					name = "peer drains the frame"
				}
				t.Run(name, func(t *testing.T) {
					for range 16 {
						synctest.Test(t, func(t *testing.T) {
							testInFlightWrite(t, tc.typ, tc.flags, tc.channel, drain)
						})
					}
				})
			}
		})
	}
}

func testInFlightWrite(t *testing.T, typ, flags byte, channel uint16, drain bool) {
	t.Helper()
	nc, peer := net.Pipe()
	defer nc.Close()
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c := &Client{nc: nc, next: 1, frameLimit: defaultFrameBytes}
	s := &server{nc: peer}
	importing := typ == frameData && channel == channelGeneric
	done := startOutgoingFrame(t, c, s, typ, flags, channel)
	if drain {
		checkRemainingFrame(t, peer, typ, flags, channel)
	}
	o := result(t, done)
	if importing {
		wantCode(t, o.err, "ALREADY_PAUSED", false)
	} else if o.err != nil || o.res.ExitCode != 7 {
		t.Fatalf("Exec = code %d, %v; want code 7, nil", o.res.ExitCode, o.err)
	}
	if !drain {
		var one [1]byte
		if _, err := peer.Read(one[:]); err != io.EOF {
			t.Fatalf("read after the request returned: %v, want EOF", err)
		}
		return
	}
	checkNextRequest(t, c, s)
}

func startOutgoingFrame(t *testing.T, c *Client, s *server, typ, flags byte, channel uint16) <-chan outcome {
	t.Helper()
	peer := s.nc
	interrupt := make(chan struct{})
	importing := typ == frameData && channel == channelGeneric
	done := run(func() (ExecResult, error) {
		if importing {
			return ExecResult{}, c.Import(t.Context(), "/tmp", "a", 1, strings.NewReader("a"))
		}
		req := ExecRequest{Argv: []string{"true"}, Interrupt: interrupt}
		if channel == channelStdin {
			input := "input"
			if flags == flagEndStream {
				input = ""
			}
			req.Stdin = strings.NewReader(input)
		}
		return c.Exec(t.Context(), req)
	})
	if f, err := readFrame(peer, maxPayload); err != nil || f.typ != frameRequest || f.stream != 1 {
		t.Fatalf("read first request: %+v, %v", f, err)
	}
	if !importing {
		s.started(t, 1)
	}
	if typ == frameEvent {
		close(interrupt)
	}
	// Read only the opcode so the frame is still in flight when we reply.
	var first [1]byte
	if _, err := io.ReadFull(peer, first[:]); err != nil || first[0] != typ {
		t.Fatalf("read first byte of outbound frame: %#x, %v; want %#x", first[0], err, typ)
	}
	if channel == channelStdin {
		// The interrupt races with the terminal event behind the active DATA.
		close(interrupt)
	}
	if importing {
		s.write(t, encode(frameResponse, flagEndStream, 0, 1, []byte(paused)))
	} else {
		s.exit(t, 1, 7)
	}
	synctest.Wait()
	select {
	case o := <-done:
		t.Fatalf("request returned with a partial frame in flight: %+v", o)
	default:
	}
	return done
}

func checkRemainingFrame(t *testing.T, peer net.Conn, typ, flags byte, channel uint16) {
	t.Helper()
	f, err := readFrame(io.MultiReader(bytes.NewReader([]byte{typ}), peer), maxPayload)
	if err != nil || f.typ != typ || f.flags != flags || f.channel != channel || f.stream != 1 {
		t.Fatalf("read the rest of the outbound frame: %d/%d/%d/%d, %v", f.typ, f.flags, f.channel, f.stream, err)
	}
}

// After return, only the next request may reach the peer.
func checkNextRequest(t *testing.T, c *Client, s *server) {
	t.Helper()
	peer := s.nc
	done := run(func() (ExecResult, error) { return ExecResult{}, c.Pause(t.Context()) })
	if f, err := readFrame(peer, maxPayload); err != nil || f.typ != frameRequest || f.stream != 3 {
		t.Fatalf("read next request: %+v, %v", f, err)
	}
	s.started(t, 3)
	if o := result(t, done); o.err != nil {
		t.Fatalf("Pause = %v, want nil", o.err)
	}
}

func TestRejectUnsupportedFrameFlags(t *testing.T) {
	const unknown = 0x80
	t.Run("hello", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dial, peer := pipeDialer()
			defer peer.Close()
			hello := recordedHello(t)
			hello[offFlags] = unknown
			serveRequest(peer, len(readTestdata(t, "client-hello.bin")), hello[:headerSize])
			c, err := dialWith(t.Context(), recordedToken, dial, CapTouch)
			if c != nil {
				defer c.Close()
			}
			wantFailure(t, err, "unsupported frame flags")
		})
	})
	t.Run("response", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, recordedHello(t))
			done := run(func() (ExecResult, error) { return ExecResult{}, c.Pause(t.Context()) })
			s.want(t, frameRequest, 1, `{"method":"lifecycle.pause"}`)
			// Only the header arrives. The client must not wait for the payload.
			reply := encode(frameResponse, flagEndStream|unknown, 0, 1, []byte(`{"ok":true}`))
			s.write(t, reply[:headerSize])
			wantFailure(t, result(t, done).err, "unsupported frame flags")
			s.wantClosed(t)
		})
	})
}

func TestRejectZeroWindowUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		done := run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
		s.want(t, frameRequest, 1, execTrue)
		s.started(t, 1)
		s.credit(t, 0)
		wantFailure(t, result(t, done).err, "WINDOW_UPDATE must give positive credit")
		s.wantClosed(t)
	})
}
