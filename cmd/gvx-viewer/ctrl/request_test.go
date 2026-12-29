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
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

// The tests of this file build the frames of the server. The recorded files hold
// no exchange of exec.start or fs.import. The program gate/execprobe runs the
// same requests against a real sandbox.

// credit is the credit of a new stream.
const credit = 1_048_576

// message is one frame that the fake server read, with the time of its end.
type message struct {
	typ, flags byte
	channel    uint16
	stream     uint32
	payload    []byte
	at         time.Time
}

// server is the server end of a session. Its goroutine reads each frame of the
// client, so a write of the client never waits for the test.
type server struct {
	nc    net.Conn
	in    chan message // the frames of the client; closed when the client closes the connection
	ended bool         // the last call of data read the end of its channel
}

// encode returns the bytes of a frame. It writes the header without the code of
// the client.
func encode(typ, flags byte, channel uint16, stream uint32, payload []byte) []byte {
	b := []byte{typ, flags}
	b = binary.BigEndian.AppendUint16(b, channel)
	b = binary.BigEndian.AppendUint32(b, stream)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...)
}

// session returns a client after a handshake with the HELLO hello, and the
// server end. The cleanup of the test closes both ends.
func session(t *testing.T, hello []byte) (*Client, *server) {
	t.Helper()
	dial, nc := pipeDialer()
	serveRequest(nc, len(readTestdata(t, "client-hello.bin")), hello)
	c, err := dialWith(t.Context(), recordedToken, dial, CapTouch)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	s := &server{nc: nc, in: make(chan message, 1024)}
	go func() {
		defer close(s.in)
		for {
			var h [12]byte
			if _, err := io.ReadFull(nc, h[:]); err != nil {
				return
			}
			p := make([]byte, binary.BigEndian.Uint32(h[8:]))
			if _, err := io.ReadFull(nc, p); err != nil {
				return
			}
			s.in <- message{h[0], h[1], binary.BigEndian.Uint16(h[2:]), binary.BigEndian.Uint32(h[4:]), p, time.Now()}
		}
	}()
	t.Cleanup(func() {
		c.Close()
		nc.Close()
	})
	return c, s
}

// recordedHello returns the recorded HELLO of the server.
func recordedHello(t *testing.T) []byte {
	return readTestdata(t, "server-hello.bin")
}

// changedHello returns the recorded HELLO with the text from replaced by to.
func changedHello(t *testing.T, from, to string) []byte {
	t.Helper()
	old := string(recordedHello(t)[headerSize:])
	if strings.Count(old, from) != 1 {
		t.Fatalf("the recorded HELLO %s does not hold %q one time", old, from)
	}
	return encode(frameHello, 0, 0, 0, []byte(strings.Replace(old, from, to, 1)))
}

// next returns the next frame of the client.
func (s *server) next(t *testing.T) message {
	t.Helper()
	select {
	case m, ok := <-s.in:
		if !ok {
			t.Fatal("the client closed the connection, want a frame")
		}
		return m
	case <-time.After(time.Minute):
		t.Fatal("the client sent no frame in one minute")
	}
	panic("unreachable")
}

// want reads the next frame of the client and compares it.
func (s *server) want(t *testing.T, typ byte, stream uint32, payload string) message {
	t.Helper()
	m := s.next(t)
	if m.typ != typ || m.stream != stream || string(m.payload) != payload {
		t.Fatalf("the client sent the frame type %#x on stream %d with %.80q, want %#x on stream %d with %q", m.typ, m.stream, m.payload, typ, stream, payload)
	}
	return m
}

// wantClosed reports an error unless the client closes the connection now,
// without a further frame.
func (s *server) wantClosed(t *testing.T) {
	t.Helper()
	synctest.Wait()
	select {
	case m, ok := <-s.in:
		if ok {
			t.Errorf("the client sent the frame type %#x on stream %d, want the end of the connection", m.typ, m.stream)
		}
	default:
		t.Error("the connection is open, want its end")
	}
}

// wantQuiet reports an error when a frame of the client waits.
func (s *server) wantQuiet(t *testing.T) {
	t.Helper()
	synctest.Wait()
	if n := len(s.in); n != 0 {
		m := <-s.in
		t.Errorf("the client sent %d frames, the first with the type %#x on stream %d and %.80q, want none", n, m.typ, m.stream, m.payload)
	}
}

// send writes a frame to the client.
func (s *server) send(t *testing.T, typ byte, channel uint16, stream uint32, payload []byte) {
	t.Helper()
	s.write(t, encode(typ, 0, channel, stream, payload))
}

// write writes the bytes of a frame to the client.
func (s *server) write(t *testing.T, frame []byte) {
	t.Helper()
	s.nc.SetWriteDeadline(time.Now().Add(time.Minute))
	if _, err := s.nc.Write(frame); err != nil {
		t.Fatalf("the client did not read a frame of the type %#x: %v", frame[0], err)
	}
}

// started sends the RESPONSE that accepts the request on stream.
func (s *server) started(t *testing.T, stream uint32) {
	t.Helper()
	s.send(t, frameResponse, 0, stream, []byte(`{"ok":true,"result":{"pid":7}}`))
}

// exit ends the two outputs of a process as the server does, each with an empty
// frame. Then it sends the event exec.exit on stream.
func (s *server) exit(t *testing.T, stream uint32, code int) {
	t.Helper()
	for _, channel := range []uint16{channelStdout, channelStderr} {
		s.write(t, encode(frameData, flagEndStream, channel, stream, nil))
	}
	s.send(t, frameEvent, 0, stream, fmt.Appendf(nil, `{"type":"exec.exit","data":{"exit_code":%d}}`, code))
}

// credit gives n bytes of credit on stream 1.
func (s *server) credit(t *testing.T, n uint32) {
	t.Helper()
	s.send(t, frameWindowUpdate, 0, 1, binary.BigEndian.AppendUint32(nil, n))
}

// outcome is the return of a request.
type outcome struct {
	res ExecResult
	err error
	at  time.Time
}

// run starts f and returns the channel of its outcome.
func run(f func() (ExecResult, error)) <-chan outcome {
	done := make(chan outcome, 1)
	go func() {
		res, err := f()
		done <- outcome{res, err, time.Now()}
	}()
	return done
}

// result waits for the outcome of a request.
func result(t *testing.T, done <-chan outcome) outcome {
	t.Helper()
	select {
	case o := <-done:
		return o
	case <-time.After(time.Minute):
		t.Fatal("the request did not return in one minute")
	}
	panic("unreachable")
}

// noise returns n bytes without a pattern.
func noise(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{1}).Read(b)
	return b
}

const (
	execTrue = `{"method":"exec.start","params":{"argv":["true"]}}`
	execCat  = `{"method":"exec.start","params":{"argv":["cat"],"stdin":true}}`
	sigkill  = `{"type":"exec.signal","data":{"signal":"SIGKILL"}}`
	sigint   = `{"type":"exec.signal","data":{"signal":"SIGINT"}}`
	paused   = `{"ok":false,"error":{"code":"ALREADY_PAUSED","message":"cannot exec while sandbox is paused"}}`
)

func TestDialNeedsEachCapability(t *testing.T) {
	const list = `["input.touch","sandbox.inspect","system.ping"]`
	for _, tc := range []struct {
		name    string
		list    string
		ask     []string
		missing string
	}{
		{"exec is missing", list, []string{CapTouch, CapExec}, CapExec},
		{"the second one is missing", `["exec"]`, []string{CapExec, CapImport}, CapImport},
		{"no touch input, and nobody asks for it", `["exec","fs.import"]`, []string{CapExec, CapImport}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dial, nc := pipeDialer()
				defer nc.Close()
				serveRequest(nc, len(readTestdata(t, "client-hello.bin")), changedHello(t, list, tc.list))
				c, err := dialWith(t.Context(), recordedToken, dial, tc.ask...)
				if err == nil {
					defer c.Close()
				}
				if tc.missing == "" {
					if err != nil {
						t.Errorf("dial = %v, want nil", err)
					}
					return
				}
				wantFailure(t, err, "ctrl: the socket does not allow "+tc.missing+":")
				if !errors.Is(err, ErrNotAllowed) {
					t.Errorf("the error %v is not ErrNotAllowed", err)
				}
			})
		})
	}
}

func TestExecReturnsOutputAndExitCode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		var out bytes.Buffer
		done := run(func() (ExecResult, error) {
			return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Stdout: &out})
		})
		s.want(t, frameRequest, 1, execTrue)
		// The server starts the process before it sends RESPONSE, so output can
		// come first.
		s.send(t, frameData, channelStdout, 1, []byte("one "))
		s.started(t, 1)
		text := noise(5000)
		s.send(t, frameData, channelStderr, 1, text[:3000])
		s.send(t, frameData, channelStderr, 1, text[3000:])
		s.send(t, frameEvent, 0, 1, []byte(`{"type":"exec.other","data":{"exit_code":1}}`))
		s.send(t, frameData, channelStdout, 1, []byte("two"))
		s.exit(t, 1, 7)
		o := result(t, done)
		if o.err != nil || o.res.ExitCode != 7 {
			t.Errorf("Exec = code %d, %v; want code 7, nil", o.res.ExitCode, o.err)
		}
		if out.String() != "one two" {
			t.Errorf("standard output = %q, want %q", &out, "one two")
		}
		if !bytes.Equal(o.res.Stderr, text[:4096]) {
			t.Errorf("Exec kept %d bytes of standard error, want the first 4096", len(o.res.Stderr))
		}

		// The connection serves the next request.
		done = run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
		s.want(t, frameRequest, 3, execTrue)
		s.started(t, 3)
		s.exit(t, 3, 0)
		if o := result(t, done); o.err != nil || o.res.ExitCode != 0 {
			t.Errorf("the second Exec = code %d, %v; want code 0, nil", o.res.ExitCode, o.err)
		}
	})
}

// The user and the variables go to the server only when the caller sets them.
func TestExecUser(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		done := run(func() (ExecResult, error) {
			return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Env: []string{"A=1", "B=x y"}, User: "2000:2000"})
		})
		s.want(t, frameRequest, 1, `{"method":"exec.start","params":{"argv":["true"],"env":["A=1","B=x y"],"user":"2000:2000"}}`)
		s.started(t, 1)
		s.exit(t, 1, 0)
		if o := result(t, done); o.err != nil {
			t.Error(o.err)
		}
	})
}

func TestExecRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		in := strings.NewReader("input")
		call := func() (ExecResult, error) {
			return c.Exec(t.Context(), ExecRequest{Argv: []string{"cat"}, Stdin: in})
		}
		done := run(call)
		s.want(t, frameRequest, 1, execCat)
		s.send(t, frameResponse, 0, 1, []byte(paused))
		wantCode(t, result(t, done).err, "ALREADY_PAUSED", false)
		s.wantQuiet(t)

		// The input is complete, so the caller can send the same request again.
		done = run(call)
		s.want(t, frameRequest, 3, execCat)
		s.started(t, 3)
		s.want(t, frameData, 3, "input")
		if m := s.want(t, frameData, 3, ""); m.flags != flagEndStream || m.channel != channelStdin {
			t.Errorf("the end of the input has the flags %#x on channel %d, want %#x on %d", m.flags, m.channel, flagEndStream, channelStdin)
		}
		s.exit(t, 3, 0)
		if o := result(t, done); o.err != nil {
			t.Errorf("the second Exec = %v, want nil", o.err)
		}
	})
}

// data reads DATA frames of channel on stream until the client is quiet, and
// returns their payload. Each frame has at most limit bytes.
func (s *server) data(t *testing.T, stream uint32, channel uint16, limit int) []byte {
	t.Helper()
	s.ended = false
	var got []byte
	for {
		synctest.Wait()
		if len(s.in) == 0 {
			return got
		}
		m := <-s.in
		if m.typ != frameData || m.stream != stream || m.channel != channel || len(m.payload) > limit {
			t.Fatalf("the client sent the frame type %#x on stream %d and channel %d with %d bytes, want DATA on stream %d and channel %d with at most %d", m.typ, m.stream, m.channel, len(m.payload), stream, channel, limit)
		}
		got = append(got, m.payload...)
		if m.flags == flagEndStream {
			s.ended = true
			return got
		}
	}
}

func TestExecSendsAtMostTheCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		in := noise(3 * credit)
		done := run(func() (ExecResult, error) {
			return c.Exec(t.Context(), ExecRequest{Argv: []string{"cat"}, Stdin: bytes.NewReader(in)})
		})
		s.want(t, frameRequest, 1, execCat)
		s.started(t, 1)
		got := s.data(t, 1, channelStdin, 65_536)
		if len(got) != credit {
			t.Fatalf("the client sent %d bytes without WINDOW_UPDATE, want exactly %d", len(got), credit)
		}
		s.credit(t, 300_000)
		more := s.data(t, 1, channelStdin, 65_536)
		if len(more) != 300_000 {
			t.Fatalf("the client sent %d bytes after a WINDOW_UPDATE of 300000", len(more))
		}
		s.credit(t, 3*credit)
		got = append(append(got, more...), s.data(t, 1, channelStdin, 65_536)...)
		if !bytes.Equal(got, in) || !s.ended {
			t.Errorf("the server got %d bytes, want the input of %d bytes; end of the input: %t", len(got), len(in), s.ended)
		}
		s.exit(t, 1, 0)
		if o := result(t, done); o.err != nil {
			t.Errorf("Exec = %v, want nil", o.err)
		}
	})
}

// testExecGivesCredit sends 3 MiB on channel and obeys the credit of the client.
func testExecGivesCredit(t *testing.T, channel uint16) {
	c, s := session(t, recordedHello(t))
	text := noise(3 * credit)
	var out bytes.Buffer
	done := run(func() (ExecResult, error) {
		return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Stdout: &out})
	})
	s.want(t, frameRequest, 1, execTrue)
	s.started(t, 1)
	window := credit
	for rest := text; len(rest) > 0; {
		synctest.Wait()
		for len(s.in) > 0 {
			m := s.next(t)
			if m.typ != frameWindowUpdate || m.stream != 1 || len(m.payload) != 4 {
				t.Fatalf("the client sent the frame type %#x on stream %d with %d bytes, want WINDOW_UPDATE", m.typ, m.stream, len(m.payload))
			}
			window += int(binary.BigEndian.Uint32(m.payload))
		}
		if window == 0 {
			t.Fatalf("the credit ends after %d of %d bytes", len(text)-len(rest), len(text))
		}
		if window > credit {
			t.Fatalf("the client gave a credit of %d bytes, above %d", window, credit)
		}
		n := min(len(rest), window, 60_000)
		s.send(t, frameData, channel, 1, rest[:n])
		window -= n
		rest = rest[n:]
	}
	s.exit(t, 1, 0)
	o := result(t, done)
	got, want := out.Bytes(), text
	if channel == channelStderr {
		got, want = o.res.Stderr, text[:4096]
	}
	if o.err != nil || !bytes.Equal(got, want) {
		t.Errorf("Exec = %v with %d bytes, want nil and %d bytes of the server", o.err, len(got), len(want))
	}
}

func TestExecGivesCredit(t *testing.T) {
	for name, channel := range map[string]uint16{"standard output": channelStdout, "standard error": channelStderr} {
		t.Run("a server that obeys the credit for "+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { testExecGivesCredit(t, channel) })
		})
	}
	t.Run("a server that sends above the credit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, changedHello(t, "262144", "4194304"))
			done := run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
			s.want(t, frameRequest, 1, execTrue)
			go func() {
				// The first frame uses less credit than a WINDOW_UPDATE gives back.
				s.nc.Write(encode(frameData, 0, channelStdout, 1, make([]byte, 200_000)))
				s.nc.Write(encode(frameData, 0, channelStdout, 1, make([]byte, credit-200_000+1)))
				s.nc.Write(encode(frameEvent, 0, 0, 1, []byte(`{"type":"exec.exit"}`)))
			}()
			wantFailure(t, result(t, done).err, "credit")
			s.wantClosed(t)
		})
	})
}

func TestFramesOfOtherStreams(t *testing.T) {
	t.Run("PING and PONG", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, recordedHello(t))
			done := run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
			s.want(t, frameRequest, 1, execTrue)
			s.send(t, framePong, 0, 0, []byte("nobody asked"))
			s.wantQuiet(t)
			s.send(t, framePing, 0, 0, []byte("ping 123"))
			s.want(t, framePong, 0, "ping 123")
			s.started(t, 1)
			s.exit(t, 1, 5)
			if o := result(t, done); o.err != nil || o.res.ExitCode != 5 {
				t.Errorf("Exec = code %d, %v; want code 5, nil", o.res.ExitCode, o.err)
			}
		})
	})
	t.Run("a late frame of a stream that ended", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, recordedHello(t))
			done := run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
			s.want(t, frameRequest, 1, execTrue)
			s.started(t, 1)
			s.exit(t, 1, 0)
			if o := result(t, done); o.err != nil {
				t.Fatalf("the first Exec = %v, want nil", o.err)
			}

			// The input of the second command uses its credit, so a credit for the
			// first one would show.
			var out bytes.Buffer
			done = run(func() (ExecResult, error) {
				return c.Exec(t.Context(), ExecRequest{Argv: []string{"cat"}, Stdin: bytes.NewReader(noise(2 * credit)), Stdout: &out})
			})
			s.want(t, frameRequest, 3, execCat)
			s.started(t, 3)
			if got := len(s.data(t, 3, channelStdin, 65_536)); got != credit {
				t.Errorf("the client sent %d bytes without WINDOW_UPDATE, want exactly %d", got, credit)
			}
			s.send(t, frameData, channelStdout, 1, []byte("late"))
			s.credit(t, credit)
			go func() {
				s.nc.Write(encode(frameEvent, 0, 0, 1, []byte(`{"type":"exec.exit","data":{"exit_code":9}}`)))
				s.nc.Write(encode(frameResponse, 0, 0, 1, []byte(paused)))
				s.nc.Write(encode(frameCancel, 0, 0, 1, nil))
				s.nc.Write(encode(frameData, 0, channelStdout, 3, []byte("own")))
				s.nc.Write(encode(frameEvent, 0, 0, 3, []byte(`{"type":"exec.exit","data":{"exit_code":5}}`)))
			}()
			o := result(t, done)
			if o.err != nil || o.res.ExitCode != 5 || out.String() != "own" {
				t.Errorf("Exec = code %d, %v, output %q; want code 5, nil, output \"own\"", o.res.ExitCode, o.err, &out)
			}
			s.wantQuiet(t)
		})
	})
	for _, tc := range []struct {
		name   string
		typ    byte
		stream uint32
	}{
		{"DATA on a stream that was never open", frameData, 3},
		{"EVENT on a stream that was never open", frameEvent, 3},
		{"RESPONSE on a stream that was never open", frameResponse, 99},
		{"CANCEL on an even stream", frameCancel, 2},
		{"DATA on stream 0", frameData, 0},
		{"GOAWAY on the stream of the request", frameGoAway, 1},
		{"REQUEST", frameRequest, 1},
		{"an unknown type", frameGoAway + 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := fmt.Sprintf("frame type %#x on stream %d ", tc.typ, tc.stream)
			frame := encode(tc.typ, 0, 0, tc.stream, []byte("{}"))
			t.Run("Exec", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := session(t, recordedHello(t))
					done := run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
					s.want(t, frameRequest, 1, execTrue)
					go s.nc.Write(frame)
					wantFailure(t, result(t, done).err, text)
					s.wantClosed(t)
				})
			})
			t.Run("Touch", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := session(t, recordedHello(t))
					go s.nc.Write(append(bytes.Clone(frame), readTestdata(t, "server-ok.bin")...))
					wantFailure(t, c.Touch(recordedLists[0]), text)
					s.next(t)
					s.wantClosed(t)
				})
			})
		})
	}
}

func TestFrameLimitOfHello(t *testing.T) {
	const field = `"max_frame_bytes":262144,`
	for _, tc := range []struct {
		name  string
		field string
		limit int
	}{
		{"absent", ``, 262_144},
		{"0", `"max_frame_bytes":0,`, 262_144},
		{"above 4 MiB", `"max_frame_bytes":4194305,`, 262_144},
		{"524288", `"max_frame_bytes":524288,`, 524_288},
		{"1000", `"max_frame_bytes":1000,`, 1000},
	} {
		// exec sends one DATA frame of n bytes to an Exec.
		exec := func(t *testing.T, n int) (outcome, int, *server) {
			c, s := session(t, changedHello(t, field, tc.field))
			var out bytes.Buffer
			done := run(func() (ExecResult, error) {
				return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Stdout: &out})
			})
			s.want(t, frameRequest, 1, execTrue)
			go func() {
				s.nc.Write(encode(frameData, 0, channelStdout, 1, make([]byte, n)))
				s.nc.Write(encode(frameEvent, 0, 0, 1, []byte(`{"type":"exec.exit"}`)))
			}()
			o := result(t, done)
			return o, out.Len(), s
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Run("a frame of the limit", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					if o, n, _ := exec(t, tc.limit); o.err != nil || n != tc.limit {
						t.Errorf("Exec = %v with %d bytes, want nil with %d", o.err, n, tc.limit)
					}
				})
			})
			t.Run("a frame above the limit", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					o, _, s := exec(t, tc.limit+1)
					wantFailure(t, o.err, "limit")
					s.wantClosed(t)
				})
			})
		})
	}
	t.Run("the client sends no larger frame", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, changedHello(t, field, `"max_frame_bytes":1000,`))
			run(func() (ExecResult, error) {
				return c.Exec(t.Context(), ExecRequest{Argv: []string{"cat"}, Stdin: bytes.NewReader(noise(10_000))})
			})
			s.want(t, frameRequest, 1, execCat)
			s.started(t, 1)
			if got := s.data(t, 1, channelStdin, 1000); !bytes.Equal(got, noise(10_000)) {
				t.Errorf("the server got %d bytes, want the 10000 bytes of the input", len(got))
			}
		})
	})
}

func TestGoAway(t *testing.T) {
	for name, call := range map[string]func(context.Context, *Client) error{
		"Exec": func(ctx context.Context, c *Client) error {
			_, err := c.Exec(ctx, ExecRequest{Argv: []string{"true"}})
			return err
		},
		"Pause":   func(ctx context.Context, c *Client) error { return c.Pause(ctx) },
		"Unpause": func(ctx context.Context, c *Client) error { return c.Unpause(ctx) },
		"Import": func(ctx context.Context, c *Client) error {
			return c.Import(ctx, "/tmp", "a", 1, strings.NewReader("a"))
		},
		"Touch": func(_ context.Context, c *Client) error { return c.Touch(recordedLists[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, recordedHello(t))
				var out bytes.Buffer
				done := run(func() (ExecResult, error) {
					return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Stdout: &out})
				})
				s.want(t, frameRequest, 1, execTrue)
				s.started(t, 1)
				s.send(t, frameGoAway, 0, 0, readTestdata(t, "server-goaway.bin")[headerSize:])
				s.send(t, frameData, channelStdout, 1, []byte("rest"))
				s.exit(t, 1, 7)
				o := result(t, done)
				if o.err != nil || o.res.ExitCode != 7 || out.String() != "rest" {
					t.Errorf("the active Exec = code %d, %v, output %q; want code 7, nil, output \"rest\"", o.res.ExitCode, o.err, &out)
				}

				done = run(func() (ExecResult, error) { return ExecResult{}, call(t.Context(), c) })
				s.wantQuiet(t)
				wantFailure(t, result(t, done).err, "takes no new request")
			})
		})
	}
}

func TestExecEndOfTheContext(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit bool          // the process ends one second after the signal
		wait time.Duration // the time between the signal and the end
	}{
		{"the process ends", true, time.Second},
		{"the server is silent", false, 2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, recordedHello(t))
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				start := time.Now()
				// The input uses its credit, so the end also finds a client that
				// waits for credit.
				done := run(func() (ExecResult, error) {
					return c.Exec(ctx, ExecRequest{Argv: []string{"cat"}, Stdin: bytes.NewReader(noise(2 * credit))})
				})
				s.want(t, frameRequest, 1, execCat)
				s.started(t, 1)
				s.data(t, 1, channelStdin, 65_536)
				if d := s.want(t, frameEvent, 1, sigkill).at.Sub(start); d != 5*time.Second {
					t.Errorf("the client sent SIGKILL after %v, want 5s", d)
				}
				if tc.exit {
					time.Sleep(time.Second)
					s.exit(t, 1, 137)
				}
				if d := s.want(t, frameCancel, 1, "").at.Sub(start); d != 5*time.Second+tc.wait {
					t.Errorf("the client sent CANCEL after %v, want %v", d, 5*time.Second+tc.wait)
				}
				s.wantClosed(t)
				o := result(t, done)
				if !errors.Is(o.err, context.DeadlineExceeded) || o.at.Sub(start) != 5*time.Second+tc.wait {
					t.Errorf("Exec = %v after %v, want the end of the context after %v", o.err, o.at.Sub(start), 5*time.Second+tc.wait)
				}
				if err := c.Pause(t.Context()); err == nil {
					t.Error("Pause on the closed connection succeeded, want an error")
				}
			})
		})
	}
	t.Run("a context that ended before the call", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, recordedHello(t))
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := c.Exec(ctx, ExecRequest{Argv: []string{"true"}}); !errors.Is(err, context.Canceled) {
				t.Errorf("Exec = %v, want the end of the context", err)
			}
			s.wantQuiet(t)
		})
	})
}

func TestUnaryRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(context.Context, *Client) error
		want string
	}{
		{"Pause", func(ctx context.Context, c *Client) error { return c.Pause(ctx) }, `{"method":"lifecycle.pause"}`},
		{"Unpause", func(ctx context.Context, c *Client) error { return c.Unpause(ctx) }, `{"method":"lifecycle.unpause"}`},
		{"Import", func(ctx context.Context, c *Client) error {
			return c.Import(ctx, "/tmp", "a", 8*credit, rand.NewChaCha8([32]byte{}))
		}, `{"method":"fs.import","params":{"dest_path":"/tmp"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("the server accepts it", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := session(t, recordedHello(t))
					done := run(func() (ExecResult, error) { return ExecResult{}, tc.call(t.Context(), c) })
					s.want(t, frameRequest, 1, tc.want)
					s.send(t, frameResponse, 0, 1, []byte(`{"ok":true,"result":{}}`))
					if o := result(t, done); o.err != nil {
						t.Errorf("%s = %v, want nil", tc.name, o.err)
					}
				})
			})
			t.Run("the server refuses it", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := session(t, recordedHello(t))
					done := run(func() (ExecResult, error) { return ExecResult{}, tc.call(t.Context(), c) })
					s.want(t, frameRequest, 1, tc.want)
					s.send(t, frameResponse, 0, 1, []byte(paused))
					wantCode(t, result(t, done).err, "ALREADY_PAUSED", false)
				})
			})
			t.Run("the context ends", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, s := session(t, recordedHello(t))
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					start := time.Now()
					done := run(func() (ExecResult, error) { return ExecResult{}, tc.call(ctx, c) })
					s.want(t, frameRequest, 1, tc.want)
					s.data(t, 1, channelGeneric, 65_536)
					if d := s.want(t, frameCancel, 1, "").at.Sub(start); d != 5*time.Second {
						t.Errorf("the client sent CANCEL after %v, want 5s", d)
					}
					s.wantClosed(t)
					if o := result(t, done); !errors.Is(o.err, context.DeadlineExceeded) || o.at.Sub(start) != 5*time.Second {
						t.Errorf("%s = %v after %v, want the end of the context after 5s", tc.name, o.err, o.at.Sub(start))
					}
				})
			})
		})
	}
}

// The client asks only for what the server has, because an older server ignores a field that it does not know.
func TestSetNetwork(t *testing.T) {
	const slow = 118 * time.Millisecond
	for _, tt := range []struct {
		name, features string
		up, down       uint64
		delay          time.Duration
		want           string // the params, or empty for no request
		error          string
	}{
		{"all", `"net_qos","eth0_link"`, 384000, 14400, slow, `{"eth0_tx_bps":384000,"eth0_rx_bps":14400,"eth0_delay_usec":118000}`, ""},
		{"reset", `"eth0_link"`, 0, 0, 0, `{"eth0_tx_bps":0,"eth0_rx_bps":0,"eth0_delay_usec":0}`, ""},
		{"a delay without the feature", `"net_qos"`, 0, 0, slow, "", "ctrl: this version of gvx cannot make the network slow"},
		{"a speed without the feature", `"net_qos"`, 0, 14400, 0, "", "ctrl: this version of gvx cannot make the network slow"},
		{"reset without the feature", `"net_qos"`, 0, 0, 0, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, changedHello(t, `"zstd"`, tt.features))
				done := run(func() (ExecResult, error) { return ExecResult{}, c.SetNetwork(t.Context(), tt.up, tt.down, tt.delay) })
				if tt.want == "" {
					s.wantQuiet(t)
				} else {
					s.want(t, frameRequest, 1, `{"method":"resource.update","params":`+tt.want+`}`)
					s.send(t, frameResponse, 0, 1, []byte(`{"ok":true,"result":{}}`))
				}
				got := ""
				if err := result(t, done).err; err != nil {
					got = err.Error()
				}
				if got != tt.error {
					t.Errorf("SetNetwork gives the error %q, want %q", got, tt.error)
				}
			})
		})
	}
}

func TestRequestsHaveNoLimitOfTheClient(t *testing.T) {
	for name, call := range map[string]func(context.Context, *Client) error{
		"Exec": func(ctx context.Context, c *Client) error {
			_, err := c.Exec(ctx, ExecRequest{Argv: []string{"true"}})
			return err
		},
		"Pause": func(ctx context.Context, c *Client) error { return c.Pause(ctx) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, recordedHello(t))
				done := run(func() (ExecResult, error) { return ExecResult{}, call(t.Context(), c) })
				s.next(t)
				time.Sleep(2 * Timeout)
				go func() {
					s.nc.Write(encode(frameResponse, 0, 0, 1, []byte(`{"ok":true}`)))
					s.nc.Write(encode(frameEvent, 0, 0, 1, []byte(`{"type":"exec.exit"}`)))
				}()
				if o := result(t, done); o.err != nil {
					t.Errorf("%s that takes %v = %v, want nil", name, 2*Timeout, o.err)
				}
			})
		})
	}
}

func TestExecInterrupt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		stop := make(chan struct{})
		var out bytes.Buffer
		done := run(func() (ExecResult, error) {
			return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Stdout: &out, Interrupt: stop})
		})
		s.want(t, frameRequest, 1, execTrue)
		s.started(t, 1)
		s.wantQuiet(t)
		close(stop)
		s.want(t, frameEvent, 1, sigint)
		// The process can still write before its end.
		s.send(t, frameData, channelStdout, 1, []byte("last"))
		s.exit(t, 1, 130)
		o := result(t, done)
		if o.err != nil || o.res.ExitCode != 130 || out.String() != "last" {
			t.Errorf("Exec = code %d, %v, output %q; want code 130, nil, output \"last\"", o.res.ExitCode, o.err, &out)
		}
		s.wantQuiet(t)
	})
}

// errLocal is the error of a reader or a writer of the caller.
var errLocal = errors.New("the disk is full")

// failingWriter gives errLocal for its first write. Exec must not write again.
type failingWriter struct {
	t      *testing.T
	failed bool
}

func (w *failingWriter) Write([]byte) (int, error) {
	if w.failed {
		w.t.Error("Exec wrote to the standard output again after its error")
	}
	w.failed = true
	return 0, errLocal
}

func TestExecEndsAfterALocalError(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  ExecRequest
		want string
	}{
		{"standard output", ExecRequest{Argv: []string{"true"}, Stdout: &failingWriter{t: t}}, execTrue},
		{"standard input", ExecRequest{Argv: []string{"cat"}, Stdin: iotest.ErrReader(errLocal)}, execCat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, recordedHello(t))
				done := run(func() (ExecResult, error) { return c.Exec(t.Context(), tc.req) })
				s.want(t, frameRequest, 1, tc.want)
				s.started(t, 1)
				s.send(t, frameData, channelStdout, 1, []byte("output"))
				s.want(t, frameEvent, 1, sigkill)
				s.send(t, frameData, channelStdout, 1, []byte("late output"))
				s.exit(t, 1, 137)
				s.want(t, frameCancel, 1, "")
				s.wantClosed(t)
				if o := result(t, done); !errors.Is(o.err, errLocal) {
					t.Errorf("Exec = %v, want the error of the caller", o.err)
				}
			})
		})
	}
}

// TestRequestsReturnBeforeInputEnds releases a pending Read while a new request
// is using the same connection.
func TestRequestsReturnBeforeInputEnds(t *testing.T) {
	for _, method := range []string{methodExec, methodImport} {
		t.Run(method, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				late func(*io.PipeWriter) error
			}{
				{"data", func(w *io.PipeWriter) error { _, err := w.Write([]byte("late")); return err }},
				{"end", (*io.PipeWriter).Close},
				{"error", func(w *io.PipeWriter) error { return w.CloseWithError(errLocal) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) { testLateInput(t, method, tc.late) })
				})
			}
		})
	}
}

func testLateInput(t *testing.T, method string, late func(*io.PipeWriter) error) {
	t.Helper()
	c, s := session(t, recordedHello(t))
	in, w := io.Pipe()
	defer in.Close()
	defer w.Close()
	done := run(func() (ExecResult, error) {
		if method == methodImport {
			return ExecResult{}, c.Import(t.Context(), "/tmp", "a", 4, in)
		}
		return c.Exec(t.Context(), ExecRequest{Argv: []string{"cat"}, Stdin: in})
	})
	if method == methodImport {
		s.want(t, frameRequest, 1, `{"method":"fs.import","params":{"dest_path":"/tmp"}}`)
		if m := s.next(t); m.typ != frameData || m.stream != 1 || m.channel != channelGeneric {
			t.Fatalf("the client sent %+v, want the tar header", m)
		}
		synctest.Wait()
		s.send(t, frameResponse, 0, 1, []byte(paused))
		wantCode(t, result(t, done).err, "ALREADY_PAUSED", false)
	} else {
		s.want(t, frameRequest, 1, execCat)
		s.started(t, 1)
		synctest.Wait()
		s.exit(t, 1, 0)
		if o := result(t, done); o.err != nil {
			t.Fatalf("Exec = %v, want nil", o.err)
		}
	}
	done = run(func() (ExecResult, error) { return ExecResult{}, c.Pause(t.Context()) })
	s.want(t, frameRequest, 3, `{"method":"lifecycle.pause"}`)
	if err := late(w); err != nil {
		t.Fatalf("release the input: %v", err)
	}
	s.wantQuiet(t)
	s.started(t, 3)
	if o := result(t, done); o.err != nil {
		t.Fatalf("Pause = %v, want nil", o.err)
	}
}

// noEmptyWrite reports an error for a write of 0 bytes. Such a write to an
// io.PipeWriter blocks until the next read.
type noEmptyWrite struct{ t *testing.T }

func (w noEmptyWrite) Write(p []byte) (int, error) {
	if len(p) == 0 {
		w.t.Error("Exec wrote 0 bytes to the standard output")
	}
	return len(p), nil
}

func TestExecWritesNoEmptyOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		done := run(func() (ExecResult, error) {
			return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}, Stdout: noEmptyWrite{t}})
		})
		s.want(t, frameRequest, 1, execTrue)
		s.started(t, 1)
		s.send(t, frameData, channelStdout, 1, []byte("output"))
		s.exit(t, 1, 0)
		if o := result(t, done); o.err != nil {
			t.Errorf("Exec = %v, want nil", o.err)
		}
	})
}

// TestEndOfTheContextWithABlockedWrite ends a request whose server stopped to
// read. A goroutine that waits for a mutex stops the clock of a synctest bubble,
// so this test uses the real clock.
func TestEndOfTheContextWithABlockedWrite(t *testing.T) {
	t.Parallel()
	cat := func(ctx context.Context, c *Client) error {
		_, err := c.Exec(ctx, ExecRequest{Argv: []string{"cat"}, Stdin: strings.NewReader("input")})
		return err
	}
	for _, tc := range []struct {
		name string
		call func(context.Context, *Client) error
		// frames are the frames that the server reads. It stops in the frame
		// after them.
		frames int
	}{
		{"REQUEST of Exec", cat, 0},
		{"input of Exec", cat, 1},
		{"REQUEST of Pause", func(ctx context.Context, c *Client) error { return c.Pause(ctx) }, 0},
		{"file of Import", func(ctx context.Context, c *Client) error {
			return c.Import(ctx, "/tmp", "a", 1, strings.NewReader("a"))
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nc, peer := net.Pipe()
			defer peer.Close()
			c := &Client{nc: nc, timeout: Timeout, next: 1, frameLimit: defaultFrameBytes}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- tc.call(ctx, c) }()
			if tc.frames == 1 {
				if _, err := readFrame(peer, maxPayload); err != nil {
					t.Fatalf("read the REQUEST: %v", err)
				}
			}
			if tc.name == "input of Exec" {
				peer.Write(encode(frameResponse, 0, 0, 1, []byte(`{"ok":true}`)))
			}
			// The first byte proves that the client is in the write.
			if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
				t.Fatalf("read the first byte of the next frame: %v", err)
			}
			cancel()
			limit := time.NewTimer(20 * time.Second)
			defer limit.Stop()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("the request gave %v, want the end of the context", err)
				}
			case <-limit.C:
				t.Error("the request did not return in 20 s after the end of the context")
			}
		})
	}
}

// endsDuringTheCall is a context that ended, but its first Err gives nil. So a
// request starts, and its context ends before the write of the REQUEST.
type endsDuringTheCall struct {
	context.Context
	calls atomic.Int64
}

func (c *endsDuringTheCall) Err() error {
	if c.calls.Add(1) == 1 {
		return nil
	}
	return c.Context.Err()
}

// TestKillStaysBehindTheRequest expects the REQUEST before SIGKILL. The server
// drops an event of a stream that it does not know, and the process would stay.
func TestKillStaysBehindTheRequest(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for range 20_000 {
		nc, peer := net.Pipe()
		c := &Client{nc: nc, timeout: Timeout, next: 1, frameLimit: defaultFrameBytes}
		first := make(chan frame, 1)
		go func() {
			defer peer.Close()
			f, _ := readFrame(peer, maxPayload)
			first <- f
		}()
		if _, err := c.Exec(&endsDuringTheCall{Context: ended}, ExecRequest{Argv: []string{"true"}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Exec = %v, want the end of the context", err)
		}
		if f := <-first; f.typ != frameRequest {
			t.Fatalf("the first frame has the type %#x and %q, want REQUEST", f.typ, f.payload)
		}
	}
}

func TestFailedWriteClosesTheConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nc, peer := net.Pipe()
		defer peer.Close()
		c := &Client{nc: nc, timeout: Timeout, next: 1, frameLimit: defaultFrameBytes}
		if err := c.Touch(recordedLists[0]); err == nil {
			t.Error("Touch succeeded with a server that reads nothing")
		}
		if n, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("the server read %d bytes, %v; want the end of the connection", n, err)
		}
	})
}

func TestErrorsHaveOnePrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		_, err := c.Exec(t.Context(), ExecRequest{Argv: []string{strings.Repeat("a", 70_000)}})
		wantFailure(t, err, "limit")
		if n := strings.Count(err.Error(), "ctrl: "); n != 1 {
			t.Errorf("the error %q has the prefix %d times, want 1", err, n)
		}
		s.wantClosed(t)
	})
}

func TestImportSendsOneFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		file := noise(3*credit + 5)
		done := run(func() (ExecResult, error) {
			return ExecResult{}, c.Import(t.Context(), "/data/local/tmp", "gvx-import", int64(len(file)), bytes.NewReader(file))
		})
		s.want(t, frameRequest, 1, `{"method":"fs.import","params":{"dest_path":"/data/local/tmp"}}`)
		stream := s.data(t, 1, channelGeneric, 65_536)
		if len(stream) != credit {
			t.Fatalf("the client sent %d bytes without WINDOW_UPDATE, want exactly %d", len(stream), credit)
		}
		s.credit(t, 3*credit)
		stream = append(stream, s.data(t, 1, channelGeneric, 65_536)...)
		if !s.ended {
			t.Error("the client did not end the tar stream")
		}
		s.write(t, encode(frameResponse, flagEndStream, 0, 1, []byte(`{"ok":true,"result":{"files_written":1}}`)))
		if o := result(t, done); o.err != nil {
			t.Errorf("Import = %v, want nil", o.err)
		}
		done = run(func() (ExecResult, error) { return ExecResult{}, c.Pause(t.Context()) })
		s.want(t, frameRequest, 3, `{"method":"lifecycle.pause"}`)
		s.started(t, 3)
		if o := result(t, done); o.err != nil {
			t.Errorf("Pause after Import = %v, want nil", o.err)
		}
		tr := tar.NewReader(bytes.NewReader(stream))
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("read the tar stream: %v", err)
		}
		if h.Typeflag != tar.TypeReg || h.Name != "gvx-import" || h.Mode != 0o644 || !h.ModTime.Equal(time.Now()) {
			t.Errorf("the tar header has the type %c, the name %q, the mode %#o, and the time %v; want a file gvx-import with 0644 and %v", h.Typeflag, h.Name, h.Mode, h.ModTime, time.Now())
		}
		if got, err := io.ReadAll(tr); err != nil || !bytes.Equal(got, file) {
			t.Errorf("the tar stream holds %d bytes, %v; want the %d bytes of the file", len(got), err, len(file))
		}
		if _, err := tr.Next(); err != io.EOF {
			t.Errorf("the tar stream goes on after the file: %v", err)
		}
	})
}

func TestImportEndsAfterALocalError(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  io.Reader
		want error
	}{
		{"the file gives an error", iotest.ErrReader(errLocal), errLocal},
		{"the file became longer", strings.NewReader("ten bytes."), tar.ErrWriteTooLong},
		{"the file became shorter", strings.NewReader("1"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, recordedHello(t))
				done := run(func() (ExecResult, error) { return ExecResult{}, c.Import(t.Context(), "/tmp", "a", 5, tc.src) })
				s.next(t)
				for m := s.next(t); m.typ != frameCancel; m = s.next(t) {
					if m.flags != 0 {
						t.Fatal("the client ended the tar stream, so the server keeps a broken file")
					}
				}
				s.wantClosed(t)
				o := result(t, done)
				if o.err == nil || (tc.want != nil && !errors.Is(o.err, tc.want)) {
					t.Errorf("Import = %v, want the error %v", o.err, tc.want)
				}
			})
		})
	}
}

func TestImportRefusesABadName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "/etc/hosts", "a/../b", "a/", `\`, `.\`, `a\b`} {
		synctest.Test(t, func(t *testing.T) {
			c, s := session(t, recordedHello(t))
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := c.Import(ctx, "/tmp", name, 1, strings.NewReader("a"))
			if err == nil || !strings.Contains(err.Error(), "file name") {
				t.Errorf("Import with the name %q = %v, want an error about the file name", name, err)
			}
			s.wantQuiet(t)
		})
	}
}

func TestServerCancelsTheRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		done := run(func() (ExecResult, error) { return c.Exec(t.Context(), ExecRequest{Argv: []string{"true"}}) })
		s.want(t, frameRequest, 1, execTrue)
		s.started(t, 1)
		payload, err := json.Marshal(Error{Code: "INTERNAL", Message: "the sandbox ends"})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		s.send(t, frameCancel, 0, 1, payload)
		o := result(t, done)
		wantFailure(t, o.err, "the sandbox ends")
		if d := o.at.Sub(start); d != 0 {
			t.Errorf("Exec returned after %v, want at once", d)
		}
	})
}
