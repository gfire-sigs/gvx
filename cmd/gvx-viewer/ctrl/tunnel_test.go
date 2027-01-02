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
	"context"
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

const dialRadio = `{"method":"net.dial","params":{"guest_port":6211}}`

// connect runs Connect and returns the channel of its outcome.
func connect(ctx context.Context, c *Client, t Tunnel) <-chan outcome {
	t.Port = 6211
	return run(func() (ExecResult, error) { return ExecResult{}, c.Connect(ctx, t) })
}

func TestConnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := session(t, recordedHello(t))
		opened := false
		var out bytes.Buffer
		in, w := io.Pipe()
		done := connect(t.Context(), c, Tunnel{In: in, Out: &out, Opened: func() { opened = true }})
		s.want(t, frameRequest, 1, dialRadio)
		go io.WriteString(w, "to the guest")
		s.wantQuiet(t)
		if opened {
			t.Error("the connection is open before the reply of the server")
		}
		s.send(t, frameResponse, 0, 1, []byte(`{"ok":true,"result":{"remote_addr":"127.0.0.1:6211"}}`))
		if got := s.data(t, 1, channelGeneric, 65_536); string(got) != "to the guest" || !opened {
			t.Errorf("the guest got %q, and the connection is open: %v", got, opened)
		}
		// The guest can still send after the end of the input.
		w.Close()
		if s.data(t, 1, channelGeneric, 65_536); !s.ended {
			t.Error("the client did not end its data")
		}
		s.send(t, frameEvent, 0, 1, []byte(`{"type":"net.other"}`))
		data := noise(3 * creditStep)
		for part := data; len(part) > 0; part = part[creditStep:] {
			s.send(t, frameData, channelGeneric, 1, part[:creditStep])
			s.want(t, frameWindowUpdate, 1, "\x00\x04\x00\x00")
		}
		s.wantQuiet(t)
		s.write(t, encode(frameData, flagEndStream, channelGeneric, 1, nil))
		if o := result(t, done); o.err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Errorf("Connect gives %d bytes and the error %v, want %d bytes", out.Len(), o.err, len(data))
		}
	})
}

func TestConnectFails(t *testing.T) {
	refused := []byte(`{"ok":false,"error":{"code":"NOT_FOUND","message":"connection refused"}}`)
	for _, tt := range []struct {
		name  string
		reply []byte
		in    io.Reader
		out   io.Writer
		limit time.Duration
		want  error
	}{
		{name: "a refusal", reply: refused},
		{name: "the end of the context", limit: 3 * time.Second, want: context.DeadlineExceeded},
		{name: "the end of the context before the reply", reply: []byte{}, limit: 3 * time.Second, want: context.DeadlineExceeded},
		{name: "the output", out: &failingWriter{t: t}, want: errLocal},
		{name: "the input", in: iotest.ErrReader(errLocal), want: errLocal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := session(t, recordedHello(t))
				ctx := t.Context()
				if tt.limit > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tt.limit)
					defer cancel()
				}
				in, w := io.Pipe()
				defer w.Close()
				if tt.in == nil {
					tt.in = in
				}
				if tt.out == nil {
					tt.out = io.Discard
				}
				opened := false
				start := time.Now()
				done := connect(ctx, c, Tunnel{In: tt.in, Out: tt.out, Opened: func() { opened = true }})
				s.want(t, frameRequest, 1, dialRadio)
				if tt.reply == nil {
					tt.reply = []byte(`{"ok":true}`)
				}
				if len(tt.reply) > 0 {
					s.send(t, frameResponse, 0, 1, tt.reply)
				}
				if tt.out != io.Discard {
					s.send(t, frameData, channelGeneric, 1, []byte("data"))
				}
				o := result(t, done)
				if took := time.Since(start); took != tt.limit {
					t.Errorf("Connect took %v, want %v", took, tt.limit)
				}
				if tt.want == nil {
					wantCode(t, o.err, "NOT_FOUND", false)
					if opened {
						t.Error("a refused connection is open")
					}
					s.wantQuiet(t) // the connection to the server serves the next request
					return
				}
				if !errors.Is(o.err, tt.want) {
					t.Errorf("Connect = %v, want %v", o.err, tt.want)
				}
				s.want(t, frameCancel, 1, "")
				s.wantClosed(t)
			})
		})
	}
}
