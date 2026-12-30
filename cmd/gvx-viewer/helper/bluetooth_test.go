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

package helper

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// onlyWriter hides ReadFrom, so a test can read the buffer during a copy.
type onlyWriter struct{ io.Writer }

// first is the data of the first message that opens a radio.
const first = "\x00\x00\x00\x01"

// order gives the race detector the order of a test and its fakes. synctest.Wait gives it only in one
// direction.
var order atomic.Int64

// pass lets the time d pass and waits for the fakes.
func pass(d time.Duration) {
	order.Add(1)
	time.Sleep(d)
	synctest.Wait()
}

// peer is the other Android with its simulated radios.
type peer struct {
	t      *testing.T
	begin  time.Time
	refuse error // the error of each connection to the control socket
	closed bool  // no program listens on the port
	silent bool  // the port gives no answer
	off    bool  // the port takes connections, but no radio answers
	short  bool  // the port ends each connection at once
	busy   bool  // the sandbox takes no connection to a port

	tries   []time.Duration // the times of the connections
	repairs []time.Duration // the times of the commands that open the port again
	repair  func(p *peer)   // the effect of the command, or nil for none
	open    atomic.Int32
	resets  int          // the radios that only got a reset
	last    bool         // the port closes after the answer to a reset
	radios  []*peerRadio // the other radios
}

// peerRadio is one connection to the port.
type peerRadio struct {
	ctrl.Tunnel
	p    *peer
	off  bool
	got  bytes.Buffer // the data of the first Android
	end  chan error   // ends the connection
	gone bool
}

func (p *peer) dial(context.Context) (Peer, error) {
	order.Add(1)
	p.tries = append(p.tries, time.Since(p.begin))
	if p.refuse != nil {
		return nil, p.refuse
	}
	p.open.Add(1)
	return peerConn{p}, nil
}

type peerConn struct{ p *peer }

func (c peerConn) Close() error { c.p.open.Add(-1); return nil }

func (c peerConn) Exec(_ context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	if want := []string{"/system/bin/sh", "-c", launchBluetooth}; !slices.Equal(req.Argv, want) || req.User != "" {
		c.p.t.Errorf("the user %q runs %q in the other Android, want root and %q", req.User, req.Argv, want)
	}
	c.p.repairs = append(c.p.repairs, time.Since(c.p.begin))
	if c.p.repair != nil {
		c.p.repair(c.p)
	}
	return ctrl.ExecResult{}, nil
}

func (c peerConn) Connect(ctx context.Context, tunnel ctrl.Tunnel) error {
	if tunnel.Port != 6211 {
		c.p.t.Errorf("a connection to the port %d", tunnel.Port)
	}
	if c.p.busy {
		return &ctrl.Error{Code: "LIMIT_EXCEEDED", Message: "later"}
	}
	if c.p.closed {
		return &ctrl.Error{Code: "NOT_FOUND", Message: "refused"}
	}
	if c.p.silent {
		<-ctx.Done()
		return fmt.Errorf("ctrl: net.dial: %w", context.Cause(ctx))
	}
	r := &peerRadio{Tunnel: tunnel, p: c.p, off: c.p.off, end: make(chan error, 1)}
	c.p.radios = append(c.p.radios, r)
	tunnel.Opened()
	defer func() {
		order.Add(1)
		r.gone = true
	}()
	if c.p.short {
		return nil
	}
	go io.Copy(r, tunnel.In)
	select {
	case err := <-r.end:
		return err
	case <-ctx.Done():
		return fmt.Errorf("ctrl: net.dial: %w", context.Cause(ctx))
	}
}

// Write takes data of the first Android. The radio answers the command that resets it.
func (r *peerRadio) Write(p []byte) (int, error) {
	r.got.Write(p)
	if string(p) == "\x01\x03\x0c\x00" {
		r.p.resets++
		r.p.radios = slices.DeleteFunc(r.p.radios, func(o *peerRadio) bool { return o == r })
		if !r.off {
			r.p.closed = r.p.closed || r.p.last
			r.Out.Write([]byte("\x04\x0e\x04\x01\x03\x0c\x00"))
		}
	}
	return len(p), nil
}

// send gives data of the radio to the first Android, one byte at a time.
func (r *peerRadio) send(t *testing.T, data string) {
	t.Helper()
	if _, err := io.Copy(r.Out, iotest.OneByteReader(strings.NewReader(data))); err != nil {
		t.Errorf("the radio cannot send %q: %v", data, err)
	}
	synctest.Wait()
}

// stack is the program in the first Android.
type stack struct {
	t   *testing.T
	req ctrl.ExecRequest
	got bytes.Buffer  // the messages that it got
	end chan struct{} // ends the program
}

// tell sends a message of the program.
func (a *stack) tell(kind byte, data string) error {
	a.t.Helper()
	_, err := a.req.Stdout.Write(appendMessage(nil, kind, []byte(data)))
	order.Add(1)
	synctest.Wait()
	return err
}

// want compares the messages that the program got since the last call.
func (a *stack) want(messages string) {
	a.t.Helper()
	synctest.Wait()
	if got := a.got.String(); got != messages {
		a.t.Errorf("the program got %q, want %q", got, messages)
	}
	a.got.Reset()
}

// message returns the text of a message.
func message(kind byte, data string) string { return string(appendMessage(nil, kind, []byte(data))) }

// join runs f with two Androids. Each start of the program calls f after the first messages.
func join(t *testing.T, change func(*guest, *peer), f func(*Bluetooth, *guest, *peer, *log)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		g, p := newGuest(t, nil), &peer{t: t, begin: time.Now()}
		change(g, p)
		var l log
		b := StartBluetooth(BluetoothConfig{Dial: g.dial, Other: p.dial, Problem: func(line string) { l.add(line) }})
		synctest.Wait()
		f(b, g, p, &l)
		order.Add(1)
		b.Close()
		synctest.Wait()
		if g.open != 0 || p.open.Load() != 0 {
			t.Errorf("%d connections to the first Android and %d to the other one are open", g.open, p.open.Load())
		}
		for i, r := range p.radios {
			if !r.gone {
				t.Errorf("the radio %d has a connection after the end", i)
			}
		}
	})
}

// program makes g run a program for each start. The function returns the program of the last start.
func (g *guest) program() func() *stack {
	var last *stack
	g.run = func(_ int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
		a := &stack{t: g.t, req: req, end: make(chan struct{})}
		last = a
		read := make(chan error, 1)
		go func() {
			_, err := io.Copy(onlyWriter{&a.got}, req.Stdin)
			read <- err
		}()
		select {
		case err := <-read:
			return ctrl.ExecResult{Stderr: []byte("the input ended")}, err
		case <-a.end:
			return ctrl.ExecResult{ExitCode: 143}, nil
		}
	}
	return func() *stack { return last }
}

// The packets of an Android go to a radio of the other one and back.
func TestBluetooth(t *testing.T) {
	var last func() *stack
	join(t, func(g *guest, _ *peer) { last = g.program() }, func(b *Bluetooth, g *guest, p *peer, l *log) {
		a := last()
		if want := []string{"/system/bin/sh", "-c", launchBluetooth, "sh", base64.StdEncoding.EncodeToString(programs)}; !slices.Equal(a.req.Argv, want) || a.req.User != "" {
			t.Errorf("the user %q runs %q, want root and %q", a.req.User, a.req.Argv, want)
		}
		if !slices.Contains(a.req.Env, "BOOTCLASSPATH=/a.jar:/b.jar") {
			t.Errorf("the program has the variables %q", a.req.Env)
		}
		if p.resets != 2 || p.open.Load() != 0 || len(p.radios) != 0 {
			t.Fatalf("the other Android has %d radios with a reset, %d connections, and the radios %v before the program uses one, want 2, 0, and none", p.resets, p.open.Load(), p.radios)
		}
		a.tell(packetCommand, "\x00\x10\x00")
		a.tell(typeOpen, "\x00\x00\x00\x01")
		a.want(message(typeOpen, "\x00\x00\x00\x01"))
		r := p.radios[0]
		a.tell(packetCommand, "\x01\x10\x00")
		a.tell(packetCommand, "\x03\x0c\x02ab")
		a.tell(packetData, "\x01\x20\x03\x00abc")
		a.tell(packetVoice, "\x01\x00\x02ab")
		a.tell(packetISO, "\x01\x00\x01\x00a")
		if got, want := r.got.String(), "\x01\x01\x10\x00\x01\x03\x0c\x02ab\x02\x01\x20\x03\x00abc\x03\x01\x00\x02ab\x05\x01\x00\x01\x00a"; got != want {
			t.Errorf("the radio got %q, want %q", got, want)
		}
		long := strings.Repeat("x", 0x123)
		r.send(t, "\x04\x0e\x02ab\x04\x13\x00\x02\x01\x20\x23\x01"+long+"\x03\x01\x00\x03abc\x05\x01\x00\x02\xc0ab\x04\x05")
		a.want(message(packetEvent, "\x0e\x02ab") + message(packetEvent, "\x13\x00") + message(packetData, "\x01\x20\x23\x01"+long) +
			message(packetVoice, "\x01\x00\x03abc") + message(packetISO, "\x01\x00\x02\xc0ab"))

		// Android can end its Bluetooth and start it again.
		a.tell(typeClose, "")
		if !r.gone {
			t.Error("the radio has a connection after Android closed it")
		}
		a.tell(packetCommand, "\x02\x10\x00")
		a.tell(typeClose, "")
		a.tell(typeOpen, "\x00\x00\x00\x02")
		a.tell(typeOpen, "\x00\x00\x00\x03")
		if len(p.radios) != 3 || !p.radios[1].gone || p.radios[2].gone {
			t.Fatalf("the other Android has %d radios, want 3 and only the last one with a connection", len(p.radios))
		}
		r.send(t, "\x04\x05\x00") // the end of a radio can come late
		a.want(message(typeOpen, "\x00\x00\x00\x02") + message(typeOpen, "\x00\x00\x00\x03"))
		a.tell(packetCommand, "\x03\x10\x00")
		if got := p.radios[2].got.String(); got != "\x01\x03\x10\x00" {
			t.Errorf("the last radio got %q", got)
		}
		pass(time.Hour)
		if len(g.starts) != 1 {
			t.Errorf("the program starts at %v, want one start", g.starts)
		}
		l.want(t)
	})
}

func noRadioText(reason string) string {
	return "the other Android gives no radio (" + reason + "). Its Bluetooth must be on"
}

// The program starts only while the other Android gives a radio, because its start ends the
// Bluetooth of the first Android for some time.
func TestBluetoothWaits(t *testing.T) {
	const s = time.Second
	for _, tt := range []struct {
		name  string
		none  func(*peer) // the other Android gives no radio
		tries []time.Duration
		line  string
	}{
		{"no sandbox", func(p *peer) { p.refuse = errors.New("no such file") }, []time.Duration{0, 2 * s, 4 * s}, "the other Android: no such file"},
		{"a busy sandbox", func(p *peer) { p.busy = true }, []time.Duration{0, 2 * s, 4 * s}, noRadioText("later")},
		{"no service", func(p *peer) { p.closed = true }, []time.Duration{0, 0, 2 * s, 4 * s}, noRadioText("refused")},
		{"the last answer of an old simulator", func(p *peer) { p.last = true }, []time.Duration{0, 0, 0, 2 * s, 4 * s}, noRadioText("refused")},
		{"Bluetooth is off", func(p *peer) { p.off = true }, []time.Duration{0, 4 * s, 8 * s}, noRadioText("no answer in 2 s")},
		{"the end of each radio", func(p *peer) { p.short = true }, []time.Duration{0, 2 * s, 4 * s}, noRadioText("its radio ended")},
		{"no answer", func(p *peer) { p.silent = true }, []time.Duration{0, 12 * s}, noRadioText("no answer in 10 s")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			join(t, func(g *guest, p *peer) { g.program(); tt.none(p) }, func(b *Bluetooth, g *guest, p *peer, l *log) {
				pass(tt.tries[len(tt.tries)-1] + s)
				if !slices.Equal(p.tries, tt.tries) || len(g.starts) != 0 {
					t.Errorf("the connections are at %v, want %v; the program starts at %v, want none", p.tries, tt.tries, g.starts)
				}
				p.refuse, p.busy, p.closed, p.silent, p.off, p.short, p.last = nil, false, false, false, false, false, false
				order.Add(1)
				pass(12 * s)
				if len(g.starts) != 1 {
					t.Errorf("the program starts at %v, want one start", g.starts)
				}
				l.want(t, tt.line)
				if closed := tt.line == noRadioText("refused"); closed != (len(p.repairs) != 0) {
					t.Errorf("the other Android opens its port at %v", p.repairs)
				}
			})
		})
	}
}

// The simulator loses its port when Android starts its Bluetooth one more time. Then the viewer
// starts the simulator again. Without an effect, it does this one time in a minute.
func TestBluetoothRepair(t *testing.T) {
	const s = time.Second
	var last func() *stack
	setup := func(g *guest, p *peer) {
		last = g.program()
		p.closed, p.repair = true, func(p *peer) { p.closed = len(p.repairs) < 3 }
	}
	join(t, setup, func(b *Bluetooth, g *guest, p *peer, l *log) {
		pass(119 * s)
		if want := []time.Duration{0, 60 * s}; !slices.Equal(p.repairs, want) || len(g.starts) != 0 {
			t.Errorf("the other Android opens its port at %v, want %v; the program starts at %v, want none", p.repairs, want, g.starts)
		}
		pass(4 * s)
		if len(p.repairs) != 3 || len(g.starts) != 1 {
			t.Errorf("the other Android opens its port at %v, and the program starts at %v; want 3 and 1 times", p.repairs, g.starts)
		}
		l.want(t, noRadioText("refused"))

		p.closed = true
		a := last()
		a.tell(typeOpen, first)
		close(a.end)
		pass(5 * s)
		if len(p.repairs) != 4 || len(g.starts) != 2 {
			t.Errorf("the other Android opens its port at %v, and the program starts at %v; want 4 and 2 times", p.repairs, g.starts)
		}
	})
}

// Each end of the radio ends the program in order, and the program starts again.
func TestBluetoothEnds(t *testing.T) {
	const s = time.Second
	for _, tt := range []struct {
		name string
		end  func(a *stack, p *peer)
		want string
	}{
		{"the radio", func(_ *stack, p *peer) { p.radios[0].end <- nil; synctest.Wait() }, "the other Android: its radio ended"},
		{"the sandbox of the radio", func(_ *stack, p *peer) { p.radios[0].end <- io.ErrUnexpectedEOF; synctest.Wait() }, "the other Android: unexpected EOF"},
		{"no new radio", func(a *stack, p *peer) {
			pass(s)
			p.closed = true
			a.tell(typeOpen, "\x00\x00\x00\x02")
			p.closed = false
		}, noRadioText("refused")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var last func() *stack
			join(t, func(g *guest, _ *peer) { last = g.program() }, func(b *Bluetooth, g *guest, p *peer, l *log) {
				a := last()
				a.tell(typeOpen, "\x00\x00\x00\x01")
				tt.end(a, p)
				again := time.Since(p.begin) + 2*s
				if !strings.HasSuffix(a.got.String(), message(typeEnd, "")) {
					t.Errorf("the program got %q, want a message that ends it", a.got.String())
				}
				close(a.end)
				synctest.Wait()
				l.want(t, tt.want)
				if g.open != 0 {
					t.Error("the program runs without a radio")
				}
				pass(3 * s)
				if want := []time.Duration{0, again}; !slices.Equal(g.starts, want) || last() == a {
					t.Errorf("the program starts at %v, want %v", g.starts, want)
				}
			})
		})
	}
	t.Run("the program", func(t *testing.T) {
		join(t, func(g *guest, _ *peer) {
			g.run = func(_ int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
				req.Stdout.Write([]byte(message(typeOpen, first)))
				return ctrl.ExecResult{ExitCode: 1, Stderr: []byte("the image has no service\nmore")}, nil
			}
		}, func(b *Bluetooth, g *guest, p *peer, l *log) {
			l.want(t, "the program in Android ended with the exit code 1: the image has no service")
			if p.open.Load() != 0 {
				t.Error("the radio has a connection without a program")
			}
		})
	})
}

// Android needs its radio until it ended its Bluetooth. Without the radio, it reports a crash.
func TestBluetoothStop(t *testing.T) {
	for _, tt := range []struct {
		name string
		ends bool // the program ends after the message
		want time.Duration
	}{
		{"Android ends its Bluetooth", true, time.Second},
		{"Android does not answer", false, 5 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var last func() *stack
			join(t, func(g *guest, _ *peer) { last = g.program() }, func(b *Bluetooth, g *guest, p *peer, l *log) {
				a := last()
				a.tell(typeOpen, first)
				a.want(message(typeOpen, first))
				b.Stop()
				a.want(message('E', ""))
				r := p.radios[0]
				a.tell(packetCommand, "\x03\x10\x00")
				r.send(t, "\x04\x0e\x01x")
				a.want(message(packetEvent, "\x0e\x01x"))
				if got := r.got.String(); got != "\x01\x03\x10\x00" || r.gone {
					t.Errorf("the radio got %q and its end is %t, want the packet before the end", got, r.gone)
				}
				order.Add(1)
				began := time.Now()
				if tt.ends {
					time.AfterFunc(tt.want, func() { close(a.end) })
				}
				b.Close()
				if d := time.Since(began); d != tt.want {
					t.Errorf("Close waits %v, want %v", d, tt.want)
				}
				synctest.Wait()
				if len(g.starts) != 1 {
					t.Errorf("the program starts at %v, want one start", g.starts)
				}
				l.want(t)
			})
		})
	}
}

// The end during a question to the other Android is not a problem.
func TestBluetoothStopWithoutRadio(t *testing.T) {
	var lines *log
	join(t, func(_ *guest, p *peer) { p.silent = true }, func(b *Bluetooth, g *guest, _ *peer, l *log) {
		pass(time.Second)
		b.Close()
		lines = l
		if len(g.starts) != 0 {
			t.Errorf("the program starts at %v, want none", g.starts)
		}
	})
	lines.want(t)
}

// slowPaths is a guest that needs one second to give its class path.
type slowPaths struct{ Conn }

func (c slowPaths) Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	if req.Argv[0] == "/system/bin/cat" && !sleep(ctx, time.Second) {
		return ctrl.ExecResult{}, ctx.Err()
	}
	return c.Conn.Exec(ctx, req)
}

// The start of the program ends the Bluetooth of its guest, so nothing starts after the end.
func TestBluetoothStopBeforeStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, p := newGuest(t, nil), &peer{t: t, begin: time.Now()}
		last := g.program()
		dial := func(ctx context.Context) (Conn, error) {
			c, err := g.dial(ctx)
			return slowPaths{c}, err
		}
		var l log
		b := StartBluetooth(BluetoothConfig{Dial: dial, Other: p.dial, Problem: func(line string) { l.add(line) }})
		pass(500 * time.Millisecond)
		began := time.Now()
		b.Close()
		if d := time.Since(began); d != 0 || last() != nil {
			t.Errorf("Close waits %v, and the start of the program is %t; want no wait and no start", d, last() != nil)
		}
		l.want(t)
	})
}

// The Androids do not trust each other, and the viewer trusts none of them.
func TestBluetoothWrongData(t *testing.T) {
	var last func() *stack
	setup := func(g *guest, _ *peer) { last = g.program() }
	for _, data := range []string{"\x00", "\x01\x03\x0c\x00", "\x06", "H"} {
		join(t, setup, func(b *Bluetooth, g *guest, p *peer, l *log) {
			last().tell(typeOpen, first)
			if _, err := io.WriteString(p.radios[0].Out, data); !errors.Is(err, errPacket) {
				t.Errorf("the packet %q gives %v, want %v", data, err, errPacket)
			}
		})
	}
	for _, m := range []string{"\x00x", "\x04x", "Tx", "\xffx", "O", "O123", "O12345"} {
		join(t, setup, func(b *Bluetooth, g *guest, p *peer, l *log) {
			if err := last().tell(m[0], m[1:]); !errors.Is(err, errMessage) || len(p.radios) != 0 {
				t.Errorf("the message %q gives %v and %d radios, want %v and none", m, err, len(p.radios), errMessage)
			}
		})
	}
}

// A packet of the first Android has exactly the size that it tells, so it carries no other packet. It is
// not an event, because only a radio sends events.
func TestBluetoothWrongPacket(t *testing.T) {
	for _, m := range []string{"\x01\x03\x0c", "\x01\x03\x0c\x01", "\x01\x03\x0c\x00\x04\x0e\x00", "\x02\x01\x20\x02\x00a", "\x03\x01\x00\x00a", "\x04\x0e\x00", "\x05"} {
		var last func() *stack
		join(t, func(g *guest, _ *peer) { last = g.program() }, func(b *Bluetooth, g *guest, p *peer, l *log) {
			a := last()
			a.tell(typeOpen, first)
			if err := a.tell(m[0], m[1:]); !errors.Is(err, errMessage) || p.radios[0].got.Len() != 0 {
				t.Errorf("the packet %q gives %v, and the radio gets %q; want %v and nothing", m, err, p.radios[0].got.Bytes(), errMessage)
			}
		})
	}
}

// An Android that opens radios again and again does not load the other one.
func TestBluetoothOpens(t *testing.T) {
	var last func() *stack
	join(t, func(g *guest, _ *peer) { last = g.program() }, func(b *Bluetooth, g *guest, p *peer, l *log) {
		began := time.Now()
		for range 10 {
			last().tell(typeOpen, first)
		}
		if d := time.Since(began); d < 9*time.Second || len(p.radios) != 10 {
			t.Errorf("the other Android gets %d radios in %v, want 10 in 9 s", len(p.radios), d)
		}
	})
}

// An Android that does not read stops the other one, so the queues stay small.
func TestBluetoothQueues(t *testing.T) {
	stopped := make(chan struct{})
	var a *stack
	setup := func(g *guest, _ *peer) {
		stopped = make(chan struct{})
		g.run = func(_ int, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
			a = &stack{t: g.t, req: req}
			<-stopped
			io.Copy(onlyWriter{&a.got}, req.Stdin)
			return ctrl.ExecResult{}, nil
		}
	}
	packet := "\x02\x01\x20\x00\x80" + strings.Repeat("x", 0x8000)
	for _, closes := range []bool{false, true} {
		t.Run(fmt.Sprintf("Android closes the radio %t", closes), func(t *testing.T) {
			join(t, setup, func(b *Bluetooth, g *guest, p *peer, l *log) {
				a.tell(typeOpen, first)
				sent, done := 0, make(chan struct{})
				go func() {
					defer close(done)
					for range 100 {
						if _, err := io.WriteString(p.radios[0].Out, packet); err != nil {
							t.Error(err)
						}
						sent++
					}
				}()
				synctest.Wait()
				if want := maxWaiting/len(packet) + 1; sent < want-1 || sent > want+1 {
					t.Errorf("the radio sent %d packets, want about %d", sent, want)
				}
				want := 100
				if closes {
					want = sent // the packets that wait in the queue
					a.tell(typeClose, "")
					if sent != 100 {
						t.Errorf("the closed radio waits after %d packets", sent)
					}
				}
				close(stopped)
				<-done
				synctest.Wait()
				if n := strings.Count(a.got.String(), packet[1:]); n != want {
					t.Errorf("the program got %d packets, want %d", n, want)
				}
			})
		})
	}
	t.Run("the program does not read", func(t *testing.T) {
		join(t, setup, func(b *Bluetooth, g *guest, p *peer, l *log) {
			defer close(stopped)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := &session{b: b, ctx: ctx, cancel: cancel, in: newInput()}
			defer func() { s.closeRadio(); s.radios.Wait() }()
			s.in.add(make([]byte, maxWaiting))
			open := []byte(message(typeOpen, first))
			if err := s.receive(open); err != nil {
				t.Errorf("the error with a full queue is %v", err)
			}
			if err := s.receive(open); !errors.Is(err, errUnread) {
				t.Errorf("the error with %d bytes in the queue is %v, want %v", len(s.in.data), err, errUnread)
			}
		})
	})
	t.Run("the radio does not read", func(t *testing.T) {
		join(t, setup, func(b *Bluetooth, g *guest, p *peer, l *log) {
			defer close(stopped)
			a.tell(typeOpen, first)
			r := &radio{out: newInput(), done: make(chan struct{}), cancel: func(error) {}}
			s := &session{b: b, in: newInput(), radio: r}
			data := []byte(message(packetData, packet[1:]))
			var err error
			n := 0
			for ; err == nil && n < 100; n++ {
				err = s.receive(data)
			}
			if !errors.Is(err, errSlow) || n > maxWaiting/0x8000+2 {
				t.Errorf("after %d packets, the error is %v, want %v", n, err, errSlow)
			}
		})
	})
}
