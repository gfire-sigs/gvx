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
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

// Two events, as logcat of Android prints them.
const (
	eventTo1 = "Display id=0 rotation changed to 1 from 0, lastOrientation=-1 userRotationMode=1 userRotation=1 lastSensorRotation=-1\n"
	eventTo2 = "Display id=0 rotation changed to 2 from 1, lastOrientation=-1 userRotationMode=1 userRotation=2 lastSensorRotation=-1\n"
)

var (
	errNotFound = &ctrl.Error{Code: "NOT_FOUND", Message: "getprop: no such file"}
	errPausedBy = &ctrl.Error{Code: "ALREADY_PAUSED", Message: "the sandbox is paused"}
	errRefused  = errors.New("ctrl: connect: connection refused")
)

// fakeGuest is the control server of an Android guest. Each dial makes a new
// connection. The functions give the answers, and each of them can be nil.
type fakeGuest struct {
	getprop func() (string, error)                                // nil: Android is ready
	dumpsys func() (string, error)                                // nil: the rotation 0
	logcat  func(run int, out io.Writer, end <-chan struct{}) int // the run from 0; nil: no event until the end
	dialErr func() error
	code    int  // the exit code of getprop and dumpsys
	silent  bool // the server gives no reply to the start of logcat
	touches fakeToucher

	mu     sync.Mutex
	start  time.Time
	calls  []call
	open   int // the connections that are open
	kills  int // the commands that got SIGKILL
	logs   int // the starts of logcat
	eofs   int // the runs of logcat whose input ended
	dialed []string
	path   string // of the last connection
}

// call is one command and the time of its start.
type call struct {
	at   time.Duration
	name string // getprop, dumpsys, logcat, or a request of a drop
}

// fakeConn is one connection to a fakeGuest.
type fakeConn struct {
	*fakeToucher
	g *fakeGuest
}

// dial is viewer.control with g as the server. The touch connection shares one toucher.
func (g *fakeGuest) dial(_ context.Context, path string, capabilities ...string) (control, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.start.IsZero() {
		g.start = time.Now()
	}
	g.dialed = append(g.dialed, strings.Join(capabilities, " "))
	g.path = path
	if g.dialErr != nil {
		if err := g.dialErr(); err != nil {
			return nil, err
		}
	}
	g.open++
	c := &fakeConn{&fakeToucher{}, g}
	if slices.Contains(capabilities, ctrl.CapTouch) {
		c.fakeToucher = &g.touches
	}
	c.isClosed() // makes the channel of Close
	return c, nil
}

// guest returns the guest that dials g for commands.
func (g *fakeGuest) guest() guest {
	return guest{dial: func(ctx context.Context) (control, error) { return g.dial(ctx, "", ctrl.CapExec) }}
}

func (c *fakeConn) Connect(context.Context, ctrl.Tunnel) error { return errNotFound }

// Close closes the connection.
func (c *fakeConn) Close() error {
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	if !c.isClosed() {
		c.g.open--
	}
	return c.fakeToucher.Close()
}

// Exec gives the answer of g. As ctrl.Client.Exec, it reads the input of logcat only
// after the start, and the end of ctx sends SIGKILL.
func (c *fakeConn) Exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	g := c.g
	name := req.Argv[0]
	if slices.Equal(req.Argv, android.RotationCommand()) {
		name = "logcat"
	}
	g.mu.Lock()
	run := g.logs
	if name == "logcat" {
		g.logs++
	}
	g.calls = append(g.calls, call{time.Since(g.start), name})
	g.mu.Unlock()
	answer := func() (string, error) { return "", nil }
	switch {
	case name == "logcat":
		answer = func() (string, error) { return "", c.logcat(run, req) }
	case slices.Equal(req.Argv, android.StateCommand()):
		answer = func() (string, error) { return "1\n", nil }
		if g.getprop != nil {
			answer = g.getprop
		}
	case slices.Equal(req.Argv, android.DisplaysCommand()):
		answer = func() (string, error) { return "    mRotation=0 a\n", nil }
		if g.dumpsys != nil {
			answer = g.dumpsys
		}
	case name == "rm":
		return ctrl.ExecResult{}, validateCleanup(req.Argv)
	case !slices.Contains([]string{"find", "sh"}, name):
		return ctrl.ExecResult{}, fmt.Errorf("the command %q is not known", req.Argv)
	}
	return c.waitForAnswer(ctx, name, req.Stdout, answer)
}

func (c *fakeConn) waitForAnswer(ctx context.Context, name string, stdout io.Writer, answer func() (string, error)) (ctrl.ExecResult, error) {
	g := c.g
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := answer()
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		if r.err == nil && r.out != "" {
			_, r.err = io.WriteString(stdout, r.out)
		}
		if name == "logcat" {
			return ctrl.ExecResult{}, r.err
		}
		return ctrl.ExecResult{ExitCode: g.code}, r.err
	case <-ctx.Done():
		g.mu.Lock()
		g.kills++
		g.mu.Unlock()
		return ctrl.ExecResult{}, fmt.Errorf("ctrl: exec.start: %w", ctx.Err())
	case <-c.closed:
		return ctrl.ExecResult{}, errors.New("ctrl: read the reply: use of closed connection")
	}
}

func validateCleanup(argv []string) error {
	if len(argv) != 4 || !slices.Equal(argv, android.RemoveImportCommand(strings.TrimPrefix(argv[2], android.ImportFolder+"/"))) {
		return fmt.Errorf("unexpected cleanup command: %q", argv)
	}
	return nil
}

// Import reads the file and notes the request.
func (c *fakeConn) Import(_ context.Context, _, _ string, _ int64, src io.Reader) error {
	c.g.mu.Lock()
	c.g.calls = append(c.g.calls, call{time.Since(c.g.start), "import"})
	c.g.mu.Unlock()
	_, err := io.Copy(io.Discard, src)
	return err
}

// logcat runs the rotation command until g.logcat returns or the input ends.
func (c *fakeConn) logcat(run int, req ctrl.ExecRequest) error {
	if c.g.silent {
		<-c.closed
		return errors.New("ctrl: read the reply: use of closed connection")
	}
	end := make(chan struct{})
	go func() {
		if n, err := req.Stdin.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			panic(fmt.Sprintf("the input of logcat gave %d bytes and %v, want only its end", n, err))
		}
		c.g.mu.Lock()
		c.g.eofs++
		c.g.mu.Unlock()
		close(end)
	}()
	if c.g.logcat == nil {
		<-end
		return nil
	}
	if code := c.g.logcat(run, req.Stdout, end); code != 0 {
		return fmt.Errorf("the exit code %d of the test", code)
	}
	return nil
}

// connections returns the capabilities of each connection, and "screen" for each
// connection to the RFB server.
func (g *fakeGuest) connections() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.dialed)
}

// wantClosed reports an error unless each control connection is closed.
func (g *fakeGuest) wantClosed(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open != 0 {
		t.Errorf("%d open control connections, want 0", g.open)
	}
}

// times returns the start times of the command name.
func (g *fakeGuest) times(name string) []time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []time.Duration
	for _, c := range g.calls {
		if c.name == name {
			out = append(out, c.at)
		}
	}
	return out
}

// each returns the times from first to last in steps of 1 second.
func each(first, last time.Duration) []time.Duration {
	var out []time.Duration
	for t := first; t <= last; t += time.Second {
		out = append(out, t)
	}
	return out
}

// wantTimes reports an error unless the command name started at each time of want.
func (g *fakeGuest) wantTimes(t *testing.T, name string, want []time.Duration) {
	t.Helper()
	if got := g.times(name); !slices.Equal(got, want) {
		t.Errorf("%s started at %v, want %v", name, got, want)
	}
}

// wantState reports an error unless f knows want.
func wantState(t *testing.T, f *follower, want guestState) {
	t.Helper()
	synctest.Wait()
	if got := f.now(); got != want {
		t.Errorf("the follower knows %+v, want %+v", got, want)
	}
}

// TestFollowerStates covers each answer to the question for the state while the
// window is open. The guest gives the answer for 3 seconds. Then Android is ready.
func TestFollowerStates(t *testing.T) {
	never := func() (string, error) { time.Sleep(time.Hour); return "1\n", nil }
	for _, tt := range []struct {
		name    string
		answer  func() (string, error)
		dialErr error
		want    guestState
		reads   []time.Duration // the reads of the state in the first 3 seconds
	}{
		{"an empty text", func() (string, error) { return "\n", nil }, nil, guestState{message: "Android starts", rotation: 3}, each(0, 3*time.Second)},
		{"another text", func() (string, error) { return "0\n", nil }, nil, guestState{message: "Android starts", rotation: 3}, each(0, 3*time.Second)},
		{"another error", func() (string, error) { return "", errBusy }, nil, guestState{message: "Android starts", rotation: 3}, each(0, 3*time.Second)},
		{"no answer", never, nil, guestState{message: "Android starts", rotation: 3}, each(0, 0)},
		{"paused", func() (string, error) { return "", errPausedBy }, nil, guestState{state: android.Paused, message: "Paused", rotation: 3}, each(0, 3*time.Second)},
		{"not Android", func() (string, error) { return "", errNotFound }, nil, guestState{state: android.NotAndroid, message: "The guest is not Android", found: true}, each(0, 0)},
		{"no connection", nil, errRefused, guestState{message: errRefused.Error(), rotation: 3}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				early := func() bool { return time.Since(start) < 3500*time.Millisecond }
				g := &fakeGuest{start: start}
				g.getprop = func() (string, error) {
					if early() && tt.answer != nil {
						return tt.answer()
					}
					return "1\n", nil
				}
				g.dialErr = func() error {
					if early() {
						return tt.dialErr
					}
					return nil
				}
				g.dumpsys = func() (string, error) { return "    mRotation=2 a\n", nil }
				f := newFollower(g.guest(), android.Starting, false)
				f.state.rotation = 3 // an earlier rotation
				f.start(func() {})
				time.Sleep(3 * time.Second)
				wantState(t, f, tt.want)
				g.wantTimes(t, "getprop", tt.reads)
				g.wantTimes(t, "logcat", nil)

				time.Sleep(12 * time.Second)
				switch tt.name {
				case "not Android":
					wantState(t, f, tt.want)
					g.wantTimes(t, "getprop", tt.reads)
				case "no answer":
					// The read ends after 10 s, and the next read comes 1 s later.
					wantState(t, f, guestState{state: android.Ready, rotation: 2, found: true})
					g.wantTimes(t, "getprop", []time.Duration{0, 11 * time.Second})
				default:
					wantState(t, f, guestState{state: android.Ready, rotation: 2, found: true})
					g.wantTimes(t, "logcat", []time.Duration{4 * time.Second})
				}
				f.close()
				time.Sleep(2 * time.Hour) // the end of the answer that never came
			})
		})
	}
}

// TestFollowerNotAndroidBefore gives the follower the answer that the guest is not
// Android from before the screen connection. It must ask no more.
func TestFollowerNotAndroidBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGuest{}
		f := newFollower(g.guest(), android.NotAndroid, false)
		var wakes int
		f.start(func() { wakes++ })
		time.Sleep(time.Minute)
		wantState(t, f, guestState{state: android.NotAndroid, message: "The guest is not Android", found: true})
		if wakes == 0 {
			t.Error("the follower did not wake the app")
		}
		f.close()
		if len(g.connections()) != 0 {
			t.Errorf("%d connections, want none", len(g.connections()))
		}
	})
}

func TestFollowerRestart(t *testing.T) {
	t.Run("ten restarts, and then the last rotation stays", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{
				logcat:  func(int, io.Writer, <-chan struct{}) int { return 0 },
				dumpsys: func() (string, error) { return "    mRotation=1 a\n", nil },
			}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(time.Minute)
			g.wantTimes(t, "logcat", each(0, 10*time.Second))
			wantState(t, f, guestState{state: android.Ready, rotation: 1, found: true, message: "The rotation stays: logcat ended"})
			f.close()
		})
	})
	t.Run("a run of 60 seconds sets the count to 0", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{}
			g.logcat = func(run int, _ io.Writer, _ <-chan struct{}) int {
				if run == 9 {
					time.Sleep(time.Minute)
				}
				return 0
			}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(5 * time.Minute)
			// The run 9 starts at 9 s and ends at 69 s. Ten restarts follow it.
			g.wantTimes(t, "logcat", append(each(0, 9*time.Second), each(70*time.Second, 79*time.Second)...))
			f.close()
		})
	})
	t.Run("a run below 60 seconds keeps the count", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{}
			g.logcat = func(run int, _ io.Writer, _ <-chan struct{}) int {
				if run == 9 {
					time.Sleep(59 * time.Second)
				}
				return 0
			}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(5 * time.Minute)
			g.wantTimes(t, "logcat", append(each(0, 9*time.Second), 69*time.Second))
			f.close()
		})
	})
	t.Run("a start without a reply counts", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{silent: true}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(5 * time.Minute)
			var want []time.Duration
			for i := range 11 {
				want = append(want, time.Duration(i)*(answerLimit+guestRetry))
			}
			g.wantTimes(t, "logcat", want)
			wantState(t, f, guestState{state: android.Ready, message: "The rotation stays: " + errLogcatStart.Error()})
			f.close()
			g.wantClosed(t)
		})
	})
	t.Run("a lost connection counts, and its reason stays in the title", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{dialErr: func() error { return errRefused }}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(time.Minute)
			if n := len(g.connections()); n != 11 {
				t.Errorf("%d connections, want 11", n)
			}
			wantState(t, f, guestState{state: android.Ready, message: "The rotation stays: " + errRefused.Error()})
			f.close()
		})
	})
}

// TestFollowerEvents covers the order of the events of logcat and of the answer of
// dumpsys.
func TestFollowerEvents(t *testing.T) {
	ready := guestState{state: android.Ready, found: true}
	with := func(rotation int) guestState {
		s := ready
		s.rotation = rotation
		return s
	}
	t.Run("the last event stays", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{}
			g.dumpsys = func() (string, error) {
				time.Sleep(time.Second)
				return "    mRotation=3 a\n", nil
			}
			g.logcat = func(_ int, out io.Writer, end <-chan struct{}) int {
				io.WriteString(out, "--------- beginning of system\n"+eventTo1[:40])
				time.Sleep(500 * time.Millisecond)
				io.WriteString(out, eventTo1[40:]+eventTo2)
				<-end
				return 0
			}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(5 * time.Second)
			wantState(t, f, with(2))
			g.wantTimes(t, "dumpsys", each(0, 0))
			f.close()
		})
	})
	t.Run("a line without an event keeps the answer of dumpsys", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{dumpsys: func() (string, error) { return "    mRotation=3 a\n", nil }}
			g.logcat = func(_ int, out io.Writer, end <-chan struct{}) int {
				io.WriteString(out, "--------- beginning of system\n"+strings.Replace(eventTo1, "to 1", "to 7", 1))
				<-end
				return 0
			}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(5 * time.Second)
			wantState(t, f, with(3))
			f.close()
		})
	})
	t.Run("each start of logcat reads the state again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rotation := make(chan int, 2)
			rotation <- 3
			rotation <- 1
			g := &fakeGuest{dumpsys: func() (string, error) { return fmt.Sprintf("    mRotation=%d a\n", <-rotation), nil }}
			g.logcat = func(run int, out io.Writer, end <-chan struct{}) int {
				if run == 0 {
					time.Sleep(time.Second)
					io.WriteString(out, eventTo2)
					time.Sleep(time.Second)
					return 0
				}
				<-end
				return 0
			}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(500 * time.Millisecond)
			wantState(t, f, with(3))
			time.Sleep(time.Second)
			wantState(t, f, with(2))
			time.Sleep(5 * time.Second)
			wantState(t, f, with(1))
			g.wantTimes(t, "getprop", []time.Duration{0, 3 * time.Second})
			f.close()
		})
	})
}

// TestFollowerReadsAgain covers a question for the rotation that gives no answer.
func TestFollowerReadsAgain(t *testing.T) {
	ready := guestState{state: android.Ready}
	for _, tt := range []struct {
		name  string
		fails int   // the questions without a rotation
		err   error // their connection does not open
		event bool  // logcat gives an event after 2.5 seconds
		first guestState
		last  guestState
		reads int
	}{
		{"no rotation in the first two answers", 2, nil, false, ready, guestState{state: android.Ready, rotation: 3, found: true}, 3},
		{"two connections that do not open", 2, errRefused, false, guestState{state: android.Ready, message: errRefused.Error()}, guestState{state: android.Ready, rotation: 3, found: true}, 3},
		{"no connection until an event comes", 99, errRefused, true, guestState{state: android.Ready, message: errRefused.Error()}, guestState{state: android.Ready, rotation: 1, found: true}, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var reads atomic.Int32
				g := &fakeGuest{}
				g.dialErr = func() error {
					// The dials before this one are for getprop and for logcat.
					if len(g.dialed) <= 2 {
						return nil
					}
					if int(reads.Add(1)) <= tt.fails {
						return tt.err
					}
					return nil
				}
				g.dumpsys = func() (string, error) {
					if int(reads.Load()) <= tt.fails {
						return "    mFocus=null\n", nil
					}
					return "    mRotation=3 a\n", nil
				}
				g.logcat = func(_ int, out io.Writer, end <-chan struct{}) int {
					if tt.event {
						time.Sleep(2500 * time.Millisecond)
						io.WriteString(out, eventTo1)
					}
					<-end
					return 0
				}
				f := newFollower(g.guest(), android.Ready, false)
				f.start(func() {})
				time.Sleep(500 * time.Millisecond)
				wantState(t, f, tt.first)
				time.Sleep(10 * time.Second)
				wantState(t, f, tt.last)
				if n := int(reads.Load()); n != tt.reads {
					t.Errorf("%d questions for the rotation, want %d", n, tt.reads)
				}
				g.wantTimes(t, "logcat", each(0, 0))
				f.close()
				g.wantClosed(t)
			})
		})
	}
	t.Run("the end of logcat ends the questions", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{dumpsys: func() (string, error) { return "", nil }}
			g.logcat = func(int, io.Writer, <-chan struct{}) int { time.Sleep(1500 * time.Millisecond); return 0 }
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(5 * time.Minute)
			if n := len(g.times("logcat")); n != 11 {
				t.Errorf("%d starts of logcat, want 11", n)
			}
			wantState(t, f, guestState{state: android.Ready, message: "The rotation stays: logcat ended"})
			f.close()
		})
	})
}

// TestGuestAsk covers the answers that give no output.
func TestGuestAsk(t *testing.T) {
	for _, tt := range []struct {
		name string
		out  string
		err  error
		code int // the exit code of the command
		want [2]string
	}{
		{"an answer", "text\n", nil, 0, [2]string{"text\n", ""}},
		{"a refusal", "", errPausedBy, 0, [2]string{"", "ALREADY_PAUSED"}},
		{"another error", "", errRefused, 0, [2]string{}},
		{"an exit code", "text\n", nil, 1, [2]string{}},
		{"the longest answer", strings.Repeat("x", request.AnswerBytes), nil, 0, [2]string{strings.Repeat("x", request.AnswerBytes), ""}},
		{"a longer answer", strings.Repeat("x", request.AnswerBytes+1), nil, 0, [2]string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := &fakeGuest{code: tt.code, dumpsys: func() (string, error) { return tt.out, tt.err }}
			out, code, err := g.guest().ask(t.Context(), android.DisplaysCommand())
			if out != tt.want[0] || code != tt.want[1] || err != nil {
				t.Errorf("ask gave %d bytes, the code %q, and the error %v; want %d bytes, %q, and nil", len(out), code, err, len(tt.want[0]), tt.want[1])
			}
			g.wantClosed(t)
		})
	}
}

// TestFollowerClose covers the end of the follower while logcat runs.
func TestFollowerClose(t *testing.T) {
	for _, tt := range []struct {
		name   string
		logcat func(run int, out io.Writer, end <-chan struct{}) int
		took   time.Duration
	}{
		{"logcat ends after its input", nil, 0},
		{"logcat does not end", func(int, io.Writer, <-chan struct{}) int { time.Sleep(time.Hour); return 0 }, closeWait},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &fakeGuest{logcat: tt.logcat}
				f := newFollower(g.guest(), android.Ready, false)
				f.start(func() {})
				time.Sleep(time.Minute)
				start := time.Now()
				f.close()
				if d := time.Since(start); d != tt.took {
					t.Errorf("close took %v, want %v", d, tt.took)
				}
				synctest.Wait()
				g.wantClosed(t)
				g.mu.Lock()
				if g.eofs != 1 || g.kills != 0 {
					t.Errorf("%d ends of the input and %d SIGKILL, want 1 and 0", g.eofs, g.kills)
				}
				g.mu.Unlock()
				time.Sleep(2 * time.Hour) // the end of the logcat that does not end
			})
		})
	}
	t.Run("no question for the rotation after the end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := &fakeGuest{silent: true}
			f := newFollower(g.guest(), android.Ready, false)
			f.start(func() {})
			time.Sleep(time.Second)
			f.close()
			time.Sleep(time.Minute)
			g.wantTimes(t, "dumpsys", nil)
			g.wantClosed(t)
		})
	})
	for i, name := range []string{"the state", "logcat"} {
		t.Run("a dial for "+name+" that waits does not hold the end", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dials := 0
				g := &fakeGuest{dialErr: func() error {
					if dials++; dials == i+1 {
						time.Sleep(20 * time.Second)
					}
					return nil
				}}
				f := newFollower(g.guest(), android.Ready, false)
				f.start(func() {})
				time.Sleep(time.Second)
				start := time.Now()
				f.close()
				if d := time.Since(start); d != closeWait {
					t.Errorf("close took %v, want %v", d, closeWait)
				}
				time.Sleep(time.Minute)
				g.wantTimes(t, "logcat", nil)
				g.wantClosed(t)
			})
		})
	}
}

// wireHeader is the header of a frame of the control protocol. The fields are
// big-endian and follow each other without a gap.
type wireHeader struct {
	Type, Flags uint8
	Channel     uint16
	Stream      uint32
	Length      uint32
}

// The frames that the fake control server uses.
const (
	wireHello    = 1
	wireRequest  = 2
	wireResponse = 3
	wireData     = 4
	wireEvent    = 5

	wireEnd    = 1 // the flag for the end of a channel
	wireStdin  = 1 // the channel of the standard input
	wireStdout = 2 // the channel of the standard output
)

// wireConn is the server side of a control connection.
type wireConn struct {
	t *testing.T
	net.Conn
}

// next returns the next frame, or an error at the end of the connection.
func (c wireConn) next() (wireHeader, string, error) {
	var h wireHeader
	if err := binary.Read(c, binary.BigEndian, &h); err != nil {
		return h, "", err
	}
	p := make([]byte, h.Length)
	_, err := io.ReadFull(c, p)
	return h, string(p), err
}

// send writes a frame.
func (c wireConn) send(typ uint8, channel uint16, stream uint32, payload string) {
	c.t.Helper()
	err := binary.Write(c, binary.BigEndian, wireHeader{Type: typ, Channel: channel, Stream: stream, Length: uint32(len(payload))})
	if err == nil {
		_, err = io.WriteString(c, payload)
	}
	if err != nil {
		c.t.Errorf("write a frame of the type %d: %v", typ, err)
	}
}

// exit sends the standard output of a command and its exit.
func (c wireConn) exit(stdout string) {
	c.t.Helper()
	if stdout != "" {
		c.send(wireData, wireStdout, 1, stdout)
	}
	c.send(wireEvent, 0, 1, `{"type":"exec.exit","data":{"exit_code":0}}`)
}

// acceptExec accepts a connection, runs its handshake, and accepts its command, whose
// program must be program.
func acceptExec(t *testing.T, ln net.Listener, program string) wireConn {
	t.Helper()
	nc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	nc.SetDeadline(time.Now().Add(20 * time.Second))
	c := wireConn{t, nc}
	expectBytes(t, nc, []byte("GVX2"))
	if h, _, err := c.next(); err != nil || h.Type != wireHello {
		t.Fatalf("the first frame has the type %d, error %v; want HELLO", h.Type, err)
	}
	c.send(wireHello, 0, 0, `{"ok":true,"version":2,"capabilities":["exec"]}`)
	h, p, err := c.next()
	if err != nil || h.Type != wireRequest || h.Stream != 1 || !strings.Contains(p, `"argv":["`+program+`"`) {
		t.Fatalf("the frame type %d on stream %d with %s, error %v; want a request for %s on stream 1", h.Type, h.Stream, p, err, program)
	}
	c.send(wireResponse, 0, 1, `{"ok":true}`)
	return c
}

// TestFollowerWire runs the follower with the real client on a fake control server. A
// rotation event arrives while the question for the rotation waits for its answer. The
// normal close must then end the input of logcat, and it must send no signal.
func TestFollowerWire(t *testing.T) {
	dir, err := os.MkdirTemp("", "v")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.(*net.UnixListener).SetDeadline(time.Now().Add(time.Minute))

	v := newViewer()
	f := newFollower(guest{dial: func(ctx context.Context) (control, error) { return v.control(ctx, path, ctrl.CapExec) }}, android.Ready, false)
	woken := make(chan struct{}, 1)
	f.start(func() {
		select {
		case woken <- struct{}{}:
		default:
		}
	})
	defer f.close()
	acceptExec(t, ln, "getprop").exit("1\n")
	logcat := acceptExec(t, ln, "sh")
	dumpsys := acceptExec(t, ln, "dumpsys")

	logcat.send(wireData, wireStdout, 1, "--------- beginning of system\n"+eventTo1)
	limit := time.NewTimer(10 * time.Second)
	defer limit.Stop()
	for f.now().rotation != 1 {
		select {
		case <-woken:
		case <-limit.C:
			t.Fatalf("the follower knows %+v 10 s after the event, want the rotation 1", f.now())
		}
	}
	dumpsys.exit("    mRotation=3 a\n")
	if _, _, err := dumpsys.next(); err != io.EOF {
		t.Errorf("the connection of dumpsys gave the error %v, want its end", err)
	}

	start := time.Now()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		f.close()
	}()
	if h, p, err := logcat.next(); err != nil || h.Type != wireData || h.Channel != wireStdin || h.Flags != wireEnd || p != "" {
		t.Errorf("the close sent the frame %+v with %q, error %v; want the end of the input", h, p, err)
	}
	logcat.exit("")
	if h, p, err := logcat.next(); err != io.EOF {
		t.Errorf("after the end of the input came the frame %+v with %q, error %v; want the end of the connection", h, p, err)
	}
	<-closed
	if d := time.Since(start); d >= closeWait {
		t.Errorf("close took %v, want less than %v", d, closeWait)
	}
	if got := f.now().rotation; got != 1 {
		t.Errorf("the rotation is %d, want the 1 of the event", got)
	}
}

func TestLineWriter(t *testing.T) {
	var got []string
	w := &lineWriter{line: func(s string) { got = append(got, s) }}
	long := strings.Repeat("x", 4096)
	for _, p := range []string{"a\n", "b", "c\nd\n\ne", "f\n", long + "\n", long, "y", long, "\ng\n", "no end"} {
		if n, err := w.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write of %d bytes = %d, %v", len(p), n, err)
		}
	}
	// A line of 4097 bytes and more is dropped.
	if want := []string{"a", "bc", "d", "", "ef", long, "g"}; !slices.Equal(got, want) {
		t.Errorf("lines = %.200q, want %.200q", got, want)
	}
}
