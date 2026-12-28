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
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

var (
	errBusy    = &ctrl.Error{Code: ctrl.CodeBusy, Message: "the guest has not opened the touch screen", Retryable: true}
	errLimit   = &ctrl.Error{Code: ctrl.CodeLimitExceeded, Message: "a sandbox accepts at most 240 touch frames for each second", Retryable: true}
	errInvalid = &ctrl.Error{Code: "INVALID_ARGUMENT", Message: "a coordinate is outside 0 to 32767"}
	// errTimeout is the error of a request that got no reply in time.
	errTimeout = fmt.Errorf("ctrl: read the reply: %w", os.ErrDeadlineExceeded)
)

// fakeToucher records each call of Touch with its time, and each list that it
// accepted. As a real connection, it fails each call after Close, also a call
// that started before Close.
type fakeToucher struct {
	reply func(n int, list []ctrl.Contact) error // the reply of the call n, from 0; nil replies ok
	stuck bool                                   // Touch waits until Close

	mu       sync.Mutex
	calls    [][]ctrl.Contact
	times    []time.Time
	accepted [][]ctrl.Contact // the lists of the calls that returned nil
	closed   chan struct{}
	once     sync.Once
}

var _ toucher = (*fakeToucher)(nil)

// Touch records the call and returns its reply. It records the list as accepted
// only when the reply is nil and the connection is still open at the end.
func (f *fakeToucher) Touch(list []ctrl.Contact) error {
	f.mu.Lock()
	f.init()
	n := len(f.calls)
	f.calls = append(f.calls, slices.Clone(list))
	f.times = append(f.times, time.Now())
	closed := f.closed
	f.mu.Unlock()
	if f.stuck {
		<-closed
	}
	var err error
	if f.reply != nil {
		err = f.reply(n, list)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-closed:
		return errors.New("use of closed connection")
	default:
	}
	if err == nil {
		f.accepted = append(f.accepted, slices.Clone(list))
	}
	return err
}

// Close ends a Touch that waits, and makes each later Touch fail.
func (f *fakeToucher) Close() error {
	f.mu.Lock()
	f.init()
	f.mu.Unlock()
	f.once.Do(func() { close(f.closed) })
	return nil
}

// init makes the channel of Close. The caller holds f.mu.
func (f *fakeToucher) init() {
	if f.closed == nil {
		f.closed = make(chan struct{})
	}
}

// isClosed reports whether Close ran.
func (f *fakeToucher) isClosed() bool {
	f.mu.Lock()
	f.init()
	closed := f.closed
	f.mu.Unlock()
	select {
	case <-closed:
		return true
	default:
		return false
	}
}

// sent returns the list of each call and the time of each call.
func (f *fakeToucher) sent() ([][]ctrl.Contact, []time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls), slices.Clone(f.times)
}

// got returns the lists that the fake accepted.
func (f *fakeToucher) got() [][]ctrl.Contact {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.accepted)
}

// logLines collects the log lines of a sender.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

// add records one line.
func (l *logLines) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

// get returns the lines.
func (l *logLines) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

// one returns a list with one contact.
func one(id uint32, x, y int32) []ctrl.Contact {
	return []ctrl.Contact{{ID: id, X: x, Y: y}}
}

// none is the empty list.
var none = []ctrl.Contact{}

// wantList reports an error unless got equals want. An empty list must not be nil.
func wantList(t *testing.T, name string, got, want []ctrl.Contact) {
	t.Helper()
	if !slices.Equal(got, want) || got == nil {
		t.Errorf("%s = %+v, want %+v", name, got, want)
	}
}

// wantLists reports an error unless got equals want.
func wantLists(t *testing.T, name string, got, want [][]ctrl.Contact) {
	t.Helper()
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%s = %+v, want %+v", name, got, want)
	}
}

// count returns the number of lists in lists that equal list.
func count(lists [][]ctrl.Contact, list []ctrl.Contact) int {
	n := 0
	for _, l := range lists {
		if slices.Equal(l, list) {
			n++
		}
	}
	return n
}

// timesOf returns the times of the calls with list.
func timesOf(lists [][]ctrl.Contact, times []time.Time, list []ctrl.Contact) []time.Time {
	var out []time.Time
	for i, l := range lists {
		if slices.Equal(l, list) {
			out = append(out, times[i])
		}
	}
	return out
}

func TestTouchState(t *testing.T) {
	t.Run("two fingers go down, move, and lift in each order", func(t *testing.T) {
		for _, firstUp := range []ggwd.TouchID{7, 9} {
			var s touchState
			if !s.begin(7, 10, 20) || !s.begin(9, 30, 40) {
				t.Fatal("begin of two touches reported no change")
			}
			wantList(t, "two down", s.list(), []ctrl.Contact{{ID: 0, X: 10, Y: 20}, {ID: 1, X: 30, Y: 40}})
			if !s.move(9, 31, 41) {
				t.Error("move of touch 9 reported no change")
			}
			if !s.move(7, 11, 21) {
				t.Error("move of touch 7 reported no change")
			}
			wantList(t, "both moved", s.list(), []ctrl.Contact{{ID: 0, X: 11, Y: 21}, {ID: 1, X: 31, Y: 41}})
			if !s.end(firstUp) {
				t.Errorf("end of touch %d reported no change", firstUp)
			}
			want := []ctrl.Contact{{ID: 1, X: 31, Y: 41}}
			if firstUp == 9 {
				want = []ctrl.Contact{{ID: 0, X: 11, Y: 21}}
			}
			wantList(t, "one lifted", s.list(), want)
			other := ggwd.TouchID(7 + 9 - firstUp)
			if !s.end(other) {
				t.Errorf("end of touch %d reported no change", other)
			}
			wantList(t, "both lifted", s.list(), []ctrl.Contact{})
		}
	})
	t.Run("a move to the same place and an unknown touch change nothing", func(t *testing.T) {
		var s touchState
		s.begin(1, 5, 5)
		if s.move(1, 5, 5) || s.move(2, 6, 6) || s.end(2) {
			t.Error("a move without a change, or an unknown touch, reported a change")
		}
		wantList(t, "list", s.list(), one(0, 5, 5))
	})
	t.Run("an 11th finger has no effect until a contact lifts", func(t *testing.T) {
		var s touchState
		for i := range ctrl.MaxContacts {
			if !s.begin(ggwd.TouchID(i), int32(i), 0) {
				t.Fatalf("begin of touch %d reported no change", i)
			}
		}
		before := s.list()
		if s.begin(100, 1, 1) || s.move(100, 2, 2) || s.end(100) {
			t.Error("the 11th touch reported a change")
		}
		wantList(t, "after the 11th touch", s.list(), before)
		s.end(3)
		if !s.begin(101, 9, 9) {
			t.Error("a touch after a lift reported no change")
		}
		if got := len(s.list()); got != ctrl.MaxContacts {
			t.Errorf("contacts = %d, want %d", got, ctrl.MaxContacts)
		}
	})
	t.Run("a repeated Began does not add a contact", func(t *testing.T) {
		var s touchState
		s.begin(4, 1, 1)
		if s.begin(4, 2, 2) {
			t.Error("a repeated begin reported a change")
		}
		wantList(t, "list", s.list(), one(0, 1, 1))
	})
	t.Run("a new touch gets a new contact ID", func(t *testing.T) {
		var s touchState
		s.begin(4, 1, 1)
		s.end(4)
		s.begin(4, 1, 1)
		wantList(t, "list", s.list(), one(1, 1, 1))
	})
	t.Run("the contact ID skips an ID that a held contact uses", func(t *testing.T) {
		var s touchState
		s.begin(1, 0, 0) // contact 0
		s.next = 0       // as after a wrap of the counter
		s.begin(2, 0, 0)
		wantList(t, "list", s.list(), []ctrl.Contact{{ID: 0}, {ID: 1}})
	})
	t.Run("clear lifts every contact", func(t *testing.T) {
		var s touchState
		if s.clear() {
			t.Error("clear without a contact reported a change")
		}
		s.begin(1, 0, 0)
		s.begin(2, 0, 0)
		if !s.clear() {
			t.Error("clear reported no change")
		}
		wantList(t, "list", s.list(), []ctrl.Contact{})
	})
}

func TestTouchCoordinates(t *testing.T) {
	t.Run("the first and the last pixel give 0 and 32767", func(t *testing.T) {
		for _, n := range []int{2, 3, 99, 100, 720, 1280, 8192} {
			if got := touchCoord(0, n); got != 0 {
				t.Errorf("touchCoord(0, %d) = %d, want 0", n, got)
			}
			if got := touchCoord(n-1, n); got != ctrl.MaxCoordinate {
				t.Errorf("touchCoord(%d, %d) = %d, want %d", n-1, n, got, ctrl.MaxCoordinate)
			}
		}
	})
	t.Run("rounding", func(t *testing.T) {
		tests := []struct {
			p, n int
			want int32
		}{
			{1, 3, 16384},    // 16383.5 rounds up
			{50, 100, 16549}, // 16548.98
			{5, 100, 1655},   // 1654.90
			{1, 720, 46},     // 45.57
			{0, 1, 0},        // a side of one pixel
		}
		for _, tt := range tests {
			if got := touchCoord(tt.p, tt.n); got != tt.want {
				t.Errorf("touchCoord(%d, %d) = %d, want %d", tt.p, tt.n, got, tt.want)
			}
		}
	})
	t.Run("a touch of the window", func(t *testing.T) {
		// The app draws a frame of 100 x 50 pixels at scale 3 in a window of 300 x 200
		// pixels. Black bars of 25 pixels lie above and below the frame. The app scale
		// is 1.5 pixels for each DIP.
		a := &app{iw: 100, ih: 50, pw: 300, ph: 200, scale: 1.5}
		tests := []struct {
			name string
			x, y float64 // DIP
			want [2]int32
		}{
			{"top left corner of the frame", 0, 25 / 1.5, [2]int32{0, 0}},
			{"bottom right corner of the frame", 299 / 1.5, 174 / 1.5, [2]int32{ctrl.MaxCoordinate, ctrl.MaxCoordinate}},
			{"bar above the frame", 10, 2, [2]int32{1655, 0}},
			{"bar below the frame", 100, 133, [2]int32{16549, ctrl.MaxCoordinate}},
			{"past the window", -50, 500, [2]int32{0, ctrl.MaxCoordinate}},
		}
		for _, tt := range tests {
			x, y, ok := a.touchPos(tt.x, tt.y)
			if !ok || [2]int32{x, y} != tt.want {
				t.Errorf("%s: touchPos(%g, %g) = %d, %d, %v; want %v, true", tt.name, tt.x, tt.y, x, y, ok, tt.want)
			}
		}
	})
	t.Run("no position before the first frame", func(t *testing.T) {
		a := &app{pw: 300, ph: 200, scale: 1.5}
		if _, _, ok := a.touchPos(10, 10); ok {
			t.Error("touchPos before the first frame reported a position")
		}
	})
	t.Run("a position on the frame or on the border", func(t *testing.T) {
		a := &app{iw: 100, ih: 50, pw: 300, ph: 200, scale: 1.5}
		tests := []struct {
			name string
			x, y float64 // DIP
			want bool
		}{
			{"top left corner of the frame", 0, 17, true},
			{"bottom right corner of the frame", 199, 115.5, true},
			{"bar above the frame", 10, 2, false},
			{"bar below the frame", 100, 133, false},
			{"past the window", -50, 500, false},
		}
		for _, tt := range tests {
			if got := a.inFrame(tt.x, tt.y); got != tt.want {
				t.Errorf("%s: inFrame(%g, %g) = %v, want %v", tt.name, tt.x, tt.y, got, tt.want)
			}
		}
		if (&app{pw: 300, ph: 200, scale: 1.5}).inFrame(10, 20) {
			t.Error("inFrame before the first frame = true, want false")
		}
	})
}

func TestTouchLimits(t *testing.T) {
	tests := []struct {
		name      string
		got, want time.Duration
	}{
		{"the shortest time between two sends", touchInterval, 5 * time.Millisecond},
		{"the wait after BUSY", busyRetry, 100 * time.Millisecond},
		{"the wait after LIMIT_EXCEEDED", limitRetry, 50 * time.Millisecond},
		{"the longest time of the sends of one list", retryLimit, 10 * time.Second},
		{"the longest wait of close", closeWait, 2 * time.Second},
		{"the limit of one request", ctrl.Timeout, 10 * time.Second},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %v, want %v", tt.name, tt.got, tt.want)
		}
	}
	if maxQueued != 32 {
		t.Errorf("the queue holds %d lists, want 32", maxQueued)
	}
}

// maxInOneSecond returns the largest number of times in a window of one second.
func maxInOneSecond(times []time.Time) int {
	most := 0
	for i, start := range times {
		n := 0
		for _, ts := range times[i:] {
			if ts.Sub(start) < time.Second {
				n++
			}
		}
		most = max(most, n)
	}
	return most
}

// gate returns a reply that waits for release in the first call, the call of the
// first empty list. Lists then queue behind that call.
func gate(release <-chan struct{}) func(int, []ctrl.Contact) error {
	return func(n int, _ []ctrl.Contact) error {
		if n == 0 {
			<-release
		}
		return nil
	}
}

// Call 0 of each sender sends the first empty list. The tests count the calls
// from there.

func TestTouchSender(t *testing.T) {
	t.Run("the first list on the connection is empty", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			s := newTouchSender(f, (&logLines{}).add)
			s.push(one(0, 5, 6))
			s.close()
			lists, _ := f.sent()
			if len(lists) == 0 {
				t.Fatal("sent no list")
			}
			wantList(t, "first send", lists[0], none)
			wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, one(0, 5, 6)})
		})
	})
	t.Run("BUSY and then ok send the same list twice", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(n int, _ []ctrl.Contact) error {
				if n == 1 {
					return errBusy
				}
				return nil
			}}
			var logs logLines
			s := newTouchSender(f, logs.add)
			s.push(one(0, 5, 6))
			time.Sleep(time.Second)
			s.close()
			lists, times := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 5, 6), one(0, 5, 6)})
			if len(times) == 3 && times[2].Sub(times[1]) != busyRetry {
				t.Errorf("the second send came after %v, want %v", times[2].Sub(times[1]), busyRetry)
			}
			if l := logs.get(); len(l) != 0 {
				t.Errorf("log lines %q, want none", l)
			}
		})
	})
	t.Run("BUSY sends the same list, not a newer one", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(n int, _ []ctrl.Contact) error {
				if n >= 1 && n <= 3 {
					return errBusy
				}
				return nil
			}}
			s := newTouchSender(f, (&logLines{}).add)
			s.push(one(0, 5, 6))
			synctest.Wait()
			s.push(none)
			time.Sleep(time.Second)
			s.close()
			lists, _ := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 5, 6), one(0, 5, 6), one(0, 5, 6), one(0, 5, 6), none})
		})
	})
	for _, tt := range []struct {
		code  string
		err   error
		retry time.Duration
	}{
		{"BUSY", errBusy, busyRetry},
		{"LIMIT_EXCEEDED", errLimit, limitRetry},
	} {
		t.Run(tt.code+" for 10s drops the list and keeps the touch input", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				refused := one(0, 1, 1)
				f := &fakeToucher{reply: func(_ int, list []ctrl.Contact) error {
					if slices.Equal(list, refused) {
						return tt.err
					}
					return nil
				}}
				var logs logLines
				s := newTouchSender(f, logs.add)
				s.push(refused)
				time.Sleep(time.Minute)
				lists, times := f.sent()
				if got, want := count(lists, refused), int(retryLimit/tt.retry)+1; got != want {
					t.Errorf("sent the refused list %d times, want %d", got, want)
				}
				if ts := timesOf(lists, times, refused); len(ts) > 0 && ts[len(ts)-1].Sub(ts[0]) != retryLimit {
					t.Errorf("the sends took %v, want %v", ts[len(ts)-1].Sub(ts[0]), retryLimit)
				}
				if l := logs.get(); len(l) != 1 || !strings.Contains(l[0], tt.code) {
					t.Errorf("log lines %q, want one line with %s", l, tt.code)
				}
				s.push(one(1, 2, 2))
				s.close()
				wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, one(1, 2, 2)})
			})
		})
	}
	t.Run("LIMIT_EXCEEDED sends again after 50ms", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(n int, _ []ctrl.Contact) error {
				if n == 1 {
					return errLimit
				}
				return nil
			}}
			s := newTouchSender(f, (&logLines{}).add)
			s.push(one(0, 5, 6))
			time.Sleep(time.Second)
			s.close()
			lists, times := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 5, 6), one(0, 5, 6)})
			if len(times) == 3 && times[2].Sub(times[1]) != limitRetry {
				t.Errorf("the second send came after %v, want %v", times[2].Sub(times[1]), limitRetry)
			}
		})
	})
	t.Run("close during BUSY returns at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(int, []ctrl.Contact) error { return errBusy }}
			var logs logLines
			s := newTouchSender(f, logs.add)
			s.push(one(0, 5, 6))
			time.Sleep(time.Second)
			start := time.Now()
			s.close()
			if d := time.Since(start); d != 0 {
				t.Errorf("close returned after %v, want at once", d)
			}
			if l := logs.get(); len(l) != 0 {
				t.Errorf("log lines %q, want none after close", l)
			}
		})
	})
	t.Run("a refusal after a contact sends the empty list once and stops", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(_ int, list []ctrl.Contact) error {
				if slices.Equal(list, one(0, 7, 8)) {
					return errInvalid
				}
				return nil
			}}
			var logs logLines
			s := newTouchSender(f, logs.add)
			s.push(one(0, 5, 6))
			time.Sleep(time.Second)
			s.push(one(0, 7, 8))
			time.Sleep(time.Second)
			s.push(one(0, 9, 9))
			time.Sleep(time.Second)
			if !f.isClosed() {
				t.Error("the sender kept the connection open after lifting contacts on a refusal")
			}
			s.close()
			lists, _ := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 5, 6), one(0, 7, 8), none})
			wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, one(0, 5, 6), none})
			l := logs.get()
			if len(l) != 1 || !strings.Contains(l[0], "INVALID_ARGUMENT") || !strings.Contains(l[0], "rest of the session") {
				t.Errorf("log lines %q, want one line with the error", l)
			}
		})
	})
	t.Run("a refusal without a contact sends nothing more", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(_ int, list []ctrl.Contact) error {
				if len(list) > 0 {
					return errInvalid
				}
				return nil
			}}
			var logs logLines
			s := newTouchSender(f, logs.add)
			s.push(one(0, 5, 6))
			time.Sleep(time.Second)
			s.push(one(0, 7, 8))
			time.Sleep(time.Second)
			s.close()
			lists, _ := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 5, 6)})
			if l := logs.get(); len(l) != 1 || !strings.Contains(l[0], "INVALID_ARGUMENT") {
				t.Errorf("log lines %q, want one line with the error", l)
			}
		})
	})
	t.Run("a timeout closes the connection and sends nothing more", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{reply: func(_ int, list []ctrl.Contact) error {
				if slices.Equal(list, one(0, 7, 8)) {
					return errTimeout
				}
				return nil
			}}
			var logs logLines
			s := newTouchSender(f, logs.add)
			s.push(one(0, 5, 6))
			time.Sleep(time.Second)
			s.push(one(0, 7, 8))
			time.Sleep(time.Second)
			if !f.isClosed() {
				t.Error("the sender kept the connection open after a timeout")
			}
			s.push(one(0, 9, 9))
			time.Sleep(time.Second)
			s.close()
			lists, _ := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 5, 6), one(0, 7, 8)})
			if l := logs.get(); len(l) != 1 || !strings.Contains(l[0], "timeout") {
				t.Errorf("log lines %q, want one line with the timeout", l)
			}
		})
	})
	t.Run("a burst of 1000 moves sends the last list", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			s := newTouchSender(f, (&logLines{}).add)
			for i := range 1000 {
				s.push(one(0, int32(i), 0))
			}
			s.close()
			got := f.got()
			if len(got) == 0 {
				t.Fatal("accepted no list")
			}
			wantList(t, "last accepted", got[len(got)-1], one(0, 999, 0))
		})
	})
	t.Run("1000 moves in one second stay at 240 lists each second", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			s := newTouchSender(f, (&logLines{}).add)
			for i := range 1000 {
				s.push(one(0, int32(i), 0))
				time.Sleep(time.Millisecond)
			}
			s.close()
			lists, times := f.sent()
			if n := maxInOneSecond(times); n > 240 {
				t.Errorf("%d lists in one second, want at most 240", n)
			}
			if len(lists) < 100 {
				t.Errorf("sent %d lists in one second, want at least 100", len(lists))
			}
			got := f.got()
			wantList(t, "last accepted", got[len(got)-1], one(0, 999, 0))
		})
	})
	t.Run("the moves of the same contacts merge while a send waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			f := &fakeToucher{reply: gate(release)}
			s := newTouchSender(f, (&logLines{}).add)
			synctest.Wait()
			s.push(one(0, 1, 1))
			s.push(one(0, 2, 2))
			s.push(one(0, 3, 3))
			close(release)
			time.Sleep(time.Second)
			s.close()
			lists, _ := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none, one(0, 3, 3)})
		})
	})
	t.Run("a tap during a send reaches the sandbox", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Each request takes 20 ms. A second finger goes down and up in 10 ms.
			f := &fakeToucher{reply: func(int, []ctrl.Contact) error {
				time.Sleep(20 * time.Millisecond)
				return nil
			}}
			s := newTouchSender(f, (&logLines{}).add)
			a, ab := one(0, 1, 1), []ctrl.Contact{{ID: 0, X: 1, Y: 1}, {ID: 1, X: 9, Y: 9}}
			s.push(a)
			time.Sleep(time.Millisecond)
			s.push(ab)
			time.Sleep(10 * time.Millisecond)
			s.push(a)
			time.Sleep(time.Second)
			s.close()
			wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, a, ab, a})
		})
	})
	t.Run("the queue holds 32 lists and logs one line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			f := &fakeToucher{reply: gate(release)}
			var logs logLines
			s := newTouchSender(f, logs.add)
			synctest.Wait()
			// Each list has another contact ID, so no list merges.
			for i := range 40 {
				s.push(one(uint32(i), 0, 0))
			}
			close(release)
			time.Sleep(time.Second)
			s.close()
			want := [][]ctrl.Contact{none}
			for i := range maxQueued - 1 {
				want = append(want, one(uint32(i), 0, 0))
			}
			want = append(want, one(39, 0, 0))
			lists, _ := f.sent()
			wantLists(t, "sent", lists, want)
			if l := logs.get(); len(l) != 1 {
				t.Errorf("log lines %q, want one", l)
			}
		})
	})
	t.Run("close of a stuck connection returns after the wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{stuck: true}
			var logs logLines
			s := newTouchSender(f, logs.add)
			s.push(one(0, 1, 1))
			synctest.Wait()
			start := time.Now()
			s.close()
			if d := time.Since(start); d != closeWait {
				t.Errorf("close returned after %v, want %v", d, closeWait)
			}
			if l := logs.get(); len(l) != 0 {
				t.Errorf("log lines %q, want none after close", l)
			}
		})
	})
	t.Run("a close sends the newest list before older waiting lists", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Each request takes 120 ms, so 20 waiting lists need more than
			// closeWait. A finger is down until the empty list at the close.
			f := &fakeToucher{reply: func(int, []ctrl.Contact) error {
				time.Sleep(120 * time.Millisecond)
				return nil
			}}
			s := newTouchSender(f, (&logLines{}).add)
			synctest.Wait()
			for i := range 20 {
				s.push(one(uint32(i), 1, 1))
			}
			s.push(none)
			start := time.Now()
			s.close()
			if d := time.Since(start); d >= closeWait {
				t.Errorf("close returned after %v, want less than %v", d, closeWait)
			}
			got := f.got()
			if len(got) == 0 {
				t.Fatal("the sandbox accepted no list")
			}
			wantList(t, "last accepted", got[len(got)-1], none)
		})
	})
	t.Run("a close does not cut the wait after LIMIT_EXCEEDED", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a := one(0, 5, 6)
			limited := false // only the goroutine of the sender calls reply
			f := &fakeToucher{reply: func(_ int, list []ctrl.Contact) error {
				if slices.Equal(list, a) && !limited {
					limited = true
					return errLimit
				}
				return nil
			}}
			s := newTouchSender(f, (&logLines{}).add)
			s.push(a)
			s.close()
			got := f.got()
			if len(got) == 0 {
				t.Fatal("the sandbox accepted no list")
			}
			wantList(t, "last accepted", got[len(got)-1], a)
		})
	})
	t.Run("take compacts the queue without drifting its backing array", func(t *testing.T) {
		s := &touchSender{wake: make(chan struct{}, 1), quit: make(chan struct{})}
		for i := range 200 {
			s.push(one(uint32(i), 1, 2))
			s.push(one(uint32(i+1000), 3, 4))
			if _, ok := s.take(); !ok {
				t.Fatalf("iter %d: first take failed", i)
			}
			if _, ok := s.take(); !ok {
				t.Fatalf("iter %d: second take failed", i)
			}
		}
		if cap(s.queue) > maxQueued {
			t.Errorf("queue cap = %d, want at most %d", cap(s.queue), maxQueued)
		}
	})
}

// touchApp returns an app with a frame of 100 x 50 pixels in a window of 300 x 200
// pixels. When f is not nil, the app has -control and a touch sender on f. The
// session is not started, so its queue holds each RFB message that the app sends.
func touchApp(t *testing.T, f *fakeToucher) *app {
	t.Helper()
	s, _, _ := connect(t, 100, 50)
	a := &app{s: s, host: &fakeHost{}, win: &fakeWindow{}, iw: 100, ih: 50, pw: 300, ph: 200, scale: 1.5}
	if f != nil {
		a.cfg.control = "sandbox.sock"
		a.touch = newTouchSender(f, (&logLines{}).add)
	}
	return a
}

// touchEvent returns a TouchEvent of the touch id.
func touchEvent(id ggwd.TouchID, phase ggwd.TouchPhase, x, y float64) ggwd.TouchEvent {
	return ggwd.TouchEvent{ID: id, Phase: phase, X: x, Y: y}
}

func TestTouchNoDoubleInput(t *testing.T) {
	t.Run("the window options ask for touch events with -control only", func(t *testing.T) {
		if !runOptions(config{control: "sandbox.sock"}).Windows.TouchEvents {
			t.Error("TouchEvents = false with -control, want true")
		}
		if runOptions(config{}).Windows.TouchEvents {
			t.Error("TouchEvents = true without -control, want false")
		}
	})
	t.Run("a touch makes no RFB message", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			a := touchApp(t, f)
			a.HandleEvent(touchEvent(3, ggwd.TouchPhaseBegan, 0, 17))
			time.Sleep(time.Second) // the sender sends the list after its interval
			a.HandleEvent(touchEvent(3, ggwd.TouchPhaseMoved, 299/1.5, 174/1.5))
			time.Sleep(time.Second)
			a.HandleEvent(touchEvent(3, ggwd.TouchPhaseEnded, 299/1.5, 174/1.5))
			a.touch.close()
			if n := len(a.s.out); n != 0 {
				t.Errorf("RFB messages queued = %d, want 0", n)
			}
			wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, one(0, 0, 0), one(0, ctrl.MaxCoordinate, ctrl.MaxCoordinate), none})
			a.s.close()
		})
	})
	t.Run("without -control a touch sends nothing", func(t *testing.T) {
		a := touchApp(t, nil)
		a.HandleEvent(touchEvent(3, ggwd.TouchPhaseBegan, 10, 20))
		a.HandleEvent(touchEvent(3, ggwd.TouchPhaseEnded, 10, 20))
		if n := len(a.s.out); n != 0 {
			t.Errorf("RFB messages queued = %d, want 0", n)
		}
		a.s.close()
	})
}

func TestTouchBorder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeToucher{}
		a := touchApp(t, f)
		// Touch 1 starts on the bar above the frame, and so has no contact.
		a.HandleEvent(touchEvent(1, ggwd.TouchPhaseBegan, 10, 2))
		time.Sleep(time.Second)
		a.HandleEvent(touchEvent(1, ggwd.TouchPhaseMoved, 10, 20))
		time.Sleep(time.Second)
		a.HandleEvent(touchEvent(1, ggwd.TouchPhaseEnded, 10, 20))
		time.Sleep(time.Second)
		// Touch 2 starts on the frame and moves onto the bar, where it stays at the edge.
		a.HandleEvent(touchEvent(2, ggwd.TouchPhaseBegan, 10, 20))
		time.Sleep(time.Second)
		a.HandleEvent(touchEvent(2, ggwd.TouchPhaseMoved, 10, 2))
		time.Sleep(time.Second)
		a.HandleEvent(touchEvent(2, ggwd.TouchPhaseEnded, 10, 2))
		a.touch.close()
		x, y, _ := a.touchPos(10, 20)
		wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, one(0, x, y), one(0, x, 0), none})
		a.s.close()
	})
}

func TestTouchLift(t *testing.T) {
	t.Run("a focus loss sends an empty list", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			a := touchApp(t, f)
			a.HandleEvent(touchEvent(1, ggwd.TouchPhaseBegan, 10, 20))
			a.HandleEvent(touchEvent(2, ggwd.TouchPhaseBegan, 20, 30))
			time.Sleep(time.Second)
			a.HandleEvent(ggwd.FocusEvent{Focused: false})
			time.Sleep(time.Second)
			got := f.got()
			wantList(t, "last accepted", got[len(got)-1], none)
			a.HandleEvent(touchEvent(1, ggwd.TouchPhaseMoved, 50, 50))
			a.HandleEvent(touchEvent(1, ggwd.TouchPhaseEnded, 50, 50))
			a.touch.close()
			if after := f.got(); len(after) != len(got) {
				t.Errorf("the lifted touches sent %d more lists, want none", len(after)-len(got))
			}
			a.s.close()
		})
	})
	t.Run("a close sends an empty list", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			a := touchApp(t, f)
			a.HandleEvent(touchEvent(1, ggwd.TouchPhaseBegan, 10, 20))
			// The sandbox takes the touch before the close.
			time.Sleep(time.Second)
			a.HandleEvent(ggwd.ClosedEvent{})
			a.touch.close()
			x, y, _ := a.touchPos(10, 20)
			wantLists(t, "accepted", f.got(), [][]ctrl.Contact{none, one(0, x, y), none})
		})
	})
	t.Run("a close without a touch sends only the first empty list", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeToucher{}
			a := touchApp(t, f)
			a.HandleEvent(ggwd.ClosedEvent{})
			a.touch.close()
			lists, _ := f.sent()
			wantLists(t, "sent", lists, [][]ctrl.Contact{none})
		})
	})
}
