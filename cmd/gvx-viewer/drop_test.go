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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/drop"
)

// droppedFiles is the file system of ggwd for a drop of the files.
type droppedFiles []string

// Open opens a file. Only a dropped file has a path on this computer.
func (d droppedFiles) Open(name string) (fs.File, error) {
	m := fstest.MapFS{}
	for _, f := range d {
		m[f] = &fstest.MapFile{Data: []byte(f)}
	}
	f, err := m.Open(name)
	if err != nil || m[name] == nil {
		return f, err
	}
	return droppedFile{f}, nil
}

type droppedFile struct{ fs.File }

func (droppedFile) AbsPath() string { return `C:\folder` }

// The viewer takes a drop only with -android and without -snapshot, and only for an
// Android guest.
func TestViewerDrop(t *testing.T) {
	const title = "gvx-viewer: test"
	for _, tt := range []struct {
		name    string
		args    []string
		getprop func() (string, error)
		imports []time.Duration
		title   string
	}{
		{"with -android", []string{"-android"}, nil, each(time.Second, time.Second), title + ": 1 of 1 files arrived"},
		{"without -android", nil, nil, nil, title},
		{"with -snapshot", []string{"-android", "-snapshot", "out.png"}, nil, nil, title},
		{"not Android", []string{"-android"}, func() (string, error) { return "", errNotFound }, nil, title + ": The guest is not Android"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &fakeDesktop{g: &fakeGuest{getprop: tt.getprop}, panel: (&panelStarts{}).start}
				d.run = func(d *fakeDesktop, _ ggwd.Handler) {
					time.Sleep(time.Second)
					d.events <- ggwd.DropEvent{Files: droppedFiles{"note.txt"}}
					time.Sleep(time.Second)
				}
				_, stderr, _ := d.start(t, tt.args...)
				d.g.wantTimes(t, "import", tt.imports)
				d.g.wantTimes(t, "sh", tt.imports)
				// Two cleanup commands, the import, and the script have one connection each.
				want := slices.Repeat([]string{ctrl.CapExec + " " + ctrl.CapImport}, 4*len(tt.imports))
				got := slices.DeleteFunc(d.g.connections(), func(c string) bool {
					return slices.Contains([]string{"screen", ctrl.CapTouch, ctrl.CapExec}, c)
				})
				if !slices.Equal(got, want) {
					t.Errorf("the connections of the drop have the capabilities %q, want %q", got, want)
				}
				if got := d.host.win.titles; got[len(got)-1] != tt.title {
					t.Errorf("the titles are %q, want the last one %q; stderr: %q", got, tt.title, stderr)
				}
			})
		})
	}
}

// The title shows the newest message. When its source has no message any more, the title
// shows the one before it.
func TestTitleOrder(t *testing.T) {
	const title = "gvx-viewer: test"
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGuest{}
		since := func() time.Duration { return time.Since(g.start) }
		g.logcat = func(run int, _ io.Writer, end <-chan struct{}) int {
			if run == 0 {
				time.Sleep(3*time.Second - since())
				return 0
			}
			<-end
			return 0
		}
		g.getprop = func() (string, error) {
			if d := since(); d > 3*time.Second && d < 6*time.Second {
				return "", errPausedBy
			}
			return "1\n", nil
		}
		p := panelStarts{reason: "panel: no\x1b window"}
		d := &fakeDesktop{g: g, panel: p.start}
		d.run = func(d *fakeDesktop, _ ggwd.Handler) {
			d.events <- ggwd.ResizeEvent{Width: 450, Height: 800} // the panel fails 1.3 s later
			time.Sleep(2 * time.Second)
			d.events <- ggwd.DropEvent{Files: droppedFiles{"a.txt"}}
			time.Sleep(6 * time.Second)
			d.events <- ggwd.DropEvent{Files: droppedFiles{"b\n"}}
			time.Sleep(time.Second)
		}
		code, stderr, _ := d.start(t, "-android")
		want := []string{
			title,
			title + ": panel: no window",
			title + ": 1 of 1 files arrived",
			title + ": Paused",
			title + ": 1 of 1 files arrived",
			title + ": panel: no window",
			title + ": 0 of 1 files arrived: b: the name is invalid, reserved, or longer than 240 bytes",
		}
		if got := slices.Compact(slices.Clone(d.host.win.titles)); code != 0 || !slices.Equal(got, want) {
			t.Errorf("the code is %d and the titles are %q, want 0 and %q; stderr: %q", code, got, want, stderr)
		}
	})
}

// The result of a drop is the newest message, also when the drop before it has the same text.
func TestSameDropResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := guestApp(t, guestState{state: android.Ready, found: true})
		a.follow.wake = func() {}
		a.drops = drop.New(func(capabilities ...string) (drop.Conn, error) {
			return (&fakeGuest{}).dial(t.Context(), "", capabilities...)
		}, func() {})
		a.HandleEvent(ggwd.DropEvent{Files: droppedFiles{"a.txt"}})
		a.drops.Wait()
		a.onWake()
		a.follow.update(func(s *guestState) { s.message = "Paused" })
		a.onWake()
		a.HandleEvent(ggwd.DropEvent{Files: droppedFiles{"b.txt"}})
		a.drops.Wait()
		a.onWake() // one wake for all messages of the second drop
		result := "gvx-viewer: test: 1 of 1 files arrived"
		if got, want := a.win.(*fakeWindow).titles, []string{result, "gvx-viewer: test: Paused", result}; !slices.Equal(got, want) {
			t.Errorf("the titles are %q, want %q", got, want)
		}
	})
}

// A drop after the end of the session sends nothing, and the title keeps that end.
func TestDropAfterEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := guestApp(t, guestState{state: android.Ready, found: true})
		a.drops = drop.New(func(...string) (drop.Conn, error) {
			t.Error("the drop opened a connection")
			return nil, errRefused
		}, a.wake)
		a.s = liveSession(t, 0)
		a.s.fail(errors.New("the end"))
		a.onWake()
		a.HandleEvent(ggwd.DropEvent{Files: droppedFiles{"a.txt"}})
		a.drops.Wait()
		a.onWake()
		if got, want := a.win.(*fakeWindow).titles, []string{"gvx-viewer: disconnected: the end"}; !slices.Equal(got, want) {
			t.Errorf("the titles are %q, want %q", got, want)
		}
	})
}

// waitingConn is a connection with an import that ends only with its context.
type waitingConn struct {
	drop.Conn
	ended chan<- struct{}
}

func (c waitingConn) Import(ctx context.Context, _, _ string, _ int64, _ io.Reader) error {
	<-ctx.Done()
	close(c.ended)
	return context.Cause(ctx)
}

// The close event ends the import. The last work of the viewer after its loop comes later.
func TestCloseEventDuringDrop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := guestApp(t, guestState{state: android.Ready, found: true})
		ended := make(chan struct{})
		a.drops = drop.New(func(capabilities ...string) (drop.Conn, error) {
			c, err := (&fakeGuest{}).dial(t.Context(), "", capabilities...)
			return waitingConn{c, ended}, err
		}, func() {})
		a.HandleEvent(ggwd.DropEvent{Files: droppedFiles{"a.txt"}})
		synctest.Wait()
		a.HandleEvent(ggwd.ClosedEvent{})
		synctest.Wait()
		select {
		case <-ended:
		default:
			t.Error("the import runs after the close event")
		}
		if got, want := a.drops.Close(), "0 of 1 files arrived, then the window closed"; got != want {
			t.Errorf("the line is %q, want %q", got, want)
		}
	})
}

// wireCancel is the frame that ends a request.
const wireCancel = 7

// dropServer is a control server with an Android guest that is ready. It gives no reply to
// an import.
type dropServer struct {
	t         *testing.T
	following chan struct{} // closed after the client closes its first dumpsys connection
	importing chan struct{} // closed after the first data of an import
	ready     sync.Once

	mu       sync.Mutex
	requests []string  // the requests of a drop
	file     string    // the name of the import
	canceled time.Time // the end of the import by the client
}

// note adds a request of a drop.
func (s *dropServer) note(request string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, request)
}

// serve answers the requests of one connection.
func (s *dropServer) serve(c wireConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	expectBytes(s.t, c, []byte("GVX2"))
	if h, _, err := c.next(); err != nil || h.Type != wireHello {
		s.t.Errorf("the first frame has the type %d, error %v; want HELLO", h.Type, err)
		return
	}
	c.send(wireHello, 0, 0, `{"ok":true,"version":2,"capabilities":["exec","fs.import","input.touch"]}`)
	for {
		h, p, err := c.next()
		if err != nil {
			return
		}
		if h.Type != wireRequest {
			continue
		}
		if strings.Contains(p, "fs.import") {
			s.note("import")
			s.receive(c)
			return
		}
		c.send(wireResponse, 0, h.Stream, `{"ok":true}`)
		if strings.Contains(p, "dumpsys") {
			c.exit("    mRotation=0 a\n")
			if h, p, err := c.next(); err != io.EOF {
				s.t.Errorf("after the rotation answer came the frame %+v with %q, error %v; want the end of the connection", h, p, err)
				return
			}
			s.ready.Do(func() { close(s.following) })
			return
		}
		s.answer(c, p)
	}
}

// answer sends the output of the command of the request p. It notes the commands of a drop.
func (s *dropServer) answer(c wireConn, p string) {
	switch {
	case strings.Contains(p, "input.touch"):
	case strings.Contains(p, "getprop"):
		c.exit("1\n")
	case strings.Contains(p, "logcat"):
		c.next() // the end of the input
		c.exit("")
	default:
		var r struct{ Params struct{ Argv []string } }
		if err := json.Unmarshal([]byte(p), &r); err != nil {
			s.t.Errorf("the request %s: %v", p, err)
		}
		s.note(strings.Join(r.Params.Argv, " "))
		c.exit("")
	}
}

// receive reads the data of an import until the client ends it.
func (s *dropServer) receive(c wireConn) {
	first := true
	for {
		h, p, err := c.next()
		if err != nil {
			return
		}
		s.mu.Lock()
		switch {
		case h.Type == wireCancel:
			s.canceled = time.Now()
		case h.Type != wireData:
			s.t.Errorf("the client sent the frame %+v with %q during the import", h, p)
		case first:
			first = false
			s.file, _, _ = strings.Cut(p, "\x00") // the header of a tar stream starts with the name
			close(s.importing)
		}
		s.mu.Unlock()
	}
}

// The window closes during the import of the first of two files, while a second drop waits.
// The viewer ends the import, removes its temporary file, and sends nothing more.
func TestCloseDuringDrop(t *testing.T) {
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
	s := &dropServer{t: t, following: make(chan struct{}), importing: make(chan struct{})}
	var served sync.WaitGroup
	served.Go(func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			served.Go(func() { s.serve(wireConn{t, nc}) })
		}
	})

	d := &fakeDesktop{g: &fakeGuest{}, panel: (&panelStarts{}).start}
	var closed time.Time
	d.run = func(d *fakeDesktop, _ ggwd.Handler) {
		defer func() { closed = time.Now() }()
		// The follower asks for the rotation only after logcat starts. Wait for
		// that exchange to finish so closing cannot interrupt either handshake.
		select {
		case <-s.following:
		case <-time.After(10 * time.Second):
			t.Error("the follower did not finish its first rotation query in 10 s")
			return
		}
		d.events <- ggwd.DropEvent{Files: droppedFiles{"a.txt", "b.txt"}}
		select {
		case <-s.importing:
		case <-time.After(10 * time.Second):
			t.Error("no import in 10 s")
			return
		}
		d.events <- ggwd.DropEvent{Files: droppedFiles{"c.txt"}}
	}
	v := d.viewer(t)
	v.control = newViewer().control
	var stderr bytes.Buffer
	code := v.run([]string{"-connect", testLocal, "-control", path, "-android"}, &stderr)
	took := time.Since(closed)
	ln.Close()
	served.Wait()

	if want := "gvx-viewer: 0 of 2 files arrived, then the window closed\n"; code != 0 || stderr.String() != want {
		t.Errorf("the viewer gives the code %d and %q, want 0 and %q", code, stderr.String(), want)
	}
	// Tests with a synthetic clock prove the time limits of a close. This test uses a real
	// socket, so its limit only finds a viewer that hangs.
	if took > 15*time.Second {
		t.Errorf("the viewer ended %v after the close, want at most 15s", took)
	}
	if s.canceled.IsZero() {
		t.Error("the client did not send CANCEL for the import")
	} else if s.canceled.Before(closed) {
		t.Errorf("the client sent CANCEL at %v, want a time after the close at %v", s.canceled, closed)
	}
	clean := android.CleanImportsCommands()
	want := []string{
		strings.Join(clean[0], " "), strings.Join(clean[1], " "), "import",
		"rm -f /data/local/tmp/" + s.file + " /sdcard/Download/." + s.file,
	}
	if !slices.Equal(s.requests, want) {
		t.Errorf("the requests are %q, want %q", s.requests, want)
	}
}
