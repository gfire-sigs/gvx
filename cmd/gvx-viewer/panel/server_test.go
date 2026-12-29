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

package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// memory is a listener without a socket, so a test in a synctest bubble can use it.
type memory struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

// Accept returns the next connection of dial.
func (l *memory) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close ends the listener.
func (l *memory) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr returns the address in the header Host.
func (l *memory) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000} }

// dial connects to the listener.
func (l *memory) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// panelBench is a complete panel with a fake guest, inside a synctest bubble. The test
// is its browser.
type panelBench struct {
	*bench
	l      *memory
	web    *http.Client
	viewer io.Closer  // the other end of stdin
	result chan error // gets the result of serve

	mu      sync.Mutex
	address string // from the call of show
	cleaned int    // the calls of clean
}

// testPlace is the place of the window in the tests.
var testPlace = Rect{X: -1354, Y: 148, W: 360, H: 800}

// newPanel starts a panel for the server s. place moves the window, and showErr is the
// error of the browser.
func newPanel(t *testing.T, s *fakeServer, place func(context.Context, string), showErr error) *panelBench {
	p := &panelBench{
		bench: &bench{t: t, s: s, dir: t.TempDir()}, result: make(chan error, 1),
		l: &memory{conns: make(chan net.Conn), closed: make(chan struct{})},
	}
	transport := &http.Transport{DialContext: p.l.dial}
	p.web = &http.Client{Transport: transport}
	w := newSite(testPlace, place)
	p.Runner = Start(s.dial, p.dir, w.changed)
	w.use(p.Runner)
	stdin, viewer := io.Pipe()
	p.viewer = viewer
	show := func(address string) (func(), error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.address = address
		return func() { p.mu.Lock(); p.cleaned++; p.mu.Unlock() }, showErr
	}
	go func() { p.result <- serve(w, p.l, stdin, show) }()
	t.Cleanup(func() {
		viewer.Close()
		p.wait(time.Hour)
		transport.CloseIdleConnections()
	})
	p.wait(0)
	return p
}

// ticket returns the key in the address of the page.
func (p *panelBench) ticket() string {
	p.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	key, ok := strings.CutPrefix(p.address, "http://127.0.0.1:4000/#")
	if !ok || len(key) < 26 {
		p.t.Fatalf("the address of the page is %q", p.address)
	}
	return key
}

// send sends one request with the key.
func (p *panelBench) send(ctx context.Context, method, path, key, body string) *http.Response {
	p.t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:4000"+path, strings.NewReader(body))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := p.web.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	return res
}

// press presses a button. fields are more members of the JSON object.
func (p *panelBench) press(key, button, fields string) {
	p.t.Helper()
	res := p.send(p.t.Context(), http.MethodPost, "/press", key, fmt.Sprintf(`{"button":%q%s}`, button, fields))
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		p.t.Errorf("the press on %q gives the code %d", button, res.StatusCode)
	}
	p.wait(0)
}

// over reports whether serve returned, and its error.
func (p *panelBench) over() (bool, error) {
	select {
	case err := <-p.result:
		p.result <- err
		return true, err
	default:
		return false, nil
	}
}

// ends verifies that the panel runs until the time d from now, and that serve then returns
// an error with the text want. The connections can take endLimit to end.
func (p *panelBench) ends(d time.Duration, want string) {
	p.t.Helper()
	if d > 0 {
		p.wait(d - time.Millisecond)
		if over, _ := p.over(); over {
			p.t.Errorf("the panel ended before %v", d)
		}
	}
	p.wait(endLimit)
	over, err := p.over()
	if !over {
		p.t.Fatalf("the panel runs after %v", d)
	}
	if got := fmt.Sprint(err); got != want && !(err == nil && want == "") {
		p.t.Errorf("the panel gives the error %v, want %q", err, want)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cleaned != 1 {
		p.t.Errorf("the start page was removed %d times, want 1", p.cleaned)
	}
}

// shown is one line of the view as the page reads it.
type shown struct {
	Mode, State, Status, File, Record, Sandbox, Profile, Posture, Route, Key, Title string

	On            []string
	Began, Report time.Time
	Played        int
	At            *Rect
	End           bool
	Microphone    bool
}

// stream is the reply to one request for the view.
type stream struct {
	leave context.CancelFunc // ends the connection, as a browser does it for a closed window

	mu    sync.Mutex
	lines []shown
	err   error // the end of the reply
}

// follow asks for the view.
func (p *panelBench) follow(key string) *stream {
	p.t.Helper()
	ctx, leave := context.WithCancel(p.t.Context())
	res := p.send(ctx, http.MethodGet, "/view", key, "")
	if res.StatusCode != http.StatusOK {
		p.t.Fatalf("the view gives the code %d", res.StatusCode)
	}
	f := &stream{leave: leave}
	go func() {
		defer res.Body.Close()
		d := json.NewDecoder(res.Body)
		d.DisallowUnknownFields()
		for {
			var line shown
			err := d.Decode(&line)
			f.mu.Lock()
			if err != nil {
				f.err = err
				f.mu.Unlock()
				return
			}
			f.lines = append(f.lines, line)
			f.mu.Unlock()
		}
	}()
	p.wait(0)
	return f
}

// take returns the lines since the last call.
func (f *stream) take() []shown {
	f.mu.Lock()
	defer f.mu.Unlock()
	lines := f.lines
	f.lines = nil
	return lines
}

// last returns the newest line, and none of the older ones comes again.
func (p *panelBench) last(f *stream) shown {
	p.t.Helper()
	lines := f.take()
	if len(lines) == 0 {
		p.t.Fatal("no new line of the view")
	}
	return lines[len(lines)-1]
}

// open opens the page and returns its view and its key.
func (p *panelBench) open() (*stream, string) {
	p.t.Helper()
	f := p.follow(p.ticket())
	key := p.last(f).Key
	if key == "" {
		p.t.Fatal("the first line of the view has no key")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cleaned != 1 {
		p.t.Errorf("after the first request, the start page was removed %d times, want 1", p.cleaned)
	}
	return f, key
}

// Each button runs the commands of its action, and the view shows the result.
func TestButtons(t *testing.T) {
	providers := func(place string) (list []string) {
		for _, p := range []string{"gps", "network"} {
			c := "cmd location providers "
			list = append(list, c+"remove-test-provider "+p, c+"add-test-provider "+p,
				c+"set-test-provider-enabled "+p+" true", c+"set-test-provider-location "+p+" --location "+place)
		}
		return list
	}
	fixed := "cmd window fixed-to-user-rotation "
	lock := "cmd window user-rotation "
	battery := "cmd battery set "
	for _, tt := range []struct {
		button, fields, status string
		want                   []string
	}{
		{"Power", "", "Power: done", []string{"input keyevent 26"}},
		{"Volume up", "", "Volume up: done", []string{"input keyevent 24"}},
		{"Volume down", "", "Volume down: done", []string{"input keyevent 25"}},
		{"Back", "", "Back: done", []string{"input keyevent 4"}},
		{"Home", "", "Home: done", []string{"input keyevent 3"}},
		{"Overview", "", "Overview: done", []string{"input keyevent 187"}},
		{"Rotate left", "", "Rotate left: done", []string{"dumpsys window displays", fixed + "enabled", lock + "lock 3"}},
		{"Rotate right", "", "Rotate right: done", []string{"dumpsys window displays", fixed + "enabled", lock + "lock 1"}},
		{"Automatic", "", "Automatic: done", []string{fixed + "default", lock + "free"}},
		{"Profile Default", "", "Profile: done", []string{"wm size reset", "wm density reset"}},
		{"Profile Phone", "", "Profile: done", []string{"wm size 1080x2400", "wm density 420"}},
		{"Profile Small phone", "", "Profile: done", []string{"wm size 720x1280", "wm density 320"}},
		{"Profile Tablet", "", "Profile: done", []string{"wm size 1600x2560", "wm density 320"}},
		{"Profile Foldable open", "", "Profile: done", []string{"wm size 2208x1840", "wm density 420"}},
		{"Set the location", `,"latitude":"37.5","longitude":"-127.25"`, "Location: done", providers("37.500000,-127.250000")},
		{"Set the location", `,"latitude":"37.5","longitude":""`, "Location: the longitude must be a number from -180 to 180", nil},
		{"Clear the location", "", "Location: done", []string{"cmd location providers remove-test-provider gps", "cmd location providers remove-test-provider network"}},
		{"Set the battery", `,"level":"37","charge":"Charging"`, "Battery: done", []string{battery + "level 37", battery + "status 2", battery + "ac 1", battery + "present 1"}},
		{"Set the battery", `,"level":"5","charge":"Discharging"`, "Battery: done", []string{battery + "level 5", battery + "status 3", "cmd battery unplug", battery + "present 1"}},
		{"Set the battery", `,"level":"0","charge":"Full"`, "Battery: the level must be a whole number from 1 to 100", nil},
		{"Reset the battery", "", "Battery: done", []string{"cmd battery reset"}},
		{"Set the thermal state", `,"thermal":"Severe"`, "Thermal state: done", []string{"cmd thermalservice override-status 3"}},
		{"Reset the thermal state", "", "Thermal state: done", []string{"cmd thermalservice reset"}},
		{"Set the network", `,"network":"UMTS"`, "Network: done", []string{"network 384000 384000 118ms", linkCall + "up", airplaneCall + "disable"}},
		{"Set the network", `,"network":"Airplane mode"`, "Network: done", []string{airplaneCall + "enable", linkCall + "down"}},
		{"Reset the network", "", "Network: done", []string{"network 0 0 0s", linkCall + "up", airplaneCall + "disable"}},
		{"Sandbox", "", "Pause: done", []string{pauseCall}},
	} {
		t.Run(tt.button+tt.fields, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPanel(t, newServer(), nil, nil)
				page, key := p.open()
				p.press(key, tt.button, tt.fields)
				p.requests(tt.want...)
				if got := p.last(page).Status; got != tt.status {
					t.Errorf("the status is %q, want %q", got, tt.status)
				}
			})
		})
	}
}

// The body of a request is the file of a route. The button Route ends it.
func TestSendRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		page, key := p.open()
		res := p.send(t.Context(), http.MethodPost, "/route?speed=5", key, "<gpx><trk><trkseg>"+
			`<trkpt lat="1" lon="0"><time>2026-01-02T03:04:05Z</time></trkpt><trkpt lat="1" lon="1"><time>2026-01-02T03:04:55Z</time></trkpt>`+
			`<trkpt lat="1" lon="2"><time>2026-01-02T04:04:05Z</time></trkpt></trkseg></trk></gpx>`)
		res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Errorf("the code is %d", res.StatusCode)
		}
		p.wait(0)
		if got := p.last(page); got.Route != "Stop" || slices.Contains(got.On, "location") || slices.Contains(got.On, "sandbox") {
			t.Errorf("while a route plays, the view is %+v", got)
		}
		p.s.take()
		p.wait(10*time.Second - time.Millisecond)
		p.requests()
		p.wait(time.Millisecond)
		p.requests(moves(1)...)
		if got := p.last(page); got.Played != 50 {
			t.Errorf("at the second place, the view is %+v", got)
		}
		p.press(key, "Route", "")
		if got := p.last(page); got.Status != "Route: done" || got.Route != "Play a route" {
			t.Errorf("after the press, the view is %+v", got)
		}
		p.press(key, "Route", "")
		p.requests()
	})
}

// The view has the state of the guest, the texts of the buttons, and the file of the last
// action.
func TestView(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.boot = "\n"
		p := newPanel(t, s, nil, nil)
		page := p.follow(p.ticket())
		see := func(when string, want shown) {
			t.Helper()
			got := p.last(page)
			got.Key, got.At = "", nil
			if a, b := fmt.Sprintf("%+v", got), fmt.Sprintf("%+v", want); a != b {
				t.Errorf("%s, the view is\n%s, want\n%s", when, a, b)
			}
		}
		all := []string{"keys", "rotation", "screenshot", "record", "microphone", "profile", "location", "route", "battery", "heat", "network", "report", "sandbox"}
		ready := shown{Mode: "ready", Record: "Record", Route: "Play a route", Sandbox: "Pause", On: all}
		see("at the start", shown{Mode: "starting", State: "Android starts", Record: "Record", Route: "Play a route", Sandbox: "Pause", On: []string{"sandbox"}})
		s.setBoot("1\n")
		p.wait(time.Second)
		see("after the boot", ready)

		file := name("screenshot-", ".png")
		p.Screenshot()
		p.wait(0)
		taken := ready
		taken.File = filepath.Join(p.dir, file)
		taken.Status = "Screenshot: " + taken.File
		see("after a screenshot", taken)

		p.Record()
		began := time.Now()
		p.wait(time.Second)
		records := taken
		records.Record, records.Began, records.On = "Stop", began, all[:len(all)-1]
		got := p.last(page)
		if !got.Began.Equal(began) || got.Record != "Stop" || !slices.Equal(got.On, records.On) {
			t.Errorf("during a recording, the view is\n%+v, want\n%+v", got, records)
		}
		p.Record()
		p.wait(0)
		page.take()

		p.Sandbox()
		p.wait(0)
		if got := p.last(page); got.Mode != "paused" || got.Sandbox != "Continue" || !slices.Equal(got.On, []string{"sandbox"}) {
			t.Errorf("during a pause, the view is\n%+v", got)
		}
		s.stop()
		p.Sandbox()
		p.wait(0)
		if got := p.last(page); got.Mode != "lost" || got.State != "ctrl: connect: connection refused" || len(got.On) != 0 {
			t.Errorf("without a server, the view is\n%+v", got)
		}
	})
}

// During a pause, the runner reads the state each second. The page gets a line only when the view
// changes. A browser can stop a hidden page, and many lines would then wait for it.
func TestQuietView(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		p := newPanel(t, s, nil, nil)
		page, key := p.open()
		p.press(key, "Sandbox", "")
		if got := p.last(page).Mode; got != "paused" {
			t.Errorf("after the pause, the mode is %q", got)
		}
		p.wait(time.Minute)
		if n := len(page.take()); n != 0 {
			t.Errorf("the page got %d lines in a minute without a change", n)
		}
		s.setPaused(false)
		p.wait(time.Second)
		if got := p.last(page).Mode; got != "ready" {
			t.Errorf("after the pause ended, the mode is %q", got)
		}
	})
}

// The first request of the page uses the ticket in the address, one time. Its reply has the
// key and the place of the window. The place comes after the move of the window.
func TestFirstLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		page := p.follow(p.ticket())
		lines := page.take()
		if len(lines) != 1 || lines[0].Key == "" || lines[0].At == nil || *lines[0].At != testPlace || lines[0].Title != "" {
			t.Fatalf("the first lines are %+v", lines)
		}
		again := p.follow(lines[0].Key)
		if got := again.take(); len(got) != 1 || got[0].Key != "" || got[0].At != nil || got[0].Title != "" {
			t.Errorf("the lines of a second request are %+v", got)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		var title string
		moved := make(chan struct{})
		p := newPanel(t, newServer(), func(ctx context.Context, s string) {
			title = s
			select {
			case <-moved:
			case <-ctx.Done():
			}
		}, nil)
		page := p.follow(p.ticket())
		lines := page.take()
		if len(lines) != 1 || lines[0].Key == "" || lines[0].At != nil || len(lines[0].Title) < 20 || lines[0].Title != title {
			t.Fatalf("the lines before the move of %q are %+v", title, lines)
		}
		close(moved)
		p.wait(0)
		if got := page.take(); len(got) != 1 || got[0].Key != "" || got[0].At == nil || *got[0].At != testPlace || got[0].Title != "" {
			t.Errorf("the lines after the move are %+v", got)
		}
	})
}

func TestTicketStopsStartupTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSite(testPlace, nil)
		s.r = &Runner{done: make(chan struct{})}
		s.left = time.NewTimer(startLimit)
		defer s.left.Stop()
		req := httptest.NewRequest(http.MethodGet, "/view", nil)
		req.Header.Set("Authorization", "Bearer "+s.ticket)
		if !s.first(req) {
			t.Fatal("the site refused its first ticket")
		}

		// Pause the first request before it writes its view. Startup is already complete.
		<-s.came
		time.Sleep(startLimit)
		select {
		case <-s.left.C:
			t.Fatal("startup expired after the first view was accepted")
		default:
		}

		s.count(-1)
		began := time.Now()
		<-s.left.C
		if got := time.Since(began); got != reloadTime {
			t.Errorf("after disconnect the timer fired at %v, want %v", got, reloadTime)
		}
	})
}

func TestPlacementCancellation(t *testing.T) {
	for _, stop := range []string{"disconnect", "viewer shutdown"} {
		t.Run(stop, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				finished := make(chan struct{})
				release := make(chan struct{})
				defer close(release)
				p := newPanel(t, newServer(), func(ctx context.Context, _ string) {
					select {
					case <-ctx.Done():
						close(finished)
					case <-release:
					}
				}, nil)
				page, _ := p.open()
				if stop == "disconnect" {
					page.leave()
				} else {
					p.viewer.Close()
				}
				p.wait(0)
				select {
				case <-finished:
				default:
					t.Fatal("window placement was not canceled")
				}
				if stop == "disconnect" {
					p.ends(reloadTime, "")
				} else if !p.last(page).End {
					t.Error("the page got no end")
				}
			})
		})
	}
}

// The site refuses each request without the key, and such a request has no effect.
func TestRefusals(t *testing.T) {
	const home, host = `{"button":"Home"}`, "127.0.0.1:4000"
	const points = `<gpx><wpt lat="1" lon="2"/></gpx>`
	for _, tt := range []struct {
		name, method, path, host, key, body string
		want                                int
	}{
		{"a good press", http.MethodPost, "/press", host, "KEY", home, http.StatusNoContent},
		{"a press without a key", http.MethodPost, "/press", host, "", home, http.StatusForbidden},
		{"a press with a wrong key", http.MethodPost, "/press", host, "wrong", home, http.StatusForbidden},
		{"a press with the ticket", http.MethodPost, "/press", host, "TICKET", home, http.StatusForbidden},
		{"a view without a key", http.MethodGet, "/view", host, "", "", http.StatusForbidden},
		{"a view with a wrong key", http.MethodGet, "/view", host, "wrong", "", http.StatusForbidden},
		{"a view with the used ticket", http.MethodGet, "/view", host, "TICKET", "", http.StatusForbidden},
		{"a press for another host", http.MethodPost, "/press", "example.com:4000", "KEY", home, http.StatusForbidden},
		{"a file for another host", http.MethodGet, "/", "localhost:4000", "", "", http.StatusForbidden},
		{"another method", http.MethodGet, "/press", host, "KEY", "", http.StatusNotFound},
		{"an unknown button", http.MethodPost, "/press", host, "KEY", `{"button":"Off"}`, http.StatusBadRequest},
		{"an unknown charge", http.MethodPost, "/press", host, "KEY", `{"button":"Set the battery","level":"5","charge":"Half"}`, http.StatusBadRequest},
		{"a missing charge", http.MethodPost, "/press", host, "KEY", `{"button":"Set the battery","level":"5"}`, http.StatusBadRequest},
		{"a null charge", http.MethodPost, "/press", host, "KEY", `{"button":"Set the battery","level":"5","charge":null}`, http.StatusBadRequest},
		{"an unknown thermal state", http.MethodPost, "/press", host, "KEY", `{"button":"Set the thermal state","thermal":"Hot"}`, http.StatusBadRequest},
		{"an unknown network", http.MethodPost, "/press", host, "KEY", `{"button":"Set the network","network":"Fast"}`, http.StatusBadRequest},
		{"no thermal state", http.MethodPost, "/press", host, "KEY", `{"button":"Set the thermal state","thermal":""}`, http.StatusBadRequest},
		{"a route without a key", http.MethodPost, "/route?speed=1", host, "", points, http.StatusForbidden},
		{"a route for another host", http.MethodPost, "/route?speed=1", "example.com:4000", "KEY", points, http.StatusForbidden},
		{"a route with an unknown speed", http.MethodPost, "/route?speed=3", host, "KEY", points, http.StatusBadRequest},
		{"a route without a speed", http.MethodPost, "/route", host, "KEY", points, http.StatusBadRequest},
		{"a voice without a key", http.MethodPost, "/microphone", host, "", "ab", http.StatusForbidden},
		{"a voice for another host", http.MethodPost, "/microphone", "example.com:4000", "KEY", "ab", http.StatusForbidden},
		{"no JSON", http.MethodPost, "/press", host, "KEY", "Home", http.StatusBadRequest},
		{"trailing JSON", http.MethodPost, "/press", host, "KEY", home + home, http.StatusBadRequest},
		{"a long body", http.MethodPost, "/press", host, "KEY", `{"latitude":"` + strings.Repeat("1", pressBytes) + `","button":"Home"}`, http.StatusBadRequest},
		{"no file", http.MethodGet, "/server.go", host, "", "", http.StatusNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPanel(t, newServer(), nil, nil)
				ticket := p.ticket()
				_, key := p.open()
				req, err := http.NewRequestWithContext(t.Context(), tt.method, "http://"+host+tt.path, strings.NewReader(tt.body))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = tt.host
				if tt.method == http.MethodPost {
					req.Header.Set("Content-Type", "application/json")
				}
				if tt.key != "" {
					req.Header.Set("Authorization", "Bearer "+strings.NewReplacer("KEY", key, "TICKET", ticket).Replace(tt.key))
				}
				res, err := p.web.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				p.wait(0)
				if res.StatusCode != tt.want {
					t.Errorf("the code is %d, want %d", res.StatusCode, tt.want)
				}
				if tt.want == http.StatusNoContent {
					p.requests("input keyevent 3")
				} else {
					p.requests()
				}
			})
		})
	}
}

func TestBrowserRequestHeaders(t *testing.T) {
	const origin = "http://127.0.0.1:4000"
	for _, tt := range []struct {
		name, origin, fetchSite, contentType string
		want                                 int
	}{
		{"same origin", origin, "same-origin", "application/json", http.StatusNoContent},
		{"foreign origin", "https://example.test", "same-origin", "application/json", http.StatusForbidden},
		{"opaque origin", "null", "", "application/json", http.StatusForbidden},
		{"same site but different origin", "", "same-site", "application/json", http.StatusForbidden},
		{"cross-site fetch", origin, "cross-site", "application/json", http.StatusForbidden},
		{"missing content type", origin, "same-origin", "", http.StatusUnsupportedMediaType},
		{"text body", origin, "same-origin", "text/plain", http.StatusUnsupportedMediaType},
		{"JSON with charset", origin, "same-origin", "application/json; charset=utf-8", http.StatusNoContent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPanel(t, newServer(), nil, nil)
				_, key := p.open()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/press", strings.NewReader(`{"button":"Home"}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+key)
				for k, v := range map[string]string{"Origin": tt.origin, "Sec-Fetch-Site": tt.fetchSite, "Content-Type": tt.contentType} {
					if v != "" {
						req.Header.Set(k, v)
					}
				}
				res, err := p.web.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != tt.want {
					t.Errorf("the press returned %d, want %d", res.StatusCode, tt.want)
				}
				p.wait(0)
				if tt.want == http.StatusNoContent {
					p.requests("input keyevent 3")
				} else {
					p.requests()
				}
			})
		})
	}
}

// Another site cannot send a route or a voice.
func TestForeignRequest(t *testing.T) {
	for _, path := range []string{"/route?speed=1", "/microphone"} {
		synctest.Test(t, func(t *testing.T) {
			p := newPanel(t, newServer(), nil, nil)
			_, key := p.open()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:4000"+path, strings.NewReader("no route"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("Origin", "https://example.test")
			res, err := p.web.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("the foreign request for %s returned %d, want 403", path, res.StatusCode)
			}
		})
	}
}

func TestForeignViewKeepsTicket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:4000/view", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+p.ticket())
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		res, err := p.web.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("the foreign view returned %d, want 403", res.StatusCode)
		}
		p.open()
	})
}

// The page loads only files of its server, and no other page can show it.
func TestFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		for path, want := range map[string]string{
			"/": "text/html; charset=utf-8", "/index.html": "text/html; charset=utf-8", "/panel.css": "text/css; charset=utf-8",
			"/panel.js": "text/javascript; charset=utf-8", "/scene.js": "text/javascript; charset=utf-8", "/icon.svg": "image/svg+xml",
			"/B612-Regular.woff2": "font/woff2", "/B612-Bold.woff2": "font/woff2", "/B612Mono-Regular.woff2": "font/woff2",
			"/OFL.txt": "text/plain; charset=utf-8",
		} {
			res := p.send(t.Context(), http.MethodGet, path, "", "")
			data, err := io.ReadAll(res.Body)
			res.Body.Close()
			if got := res.Header.Get("Content-Type"); res.StatusCode != http.StatusOK || err != nil || len(data) == 0 || got != want {
				t.Errorf("%s: the code is %d, the type is %q, and the size is %d (%v)", path, res.StatusCode, got, len(data), err)
			}
			for header, want := range map[string]string{
				"Content-Security-Policy": "default-src 'none'", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
				"Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
			} {
				if got := res.Header.Get(header); !strings.HasPrefix(got, want) {
					t.Errorf("%s: the header %s is %q", path, header, got)
				}
			}
		}
	})
}

// The panel ends 3 seconds after its window closed, and at once when the viewer ends. It
// first saves a recording. The page gets the end, so it can close its window.
func TestEnd(t *testing.T) {
	for _, tt := range []struct {
		name  string
		close bool // the user closes the window, else the viewer ends
		cat   fakeCommand
		after time.Duration
		want  string
	}{
		{name: "the window closes", close: true, after: reloadTime},
		{name: "the viewer ends"},
		{name: "the window closes, and the copy fails", close: true, cat: fails("cat: I/O error\n"), after: reloadTime, want: "Recording: cat: I/O error"},
		{name: "the viewer ends, and the copy fails", cat: fails("cat: I/O error\n"), want: "Recording: cat: I/O error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				if tt.cat != nil {
					s.commands["cat"] = tt.cat
				}
				p := newPanel(t, s, nil, nil)
				page, key := p.open()
				p.press(key, "Record", "")
				p.wait(time.Second)
				page.take()
				file := "recording-" + time.Now().Add(tt.after).Format("20060102-150405") + ".mp4"
				if tt.close {
					page.leave()
				} else {
					p.viewer.Close()
				}
				p.ends(tt.after, tt.want)
				if tt.cat == nil {
					p.requests(recordCall, copyCall, removeCall)
					p.files(map[string]string{file: movie})
				} else {
					p.requests(recordCall, copyCall)
					p.files(nil)
				}
				if !tt.close && !p.last(page).End {
					t.Error("the page got no end")
				}
			})
		})
	}
}

// The page of a panel that ends during a copy shows the copy until its end.
func TestSlowEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["cat"] = func(p *process) (int, string) { p.sleep(50 * time.Second); p.write(movie); return 0, "" }
		p := newPanel(t, s, nil, nil)
		page, key := p.open()
		p.press(key, "Record", "")
		p.wait(time.Second)
		p.viewer.Close()
		p.wait(time.Second)
		if got := p.last(page); got.End || got.Status != savingText || len(got.On) != 0 {
			t.Errorf("during the copy, the view is\n%+v", got)
		}
		p.ends(49*time.Second, "")
		if !p.last(page).End {
			t.Error("the page got no end")
		}
	})
}

// A reload of the page has 3 seconds. The page then uses its key again.
func TestReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		page, key := p.open()
		for range 3 {
			page.leave()
			p.wait(reloadTime - time.Millisecond)
			page = p.follow(key)
			p.press(key, "Home", "")
			p.requests("input keyevent 3")
			p.wait(time.Hour)
			if over, err := p.over(); over {
				t.Fatalf("the panel ended after a reload: %v", err)
			}
		}
		second := p.follow(key) // another window with the page
		page.leave()
		p.wait(time.Hour)
		if over, err := p.over(); over {
			t.Fatalf("the panel ended when one of two windows closed: %v", err)
		}
		second.leave()
		p.ends(reloadTime, "")
	})
}

// The viewer can end while the page reloads. The page then gets the end at once.
func TestEndDuringReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		page, key := p.open()
		page.leave()
		p.wait(time.Second)
		p.viewer.Close()
		p.wait(time.Second)
		if got := p.follow(key).take(); len(got) != 1 || !got[0].End {
			t.Errorf("the lines after the reload are %+v, want the end", got)
		}
		p.ends(0, "")
	})
}

// Without a page, the panel ends after 30 seconds. This is a failure, unless the viewer ended
// before.
func TestNoPage(t *testing.T) {
	t.Run("no browser starts", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newPanel(t, newServer(), nil, errors.New("start a browser: no such file"))
			if over, err := p.over(); !over || fmt.Sprint(err) != "start a browser: no such file" {
				t.Errorf("the panel ended: %v, with the error %v", over, err)
			}
		})
	})
	t.Run("the browser shows no page", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			newPanel(t, newServer(), nil, nil).ends(startLimit, "no browser showed the page in 30 s")
		})
	})
	t.Run("the viewer ends first", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newPanel(t, newServer(), nil, nil)
			p.viewer.Close()
			p.ends(startLimit, "")
		})
	})
	t.Run("the page comes after the end of the viewer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := newPanel(t, newServer(), nil, nil)
			p.viewer.Close()
			p.wait(10 * time.Second)
			if !p.last(p.follow(p.ticket())).End {
				t.Error("the page got no end")
			}
			p.ends(0, "")
		})
	})
}

// A page that reads nothing does not hold the panel after the end of the viewer.
func TestFrozenPage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPanel(t, newServer(), nil, nil)
		c, err := p.l.dial(t.Context(), "", "")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET /view HTTP/1.1\r\nHost: 127.0.0.1:4000\r\nAuthorization: Bearer %s\r\n\r\n", p.ticket())
		p.viewer.Close()
		p.ends(netLimit, "")
	})
}

// A connection that sends nothing more ends. Each user of the computer can open one.
func TestQuietConnection(t *testing.T) {
	for _, tt := range []struct {
		name, text string
		wait       time.Duration // the time until the client reads
	}{
		{"no request", "", 0},
		{"a part of a press", "POST /press HTTP/1.1\r\nHost: 127.0.0.1:4000\r\nContent-Length: 9\r\n\r\n{", 0},
		{"one file", "GET / HTTP/1.1\r\nHost: 127.0.0.1:4000\r\n\r\n", 0},
		{"a file without a reader", "GET / HTTP/1.1\r\nHost: 127.0.0.1:4000\r\n\r\n", netLimit + time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPanel(t, newServer(), nil, nil)
				c, err := p.l.dial(t.Context(), "", "")
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				began := time.Now()
				go io.WriteString(c, tt.text)
				time.Sleep(tt.wait)
				io.Copy(io.Discard, c)
				if d := time.Since(began); d > netLimit+time.Second {
					t.Errorf("the connection was open for %v, want at most %v", d, netLimit)
				}
			})
		})
	}
}
