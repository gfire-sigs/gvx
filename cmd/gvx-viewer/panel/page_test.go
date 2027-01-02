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
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

// readPage returns a file of the page.
func readPage(t *testing.T, name string) string {
	data, err := pages.ReadFile("page/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// groups returns the first group of each match of a pattern in text.
func groups(text, pattern string) []string {
	var list []string
	for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
		list = append(list, m[1])
	}
	return list
}

// The page has each button, group, and mode of the panel one time, and no other one.
func TestNamesInPage(t *testing.T) {
	html := readPage(t, "index.html")
	var charges, choices, states []string
	for _, c := range android.Charges {
		charges = append(charges, c.Name)
	}
	for _, h := range android.Heats {
		choices = append(choices, h.Name)
	}
	for _, n := range android.Networks {
		choices = append(choices, n.Name)
	}
	for _, m := range modes {
		states = append(states, m)
	}
	for _, tt := range []struct {
		name      string
		got, want []string
	}{
		{"buttons", groups(html, `<button[^>]* value="([^"]*)"`), slices.Collect(maps.Keys(buttons(&Runner{})))},
		{"groups", groups(html, `<fieldset name="([^"]*)"`), names[:]},
		{"states of the battery", groups(html, `<input type="radio" name="charge" value="([^"]*)"`), charges},
		{"thermal states and networks", groups(html, `<option>([^<]*)`), choices},
		{"speeds of a route", groups(html, `<input type="radio" name="speed" value="([^"]*)"`), slices.Collect(maps.Keys(speeds))},
		{"modes", groups(readPage(t, "panel.js"), `(?m)^  (\w+): \['`), append(states, "lost", "ended")},
	} {
		got, want := slices.Sorted(slices.Values(tt.got)), slices.Sorted(slices.Values(tt.want))
		if !slices.Equal(got, want) {
			t.Errorf("the %s of the page are\n%q, want\n%q", tt.name, got, want)
		}
	}
}

// The page draws the screen of each profile with 1 pixel for 32 dp.
func TestScreensInPage(t *testing.T) {
	html := readPage(t, "index.html")
	fold, _, _ := android.ParseFold(foldStates)
	screens := map[string][]android.Command{"Posture Closed": fold.Commands(android.Postures[0])[1:]}
	for _, p := range android.Profiles[1:] {
		screens["Profile "+p.Name] = p.Commands()
	}
	for name, commands := range screens {
		var width, height, density float64
		var command string
		for _, c := range commands {
			command += strings.Join(c.Argv, " ") + " "
		}
		if _, err := fmt.Sscanf(command, "wm size %fx%f wm density %f", &width, &height, &density); err != nil {
			t.Fatalf("%s: %q: %v", name, command, err)
		}
		rect := regexp.MustCompile(`value="` + name + `"><svg[^>]*><rect [^>]*width="([^"]*)" height="([^"]*)"`).FindStringSubmatch(html)
		if rect == nil {
			t.Errorf("%s: the page draws no screen", name)
			continue
		}
		for i, pixels := range []float64{width, height} {
			got, err := strconv.ParseFloat(rect[i+1], 64)
			if want := pixels / density * 160 / 32; err != nil || math.Abs(got-want) > .01 {
				t.Errorf("%s: a side is %s, want %.2f", name, rect[i+1], want)
			}
		}
	}
}

// webListener is a listener that can end its connections.
type webListener struct {
	net.Listener
	opened chan struct{} // closed when the browser can load the page
	mu     sync.Mutex
	conns  []net.Conn
}

// Accept returns the next connection.
func (l *webListener) Accept() (net.Conn, error) {
	<-l.opened
	c, err := l.Listener.Accept()
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil {
		l.conns = append(l.conns, c)
	}
	return c, err
}

// cut ends each connection at once, so the page gets no last line.
func (l *webListener) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		c.Close()
	}
}

// panelPage is the page of a panel with a fake guest in a real browser.
type panelPage struct {
	*webPage
	s      *fakeServer
	l      *webListener
	viewer io.Closer // the other end of stdin
}

// showPanel starts a panel for s and shows its page in a browser with settings. place moves the window,
// see site. script runs in the window before the page, and hidden first minimizes the window.
func showPanel(t *testing.T, s *fakeServer, at Rect, place func(context.Context, string), settings, script string, hidden bool) *panelPage {
	program := chrome(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stdin, viewer := io.Pipe()
	p := &panelPage{s: s, l: &webListener{Listener: l, opened: make(chan struct{})}, viewer: viewer}
	s.commands["cmd"] = func(c *process) (int, string) { c.sleep(20 * time.Millisecond); return 0, "" } // the page sees each group go off
	w := newSite(at, place)
	w.use(Start(s.dial, t.TempDir(), w.changed))
	result := make(chan error, 1)
	address := make(chan string, 1)
	go func() {
		result <- serve(w, p.l, stdin, func(a string) (func(), error) { address <- a; return func() {}, nil })
	}()
	t.Cleanup(func() {
		viewer.Close()
		select {
		case <-p.l.opened:
		default:
			close(p.l.opened)
		}
		<-result
	})
	p.webPage = openPage(t, program, <-address, settings)
	p.call("Page.enable", nil, nil)
	if hidden {
		// Chrome animates the initial viewport. A resize during minimization
		// can make the document visible again without restoring focus.
		script += `;window.lastResize = performance.now();
			addEventListener('resize', () => { window.lastResize = performance.now(); });`
	}
	p.call("Page.addScriptToEvaluateOnNewDocument", object{"source": script}, nil)
	if !hidden {
		close(p.l.opened)
		return p
	}
	// Deliver the first view only after the loaded window has settled and
	// the browser confirms it is hidden.
	p.call("Fetch.enable", object{"patterns": []object{{"urlPattern": "*/view"}}}, nil)
	close(p.l.opened)
	p.until(`document.readyState === 'complete' && !!document.querySelector('.lever') &&
		!document.hidden && performance.now() - window.lastResize >= 200`, true)
	p.window(object{"windowState": "minimized"})
	p.until("document.hidden", true)
	p.call("Fetch.disable", nil, nil)
	return p
}

// status waits until the page shows the result of an action and all controls are on again.
func (p *panelPage) status(want string) {
	p.t.Helper()
	p.text(".status", want)
	p.until("document.querySelectorAll('fieldset:disabled').length", 0.)
}

// asked verifies the requests to the guest since the last call.
func (p *panelPage) asked(want ...string) {
	p.t.Helper()
	if got := p.s.take(); !slices.Equal(got, want) {
		p.t.Errorf("the requests are %q, want %q", got, want)
	}
}

// buttonNames returns the names of the buttons for a screen reader.
func (p *panelPage) buttonNames() (names []string) {
	p.t.Helper()
	var tree struct {
		Nodes []struct{ Role, Name struct{ Value any } }
	}
	p.call("Accessibility.getFullAXTree", nil, &tree)
	for _, n := range tree.Nodes {
		if n.Role.Value == "button" {
			names = append(names, fmt.Sprint(n.Name.Value))
		}
	}
	return names
}

// closes waits until the page closes its window. It fails after 8 seconds.
func (p *panelPage) closes() {
	p.t.Helper()
	for began := time.Now(); time.Since(began) < 8*time.Second; time.Sleep(50 * time.Millisecond) {
		if id, err := p.target(); id == "" || err != nil {
			return
		}
	}
	p.t.Error("the window of the page is still open")
}

// lever waits until the cube and the lever are at a lift from 0 to 1.
func (p *panelPage) lever(lift float64) {
	p.t.Helper()
	p.until(fmt.Sprintf("import('/scene.js').then(s => Math.abs(parseFloat(document.querySelector('.lever').style.top) - s.center(%g)) < .01)", lift), true)
}

// The page works with a real mouse and keyboard, and it draws only while something moves. At first,
// another window covers the page. The page asks for its size, but the browser refuses it. The page
// does not move a window that the server moved.
func TestPage(t *testing.T) {
	titles, moved := make(chan string, 1), make(chan struct{})
	p := showPanel(t, newServer(), testPlace, func(ctx context.Context, title string) {
		titles <- title
		select {
		case <-moved:
		case <-ctx.Done():
		}
	}, noStorage, "resizeBy = () => { asked = true; }; moveTo = () => { throw Error('the server moved the window'); }", true)
	select {
	case title := <-titles:
		p.until("document.title + ' ' + document.body.className", title+" hidden") // the title finds the window
	case <-time.After(20 * time.Second):
		t.Fatal("the page did not ask for the view")
	}
	close(moved)

	p.text("h1", "Running")
	p.appear()
	p.until("asked", true)
	p.until("document.body.className", "")
	p.lever(1)
	p.metrics(panelWidth, panelHeight, 1.25)
	p.until("document.title", "Android controls")
	p.until("location.href", "http://"+p.l.Addr().String()+"/") // no key
	p.until("innerWidth + 'x' + innerHeight + ' ' + (document.documentElement.scrollHeight <= innerHeight)", "360x828 true")

	p.click("[value=Back]")
	p.status("Back: done")
	p.asked("input keyevent 4")

	p.click("[name=latitude]")
	p.write("91")
	p.key("Enter", 13, "\r")
	p.status("Location: the latitude must be a number from -90 to 90")
	p.key("Backspace", 8, "")
	p.key("Tab", 9, "")
	p.write("-127.25")
	p.key("Enter", 13, "\r")
	p.status("Location: done")
	if got := p.s.take(); len(got) != 8 || !strings.HasSuffix(got[7], " 9.000000,-127.250000") {
		t.Errorf("the requests for the location are %q", got)
	}
	p.until("document.activeElement.name", "longitude") // the group was off during the action

	p.click("[name=charge][value=Discharging] + span")
	p.eval("document.querySelector('[name=level]').focus()")
	p.key("ArrowRight", 39, "")
	p.text("output", "81%")
	p.click("[value='Set the battery']")
	p.status("Battery: done")
	p.asked("cmd battery set level 81", "cmd battery set status 3", "cmd battery unplug", "cmd battery set present 1")

	p.eval("document.querySelector('[name=thermal]').focus()")
	p.key("s", 83, "s")
	p.click("[value='Set the thermal state']")
	p.status("Thermal state: done")
	p.asked("cmd thermalservice override-status 3")

	p.eval("document.querySelector('select[name=network]:enabled').focus()")
	p.key("g", 71, "g")
	p.click("[value='Set the network']")
	p.status("Network: done")
	p.asked("network 28800 57600 118ms", linkCall+"up", airplaneCall+"disable")

	// The page asks for a file only when no route plays. A route with an error gives a message.
	p.call("Page.setInterceptFileChooserDialog", object{"enabled": true}, nil)
	file := filepath.Join(t.TempDir(), "a.gpx")
	for _, text := range []string{"text", "<gpx><trk><trkseg><trkpt lat='1' lon='0'><time>2026-01-02T03:04:05Z</time></trkpt>" +
		"<trkpt lat='1' lon='1'><time>2026-01-02T03:04:15Z</time></trkpt><trkpt lat='1' lon='2'><time>2026-01-02T04:04:05Z</time></trkpt></trkseg></trk></gpx>"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		p.text("[value=Route] span", "Play a route")
		p.click("[name=speed][value='10'] + span")
		p.click("[value=Route]")
		p.choose(file)
		if text == "text" {
			p.status("Route: the file is not a GPX file and not a KML file")
			p.asked()
		}
	}
	p.text("[value=Route] span", "Stop 50%") // after 1 s, because the speed is 10
	p.until("[...document.querySelectorAll('fieldset:disabled')].map(f => f.name).join()", "sandbox,location")
	p.click("[value=Route]")
	p.status("Route: done")
	if got := p.s.take(); len(got) != firstMove+2 || !slices.Equal(got[firstMove:], moves(1)) || p.chooser != 0 {
		t.Errorf("the requests for the route are %q, and the page asks for a file: %v", got, p.chooser != 0)
	}

	hold := make(chan struct{})
	p.s.commands["bugreportz"] = func(c *process) (int, string) { <-hold; return writesReport("OK:" + guestReport + "\n")(c) }
	p.click("[value='Bug report']")
	p.until("/^Bug report 0:0[1-9]$/.test(document.querySelector(\"[value='Bug report'] span\").textContent)", true)
	p.until("[...document.querySelectorAll('fieldset:disabled')].map(f => f.name).join()", "report")
	close(hold)
	p.until("document.querySelector('.status').textContent.startsWith('Bug report: bugreport-')", true)
	p.text("[value='Bug report'] span", "Bug report")
	p.asked(reportCall, readCall, deleteCall)

	p.click("[value='Profile Tablet']")
	p.status("Profile: done")
	p.until("[...document.querySelectorAll('[aria-pressed=true]')].map(b => b.value).join()", "Profile Tablet")
	p.s.take()

	// A short drag and another button of the mouse have no effect. A long drag, a click, and a key
	// move the cube.
	p.call("Emulation.setTouchEmulationEnabled", object{"enabled": true}, nil)
	center := p.eval("(b => [b.x + b.width / 2, b.y + b.height / 2])(document.querySelector('.lever').getBoundingClientRect())").([]any)
	for _, action := range []struct {
		kind string
		dy   float64
	}{{"touchStart", 0}, {"touchMove", 60}, {"touchCancel", 0}} {
		points := []object{}
		if action.kind != "touchCancel" {
			points = append(points, object{"x": center[0], "y": center[1].(float64) + action.dy})
		}
		p.call("Input.dispatchTouchEvent", object{"type": action.kind, "touchPoints": points}, nil)
	}
	p.call("Emulation.setTouchEmulationEnabled", object{"enabled": false}, nil)
	p.lever(1)
	p.asked()
	p.drag(".lever", "left", 20)
	p.drag(".lever", "middle", 60)
	p.lever(1)
	p.asked()
	for _, step := range []struct {
		move func()
		word string
		text string
		lift float64
		call string
	}{
		{func() { p.drag(".lever", "left", 60) }, "Paused", "Continue", 0, pauseCall},
		{func() { p.drag(".lever", "left", -60) }, "Running", "Pause", 1, unpauseCall},
		{func() { p.click(".lever") }, "Paused", "Continue", 0, pauseCall},
		{func() { p.key(" ", 32, " ") }, "Running", "Pause", 1, unpauseCall},
	} {
		step.move()
		p.text("h1", step.word)
		p.text(".lever", step.text)
		p.lever(step.lift)
		p.until("[...document.querySelectorAll('fieldset:enabled')].length", map[string]any{"Paused": 1., "Running": 13.}[step.word])
		p.asked(step.call)
	}

	// During a recording, the lever is off, and only the picture shows the time.
	p.click("[value=Record]")
	p.until("/^Stop 0:0[1-9]$/.test(document.querySelector('[value=Record] span').textContent)", true)
	p.until("document.querySelector('.lever').matches(':disabled')", true)
	p.drag(".lever", "left", 60)
	p.lever(1)
	if !slices.Contains(p.buttonNames(), "Stop") {
		t.Errorf("for a screen reader, the names of the buttons are %q, want Stop", p.buttonNames())
	}
	p.click("[value=Record]")
	p.text("[value=Record] span", "Record")
	p.until("document.querySelector('.status').textContent.startsWith('Recording: recording-')", true)
	p.asked(recordCall, copyCall, removeCall)

	p.lever(1)
	p.eval("(() => { const f = CanvasRenderingContext2D.prototype, clear = f.clearRect; window.drawn = 0; f.clearRect = function(...a) { drawn++; clear.apply(this, a); }; })()")
	time.Sleep(500 * time.Millisecond)
	if n := p.eval("drawn"); n != 0. {
		t.Errorf("the page drew %v pictures while nothing moved", n)
	}

	// On another monitor, the picture gets the pixels of that monitor.
	p.metrics(panelWidth, panelHeight, 2)
	p.picture() // the browser needs a frame for this
	p.until("document.querySelector('canvas').width", 720.)

	// The key Tab reaches each control. Each step changes the picture, also with the few colors of
	// a contrast theme.
	p.call("Emulation.setEmulatedMedia", object{"features": []object{{"name": "forced-colors", "value": "active"}}}, nil)
	p.eval("location.reload()")
	p.until("window.drawn === undefined && document.querySelector('h1').textContent", "Running")
	p.lever(1)
	name, seen := any(nil), map[string]bool{p.picture(): true}
	for range 35 {
		p.key("Tab", 9, "")
		name = p.eval("document.activeElement.value")
		shot := p.picture()
		if seen[shot] {
			t.Errorf("the picture does not show the focus on %q", name)
		}
		seen[shot] = true
	}
	if name != "Reset the network" {
		t.Errorf("after 35 steps, the focus is on %q, want the last button", name)
	}
	p.click("[value=Home]")
	p.status("Home: done")
	p.asked("input keyevent 3")

	// In a low window, the status does not cover the lever. In a narrow one, the page scrolls to it.
	p.metrics(panelWidth, 624, 1)
	p.until("innerHeight - document.documentElement.clientHeight", 0.) // no horizontal scroll bar
	p.click(".lever")
	p.text(".lever", "Continue")
	p.lever(0)
	p.until("(b => document.elementFromPoint(b.x + b.width / 2, b.bottom - 4).className)(document.querySelector('.lever').getBoundingClientRect())", "lever")
	p.metrics(288, 576, 1)
	p.until("[...document.querySelectorAll('button, label')].filter(e => e.scrollWidth > e.clientWidth).map(e => e.textContent.trim()).join()", "") // each text is complete
	p.call("Input.dispatchMouseEvent", object{"type": "mouseWheel", "x": 100, "y": 300, "deltaX": 200, "deltaY": 0}, nil)
	p.until("document.querySelector('.lever').getBoundingClientRect().right <= innerWidth", true)
	p.click(".lever")
	p.text("h1", "Running")
	p.asked(pauseCall, unpauseCall)
	p.metrics(panelWidth, panelHeight, 1)

	p.s.stop()
	p.click("[value=Home]")
	p.text("h1", "Offline")
	p.text(".reason", "ctrl: connect: connection refused")
	p.s.restart()
	p.text("h1", "Running")
	p.text(".reason", "")

	p.eval("window.close = () => {}") // the window of the default browser stays open
	p.viewer.Close()
	p.text("h1", "Closed")
	if len(p.faults) != 0 {
		t.Errorf("the page has these faults: %q", p.faults)
	}
}

// For a device that folds, the page shows the postures in place of the sizes of the screen, and it stays as high.
func TestFoldPage(t *testing.T) {
	p := showPanel(t, folding("0\n"), testPlace, nil, noStorage, "resizeBy = moveTo = () => {}", false)
	p.text("h1", "Running")
	p.metrics(panelWidth, panelHeight, 1)
	p.until("document.body.className", "")
	const shown = "[...document.querySelectorAll('[name=profile] button')].filter(b => b.checkVisibility()).map(b => b.textContent + b.ariaPressed).join()"
	p.until(shown, "Closedfalse,Half openfalse,Opentrue")
	p.until("document.documentElement.scrollHeight <= innerHeight", true)
	p.s.take()
	p.click("[value='Posture Closed']")
	p.status("Posture: done")
	p.until(shown, "Closedtrue,Half openfalse,Openfalse")
	p.asked("cmd device_state state 2", "wm size 1080x2092", "wm density 420")
	p.eval("window.close = () => {}")
	p.viewer.Close()
	p.text("h1", "Closed")
	p.until(shown, "Closedtrue,Half openfalse,Openfalse")
	if len(p.faults) != 0 {
		t.Errorf("the page has these faults: %q", p.faults)
	}
}

// late gives each step of a window its effect 150 ms late, and it notes the steps of a covered page.
const late = "steps = []; for (const name of ['moveTo', 'resizeBy']) { const f = window[name]; window[name] = (x, y) => { if (document.hidden) steps.push(name + ' ' + x + ' ' + y); setTimeout(f, 150, x, y); }; }"

// inPlace waits until the page is visible with the size 360x640 at 1200,40 and with a zoom.
func (p *panelPage) inPlace(zoom string) {
	p.t.Helper()
	p.until("[document.documentElement.clientWidth, innerHeight, screenX, screenY, 100 * devicePixelRatio].map(v => 10 * Math.round(v / 10)).join() + document.body.className", "360,640,1200,40,"+zoom)
}

// Without a mover, the page gives its window the size and then the place. It does this also when
// each step has its effect late, and when the browser has a zoom. The page connects again after the
// end of its connections. After a crash of the panel, it closes the window.
func TestWindow(t *testing.T) {
	p := showPanel(t, newServer(), Rect{X: 1200, Y: 40, W: panelWidth, H: 640}, nil, halfSize, late, false)
	p.text("h1", "Running")
	p.inPlace("50")
	p.l.cut()
	p.click("[value=Home]")
	p.status("Home: done")
	p.l.Close()
	p.l.cut()
	p.closes()
}

// When another window covers the page at first, the page only moves its window. It gives the window
// the size when the page is visible.
func TestCoveredWindow(t *testing.T) {
	p := showPanel(t, newServer(), Rect{X: 1200, Y: 40, W: panelWidth, H: 640}, nil, noStorage, late, true)
	p.text("h1", "Running")
	p.eval("document.querySelector('[value=Back]').click()")
	p.text(".status", "Back: done")
	p.until("document.body.className + ' ' + steps", "hidden moveTo 1200 40") // also after more lines of the view
	p.appear()
	p.inPlace("100")
}
