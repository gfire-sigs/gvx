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
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// webPage is a page in a real browser that shows no window on the desktop. The test controls it
// through the DevTools protocol: each message is a JSON object with a zero byte at its end.
type webPage struct {
	t       *testing.T
	to      io.Writer
	from    *bufio.Reader
	session string
	calls   int
	chooser int      // the file input that the page opened, or 0
	faults  []string // the exceptions and the errors in the console of the page
}

// chrome returns the program of a Chrome or an Edge that is installed. The test skips
// without one, and for the user root, because Chrome does not run for this user. A browser in a
// snap cannot read the folder of a test.
func chrome(t *testing.T) string {
	if os.Geteuid() == 0 {
		t.Skip("Chrome does not run for the user root")
	}
	for _, b := range installed() {
		program := b.start[0]
		if len(b.start) > 2 { // open -na BROWSER.app --args
			app := b.start[2]
			program = filepath.Join(app, "Contents", "MacOS", strings.TrimSuffix(filepath.Base(app), ".app"))
		}
		if name := strings.ToLower(filepath.Base(program)); strings.Contains(name, "chrome") || strings.Contains(name, "edge") {
			return program
		}
	}
	t.Skip("no Chrome and no Edge is installed")
	return ""
}

// noStorage are the settings of a browser that lets no page store data. A user can choose this.
// halfSize also shows each page with a zoom of 50 %, because 1.2 to the power of -3.8 is 0.5.
const (
	noStorage = `{"profile":{"default_content_setting_values":{"cookies":2}}}`
	halfSize  = `{"profile":{"default_content_setting_values":{"cookies":2}},"partition":{"default_zoom_level":{"x":-3.8}}}`
)

// openPage shows the page at address in a browser, in a window without tabs as the panel uses it.
// program is the browser, and its screen has 1600 x 900 pixels. settings are those of the user.
func openPage(t *testing.T, program, address, settings string) *webPage {
	profile, err := os.MkdirTemp("", "gvx-page-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for range 50 { // the last processes of the browser still hold files
			if os.RemoveAll(profile) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	file := filepath.Join(profile, "Default", "Preferences")
	if err := errors.Join(os.Mkdir(filepath.Dir(file), 0o700), os.WriteFile(file, []byte(settings), 0o600)); err != nil {
		t.Fatal(err)
	}
	in, to := pipe(t)
	from, out := pipe(t)
	cmd := exec.Command(program, "--headless", "--remote-debugging-pipe", "--user-data-dir="+profile,
		"--no-first-run", "--no-default-browser-check", "--disable-gpu", "--screen-info={1600x900}",
		"--use-fake-device-for-media-stream", "--app="+address)
	givePipes(cmd, in, out)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	late := time.AfterFunc(2*time.Minute, func() { cmd.Process.Kill() }) // ends each wait of the test
	p := &webPage{t: t, to: to, from: bufio.NewReader(from)}
	t.Cleanup(func() {
		p.session = ""
		p.send("Browser.close", nil)
		io.Copy(io.Discard, from)
		cmd.Wait()
		late.Stop()
	})
	id, err := p.target()
	for err == nil && id == "" {
		time.Sleep(50 * time.Millisecond)
		id, err = p.target()
	}
	if err != nil {
		t.Fatalf("the browser shows no page: %v", err)
	}
	var attached struct{ SessionID string }
	p.call("Target.attachToTarget", object{"targetId": id, "flatten": true}, &attached)
	p.session = attached.SessionID
	p.call("Runtime.enable", nil, nil)
	p.call("Log.enable", nil, nil)
	return p
}

// target returns the ID of the page, or an empty text when its window is closed. The browser can
// end with its last window, and it then gives an error.
func (p *webPage) target() (string, error) {
	defer func(session string) { p.session = session }(p.session)
	p.session = ""
	var list struct {
		TargetInfos []struct{ TargetID, Type string }
	}
	if err := p.try("Target.getTargets", nil, &list); err != nil {
		return "", err
	}
	for _, i := range list.TargetInfos {
		if i.Type == "page" {
			return i.TargetID, nil
		}
	}
	return "", nil
}

// pipe returns a pipe that closes at the end of the test.
func pipe(t *testing.T) (r, w *os.File) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	return r, w
}

// object is a JSON object.
type object map[string]any

// send sends a message to the browser, and it returns the number of the message.
func (p *webPage) send(method string, params object) (int, error) {
	p.calls++
	message := object{"id": p.calls, "method": method, "params": params}
	if params == nil {
		message["params"] = object{}
	}
	if p.session != "" {
		message["sessionId"] = p.session
	}
	data, err := json.Marshal(message)
	if err == nil {
		_, err = p.to.Write(append(data, 0))
	}
	return p.calls, err
}

// call sends a message to the browser and waits for its reply. An error ends the test.
func (p *webPage) call(method string, params object, result any) {
	p.t.Helper()
	if err := p.try(method, params, result); err != nil {
		p.t.Fatalf("%s: %v", method, err)
	}
}

// try sends a message to the browser and waits for its reply. It notes the faults of the
// page that come before the reply.
func (p *webPage) try(method string, params object, result any) error {
	id, err := p.send(method, params)
	for err == nil {
		var data []byte
		if data, err = p.from.ReadBytes(0); err != nil {
			break
		}
		var m struct {
			ID     int
			Method string
			Params struct {
				ExceptionDetails struct{ Exception struct{ Description string } }
				Entry            struct{ Level, Text, URL string }
				BackendNodeID    int
			}
			Error  struct{ Message string }
			Result json.RawMessage
		}
		if err = json.Unmarshal(data[:len(data)-1], &m); err != nil {
			break
		}
		switch {
		case m.Method == "Runtime.exceptionThrown":
			p.faults = append(p.faults, m.Params.ExceptionDetails.Exception.Description)
		case m.Method == "Log.entryAdded" && m.Params.Entry.Level == "error":
			p.faults = append(p.faults, m.Params.Entry.Text+" "+m.Params.Entry.URL)
		case m.Method == "Page.fileChooserOpened":
			p.chooser = m.Params.BackendNodeID
		case m.ID == id && m.Error.Message != "":
			err = errors.New(m.Error.Message)
		case m.ID == id:
			if result == nil {
				return nil
			}
			return json.Unmarshal(m.Result, result)
		}
	}
	return err
}

// window changes the state or the place of the browser window.
func (p *webPage) window(bounds object) {
	p.t.Helper()
	var w struct{ WindowID int }
	p.call("Browser.getWindowForTarget", nil, &w)
	p.call("Browser.setWindowBounds", object{"windowId": w.WindowID, "bounds": bounds}, nil)
}

// appear shows a minimized window. The browser shows the page only after a change of the place.
func (p *webPage) appear() {
	p.t.Helper()
	p.window(object{"windowState": "normal"})
	p.window(object{"left": 20})
}

// metrics gives the page a size, and it gives each of its pixels scale pixels of the monitor.
func (p *webPage) metrics(width, height int, scale float64) {
	p.t.Helper()
	p.call("Emulation.setDeviceMetricsOverride", object{"width": width, "height": height, "deviceScaleFactor": scale, "mobile": false}, nil)
}

// picture returns the picture of the page. The browser draws a frame for it.
func (p *webPage) picture() string {
	p.t.Helper()
	var r struct{ Data string }
	p.call("Page.captureScreenshot", nil, &r)
	return r.Data
}

// value returns the value of a script in the page.
func (p *webPage) value(script string) (any, error) {
	var r struct {
		Result           struct{ Value any }
		ExceptionDetails *struct{ Exception struct{ Description string } }
	}
	err := p.try("Runtime.evaluate", object{"expression": script, "awaitPromise": true, "returnByValue": true}, &r)
	if err == nil && r.ExceptionDetails != nil {
		err = errors.New(r.ExceptionDetails.Exception.Description)
	}
	return r.Result.Value, err
}

// eval returns the value of a script in the page. An error ends the test.
func (p *webPage) eval(script string) any {
	p.t.Helper()
	v, err := p.value(script)
	if err != nil {
		p.t.Fatalf("%s: %v", script, err)
	}
	return v
}

// until waits until a script gives the value want. A script can fail while the page loads.
func (p *webPage) until(script string, want any) {
	p.t.Helper()
	var got any
	var err error
	for range 200 {
		if got, err = p.value(script); err == nil && got == want {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.t.Fatalf("%s is %v (%v), want %v", script, got, err, want)
}

// text waits until the element of a selector has a text.
func (p *webPage) text(selector, want string) {
	p.t.Helper()
	p.until(fmt.Sprintf("document.querySelector(%q).textContent", selector), want)
}

// choose waits until the page asks the user for a file, and it gives the file to the page. The
// test must first turn on Page.setInterceptFileChooserDialog.
func (p *webPage) choose(file string) {
	p.t.Helper()
	for range 200 {
		if p.chooser != 0 {
			p.call("DOM.setFileInputFiles", object{"files": []string{file}, "backendNodeId": p.chooser}, nil)
			p.chooser = 0
			return
		}
		p.eval("0") // it reads the events of the browser
		time.Sleep(25 * time.Millisecond)
	}
	p.t.Fatal("the page did not ask for a file")
}

// drag presses a button of the mouse on the center of an element, moves the mouse by dy, and
// releases the button.
func (p *webPage) drag(selector, button string, dy float64) {
	p.t.Helper()
	at, _ := p.eval(fmt.Sprintf("(b => [b.x + b.width / 2, b.y + b.height / 2])(document.querySelector(%q).getBoundingClientRect())", selector)).([]any)
	x, y := at[0].(float64), at[1].(float64)
	mouse := func(event string, y float64) {
		p.t.Helper()
		p.call("Input.dispatchMouseEvent", object{
			"type": event, "x": x, "y": y, "button": button, "buttons": map[string]int{"left": 1, "middle": 4}[button], "clickCount": 1,
		}, nil)
	}
	mouse("mousePressed", y)
	for i := 1.; i <= 4 && dy != 0; i++ {
		mouse("mouseMoved", y+dy*i/4)
	}
	mouse("mouseReleased", y+dy)
}

// click waits until an element is on, and it clicks on its center.
func (p *webPage) click(selector string) {
	p.t.Helper()
	p.until(fmt.Sprintf("!!document.querySelector(%q) && !document.querySelector(%q).matches(':disabled')", selector, selector), true)
	p.drag(selector, "left", 0)
}

// write types a text into the element with the focus.
func (p *webPage) write(text string) {
	p.t.Helper()
	p.call("Input.insertText", object{"text": text}, nil)
}

// key presses and releases a key. text is the text of the key.
func (p *webPage) key(name string, code int, text string) {
	p.t.Helper()
	p.call("Input.dispatchKeyEvent", object{"type": "keyDown", "key": name, "windowsVirtualKeyCode": code, "text": text}, nil)
	p.call("Input.dispatchKeyEvent", object{"type": "keyUp", "key": name, "windowsVirtualKeyCode": code}, nil)
}
