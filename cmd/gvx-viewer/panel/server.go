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
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/helper"
)

// pages holds the files of the page in the folder page.
//
//go:embed page
var pages embed.FS

// types are the types of the files of the page. The server does not use the types of the
// system, because another program can change them there.
var types = map[string]string{
	".html":  "text/html; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".txt":   "text/plain; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

// policy lets the page load only files of its own server, and it lets no other page show
// the page in a frame.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// The limits of the server.
const (
	// startLimit is the longest time until a browser shows the page.
	startLimit = 30 * time.Second
	// reloadTime is the longest time for a reload of the page. After it, the window is closed.
	reloadTime = 3 * time.Second
	// netLimit is the longest time to read a request, and to write a file or a line of the view. It
	// is also the longest time between two requests of a connection. Each user of the computer can
	// connect.
	netLimit = 10 * time.Second
	// endLimit is the longest time for the end of the connections.
	endLimit = time.Second
	// pressBytes is the size of the longest press.
	pressBytes = 4 << 10
)

// errNoPage tells that no browser asked for the view.
var errNoPage = errors.New("no browser showed the page in 30 s")

// site shows the panel in a browser. It has a loopback address. Each request for the view
// and each press on a button needs a key.
type site struct {
	r       *Runner
	buttons map[string]func(f fields)
	host    string // the header Host of each request
	at      Rect   // see Place
	// place moves the window with a title to at. It is nil when the page moves the window.
	place func(ctx context.Context, title string)
	token string        // the key of the page
	came  chan struct{} // closed at the first request for the view
	left  *time.Timer   // fires when no page is there any more

	mu      sync.Mutex
	ticket  string        // the key for the first request of the page; empty after it
	changes chan struct{} // closed at the next change of the view
	open    int           // the number of the pages
}

// newSite returns a site for the page of a runner. The caller sets the runner with use.
func newSite(at Rect, place func(ctx context.Context, title string)) *site {
	return &site{
		at: at, place: place, token: rand.Text(), ticket: rand.Text(),
		came: make(chan struct{}), changes: make(chan struct{}),
	}
}

// use sets the runner of the page.
func (s *site) use(r *Runner) { s.r, s.buttons = r, buttons(r) }

// changed tells each page that the view has another value.
func (s *site) changed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.changes)
	s.changes = make(chan struct{})
}

// run serves the page on l until its window is closed, or until the runner is done. show
// shows the page at an address, and clean removes what show made for that.
func (s *site) run(l net.Listener, show func(address string) (clean func(), err error)) error {
	s.host = l.Addr().String()
	s.left = time.NewTimer(startLimit)
	defer s.left.Stop()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{file}", s.serveFile)
	mux.HandleFunc("GET /{$}", s.serveFile)
	mux.HandleFunc("GET /view", s.sameOrigin(s.serveView))
	mux.HandleFunc("POST /press", s.sameOrigin(s.servePress))
	mux.HandleFunc("POST /route", s.sameOrigin(s.serveRoute))
	mux.HandleFunc("POST /microphone", s.sameOrigin(s.serveVoice))
	web := &http.Server{Handler: s.guard(mux), ReadTimeout: netLimit, WriteTimeout: netLimit}
	go web.Serve(l)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), endLimit)
		defer cancel()
		web.Shutdown(ctx)
		web.Close()
	}()
	clean, err := show("http://" + s.host + "/#" + s.ticket)
	if err != nil {
		return err
	}
	select {
	case <-s.came:
		clean()
		<-s.left.C
	case <-s.left.C:
		clean()
		select {
		case <-s.came: // the browser can open and close the page before show returns
		default:
			if !s.done() {
				return errNoPage
			}
		}
	}
	return nil
}

// done reports whether the runner is done.
func (s *site) done() bool {
	select {
	case <-s.r.Done():
		return true
	default:
		return false
	}
}

// guard adds the headers of each reply. It refuses a request for another host, because a
// foreign page can give its own name the loopback address.
func (s *site) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if req.Host != s.host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// sameOrigin rejects foreign browser requests without requiring browser headers from local clients.
func (s *site) sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	origin := "http://" + s.host
	return func(w http.ResponseWriter, req *http.Request) {
		if !headerMatches(req.Header, "Origin", origin) || !headerMatches(req.Header, "Sec-Fetch-Site", "same-origin") {
			http.Error(w, "wrong origin", http.StatusForbidden)
			return
		}
		next(w, req)
	}
}

// headerMatches allows an absent header or one value that matches want.
func headerMatches(h http.Header, name, want string) bool {
	v := h.Values(name)
	return len(v) == 0 || len(v) == 1 && v[0] == want
}

// serveFile gives a file of the page. The files have no secret.
func (s *site) serveFile(w http.ResponseWriter, req *http.Request) {
	name := req.PathValue("file")
	if name == "" {
		name = "index.html"
	}
	data, err := fs.ReadFile(pages, path.Join("page", name))
	if err != nil {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", types[path.Ext(name)])
	w.Write(data)
}

// knows reports whether req has the key.
func knows(req *http.Request, key string) bool {
	got, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	return ok && key != "" && subtle.ConstantTimeCompare([]byte(got), []byte(key)) == 1
}

// first reports whether req is the first request of the page. That request has the ticket,
// which the address of the page shows. So the ticket has no effect after it.
func (s *site) first(req *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !knows(req, s.ticket) {
		return false
	}
	s.ticket = ""
	// Register the stream before signaling startup so the startup timer cannot outlive it.
	s.open++
	s.left.Stop()
	close(s.came)
	return true
}

// count adds n to the number of the pages. Without a page, it starts the time for a reload.
func (s *site) count(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open += n
	switch {
	case s.open > 0:
		s.left.Stop()
	case s.done():
		s.left.Reset(0)
	default:
		s.left.Reset(reloadTime)
	}
}

// line is one line of the reply to a request for the view.
type line struct {
	View
	Key   string `json:"key,omitempty"`   // the key of the page, in the first line
	Title string `json:"title,omitempty"` // the title for the time while the server moves the window
	At    *Rect  `json:"at,omitempty"`    // the place of the window, in the next line after Title
	End   bool   `json:"end,omitempty"`   // the panel ended, and the page closes its window
}

func (s *site) placeWindow(ctx context.Context, send func(line) bool) bool {
	title := "gvx " + rand.Text()
	if !send(line{Key: s.token, Title: title}) {
		return false
	}
	placeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.r.actions, cancel)
	defer stop()
	s.place(placeCtx, title)
	return ctx.Err() == nil
}

// serveView gives the view of the runner, and each new view after a change.
func (s *site) serveView(w http.ResponseWriter, req *http.Request) {
	first := s.first(req)
	if !first {
		if !knows(req, s.token) {
			http.Error(w, "wrong key", http.StatusForbidden)
			return
		}
		s.count(1)
	}
	defer s.count(-1)
	w.Header().Set("Content-Type", "application/x-ndjson")
	out, control := json.NewEncoder(w), http.NewResponseController(w)
	send := func(l line) bool {
		control.SetWriteDeadline(time.Now().Add(netLimit))
		if out.Encode(l) != nil || control.Flush() != nil {
			return false
		}
		// The next line can come much later, and a deadline that passed can never change.
		return control.SetWriteDeadline(time.Time{}) == nil
	}
	next := line{}
	if first {
		next = line{Key: s.token, At: &s.at}
		if s.place != nil {
			if !s.placeWindow(req.Context(), send) {
				return
			}
			next.Key = ""
		}
	}
	s.streamView(req.Context(), next, send)
}

func (s *site) streamView(ctx context.Context, next line, send func(line) bool) {
	for sent := (View{}); ; {
		s.mu.Lock()
		changes := s.changes
		s.mu.Unlock()
		next.End = s.done()
		next.View = s.r.View()
		if next != (line{View: sent}) && !send(next) || next.End {
			return
		}
		sent, next = next.View, line{}
		select {
		case <-changes:
		case <-s.r.Done():
		case <-ctx.Done():
			return
		}
	}
}

// fields are the values of the fields beside a button.
type fields struct {
	Latitude  string  `json:"latitude"`
	Longitude string  `json:"longitude"`
	Level     string  `json:"level"`
	Charge    charge  `json:"charge"`
	Heat      heat    `json:"thermal"`
	Network   network `json:"network"`
}

// network is a network of the guest. The page gives its name.
type network struct{ android.Network }

// UnmarshalText finds the network with the name text.
func (n *network) UnmarshalText(text []byte) error {
	i := slices.IndexFunc(android.Networks[:], func(n android.Network) bool { return n.Name == string(text) })
	if i < 0 {
		return errors.New("unknown network")
	}
	n.Network = android.Networks[i]
	return nil
}

// heat is a thermal state. The page gives its name.
type heat struct{ android.Heat }

// UnmarshalText finds the thermal state with the name text.
func (h *heat) UnmarshalText(text []byte) error {
	i := slices.IndexFunc(android.Heats[:], func(h android.Heat) bool { return h.Name == string(text) })
	if i < 0 {
		return errors.New("unknown thermal state")
	}
	h.Heat = android.Heats[i]
	return nil
}

// charge is a state of the battery. The page gives its name.
type charge struct{ android.Charge }

// UnmarshalText finds the state with the name text.
func (c *charge) UnmarshalText(text []byte) error {
	i := slices.IndexFunc(android.Charges[:], func(c android.Charge) bool { return c.Name == string(text) })
	if i < 0 {
		return errors.New("unknown state of the battery")
	}
	c.Charge = android.Charges[i]
	return nil
}

// servePress presses a button of the page. The view shows the result.
func (s *site) servePress(w http.ResponseWriter, req *http.Request) {
	if !knows(req, s.token) {
		http.Error(w, "wrong key", http.StatusForbidden)
		return
	}
	mediaTypes := req.Header.Values("Content-Type")
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if len(mediaTypes) != 1 || err != nil || media != "application/json" {
		http.Error(w, "want application/json", http.StatusUnsupportedMediaType)
		return
	}
	var p struct {
		Button string `json:"button"`
		fields
	}
	body := json.NewDecoder(http.MaxBytesReader(w, req.Body, pressBytes))
	if err = body.Decode(&p); err == nil {
		_, err = body.Token()
	}
	press := s.buttons[p.Button]
	if err != io.EOF || press == nil {
		http.Error(w, "wrong button", http.StatusBadRequest)
		return
	}
	if p.Button == "Set the battery" && p.Charge.Charge == (android.Charge{}) {
		http.Error(w, "missing state of the battery", http.StatusBadRequest)
		return
	}
	press(p.fields)
	w.WriteHeader(http.StatusNoContent)
}

// speeds are the speeds of a route. The page gives the text.
var speeds = map[string]int{"1": 1, "2": 2, "5": 5, "10": 10}

// serveRoute plays the route file in the body of the request. The view shows the result.
func (s *site) serveRoute(w http.ResponseWriter, req *http.Request) {
	if !knows(req, s.token) {
		http.Error(w, "wrong key", http.StatusForbidden)
		return
	}
	speed := speeds[req.URL.Query().Get("speed")]
	if speed == 0 {
		http.Error(w, "wrong speed", http.StatusBadRequest)
		return
	}
	s.r.PlayRoute(req.Body, speed)
	w.WriteHeader(http.StatusNoContent)
}

// serveVoice gives the voice in the body of the request to Android, see [Runner.Voice]. While the
// microphone is off, the reply has a text, and the page then ends its voice. This is not an error.
func (s *site) serveVoice(w http.ResponseWriter, req *http.Request) {
	if !knows(req, s.token) {
		http.Error(w, "wrong key", http.StatusForbidden)
		return
	}
	pcm, err := io.ReadAll(http.MaxBytesReader(w, req.Body, helper.MaxVoice))
	if err != nil || len(pcm)%2 != 0 {
		http.Error(w, "wrong voice", http.StatusBadRequest)
		return
	}
	if !s.r.Voice(pcm) {
		io.WriteString(w, "the microphone is off")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// buttons returns the action of each button of the page.
func buttons(r *Runner) map[string]func(f fields) {
	turn := func(name string, t android.Turn) func(fields) {
		return func(fields) { r.Turn(name, t) }
	}
	list := map[string]func(f fields){
		"Rotate left":             turn("Rotate left", android.TurnLeft),
		"Rotate right":            turn("Rotate right", android.TurnRight),
		"Automatic":               func(fields) { r.Automatic() },
		"Screenshot":              func(fields) { r.Screenshot() },
		"Record":                  func(fields) { r.Record() },
		"Microphone":              func(fields) { r.Microphone() }, // see serveVoice for the voice
		"Set the location":        func(f fields) { r.SetLocation(f.Latitude, f.Longitude) },
		"Clear the location":      func(fields) { r.ClearLocation() },
		"Set the battery":         func(f fields) { r.SetBattery(f.Level, f.Charge.Charge) },
		"Reset the battery":       func(fields) { r.ResetBattery() },
		"Route":                   func(fields) { r.StopRoute() }, // see serveRoute for its start
		"Set the thermal state":   func(f fields) { r.SetHeat(f.Heat.Heat) },
		"Reset the thermal state": func(fields) { r.ResetHeat() },
		"Set the network":         func(f fields) { r.SetNetwork(f.Network.Network) },
		"Reset the network":       func(fields) { r.SetNetwork(android.Networks[0]) },
		"Bug report":              func(fields) { r.Report() },
		"Sandbox":                 func(fields) { r.Sandbox() },
	}
	for _, k := range android.Keys {
		list[k.Name] = func(fields) { r.Key(k) }
	}
	for _, p := range android.Profiles {
		list["Profile "+p.Name] = func(fields) { r.SetProfile(p) }
	}
	for _, p := range android.Postures {
		list["Posture "+p.Name] = func(fields) { r.SetPosture(p) }
	}
	return list
}
