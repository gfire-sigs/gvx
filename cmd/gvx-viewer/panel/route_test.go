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
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// track returns a GPX file whose places have the latitude 1 and the longitudes 0, 1, 2, and so on.
// after are the times of the places since the first one.
func track(after ...time.Duration) *strings.Reader {
	began := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	file := "<gpx><trk><trkseg>"
	for i, d := range after {
		file += fmt.Sprintf(`<trkpt lat="1" lon="%d"><time>%s</time></trkpt>`, i, began.Add(d).Format(time.RFC3339Nano))
	}
	return strings.NewReader(file + "</trkseg></trk></gpx>")
}

// moves returns the requests that move the guest to each place of track with a number in list.
func moves(list ...int) (calls []string) {
	for _, i := range list {
		for _, name := range []string{"gps", "network"} {
			calls = append(calls, fmt.Sprintf("cmd location providers set-test-provider-location %s --location 1.000000,%d.000000", name, i))
		}
	}
	return calls
}

// firstMove is the number of requests that move the guest to the first place.
const firstMove = 8

// The guest is at each place at its time. The buttons for the location and for the pause are off
// until the end of the route, and another route does not start.
func TestRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.PlayRoute(track(0, 10*time.Second, 40*time.Second), 2)
		see := func(text string, played int) {
			t.Helper()
			if v := b.View(); v.Route != text || v.Played != played {
				t.Errorf("the button has the text %q with %d %%, want %q with %d %%", v.Route, v.Played, text, played)
			}
		}
		b.wait(0)
		if got := b.s.take(); len(got) != firstMove || got[3] != moves(0)[0] || got[7] != moves(0)[1] {
			t.Errorf("the requests for the first place are %q", got)
		}
		b.only(true, "a route plays", ControlLocation, ControlSandbox)
		see("Stop", 0)
		b.PlayRoute(track(0), 1)
		b.wait(5*time.Second - time.Millisecond)
		b.requests()
		b.wait(time.Millisecond)
		b.requests(moves(1)...)
		see("Stop", 50)
		b.wait(15*time.Second - time.Millisecond)
		b.requests()
		b.status("", "")
		b.wait(time.Millisecond)
		b.requests(moves(2)...)
		b.status("Route: done", "")
		see("Play a route", 0)
		b.allOn()
		if b.s.open != 0 {
			t.Errorf("%d connections are open", b.s.open)
		}
	})
}

// A route cannot start while the request for a new location runs, because the two would then set the
// location in turn.
func TestRouteDuringLocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServer()
		s.commands["cmd"] = func(p *process) (int, string) { p.sleep(100 * time.Millisecond); return 0, "" }
		b := start(t, s)
		b.ClearLocation()
		b.wait(50 * time.Millisecond)
		b.only(true, "the request runs", ControlLocation, ControlRoute)
		b.PlayRoute(track(0), 1)
		b.wait(10 * time.Second)
		b.status("Location: done", "")
	})
}

// A press on Stop ends a route at once, and the guest stays at its last place.
func TestStopRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.StopRoute() // it has no effect
		b.PlayRoute(track(0, time.Second, time.Hour), 1)
		b.wait(2 * time.Second)
		b.s.take()
		b.StopRoute()
		b.wait(0)
		b.status("Route: done", "")
		b.allOn()
		b.wait(2 * time.Hour)
		b.requests()
	})
}

// A press on Stop also ends a move that runs. The other commands of this move do not start.
func TestStopDuringMove(t *testing.T) {
	for name, tt := range map[string]struct {
		wait  time.Duration // before the press
		calls int
	}{
		"first place": {100 * time.Millisecond, 1},
		"next place":  {(firstMove+1)*time.Second + 100*time.Millisecond, firstMove + 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServer()
				s.commands["cmd"] = func(p *process) (int, string) { p.sleep(time.Second); return 0, "" }
				b := start(t, s)
				b.PlayRoute(track(0, time.Second, 2*time.Second), 1)
				b.wait(tt.wait)
				b.StopRoute()
				b.wait(0)
				b.status("Route: done", "")
				b.allOn()
				b.wait(time.Hour)
				if got := s.take(); len(got) != tt.calls || s.open != 0 {
					t.Errorf("the guest got the requests %q, and %d connections are open; want %d requests", got, s.open, tt.calls)
				}
			})
		})
	}
}

// A guest that needs too much time for a move gets fewer places, but always the last one.
func TestRouteInSlowGuest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.s.set("cmd", func(p *process) (int, string) { p.sleep(time.Second); return 0, "" })
		var times []time.Duration
		for i := range 11 {
			times = append(times, time.Duration(i)*time.Second)
		}
		b.PlayRoute(track(times...), 1)
		b.wait(firstMove * time.Second)
		b.s.take()
		b.wait(10 * time.Second)
		b.requests(moves(1, 3, 5, 7, 9)...)
		b.wait(2 * time.Second)
		b.requests(moves(10)...)
		b.wait(time.Second)
		b.status("Route: done", "")
	})
}

// A route that cannot play or that cannot go on gives the reason, and the controls are on again.
func TestRouteFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.PlayRoute(strings.NewReader("PK\x03\x04"), 1)
		b.wait(0)
		b.requests()
		b.status("Route: the file is not a GPX file and not a KML file", "")
		b.allOn()

		b.PlayRoute(track(0, time.Second, time.Hour), 1)
		b.wait(0)
		b.s.set("cmd", fails("gps provider is not a test provider\n"))
		b.wait(time.Second)
		b.status("Route: gps provider is not a test provider", "")
		b.allOn()

		b.s.set("cmd", nil)
		b.PlayRoute(track(0, time.Second, time.Hour), 1)
		b.wait(0)
		b.s.setPaused(true)
		b.wait(time.Second)
		b.status("Route: the sandbox is paused", "Paused")
		if text := b.View().Route; text != "Play a route" {
			t.Errorf("the button has the text %q", text)
		}
	})
}

// A close of the panel ends a route at once.
func TestCloseDuringRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := start(t, newServer())
		b.PlayRoute(track(0, time.Hour), 1)
		b.wait(time.Minute)
		b.Close()
		b.wait(0)
		if !b.ended() || b.s.open != 0 {
			t.Errorf("the panel ended: %v, and %d connections are open; want true and 0", b.ended(), b.s.open)
		}
		if err := b.Finish(); err != nil {
			t.Errorf("the panel gives the error %v", err)
		}
	})
}
