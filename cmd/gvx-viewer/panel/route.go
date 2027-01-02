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
	"errors"
	"io"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/route"
)

// playing is the state of the route button.
type playing struct {
	stop   context.CancelCauseFunc // ends the route that plays; nil for none
	played int                     // the part of the route that is over, in percent
}

// text returns the text of the route button.
func (p playing) text() string {
	if p.stop != nil {
		return "Stop"
	}
	return "Play a route"
}

// errStopped ends a route after a press on its button.
var errStopped = errors.New("stopped")

// PlayRoute moves the guest along the route in file, which is a GPX file or a KML file. The
// route runs speed times as fast as its times tell. A file that is not a route gives a message,
// and no command runs. PlayRoute does nothing while a route plays.
func (r *Runner) PlayRoute(file io.Reader, speed int) {
	places, err := route.Parse(file)
	r.mu.Lock()
	if !r.on(ControlRoute) || r.route.stop != nil {
		r.mu.Unlock()
		return
	}
	if err != nil {
		r.report("Route", "", err)
		r.mu.Unlock()
		r.changed()
		return
	}
	ctx, stop := context.WithCancelCause(r.actions)
	r.route = playing{stop: stop}
	r.jobs.Go(func() {
		_, err := r.connect(ctrl.CapExec, func(c Conn) (string, error) { return "", r.play(ctx, c, places, speed) })
		stop(nil)
		if errors.Is(err, errStopped) {
			err = nil
		}
		r.mu.Lock()
		r.route = playing{}
		r.report("Route", "", err)
		r.mu.Unlock()
		r.changed()
	})
	r.mu.Unlock()
	r.changed()
}

// StopRoute ends the route that plays. The guest stays at its last place.
func (r *Runner) StopRoute() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.route.stop != nil {
		r.route.stop(errStopped)
	}
}

// play moves the guest to each place of places at its time. A place whose time is over before the
// guest is ready for it has no effect, except the last one. play returns the cause of the end of
// ctx.
func (r *Runner) play(ctx context.Context, c Conn, places []route.Place, speed int) error {
	if err := runAll(ctx, c, android.SetLocation(places[0].Latitude, places[0].Longitude)); err != nil {
		return err
	}
	began := time.Now()
	next := time.NewTimer(0)
	defer next.Stop()
	due := func(i int) time.Duration { return places[i].After / time.Duration(speed) }
	for i := 1; i < len(places); i++ {
		for i+1 < len(places) && due(i+1) <= time.Since(began) {
			i++
		}
		next.Reset(due(i) - time.Since(began))
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-next.C:
		}
		if err := runAll(ctx, c, android.MoveLocation(places[i].Latitude, places[i].Longitude)); err != nil {
			return err
		}
		r.setPlayed(100 * i / (len(places) - 1))
	}
	return nil
}

// setPlayed shows the part of the route that is over.
func (r *Runner) setPlayed(percent int) {
	r.mu.Lock()
	news := r.route.played != percent
	r.route.played = percent
	r.mu.Unlock()
	if news {
		r.changed()
	}
}
