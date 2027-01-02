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
	"slices"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

// Key presses a key. The presses run one after the other. At most waitingKeys presses
// wait, and a further one has no effect. When the actions go off, the waiting presses
// are dropped.
func (r *Runner) Key(k android.Key) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.on(ControlKeys) || len(r.keys) > waitingKeys {
		return
	}
	r.keys = append(r.keys, k)
	if len(r.keys) == 1 {
		r.jobs.Go(func() { r.pressKeys(k) })
	}
}

// pressKeys presses k and the keys that wait after it.
func (r *Runner) pressKeys(k android.Key) {
	for more := true; more; {
		_, err := r.connect(ctrl.CapExec, r.sequence(k.Commands()))
		r.mu.Lock()
		r.report(k.Name, "", err)
		if r.keys = r.keys[1:]; !r.on(ControlKeys) {
			r.keys = nil
		}
		if more = len(r.keys) > 0; more {
			k = r.keys[0]
		}
		r.mu.Unlock()
		r.changed()
	}
}

// Turn turns the screen from its present rotation. name is the text of the button.
func (r *Runner) Turn(name string, t android.Turn) {
	r.act(ControlRotation, name, func(c Conn) (string, error) {
		out, err := request.Command(r.actions, c, android.DisplaysCommand(), request.AnswerLimit, request.AnswerBytes)
		if err != nil {
			return "", err
		}
		now, ok := android.ParseDisplays(out)
		if !ok {
			return "", errNoRotation
		}
		return r.sequence(t.Commands(now))(c)
	})
}

// Automatic gives the rotation back to Android.
func (r *Runner) Automatic() {
	r.act(ControlRotation, "Automatic", r.sequence(android.AutomaticRotation()))
}

// Screenshot writes the screen to a new PNG file.
func (r *Runner) Screenshot() {
	r.act(ControlScreenshot, "Screenshot", func(c Conn) (string, error) {
		out, err := create(r.dir, "screenshot-", ".png", pngStart)
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeoutCause(r.actions, commandLimit, request.LimitError(commandLimit))
		defer cancel()
		res, err := request.Run(ctx, c, ctrl.ExecRequest{Argv: android.ScreenshotCommand(), Stdout: out}, screenshotBytes)
		if err == nil {
			err = request.Exit(nil, res)
		}
		return out.finish(err)
	})
}

// SetProfile gives the screen the size and the density of p.
func (r *Runner) SetProfile(p android.Profile) {
	r.act(ControlProfile, "Profile", func(c Conn) (string, error) {
		_, err := r.sequence(p.Commands())(c)
		if err == nil {
			r.mu.Lock()
			r.profile = p.Name
			r.mu.Unlock()
		}
		return "", err
	})
}

// SetPosture gives a device that folds the posture p. It has no effect on another device.
func (r *Runner) SetPosture(p android.Posture) {
	r.mu.Lock()
	fold, folds := r.fold, r.posture != ""
	r.mu.Unlock()
	if !folds {
		return
	}
	r.act(ControlProfile, "Posture", func(c Conn) (string, error) {
		_, err := r.sequence(fold.Commands(p))(c)
		if err == nil {
			r.mu.Lock()
			r.posture = p.Name
			r.mu.Unlock()
		}
		return "", err
	})
}

// readFold asks the guest whether it folds. After a restart of a closed device, it also gives Android the
// state again. The controls for the size of the screen are busy in this time. After a failure, a read of the
// state starts readFold again.
func (r *Runner) readFold() {
	var (
		fold android.Fold
		now  android.Posture
	)
	_, err := r.connect(ctrl.CapExec, func(c Conn) (string, error) {
		out, err := r.command(c, android.FoldCommand())
		if err != nil {
			return "", err
		}
		var again []android.Command
		fold, now, again = android.ParseFold(out)
		return r.sequence(again)(c)
	})
	r.mu.Lock()
	r.busy[ControlProfile] = false
	if err == nil || now.Name != "" {
		r.fold, r.posture = fold, now.Name
	}
	r.mu.Unlock()
	r.changed()
	if err == nil {
		return
	}
	select {
	case <-r.actions.Done():
	case <-time.After(stateRetry):
	}
	r.mu.Lock()
	r.asked = false
	r.lookNow()
	r.mu.Unlock()
}

// SetLocation puts the guest at a place. A text that is not a number of the correct
// range gives a message, and no command runs.
func (r *Runner) SetLocation(latitude, longitude string) {
	lat, err := android.ParseLatitude(latitude)
	lon, lonErr := android.ParseLongitude(longitude)
	if err == nil {
		err = lonErr
	}
	r.set(ControlLocation, "Location", err, android.SetLocation(lat, lon))
}

// ClearLocation gives the location back to Android.
func (r *Runner) ClearLocation() {
	r.act(ControlLocation, "Location", r.sequence(android.ClearLocation()))
}

// SetBattery gives the battery a level and a state. Invalid input gives a message instead.
func (r *Runner) SetBattery(level string, c android.Charge) {
	n, err := android.ParseLevel(level)
	if err == nil && !slices.Contains(android.Charges[:], c) {
		err = errors.New("unknown state of the battery")
	}
	var list []android.Command
	if err == nil {
		list = android.SetBattery(n, c)
	}
	r.set(ControlBattery, "Battery", err, list)
}

// ResetBattery gives the battery back to Android.
func (r *Runner) ResetBattery() {
	r.act(ControlBattery, "Battery", r.sequence(android.ResetBattery()))
}

// SetHeat gives the device the thermal state h.
func (r *Runner) SetHeat(h android.Heat) {
	r.act(ControlHeat, "Thermal state", r.sequence(h.Commands()))
}

// ResetHeat gives the thermal state back to Android.
func (r *Runner) ResetHeat() {
	r.act(ControlHeat, "Thermal state", r.sequence(android.ResetHeat()))
}

// SetNetwork gives the device the network n. The airplane mode keeps the speed and the delay. A socket that
// does not allow a limit has none to remove.
func (r *Runner) SetNetwork(n android.Network) {
	r.act(ControlNetwork, "Network", func(c Conn) (string, error) {
		if !n.Airplane {
			_, err := r.connect(ctrl.CapNetwork, r.speed(n))
			if err != nil && !(n.Unlimited() && errors.Is(err, ctrl.ErrNotAllowed)) {
				return "", err
			}
		}
		return r.sequence(n.Commands())(c)
	})
}

// speed returns an action that sets the speed and the delay of n.
func (r *Runner) speed(n android.Network) func(c Conn) (string, error) {
	return func(c Conn) (string, error) {
		ctx, cancel := context.WithTimeoutCause(r.actions, commandLimit, request.LimitError(commandLimit))
		defer cancel()
		return "", request.Result(ctx, c.SetNetwork(ctx, n.Up, n.Down, n.Delay))
	}
}

// Sandbox pauses the sandbox, or it continues a paused one. An answer that the sandbox
// is not paused is a success for the button Continue.
func (r *Runner) Sandbox() {
	r.mu.Lock()
	name, pause := "Pause", r.state != android.Paused
	r.mu.Unlock()
	if !pause {
		name = "Continue"
	}
	r.act(ControlSandbox, name, func(c Conn) (string, error) { return "", r.setPaused(c, pause) })
}

// setPaused sends one request to pause or to continue the sandbox. After a time limit or
// the end of the connection, the effect of the request is not known. The next read of the
// state then finds it, and a pause counts as a pause of the panel.
func (r *Runner) setPaused(c Conn, pause bool) error {
	if r.actions.Err() != nil {
		return context.Cause(r.actions) // the close came during the dial
	}
	ctx, cancel := context.WithTimeoutCause(context.Background(), commandLimit, request.LimitError(commandLimit))
	defer cancel()
	send := c.Unpause
	if pause {
		send = c.Pause
	}
	err := request.Result(ctx, send(ctx))
	refusal, _ := errors.AsType[*request.Error](err)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case err == nil:
		r.mine = pause
		if pause {
			r.state = android.Paused
		}
	case refusal == nil || refusal.Code == "":
		r.mine = true
	case !pause && refusal.Code == request.CodeNotPaused:
		r.mine, err = false, nil
	}
	r.lookNow()
	return err
}

// continueMine continues the sandbox when the panel paused it. After a failure, the
// sandbox stays paused, and Finish returns the reason.
func (r *Runner) continueMine() {
	r.mu.Lock()
	mine := r.mine
	r.mu.Unlock()
	if !mine {
		return
	}
	_, err := r.connect(ctrl.CapPause, func(c Conn) (string, error) {
		ctx, cancel := context.WithTimeoutCause(context.Background(), commandLimit, request.LimitError(commandLimit))
		defer cancel()
		return "", request.Result(ctx, c.Unpause(ctx))
	})
	if e, ok := errors.AsType[*request.Error](err); err == nil || ok && e.Code == request.CodeNotPaused {
		return
	}
	r.mu.Lock()
	r.report("Continue", "", err)
	r.mu.Unlock()
}

// set runs the commands list for the control c, or it shows err when it is not nil.
func (r *Runner) set(c Control, name string, err error, list []android.Command) {
	if err == nil {
		r.act(c, name, r.sequence(list))
		return
	}
	r.mu.Lock()
	r.report(name, "", err)
	r.mu.Unlock()
	r.changed()
}

// act runs f for the control c on its own goroutine with a new connection. The control
// is off until f returns. act does nothing when the control is off already.
func (r *Runner) act(c Control, name string, f func(c Conn) (string, error)) {
	r.mu.Lock()
	if !r.on(c) {
		r.mu.Unlock()
		return
	}
	r.busy[c] = true
	jobs, capability := &r.jobs, ctrl.CapExec
	if c == ControlSandbox {
		jobs, capability = &r.kept, ctrl.CapPause
	}
	jobs.Go(func() {
		text, err := r.connect(capability, f)
		r.mu.Lock()
		r.busy[c] = false
		r.report(name, text, err)
		r.mu.Unlock()
		r.changed()
	})
	r.mu.Unlock()
	r.changed()
}

// command runs one short command of an action.
func (r *Runner) command(c Conn, argv []string) (string, error) {
	return request.Command(r.actions, c, argv, commandLimit, commandBytes)
}

// sequence returns an action that runs the commands of list one after the other until
// one fails.
func (r *Runner) sequence(list []android.Command) func(c Conn) (string, error) {
	return func(c Conn) (string, error) { return "", runAll(r.actions, c, list) }
}

// runAll runs the commands of list one after the other until one fails. The end of ctx also ends
// the command that runs.
func runAll(ctx context.Context, c Conn, list []android.Command) error {
	for _, cmd := range list {
		_, err := request.Command(ctx, c, cmd.Argv, commandLimit, commandBytes)
		if _, exited := errors.AsType[request.ExitError](err); err != nil && !(exited && cmd.AnyExit) {
			return err
		}
	}
	return nil
}
