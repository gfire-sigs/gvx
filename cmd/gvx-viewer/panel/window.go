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
	"github.com/ironpark/ggui"
	"github.com/ironpark/ggui/ui"
	"github.com/ironpark/ggui/widget"
	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

// window is the content of the panel window. Only the UI thread uses it.
type window struct {
	r    *Runner
	view *ggui.StateValue[View]

	profile             *ggui.StateValue[android.Profile]
	latitude, longitude *ggui.StateValue[string]
	level               *ggui.StateValue[string]
	charge              *ggui.StateValue[android.Charge]
}

// newWindow returns a window with empty fields. Each list shows its first entry.
func newWindow() *window {
	return &window{
		view:      ggui.State(new(Runner).View()),
		profile:   ggui.State(android.Profiles[0]),
		latitude:  ggui.State(""),
		longitude: ggui.State(""),
		level:     ggui.State(""),
		charge:    ggui.State(android.Charges[0]),
	}
}

// connect starts the runner of the window with start and shows it in h. A request to
// close the window closes the runner. The window itself stays until Runner.Done.
func (w *window) connect(h ggui.Host, start func(changed func()) *Runner) {
	w.r = start(func() {
		h.Post(func() {
			ggui.RunAction(func(u ggui.UI) { u.Set(w.view, w.r.View()) })
		})
	})
	h.OnCloseRequest(func() bool {
		w.r.Close()
		return false
	})
}

// build returns the widgets of the window. The text of the state and the result of the
// last action stay above the part that scrolls. The scroll bar has its place in the right
// margin, so it covers no control.
func (w *window) build() ggui.Widget {
	groups := []ggui.Widget{w.keys(), w.rotation(), w.screen(), w.location(), w.battery(), w.sandbox()}
	return widget.Padding(widget.Column(
		widget.TextOf(ggui.Map(w.view, func(v View) string { return v.State })),
		ui.CaptionOf(ggui.Map(w.view, func(v View) string { return v.Status })),
		widget.Expanded(widget.Scroll(widget.Padding(widget.Column(groups...).Space(2).Stretch(), 0, 12, 0, 0))),
	).Space(1).Stretch(), 12, 0, 12, 12)
}

// keys returns the buttons of the keys.
func (w *window) keys() ggui.Widget {
	var buttons []ggui.Widget
	for _, k := range android.Keys {
		buttons = append(buttons, w.button(ControlKeys, k.Name, func() { w.r.Key(k) }))
	}
	return group("Keys", widget.Grid(2, buttons...).Space(1))
}

// rotation returns the buttons that turn the screen.
func (w *window) rotation() ggui.Widget {
	turn := func(name string, t android.Turn) ggui.Widget {
		return w.button(ControlRotation, name, func() { w.r.Turn(name, t) })
	}
	return group("Rotation", widget.Grid(2,
		turn("Rotate left", android.TurnLeft),
		turn("Rotate right", android.TurnRight),
		w.button(ControlRotation, "Automatic", func() { w.r.Automatic() }),
	).Space(1))
}

// screen returns the controls for the pictures and for the size of the screen.
func (w *window) screen() ggui.Widget {
	record := ggui.Map(w.view, func(v View) string { return v.Record })
	return group("Screen",
		widget.Grid(2,
			w.button(ControlScreenshot, "Screenshot", func() { w.r.Screenshot() }),
			w.changing(ControlRecord, record, func() { w.r.Record() }),
		).Space(1),
		widget.Grid(2,
			ui.Select(w.profile).Options(android.Profiles[:]).
				Format(func(p android.Profile) string { return p.Name }).
				Name("Profile").BindDisabled(w.off(ControlProfile)),
			ui.Button("Apply", func(u ggui.UI) { w.r.SetProfile(u.Peek(w.profile)) }).
				Outline().BindDisabled(w.off(ControlProfile)),
		).Space(1))
}

// location returns the controls for the place of the guest.
func (w *window) location() ggui.Widget {
	off := w.off(ControlLocation)
	return group("Location",
		widget.Grid(2,
			ui.Field("Latitude", ui.TextField(w.latitude).BindDisabled(off)),
			ui.Field("Longitude", ui.TextField(w.longitude).BindDisabled(off)),
			ui.Button("Set", func(u ggui.UI) { w.r.SetLocation(u.Peek(w.latitude), u.Peek(w.longitude)) }).
				Outline().Name("Set the location").BindDisabled(off),
			ui.Button("Clear", func(ggui.UI) { w.r.ClearLocation() }).
				Outline().Name("Clear the location").BindDisabled(off),
		).Space(1))
}

// battery returns the controls for the battery of the guest.
func (w *window) battery() ggui.Widget {
	off := w.off(ControlBattery)
	return group("Battery",
		widget.Grid(2,
			ui.Field("Level", ui.TextField(w.level).BindDisabled(off)),
			ui.Field("Status", ui.Select(w.charge).Options(android.Charges[:]).
				Format(func(c android.Charge) string { return c.Name }).BindDisabled(off)),
			ui.Button("Set", func(u ggui.UI) { w.r.SetBattery(u.Peek(w.level), u.Peek(w.charge)) }).
				Outline().Name("Set the battery").BindDisabled(off),
			ui.Button("Reset", func(ggui.UI) { w.r.ResetBattery() }).
				Outline().Name("Reset the battery").BindDisabled(off),
		).Space(1))
}

// sandbox returns the button that pauses the sandbox and continues it.
func (w *window) sandbox() ggui.Widget {
	text := ggui.Map(w.view, func(v View) string { return v.Sandbox })
	return group("Sandbox", w.changing(ControlSandbox, text, func() { w.r.Sandbox() }))
}

// button returns a button of the control c.
func (w *window) button(c Control, text string, press func()) ggui.Widget {
	return ui.Button(text, func(ggui.UI) { press() }).Outline().BindDisabled(w.off(c))
}

// changing returns a button of the control c with a text that changes.
func (w *window) changing(c Control, text ggui.Readable[string], press func()) ggui.Widget {
	return ui.ButtonWith(widget.TextOf(text), func(ggui.UI) { press() }).
		BindName(text).Outline().BindDisabled(w.off(c))
}

// off tells that the user cannot use the control c.
func (w *window) off(c Control) ggui.Readable[bool] {
	return ggui.Map(w.view, func(v View) bool { return !v.On[c] })
}

// group returns a group of controls below its name.
func group(name string, controls ...ggui.Widget) ggui.Widget {
	return widget.Column(append([]ggui.Widget{ui.Heading(name)}, controls...)...).Space(1).Stretch()
}
