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

package android

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Posture is a posture of a device that folds.
type Posture struct {
	Name  string // the text for the user
	state string // the name of its device state in Android
}

// Postures are the postures in the order of the control panel.
var Postures = [...]Posture{{"Closed", "CLOSED"}, {"Half open", "HALF_OPENED"}, {"Open", "OPENED"}}

// Fold has the number of the device state of each posture.
type Fold [len(Postures)]string

// outside is the screen of a closed device. The other postures have the screen of the device.
var outside = Profile{width: 1080, height: 2092, density: 420}

// Commands returns the commands that give the device the posture p.
func (f Fold) Commands(p Posture) []Command {
	i := slices.Index(Postures[:], p)
	screen := Profiles[0]
	if i == 0 {
		screen = outside
	}
	return append([]Command{{Argv: []string{"cmd", "device_state", "state", f[i]}}}, screen.Commands()...)
}

// FoldCommand returns the command that prints the device states, the state now, and the size of the screen.
func FoldCommand() []string {
	return []string{"sh", "-c", "cmd device_state print-states; cmd device_state print-state; wm size"}
}

// deviceState finds a device state in the output of FoldCommand. Android has no state above 10000.
var deviceState = regexp.MustCompile(`identifier=([0-9]{1,5}), name='([^']+)'`)

// ParseFold returns the device states of a guest that folds and its posture now from the output of
// FoldCommand. The posture of another guest has no name. After a restart, Android has the size of the closed
// device but not its state. Then again has the command that gives Android this state.
func ParseFold(out string) (f Fold, now Posture, again []Command) {
	for _, m := range deviceState.FindAllStringSubmatch(out, -1) {
		if i := slices.IndexFunc(Postures[:], func(p Posture) bool { return p.state == m[2] }); i >= 0 {
			f[i] = m[1]
		}
	}
	if slices.Contains(f[:], "") {
		return Fold{}, Posture{}, nil
	}
	now = Postures[len(Postures)-1]
	closed := fmt.Sprintf("Override size: %dx%d", outside.width, outside.height) // in the last line
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if i := slices.Index(f[:], line); i >= 0 {
			now = Postures[i]
		}
		if line == closed && now != Postures[0] {
			now = Postures[0]
			again = f.Commands(now)[:1]
		}
	}
	return f, now, again
}
