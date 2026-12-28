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

//go:build !windows && !darwin

package panel

import (
	"os/exec"
	"slices"
	"strings"
)

// installed returns the browsers with the flag --app in the search path.
func installed() []browser {
	out, _ := exec.Command("ps", "-Ao", "comm=").Output()
	running := strings.Split(string(out), "\n")
	var list []browser
	for _, b := range []struct{ command, process string }{
		{"google-chrome-stable", "chrome"},
		{"microsoft-edge-stable", "msedge"},
		{"brave-browser", "brave"},
		{"vivaldi-stable", "vivaldi-bin"},
		{"chromium", "chromium"},
		{"chromium-browser", "chromium-browse"}, // ps cuts the name after 15 characters
	} {
		if path, err := exec.LookPath(b.command); err == nil {
			list = append(list, browser{start: []string{path}, running: slices.Contains(running, b.process)})
		}
	}
	return list
}

// defaultBrowser returns the command that shows a file in the program for its type.
func defaultBrowser() []string { return []string{"xdg-open"} }
