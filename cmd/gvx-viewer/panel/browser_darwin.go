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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// installed returns the browsers with the flag --app in the folders for applications.
func installed() []browser {
	running, _ := exec.Command("/bin/ps", "-Axo", "comm=").Output()
	folders := []string{"/Applications"}
	if home, err := os.UserHomeDir(); err == nil {
		folders = append(folders, filepath.Join(home, "Applications"))
	}
	var list []browser
	for _, name := range []string{"Google Chrome", "Microsoft Edge", "Brave Browser", "Vivaldi", "Chromium"} {
		for _, folder := range folders {
			app := filepath.Join(folder, name+".app")
			if _, err := os.Stat(app); err != nil {
				continue
			}
			list = append(list, browser{
				start:   []string{"/usr/bin/open", "-na", app, "--args"},
				running: strings.Contains(string(running), app+"/"),
			})
			break
		}
	}
	return list
}

// defaultBrowser returns the command that shows a file in the program for its type.
func defaultBrowser() []string { return []string{"/usr/bin/open"} }
