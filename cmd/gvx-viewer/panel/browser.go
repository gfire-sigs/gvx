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
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// startPage is the content of the file that opens the page. ADDRESS is the address of the page.
const startPage = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="theme-color" content="#09090b">
<title>Android controls</title>
<style>html{background:#09090b}</style>
<script>location.replace("ADDRESS")</script>
</html>
`

// writeStart writes the file that opens the page at address, and it returns the path of the
// file. Other users can see the command line of the browser. So the browser gets this path,
// and only this user can read the file.
//
// The name is one of a few names in dir, because a browser keeps the place of the window for
// each path. A file that is older than startLimit comes from a panel that crashed.
func writeStart(dir, address string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for n := 1; ; n++ {
		name := filepath.Join(dir, fmt.Sprintf("panel-%d.html", n))
		if info, err := os.Stat(name); err == nil && time.Since(info.ModTime()) > startLimit {
			os.Remove(name)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.WriteString(strings.Replace(startPage, "ADDRESS", address, 1))
		if err = errors.Join(err, f.Close()); err != nil {
			os.Remove(name)
			return "", err
		}
		return name, nil
	}
}

// browser is an installed browser that knows the flag --app. It then shows a page in a window
// without an address bar and without tabs.
type browser struct {
	start   []string // the program and its first arguments
	running bool
}

// commands returns the commands that show the file name. The first one is the best. A browser
// that runs already comes first, because one more window needs less memory than one more
// browser. The last command is rest, and it shows the file in the default browser.
func commands(list []browser, rest []string, name string) [][]string {
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(a, b browser) int {
		switch {
		case a.running == b.running:
			return 0
		case a.running:
			return -1
		}
		return 1
	})
	address := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(name), "/")}
	var all [][]string
	for _, b := range list {
		all = append(all, append(slices.Clone(b.start), "--app="+address.String()))
	}
	return append(all, append(slices.Clone(rest), name))
}

// startFirst starts the first command of list that starts. It does not wait for its end.
func startFirst(list [][]string) error {
	var err error
	for _, argv := range list {
		cmd := exec.Command(argv[0], argv[1:]...)
		if err = cmd.Start(); err == nil {
			go cmd.Wait()
			return nil
		}
	}
	return fmt.Errorf("start a browser: %w", err)
}
