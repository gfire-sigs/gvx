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
func writeStart(dir, address string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "panel-*.html")
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(strings.Replace(startPage, "ADDRESS", address, 1))
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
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
	if len(rest) != 0 {
		all = append(all, append(slices.Clone(rest), name))
	}
	return all
}

// startFirst tries the next command after a start error or an immediate nonzero exit.
func startFirst(list [][]string) error {
	const grace = 500 * time.Millisecond
	if len(list) == 0 {
		return errors.New("no browser command is available")
	}
	var err error
	for _, argv := range list {
		cmd := exec.Command(argv[0], argv[1:]...)
		if err = cmd.Start(); err != nil {
			continue
		}
		result := make(chan error, 1)
		go func() { result <- cmd.Wait() }()
		timer := time.NewTimer(grace)
		select {
		case err = <-result:
			timer.Stop()
			if err == nil {
				return nil
			}
		case <-timer.C:
			return nil
		}
	}
	return fmt.Errorf("start a browser: %w", err)
}
