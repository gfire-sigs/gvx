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
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// programs are the names of the browsers that know the flag --app.
var programs = []string{"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe"}

// installed returns the browsers of programs that are installed. Windows has the path of each
// one in its list of applications.
func installed() []browser {
	now := running()
	var list []browser
	for _, name := range programs {
		for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
			path := appPath(root, name)
			if _, err := os.Stat(path); err != nil {
				continue
			}
			runs := slices.ContainsFunc(now, func(p string) bool { return strings.EqualFold(p, path) })
			list = append(list, browser{start: []string{path}, running: runs})
			break
		}
	}
	return list
}

// appPath returns the path of the application name in the list below root, or an empty text.
func appPath(root registry.Key, name string) string {
	key, err := registry.OpenKey(root, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\`+name, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	path, kind, err := key.GetStringValue("")
	if err != nil {
		return ""
	}
	if kind == registry.EXPAND_SZ {
		path, err = registry.ExpandString(path)
		if err != nil {
			return ""
		}
	}
	return strings.Trim(path, `"`)
}

// running returns the paths of the programs in programs that run now.
func running() []string {
	list, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(list)
	var paths []string
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(list, &entry); err == nil; err = windows.Process32Next(list, &entry) {
		if !slices.Contains(programs, strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))) {
			continue
		}
		if path := imagePath(entry.ProcessID); !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	return paths
}

// imagePath returns the path of the program of the process id, or an empty text.
func imagePath(id uint32) string {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, id)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(process)
	path := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(process, 0, &path[0], &size) != nil {
		return ""
	}
	return windows.UTF16ToString(path[:size])
}

// defaultBrowser returns the command that shows a file in the program for its type.
func defaultBrowser() []string {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	return []string{filepath.Join(system, "rundll32.exe"), "url.dll,FileProtocolHandler"}
}
