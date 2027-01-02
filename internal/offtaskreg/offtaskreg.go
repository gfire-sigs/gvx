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

//go:build linux || windows || darwin

// Package offtaskreg lists the file system types, devices, socket providers,
// and netlink protocols that the io_uring off-task test matrix covers. Only
// tests import it: pkg/sentry/syscalls/linux runs the matrix, and pkg/gvx
// verifies that the production kernel registers nothing outside the list.
package offtaskreg

import (
	_ "embed" // registry.txt.
	"fmt"
	"slices"
	"strings"

	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// inertPrefix marks a registration that the matrix does not build.
const inertPrefix = "inert "

//go:embed registry.txt
var registry string

// Covered returns the sorted registrations that the matrix kernel must have.
func Covered() []string { return lines(false) }

// Inert returns the sorted registrations that the production kernel can have
// without coverage, because they never create a file there.
func Inert() []string { return lines(true) }

func lines(inert bool) []string {
	var out []string
	for line := range strings.Lines(registry) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if entry, ok := strings.CutPrefix(line, inertPrefix); ok == inert {
			out = append(out, entry)
		}
	}
	slices.Sort(out)
	return out
}

// Registrations returns the sorted registrations of vfsObj and of the socket
// and netlink tables of this binary, in the format of registry.txt. It reads
// the complete file system table, including types that /proc/filesystems
// omits. A device without a path has no node in /dev and is not listed.
func Registrations(vfsObj *vfs.VirtualFilesystem) ([]string, error) {
	var out []string
	for _, fsType := range vfsObj.FilesystemTypes() {
		out = append(out, fmt.Sprintf("filesystem %T", fsType))
	}
	err := vfsObj.ForEachDevice(func(pathname string, _ vfs.DeviceKind, _, _ uint32, _ uint16) error {
		out = append(out, "device "+pathname)
		return nil
	})
	for family, providers := range socket.ProviderTypes() {
		for _, p := range providers {
			out = append(out, fmt.Sprintf("socket %d %s", family, p))
		}
	}
	for _, p := range netlink.Protocols() {
		out = append(out, fmt.Sprintf("netlink %d", p))
	}
	slices.Sort(out)
	return slices.Compact(out), err
}
