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

package gvx

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// offTaskRegistryFixture is the registry fixture of the io_uring off-task
// matrix. TestIOUringOffTaskMatrixRegistries in pkg/sentry/syscalls/linux
// verifies it against the matrix kernel.
const offTaskRegistryFixture = "../sentry/syscalls/linux/testdata/offtask_registry.txt"

// offTaskRegistry is the parsed content of offtask_registry.txt.
type offTaskRegistry struct {
	filesystems []string
	aliases     map[string]string
	devices     []string
	sockets     map[int][]string
	// inert lists socket providers that never create a socket in a gvx
	// kernel. The matrix does not build them.
	inert   map[int][]string
	netlink []int
}

// loadOffTaskRegistry parses the registry fixture at path.
func loadOffTaskRegistry(path string) (*offTaskRegistry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	reg := &offTaskRegistry{aliases: map[string]string{}, sockets: map[int][]string{}, inert: map[int][]string{}}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, rest, _ := strings.Cut(line, " ")
		var a, b string
		var perr error
		switch kind {
		case "filesystem", "device":
			_, perr = fmt.Sscanf(rest, "%q", &a)
		case "netlink":
			_, perr = fmt.Sscanf(rest, "%q", &a)
		case "alias", "socket", "inert":
			_, perr = fmt.Sscanf(rest, "%q %q", &a, &b)
		default:
			perr = fmt.Errorf("unknown kind %q", kind)
		}
		if perr != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n+1, perr)
		}
		switch kind {
		case "filesystem":
			reg.filesystems = append(reg.filesystems, a)
		case "device":
			reg.devices = append(reg.devices, a)
		case "alias":
			reg.aliases[a] = b
		case "socket":
			family, err := strconv.Atoi(a)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			reg.sockets[family] = append(reg.sockets[family], b)
		case "inert":
			family, err := strconv.Atoi(a)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			reg.inert[family] = append(reg.inert[family], b)
		case "netlink":
			protocol, err := strconv.Atoi(a)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			reg.netlink = append(reg.netlink, protocol)
		}
	}
	slices.Sort(reg.filesystems)
	slices.Sort(reg.devices)
	slices.Sort(reg.netlink)
	for _, types := range reg.sockets {
		slices.Sort(types)
	}
	return reg, nil
}

// newCoverageVFS returns a VFS on which registerKernelVFS has run.
func newCoverageVFS(t *testing.T) (*vfs.VirtualFilesystem, func()) {
	t.Helper()
	mf := newTestMemoryFile(t, "offtask-matrix-coverage")
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	if err := registerKernelVFS(vfsObj, nil); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	return vfsObj, func() { vfsObj.Release(sctx) }
}

// offTaskMatrixGaps returns every filesystem type and device of vfsObj, and
// every socket provider and netlink protocol linked into this binary, that
// reg does not cover. It reads the complete filesystem registry, including
// types registered without AllowUserList. An alias must name a listed type
// with the same implementation.
func offTaskMatrixGaps(reg *offTaskRegistry, vfsObj *vfs.VirtualFilesystem) ([]string, error) {
	types := vfsObj.FilesystemTypes()
	var gaps []string
	for name, fsType := range types {
		if slices.Contains(reg.filesystems, name) {
			continue
		}
		target, ok := reg.aliases[name]
		if !ok {
			gaps = append(gaps, fmt.Sprintf("filesystem %q (%T)", name, fsType))
			continue
		}
		targetType, ok := types[target]
		if !ok || !slices.Contains(reg.filesystems, target) {
			gaps = append(gaps, fmt.Sprintf("filesystem alias %q names %q, which is not registered or not listed", name, target))
			continue
		}
		if fmt.Sprintf("%T", fsType) != fmt.Sprintf("%T", targetType) {
			gaps = append(gaps, fmt.Sprintf("filesystem alias %q is %T, but %q is %T", name, fsType, target, targetType))
		}
	}
	err := vfsObj.ForEachDevice(func(pathname string, _ vfs.DeviceKind, _, _ uint32, _ uint16) error {
		if !slices.Contains(reg.devices, pathname) {
			gaps = append(gaps, fmt.Sprintf("device %q", pathname))
		}
		return nil
	})
	for family, providers := range socket.ProviderTypes() {
		for _, p := range providers {
			if !slices.Contains(reg.sockets[family], p) && !slices.Contains(reg.inert[family], p) {
				gaps = append(gaps, fmt.Sprintf("socket provider %s for family %d", p, family))
			}
		}
	}
	for _, p := range netlink.Protocols() {
		if !slices.Contains(reg.netlink, p) {
			gaps = append(gaps, fmt.Sprintf("netlink protocol %d", p))
		}
	}
	slices.Sort(gaps)
	return gaps, err
}

// TestOffTaskMatrixCoversKernelVFS fails when the production kernel
// registers a filesystem type, device, socket provider, or netlink protocol
// that the io_uring off-task matrix does not build. Socket providers register
// in init functions, so this test reads the providers that pkg/gvx links.
// Add the new entry to the matrix in pkg/sentry/syscalls/linux and to
// offtask_registry.txt, or list a second name of an existing filesystem type
// as an alias there.
func TestOffTaskMatrixCoversKernelVFS(t *testing.T) {
	reg, err := loadOffTaskRegistry(offTaskRegistryFixture)
	if err != nil {
		t.Fatal(err)
	}
	vfsObj, release := newCoverageVFS(t)
	defer release()
	gaps, err := offTaskMatrixGaps(reg, vfsObj)
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	for _, gap := range gaps {
		t.Errorf("the production kernel registers %s, which the off-task matrix does not cover", gap)
	}
}

// TestOffTaskMatrixGapsDetectsUnlistedRegistration proves that the guard
// reads registrations that /proc/filesystems omits, rejects an alias of the
// wrong implementation, and reports providers missing from the fixture.
func TestOffTaskMatrixGapsDetectsUnlistedRegistration(t *testing.T) {
	reg, err := loadOffTaskRegistry(offTaskRegistryFixture)
	if err != nil {
		t.Fatal(err)
	}
	vfsObj, release := newCoverageVFS(t)
	defer release()
	// Neither type is user-listed or user-mountable.
	vfsObj.MustRegisterFilesystemType("offtask-dummy", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	vfsObj.MustRegisterFilesystemType("offtask-alias", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	reg.aliases["offtask-alias"] = "ext4"
	// Drop one listed provider and protocol, as if the fixture missed them.
	reg.sockets[1] = nil
	reg.netlink = slices.DeleteFunc(reg.netlink, func(p int) bool { return p == 0 })

	gaps, err := offTaskMatrixGaps(reg, vfsObj)
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	want := []string{
		`filesystem "offtask-dummy" (tmpfs.FilesystemType)`,
		`filesystem alias "offtask-alias" is tmpfs.FilesystemType, but "ext4" is ext4lite.FilesystemType`,
		`netlink protocol 0`,
		`socket provider *unix.provider for family 1`,
	}
	slices.Sort(want)
	if !slices.Equal(gaps, want) {
		t.Errorf("gaps = %q, want %q", gaps, want)
	}
}
