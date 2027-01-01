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

package sys_test

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"
	"time"
	"weak"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// topoRenderNode returns the topology of one render node, with the name node
// and the minor number minor, on the PCI slot slot. The shape is the shape that
// an extension gives: a PCI folder, a class link, and a link in /sys/dev/char.
func topoRenderNode(t *testing.T, node string, minor uint32, slot string) sys.TopologyAddition {
	t.Helper()
	top, err := sys.VirtioPCIDeviceTopology(sys.VirtioPCIDeviceSpec{
		PCISlot:        slot,
		VirtioName:     "virtio0",
		VendorID:       0x1af4,
		DeviceID:       0x1050,
		SubVendorID:    0x1af4,
		SubDeviceID:    0x1100,
		Revision:       0x01,
		ClassCode:      0x038000,
		VirtioDeviceID: 0x10,
		VirtioDriver:   "virtio_gpu",
		ClassName:      "drm",
		NodeName:       node,
		DevName:        "dri/" + node,
		DevType:        "drm_minor",
		Major:          226,
		Minor:          minor,
	})
	if err != nil {
		t.Fatalf("VirtioPCIDeviceTopology(%s): %v", node, err)
	}
	return top
}

// mountedCopy mounts sysfs on the VFS of e in a new mount namespace. It returns
// an environment that reads the new mount. The environment e keeps its own
// mount. A nil data gives a mount without InternalData, as the mount of init.
func (e *ndEnv) mountedCopy(data *sys.InternalData) *ndEnv {
	e.t.Helper()
	opts := &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true}}
	if data != nil {
		opts.GetFilesystemOptions.InternalData = data
	}
	mntns, err := e.vfs.NewMountNamespace(e.ctx, e.creds, "", sys.Name, opts, nil)
	if err != nil {
		e.t.Fatalf("NewMountNamespace(sysfs): %v", err)
	}
	c := *e
	c.ctx = vfs.WithMountNamespace(e.ctx, mntns)
	c.root = mntns.Root(c.ctx)
	e.t.Cleanup(func() {
		c.root.DecRef(c.ctx)
		mntns.DecRef(c.ctx)
	})
	return &c
}

// topoRequireNode fails the test unless the mount of m shows the render node
// node with the minor number minor in /class/drm and in /dev/char.
func topoRequireNode(t *testing.T, m *ndEnv, node string, minor uint32) {
	t.Helper()
	charName := fmt.Sprintf("226:%d", minor)
	classNames, err := m.list("/class/drm")
	if err != nil || !slices.Contains(classNames, node) {
		t.Errorf("list /class/drm = (%v, %v), want %s", classNames, err, node)
	}
	charNames, err := m.list("/dev/char")
	if err != nil || !slices.Contains(charNames, charName) {
		t.Errorf("list /dev/char = (%v, %v), want %s", charNames, err, charName)
	}
	if got, err := m.vfs.ReadlinkAt(m.ctx, m.creds, m.pop("/dev/char/"+charName)); err != nil || got == "" {
		t.Errorf("readlink /dev/char/%s = (%q, %v), want a target", charName, got, err)
	}
}

// topoRequireNoDRM fails the test when the mount of m shows a class drm or a
// link of the major number 226 in /dev/char.
func topoRequireNoDRM(t *testing.T, m *ndEnv) {
	t.Helper()
	classNames, err := m.list("/class")
	if err != nil {
		t.Fatalf("list /class: %v", err)
	}
	if slices.Contains(classNames, "drm") {
		t.Errorf("list /class = %v, want no drm", classNames)
	}
	charNames, err := m.list("/dev/char")
	if err != nil {
		t.Fatalf("list /dev/char: %v", err)
	}
	if len(charNames) != 0 {
		t.Errorf("list /dev/char = %v, want no entry", charNames)
	}
}

func TestTopologyGuestMountShowsStoredNodes(t *testing.T) {
	for _, android := range []bool{false, true} {
		t.Run(fmt.Sprintf("android=%v", android), func(t *testing.T) {
			e := newNDEnv(t)
			if android {
				kernel.KernelFromContext(e.ctx).SetAndroidGuest()
			}
			top := topoRenderNode(t, "renderD128", 128, "0000:00:01.0")
			sys.SetTopologies(e.vfs, []sys.TopologyAddition{top})

			// The mount of the host carries InternalData, as the core of gvx mounts it.
			host := e.mountedCopy(&sys.InternalData{Topologies: []sys.TopologyAddition{top}})
			topoRequireNode(t, host, "renderD128", 128)

			// The mount of init has no InternalData. It shows the same nodes.
			guest := e.mountedCopy(nil)
			topoRequireNode(t, guest, "renderD128", 128)
			if names, err := guest.list("/devices/pci0000:00"); err != nil || !slices.Contains(names, "0000:00:01.0") {
				t.Errorf("list /devices/pci0000:00 = (%v, %v), want 0000:00:01.0", names, err)
			}
			if got := ndMustRead(t, guest, "/class/drm/renderD128/dev"); got != "226:128\n" {
				t.Errorf("read /class/drm/renderD128/dev = %q, want 226:128", got)
			}
		})
	}
}

func TestTopologyMountWithInternalDataKeepsItsBehavior(t *testing.T) {
	e := newNDEnv(t)
	sys.SetTopologies(e.vfs, []sys.TopologyAddition{topoRenderNode(t, "renderD128", 128, "0000:00:01.0")})

	// InternalData that has no topologies gets nothing from the store.
	plain := e.mountedCopy(&sys.InternalData{ProductName: "Test"})
	topoRequireNoDRM(t, plain)

	// InternalData that has topologies shows its own nodes, and not the stored ones.
	own := e.mountedCopy(&sys.InternalData{Topologies: []sys.TopologyAddition{topoRenderNode(t, "renderD129", 129, "0000:00:02.0")}})
	topoRequireNode(t, own, "renderD129", 129)
	if names, err := own.list("/class/drm"); err != nil || slices.Contains(names, "renderD128") {
		t.Errorf("list /class/drm = (%v, %v), want no renderD128", names, err)
	}
}

func TestTopologyTwoSandboxesKeepTheirOwnNodes(t *testing.T) {
	a := newNDEnv(t)
	b := newNDEnv(t)
	sys.SetTopologies(a.vfs, []sys.TopologyAddition{topoRenderNode(t, "renderD128", 128, "0000:00:01.0")})
	sys.SetTopologies(b.vfs, []sys.TopologyAddition{topoRenderNode(t, "renderD129", 129, "0000:00:02.0")})

	guestA := a.mountedCopy(nil)
	guestB := b.mountedCopy(nil)
	topoRequireNode(t, guestA, "renderD128", 128)
	topoRequireNode(t, guestB, "renderD129", 129)
	for _, c := range []struct {
		name string
		env  *ndEnv
		skip string
	}{
		{"sandbox A", guestA, "renderD129"},
		{"sandbox B", guestB, "renderD128"},
	} {
		if names, err := c.env.list("/class/drm"); err != nil || slices.Contains(names, c.skip) {
			t.Errorf("%s: list /class/drm = (%v, %v), want no %s", c.name, names, err, c.skip)
		}
	}

	// A third sandbox that never set topologies shows no node at all.
	topoRequireNoDRM(t, newNDEnv(t).mountedCopy(nil))
}

func TestTopologyVFSWithoutEntryGivesPlainMount(t *testing.T) {
	e := newNDEnv(t)
	topoRequireNoDRM(t, e.mountedCopy(nil))

	// A set of an empty list removes the entry, so the next mount is plain again.
	sys.SetTopologies(e.vfs, []sys.TopologyAddition{topoRenderNode(t, "renderD128", 128, "0000:00:01.0")})
	topoRequireNode(t, e.mountedCopy(nil), "renderD128", 128)
	sys.SetTopologies(e.vfs, nil)
	topoRequireNoDRM(t, e.mountedCopy(nil))
}

// topoDropped sets topologies on a VFS that nothing else references, and
// returns weak pointers to the VFS and to the memory of one topology file.
func topoDropped() (weak.Pointer[vfs.VirtualFilesystem], weak.Pointer[byte]) {
	v := &vfs.VirtualFilesystem{}
	data := make([]byte, 256)
	sys.SetTopologies(v, []sys.TopologyAddition{{
		DevChar: []sys.NodeSpec{{Name: "226:128", Kind: sys.NodeBinaryFile, Binary: data}},
	}})
	return weak.Make(v), weak.Make(&data[0])
}

func TestTopologyEntryEndsWithItsVFS(t *testing.T) {
	v, data := topoDropped()
	deadline := time.Now().Add(10 * time.Second)
	for v.Value() != nil || data.Value() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("after 10 s: VFS reachable = %v, topology data reachable = %v; want both false", v.Value() != nil, data.Value() != nil)
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTopologyNamedDiskDirDoesNotPanicOnAnExtensionEntry(t *testing.T) {
	for _, c := range []struct {
		name string
		add  sys.TopologyAddition
		// path and want give one entry that the mount shows after the call.
		path string
		want string
	}{
		{
			name: "block entry of the extension",
			add: sys.TopologyAddition{Devices: []sys.NodeSpec{{
				Name: "virtual", Kind: sys.NodeDir,
				Children: []sys.NodeSpec{{Name: "block", Kind: sys.NodeDir, Children: []sys.NodeSpec{{Name: "ext", Kind: sys.NodeFile, Content: "x\n"}}}},
			}}},
			path: "/devices/virtual/block/ext",
			want: "x\n",
		},
		{
			name: "virtual is a file",
			add:  sys.TopologyAddition{Devices: []sys.NodeSpec{{Name: "virtual", Kind: sys.NodeFile, Content: "x\n"}}},
			path: "/devices/virtual",
			want: "x\n",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newNDEnv(t)
			e.addNamed(ndLoop0(nil))
			var m *ndEnv
			if p := recovered(func() { m = e.mountedCopy(&sys.InternalData{Topologies: []sys.TopologyAddition{c.add}}) }); p != nil {
				t.Fatalf("the mount panicked: %v", p)
			}
			if got := ndMustRead(t, m, c.path); got != c.want {
				t.Errorf("read %s = %q, want %q", c.path, got, c.want)
			}
		})
	}
}

func TestTopologyValidationRejectsReservedDevicePaths(t *testing.T) {
	virtualWith := func(child sys.NodeSpec) sys.TopologyAddition {
		return sys.TopologyAddition{Devices: []sys.NodeSpec{{Name: "virtual", Kind: sys.NodeDir, Children: []sys.NodeSpec{child}}}}
	}
	for _, c := range []struct {
		name string
		adds []sys.TopologyAddition
	}{
		{"system", []sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "system", Kind: sys.NodeDir}}}}},
		{"system with a child", []sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "system", Kind: sys.NodeDir, Children: []sys.NodeSpec{{Name: "x", Kind: sys.NodeFile}}}}}}},
		{"system as a file", []sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "system", Kind: sys.NodeFile}}}}},
		{"virtual block", []sys.TopologyAddition{virtualWith(sys.NodeSpec{Name: "block", Kind: sys.NodeDir})}},
		{"virtual input", []sys.TopologyAddition{virtualWith(sys.NodeSpec{Name: "input", Kind: sys.NodeDir})}},
		{"virtual dmi", []sys.TopologyAddition{virtualWith(sys.NodeSpec{Name: "dmi", Kind: sys.NodeDir})}},
		{"virtual block as a file", []sys.TopologyAddition{virtualWith(sys.NodeSpec{Name: "block", Kind: sys.NodeFile})}},
		{"virtual as a file", []sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "virtual", Kind: sys.NodeFile}}}}},
		{"virtual input in a second addition", []sys.TopologyAddition{
			virtualWith(sys.NodeSpec{Name: "other", Kind: sys.NodeDir}),
			virtualWith(sys.NodeSpec{Name: "input", Kind: sys.NodeDir}),
		}},
	} {
		if err := sys.ValidateTopologyAdditions(c.adds); !errors.Is(err, sys.ErrTopologyConflict) {
			t.Errorf("%s: ValidateTopologyAdditions err = %v, want ErrTopologyConflict", c.name, err)
		}
	}

	// Other device paths stay valid, also the paths beside the reserved ones.
	for _, c := range []struct {
		name string
		adds []sys.TopologyAddition
	}{
		{"render node", []sys.TopologyAddition{topoRenderNode(t, "renderD128", 128, "0000:00:01.0")}},
		{"virtual other", []sys.TopologyAddition{virtualWith(sys.NodeSpec{Name: "other", Kind: sys.NodeDir})}},
		{"system2", []sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "system2", Kind: sys.NodeDir}}}}},
	} {
		if err := sys.ValidateTopologyAdditions(c.adds); err != nil {
			t.Errorf("%s: ValidateTopologyAdditions err = %v, want nil", c.name, err)
		}
	}
}
