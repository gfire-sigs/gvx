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
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// inEnv is a kernel whose VFS holds a table of input devices, and a sysfs mount
// of that VFS. The table never gets Register, so the tests show that the
// folders of sysfs do not depend on the event minors.
type inEnv struct {
	*ndEnv
	table *input.Registry

	mu   sync.Mutex
	sent [][]string
}

// newInEnv returns an environment. A guest of Android has the flag of the
// kernel set before the mount, as the core of gvx sets it.
func newInEnv(t *testing.T, androidGuest bool) *inEnv {
	t.Helper()
	e := &inEnv{ndEnv: newNDEnv(t)}
	if androidGuest {
		kernel.KernelFromContext(e.ctx).SetAndroidGuest()
	}
	e.table = input.Of(e.vfs)
	e.table.SetEventSender(func(_ gvcontext.Context, fields []string) func(gvcontext.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.sent = append(e.sent, slices.Clone(fields))
		return nil
	})
	return e
}

// uevents returns a copy of the events that the table sent.
func (e *inEnv) uevents() [][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.sent)
}

// heads returns the first field of each event that the table sent.
func (e *inEnv) heads() []string {
	var out []string
	for _, fields := range e.uevents() {
		out = append(out, fields[0])
	}
	return out
}

// add adds a device to the table and fails the test on an error.
func (e *inEnv) add(caps evdev.Caps) *input.Handle {
	e.t.Helper()
	h, err := e.table.Add(caps)
	if err != nil {
		e.t.Fatalf("Add(%q): %v", caps.Name, err)
	}
	return h
}

// hold opens the path with O_PATH and keeps the descriptor until the test ends.
// The descriptor keeps the dentry of the path in the cache of the file system.
func (e *inEnv) hold(path string) {
	e.t.Helper()
	fd, err := e.open(path, linux.O_PATH|linux.O_NOFOLLOW)
	if err != nil {
		e.t.Fatalf("hold %s: %v", path, err)
	}
	e.t.Cleanup(func() { fd.DecRef(e.ctx) })
}

// readlink returns the target of the link at path.
func (e *inEnv) readlink(path string) (string, error) {
	return e.vfs.ReadlinkAt(e.ctx, e.creds, e.pop(path))
}

// isLink reports whether path is a symbolic link, without a follow of the link.
func (e *inEnv) isLink(path string) bool {
	st, err := e.vfs.StatAt(e.ctx, e.creds, e.pop(path), &vfs.StatOptions{Mask: linux.STATX_TYPE})
	return err == nil && st.Mode&linux.S_IFMT == linux.S_IFLNK
}

// mountWith mounts sysfs with the internal data of data.
func (e *inEnv) mountWith(data *sys.InternalData) {
	e.t.Helper()
	opts := &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true, InternalData: data}}
	mntns, err := e.vfs.NewMountNamespace(e.ctx, e.creds, "", sys.Name, opts, nil)
	if err != nil {
		e.t.Fatalf("NewMountNamespace(sysfs): %v", err)
	}
	ctx := vfs.WithMountNamespace(e.ctx, mntns)
	root := mntns.Root(ctx)
	e.ctx = ctx
	e.root = root
	e.t.Cleanup(func() {
		root.DecRef(ctx)
		mntns.DecRef(ctx)
	})
}

// inBits returns a bit map of size bytes with the listed bits set.
func inBits(size int, bits ...int) []byte {
	m := make([]byte, size)
	for _, b := range bits {
		m[b/8] |= 1 << (b % 8)
	}
	return m
}

// inUinputdCaps returns the device that uinputd sets up. It uses the calls of a Linux
// probe, the sizes of the bit maps of the evdev core, and the setup
// bytes that uinputd passed. The key codes are 1 to 255 and 0x14a.
func inUinputdCaps() evdev.Caps {
	keys := []int{0x14a}
	for k := 1; k <= 255; k++ {
		keys = append(keys, k)
	}
	return evdev.Caps{
		Name:  "redroid vinput",
		Types: inBits(4, 0, 1, 2, 3),
		Keys:  inBits(96, keys...),
		Rels:  inBits(2, 0, 1, 8),
		Abs:   inBits(8, 0, 1, 53, 54),
		Props: inBits(4, 1),
		AbsInfo: map[uint16]evdev.AbsInfo{
			0:  {Maximum: 720},
			1:  {Maximum: 1280},
			53: {Maximum: 720},
			54: {Maximum: 1280},
		},
	}
}

// inOneKeyCaps returns a small device of one key with the given name.
func inOneKeyCaps(name string) evdev.Caps {
	return evdev.Caps{Name: name, Types: inBits(4, 1), Keys: inBits(96, 0x1e)}
}

// inUinputdKey is the KEY line of the device of uinputd. The key bytes of a Linux
// kernel are the codes 1 to 255 and 0x14a. Word 0 has the bits 1 to
// 63. Words 1 to 3 are full. Word 4 is zero. Word 5 has bit 10, which is 0x14a.
const inUinputdKey = "400 0 ffffffffffffffff ffffffffffffffff ffffffffffffffff fffffffffffffffe"

const inBase = "/devices/virtual/input/input0"

func TestInputSysfsMatchesLinux(t *testing.T) {
	e := newInEnv(t, true)
	e.add(inUinputdCaps())
	e.mount("")

	files := []struct {
		path, want string
		mode       uint16
	}{
		{inBase + "/name", "redroid vinput\n", 0o444},
		{inBase + "/phys", "\n", 0o444},
		{inBase + "/uniq", "\n", 0o444},
		{inBase + "/properties", "2\n", 0o444},
		{inBase + "/uevent", "PRODUCT=0/0/0/0\nNAME=\"redroid vinput\"\nPROP=2\nEV=f\nKEY=" + inUinputdKey + "\nREL=103\nABS=60000000000003\n", 0o644},
		{inBase + "/id/bustype", "0000\n", 0o444},
		{inBase + "/id/vendor", "0000\n", 0o444},
		{inBase + "/id/product", "0000\n", 0o444},
		{inBase + "/id/version", "0000\n", 0o444},
		{inBase + "/capabilities/ev", "f\n", 0o444},
		{inBase + "/capabilities/key", inUinputdKey + "\n", 0o444},
		{inBase + "/capabilities/rel", "103\n", 0o444},
		{inBase + "/capabilities/abs", "60000000000003\n", 0o444},
		{inBase + "/capabilities/msc", "0\n", 0o444},
		{inBase + "/capabilities/led", "0\n", 0o444},
		{inBase + "/capabilities/snd", "0\n", 0o444},
		{inBase + "/capabilities/ff", "0\n", 0o444},
		{inBase + "/capabilities/sw", "0\n", 0o444},
		{inBase + "/event0/dev", "13:64\n", 0o444},
		{inBase + "/event0/uevent", "MAJOR=13\nMINOR=64\nDEVNAME=input/event0\n", 0o644},
	}
	for _, f := range files {
		if got := ndMustRead(t, e.ndEnv, f.path); got != f.want {
			t.Errorf("read %s = %q, want %q", f.path, got, f.want)
		}
		if got, err := e.mode(f.path); err != nil || got != f.mode {
			t.Errorf("mode %s = (%#o, %v), want %#o", f.path, got, err, f.mode)
		}
	}

	links := []struct{ path, want string }{
		{inBase + "/event0/device", "../../input0"},
		{inBase + "/event0/subsystem", "../../../../../class/input"},
		{inBase + "/subsystem", "../../../../class/input"},
		{"/class/input/input0", "../../devices/virtual/input/input0"},
		{"/class/input/event0", "../../devices/virtual/input/input0/event0"},
		{"/dev/char/13:64", "../../devices/virtual/input/input0/event0"},
	}
	for _, l := range links {
		if got, err := e.readlink(l.path); err != nil || got != l.want {
			t.Errorf("readlink %s = (%q, %v), want %q", l.path, got, err, l.want)
		}
		if !e.isLink(l.path) {
			t.Errorf("%s is not a symbolic link", l.path)
		}
	}

	// Each link target must lead to the right folder when the VFS follows it.
	through := []struct{ path, want string }{
		{"/class/input/input0/name", "redroid vinput\n"},
		{"/class/input/event0/dev", "13:64\n"},
		{"/dev/char/13:64/dev", "13:64\n"},
		{inBase + "/event0/device/name", "redroid vinput\n"},
		{inBase + "/subsystem/input0/name", "redroid vinput\n"},
		{inBase + "/event0/subsystem/event0/dev", "13:64\n"},
	}
	for _, f := range through {
		if got := ndMustRead(t, e.ndEnv, f.path); got != f.want {
			t.Errorf("read %s = %q, want %q", f.path, got, f.want)
		}
	}

	// The folders hold the entries of the report, and none of the entries that
	// gvx leaves out: modalias, inhibited, power, and the mouse node.
	ndRequireNames(t, e.ndEnv, "/devices/virtual/input", []string{"input0"})
	ndRequireNames(t, e.ndEnv, inBase, []string{"capabilities", "event0", "id", "name", "phys", "properties", "subsystem", "uevent", "uniq"})
	ndRequireNames(t, e.ndEnv, inBase+"/id", []string{"bustype", "product", "vendor", "version"})
	ndRequireNames(t, e.ndEnv, inBase+"/capabilities", []string{"abs", "ev", "ff", "key", "led", "msc", "rel", "snd", "sw"})
	ndRequireNames(t, e.ndEnv, inBase+"/event0", []string{"dev", "device", "subsystem", "uevent"})
	ndRequireNames(t, e.ndEnv, "/class/input", []string{"event0", "input0"})
	ndRequireNames(t, e.ndEnv, "/dev/char", []string{"13:64"})
}

func TestInputSysfsShowsEachFieldOfTheDevice(t *testing.T) {
	e := newInEnv(t, true)
	e.add(evdev.Caps{
		Name:  "pad",
		Phys:  "gvx/input0",
		Uniq:  "u-1",
		ID:    evdev.ID{Bustype: 0x6, Vendor: 0x1234, Product: 0xab, Version: 0x1},
		Types: inBits(4, 1, 5, 0x11),
		Keys:  inBits(96, 0x100),
		Sw:    inBits(8, 3),
		Led:   inBits(8, 1),
		Props: inBits(4, 0, 2),
	})
	e.mount("")
	for path, want := range map[string]string{
		inBase + "/name":               "pad\n",
		inBase + "/phys":               "gvx/input0\n",
		inBase + "/uniq":               "u-1\n",
		inBase + "/properties":         "5\n",
		inBase + "/id/bustype":         "0006\n",
		inBase + "/id/vendor":          "1234\n",
		inBase + "/id/product":         "00ab\n",
		inBase + "/id/version":         "0001\n",
		inBase + "/capabilities/ev":    "20023\n",
		inBase + "/capabilities/key":   "1 0 0 0 0\n",
		inBase + "/capabilities/sw":    "8\n",
		inBase + "/capabilities/led":   "2\n",
		inBase + "/capabilities/rel":   "0\n",
		inBase + "/event0/uevent":      "MAJOR=13\nMINOR=64\nDEVNAME=input/event0\n",
		inBase + "/uevent":             "PRODUCT=6/1234/ab/1\nNAME=\"pad\"\nPROP=5\nEV=20023\nKEY=1 0 0 0 0\nLED=2\nSW=8\n",
		"/class/input/event0/dev":      "13:64\n",
		"/class/input/input0/phys":     "gvx/input0\n",
		"/dev/char/13:64/uevent":       "MAJOR=13\nMINOR=64\nDEVNAME=input/event0\n",
		inBase + "/event0/device/uniq": "u-1\n",
	} {
		if got := ndMustRead(t, e.ndEnv, path); got != want {
			t.Errorf("read %s = %q, want %q", path, got, want)
		}
	}
}

func TestInputSysfsFollowsTheTable(t *testing.T) {
	e := newInEnv(t, true)
	e.mount("")
	for _, path := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
		ndRequireNames(t, e.ndEnv, path, nil)
	}

	// A device that appears after the mount shows in all three folders.
	a := e.add(inOneKeyCaps("a"))
	b := e.add(inOneKeyCaps("b"))
	ndRequireNames(t, e.ndEnv, "/devices/virtual/input", []string{"input0", "input1"})
	ndRequireNames(t, e.ndEnv, "/class/input", []string{"event0", "event1", "input0", "input1"})
	ndRequireNames(t, e.ndEnv, "/dev/char", []string{"13:64", "13:65"})
	if got := ndMustRead(t, e.ndEnv, "/class/input/input1/name"); got != "b\n" {
		t.Errorf("name of input1 = %q, want b", got)
	}

	// The cache of the file system holds the entries of the first device. A
	// removed device must still disappear from each path that reaches it.
	e.hold("/devices/virtual/input/input0")
	e.hold("/devices/virtual/input/input0/event0")
	e.hold("/class/input/input0")
	e.hold("/class/input/event0")
	e.hold("/dev/char/13:64")
	a.Remove()
	ndRequireNames(t, e.ndEnv, "/devices/virtual/input", []string{"input1"})
	ndRequireNames(t, e.ndEnv, "/class/input", []string{"event1", "input1"})
	ndRequireNames(t, e.ndEnv, "/dev/char", []string{"13:65"})
	for _, path := range []string{
		inBase + "/name", inBase + "/event0/dev", "/class/input/input0/name", "/class/input/event0/dev",
		"/dev/char/13:64/dev", inBase + "/capabilities/ev",
	} {
		if _, err := e.read(path); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("read %s after the remove = %v, want ENOENT", path, err)
		}
	}
	for _, path := range []string{"/class/input/input0", "/class/input/event0", "/dev/char/13:64"} {
		if _, err := e.readlink(path); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("readlink %s after the remove = %v, want ENOENT", path, err)
		}
	}
	if got := ndMustRead(t, e.ndEnv, "/class/input/input1/name"); got != "b\n" {
		t.Errorf("name of input1 after the remove = %q, want b", got)
	}

	// The new device takes the free event number, so the old links of event0
	// and of 13:64 must lead to the new device.
	c := e.add(inOneKeyCaps("c"))
	if got := ndMustRead(t, e.ndEnv, "/devices/virtual/input/input2/name"); got != "c\n" {
		t.Errorf("name of input2 = %q, want c", got)
	}
	for path, want := range map[string]string{
		"/class/input/event0": "../../devices/virtual/input/input2/event0",
		"/dev/char/13:64":     "../../devices/virtual/input/input2/event0",
	} {
		if got, err := e.readlink(path); err != nil || got != want {
			t.Errorf("readlink %s = (%q, %v), want %q", path, got, err, want)
		}
	}
	ndRequireNames(t, e.ndEnv, "/class/input", []string{"event0", "event1", "input1", "input2"})
	b.Remove()
	c.Remove()
	for _, path := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
		ndRequireNames(t, e.ndEnv, path, nil)
	}
}

func TestInputSysfsAbsentOutsideAndroid(t *testing.T) {
	e := newInEnv(t, false)
	e.add(inOneKeyCaps("a"))
	e.mount("")
	for _, path := range []string{"/class/input", "/devices/virtual/input", "/devices/virtual", "/class/input/input0", "/dev/char/13:64"} {
		if _, err := e.list(path); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("list %s on a kernel without the flag = %v, want ENOENT", path, err)
		}
	}
	ndRequireNames(t, e.ndEnv, "/dev/char", nil)
	if names, err := e.list("/class"); err != nil || slices.Contains(names, "input") {
		t.Errorf("list /class on a kernel without the flag = (%v, %v), want no input", names, err)
	}

	// With the flag, the folders exist before Register and with an empty table.
	a := newInEnv(t, true)
	a.mount("")
	for _, path := range []string{"/class/input", "/devices/virtual/input", "/dev/char"} {
		ndRequireNames(t, a.ndEnv, path, nil)
	}
	ndRequireNames(t, a.ndEnv, "/devices/virtual", []string{"input"})
	if names, err := a.list("/class"); err != nil || !slices.Contains(names, "input") {
		t.Errorf("list /class on a kernel with the flag = (%v, %v), want input", names, err)
	}
	a.add(inOneKeyCaps("a"))
	ndRequireNames(t, a.ndEnv, "/class/input", []string{"event0", "input0"})
}

func TestInputSysfsKeepsTheOtherEntries(t *testing.T) {
	e := newInEnv(t, true)
	e.addNamed(ndLoop0(nil))
	e.mount("Test Product")
	ndRequireNames(t, e.ndEnv, "/devices/virtual", []string{"block", "dmi", "input"})
	e.add(inOneKeyCaps("a"))
	ndRequireNames(t, e.ndEnv, "/devices/virtual/input", []string{"input0"})
	ndRequireNames(t, e.ndEnv, "/devices/virtual/block", []string{"loop0"})
	if got := ndMustRead(t, e.ndEnv, "/devices/virtual/dmi/id/product_name"); got != "Test Product\n" {
		t.Errorf("product_name = %q, want Test Product", got)
	}
	for _, name := range []string{"block", "net", "power_supply", "input"} {
		if _, err := e.list("/class/" + name); err != nil {
			t.Errorf("list /class/%s: %v", name, err)
		}
	}
}

func TestInputSysfsKeepsTheFixedCharEntries(t *testing.T) {
	e := newInEnv(t, true)
	e.mountWith(&sys.InternalData{Topologies: []sys.TopologyAddition{{
		DevChar: []sys.NodeSpec{
			{Name: "226:128", Kind: sys.NodeSymlink, Target: "../../devices/drm"},
			{Name: "226:129", Kind: sys.NodeSymlink, Target: "../../devices/drm2"},
		},
	}}})
	ndRequireNames(t, e.ndEnv, "/dev/char", []string{"226:128", "226:129"})
	e.add(inOneKeyCaps("a"))
	e.add(inOneKeyCaps("b"))
	want := []string{"13:64", "13:65", "226:128", "226:129"}
	ndRequireNames(t, e.ndEnv, "/dev/char", want)
	if got, err := e.readlink("/dev/char/226:129"); err != nil || got != "../../devices/drm2" {
		t.Errorf("readlink of the fixed entry = (%q, %v), want ../../devices/drm2", got, err)
	}
	if got, err := e.readlink("/dev/char/13:65"); err != nil || got != "../../devices/virtual/input/input1/event1" {
		t.Errorf("readlink of the second device = (%q, %v)", got, err)
	}

	// A read that stops after any number of entries and goes on later must give
	// each entry once. The entries are "." and "..", two fixed ones, and two links.
	const total = 2 + 4
	for stop := 0; stop <= total; stop++ {
		names, err := e.listWithStop("/dev/char", stop)
		if err != nil {
			t.Fatalf("stop %d: %v", stop, err)
		}
		if !slices.Equal(names, want) {
			t.Errorf("stop %d: names = %v, want %v", stop, names, want)
		}
	}
}

func TestInputSysfsEveryMountSeesTheTable(t *testing.T) {
	e := newInEnv(t, true)
	type mounted struct {
		ctx  gvcontext.Context
		root vfs.VirtualDentry
	}
	var mounts []mounted
	for range 2 {
		e.mount("")
		mounts = append(mounts, mounted{e.ctx, e.root})
	}
	other := newInEnv(t, true)
	other.mount("")

	e.add(inOneKeyCaps("a"))
	for i, m := range mounts {
		e.ctx, e.root = m.ctx, m.root
		ndRequireNames(t, e.ndEnv, "/class/input", []string{"event0", "input0"})
		if got := ndMustRead(t, e.ndEnv, "/dev/char/13:64/dev"); got != "13:64\n" {
			t.Errorf("mount %d: dev = %q, want 13:64", i, got)
		}
	}
	ndRequireNames(t, other.ndEnv, "/class/input", nil)
}

func TestInputUeventWriteResends(t *testing.T) {
	const (
		inputHead = "@/devices/virtual/input/input0"
		eventHead = "@/devices/virtual/input/input0/event0"
	)
	for _, file := range []string{inBase + "/uevent", inBase + "/event0/uevent"} {
		for _, c := range []struct {
			text   string
			action string
		}{
			{"add", "add"},
			{"add\n", "add"},
			{"remove", "remove"},
			{"remove\n", "remove"},
			{"change\n", "change"},
			{"add 1d3c-9a7f KEY=value\n", "add"},
		} {
			e := newInEnv(t, true)
			e.add(inUinputdCaps())
			e.mount("")
			n, err := e.write(file, c.text)
			if err != nil || n != int64(len(c.text)) {
				t.Errorf("write %q to %s = (%d, %v), want (%d, nil)", c.text, file, n, err, len(c.text))
			}
			// The order rule of UeventFields: add and change send the input device
			// first, and remove sends the event file first.
			want := []string{c.action + inputHead, c.action + eventHead}
			if c.action == "remove" {
				want = []string{c.action + eventHead, c.action + inputHead}
			}
			if got := e.heads(); !slices.Equal(got, want) {
				t.Errorf("write %q to %s sent %v, want %v", c.text, file, got, want)
			}
			for _, fields := range e.uevents() {
				if fields[1] != "ACTION="+c.action {
					t.Errorf("event %q has the second field %q, want ACTION=%s", fields[0], fields[1], c.action)
				}
			}
		}
	}
}

func TestInputUeventWriteRejectsOtherText(t *testing.T) {
	e := newInEnv(t, true)
	e.add(inUinputdCaps())
	e.mount("")
	for _, file := range []string{inBase + "/uevent", inBase + "/event0/uevent"} {
		for _, text := range []string{"", "ad", "ADD", "addx", "unknown", "move", "online", "offline", "bind", "unbind", "add \n", "add\n\n", "add\nx", " add"} {
			if _, err := e.write(file, text); !errors.Is(err, linuxerr.EINVAL) {
				t.Errorf("write %q to %s = %v, want EINVAL", text, file, err)
			}
		}
	}
	if got := e.uevents(); len(got) != 0 {
		t.Errorf("rejected writes sent %d events, want none", len(got))
	}
}

func TestInputResendOfAnUnknownDeviceGivesENOENT(t *testing.T) {
	e := newInEnv(t, true)
	h := e.add(inOneKeyCaps("a"))
	if err := e.table.Resend(e.ctx, "input9", "add"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("Resend of an unknown device = %v, want ENOENT", err)
	}
	if err := e.table.Resend(e.ctx, h.InputName(), "change"); err != nil {
		t.Errorf("Resend of a live device = %v, want nil", err)
	}
	h.Remove()
	if err := e.table.Resend(e.ctx, h.InputName(), "change"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("Resend of a removed device = %v, want ENOENT", err)
	}
	if got := e.heads(); len(got) != 2 {
		t.Errorf("events = %v, want the two events of the first Resend only", got)
	}
}

// TestInputSysfsTreatsARemovingDeviceAsGone covers a device in removal. The table still
// lists a device while its remove events leave, but sysfs must not show it, and a
// write of add must send nothing, so that no add event follows a remove event.
func TestInputSysfsTreatsARemovingDeviceAsGone(t *testing.T) {
	e := newInEnv(t, true)
	h := e.add(inUinputdCaps())
	e.mount("")
	e.hold(inBase)
	e.hold("/class/input/input0")
	e.hold("/class/input/event0")
	e.hold("/dev/char/13:64")
	fd, err := e.open(inBase+"/uevent", linux.O_RDWR)
	if err != nil {
		t.Fatalf("open uevent: %v", err)
	}
	defer fd.DecRef(e.ctx)

	ran := false
	h.RemoveThen(func() {
		ran = true
		if got := e.table.Devices(); len(got) != 1 || !got[0].Removing {
			t.Errorf("devices during the remove = %+v, want one device with Removing set", got)
		}
		for _, path := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
			ndRequireNames(t, e.ndEnv, path, nil)
		}
		for _, path := range []string{inBase + "/name", "/class/input/input0/name", "/dev/char/13:64/dev"} {
			if _, err := e.read(path); !errors.Is(err, linuxerr.ENOENT) {
				t.Errorf("read %s during the remove = %v, want ENOENT", path, err)
			}
		}
		if _, err := e.write(inBase+"/uevent", "add"); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("write of add during the remove = %v, want ENOENT", err)
		}
		if err := e.table.Resend(e.ctx, "input0", "add"); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("Resend of add during the remove = %v, want ENOENT", err)
		}
	})
	if !ran {
		t.Fatalf("RemoveThen did not run its function")
	}
	if got := e.uevents(); len(got) != 0 {
		t.Errorf("writes during the remove sent %d events, want none", len(got))
	}
	// A descriptor that was open before the remove gives ENOENT after it.
	if _, err := fd.Write(e.ctx, usermem.BytesIOSequence([]byte("add")), vfs.WriteOptions{}); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("write through an old descriptor = %v, want ENOENT", err)
	}
	if got := e.uevents(); len(got) != 0 {
		t.Errorf("writes after the remove sent %d events, want none", len(got))
	}
}

// TestInputUeventWriteHoldsNoSysfsLockWhileSending verifies that other sysfs calls
// go on while a write to a uevent file waits in the sender. The sender of the
// guest can take long, so no lock of sysfs may be held until it returns.
func TestInputUeventWriteHoldsNoSysfsLockWhileSending(t *testing.T) {
	e := newInEnv(t, true)
	e.add(inUinputdCaps())
	e.mount("")

	var (
		blocked = make(chan struct{})
		release = make(chan struct{})
		once    sync.Once
	)
	e.table.SetEventSender(func(gvcontext.Context, []string) func(gvcontext.Context) {
		once.Do(func() {
			close(blocked)
			<-release
		})
		return nil
	})
	writeDone := make(chan error, 1)
	go func() {
		_, err := e.write(inBase+"/uevent", "add")
		writeDone <- err
	}()
	<-blocked

	others := make(chan error, 1)
	go func() {
		if _, err := e.list("/class/input"); err != nil {
			others <- err
			return
		}
		if _, err := e.read(inBase + "/name"); err != nil {
			others <- err
			return
		}
		_, err := e.write(inBase+"/event0/uevent", "unknown")
		if !errors.Is(err, linuxerr.EINVAL) {
			others <- err
			return
		}
		others <- nil
	}()
	select {
	case err := <-others:
		if err != nil {
			t.Errorf("sysfs call during the send: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("a sysfs call waited for the sender of a uevent write")
	}
	close(release)
	if err := <-writeDone; err != nil {
		t.Errorf("write = %v, want nil", err)
	}
}

// listWithStop reads the directory at path with two reads. The first read stops
// after stop entries, and "." and ".." count as entries. The second read gives the
// rest. The result has the sorted names of both reads, without "." and "..".
func (e *inEnv) listWithStop(path string, stop int) ([]string, error) {
	fd, err := e.open(path, linux.O_RDONLY|linux.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer fd.DecRef(e.ctx)
	var names []string
	errStop := errors.New("stop")
	collect := func(limit int) vfs.IterDirentsCallback {
		count := 0
		return vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			if count == limit {
				return errStop
			}
			count++
			if d.Name != "." && d.Name != ".." {
				names = append(names, d.Name)
			}
			return nil
		})
	}
	if err := fd.IterDirents(e.ctx, collect(stop)); err != nil && !errors.Is(err, errStop) {
		return nil, err
	}
	if err := fd.IterDirents(e.ctx, collect(1<<30)); err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}

// listTypes returns the dirent type of each entry of the directory at path,
// without "." and "..". It gives an error for a name that the directory lists twice.
func (e *inEnv) listTypes(path string) (map[string]uint8, error) {
	fd, err := e.open(path, linux.O_RDONLY|linux.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer fd.DecRef(e.ctx)
	types := make(map[string]uint8)
	err = fd.IterDirents(e.ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name == "." || d.Name == ".." {
			return nil
		}
		if _, dup := types[d.Name]; dup {
			return fmt.Errorf("the directory lists %q twice", d.Name)
		}
		types[d.Name] = d.Type
		return nil
	}))
	return types, err
}

// nlink returns the link count of path.
func (e *inEnv) nlink(path string) uint32 {
	e.t.Helper()
	st, err := e.vfs.StatAt(e.ctx, e.creds, e.pop(path), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		e.t.Fatalf("stat %s: %v", path, err)
	}
	return st.Nlink
}

// watchRefLeaks turns on the leak detector of the reference counts for one test.
// Call it first, before the test makes any object that counts references. The
// detector runs when the test ends, after the cleanups of the mount and of the VFS.
// A folder of sysfs that keeps a reference is then a failure of the test. Objects
// that do not belong to sysfs do not fail the test.
func watchRefLeaks(t *testing.T) {
	t.Helper()
	old := refs.GetLeakMode()
	refs.SetLeakMode(refs.LeaksPanic)
	t.Cleanup(func() { refs.SetLeakMode(old) })
	t.Cleanup(func() {
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			var leaks []string
			for line := range strings.SplitSeq(fmt.Sprint(p), "\n") {
				if strings.Contains(line, "sys.") {
					leaks = append(leaks, line)
				}
			}
			if len(leaks) > 0 {
				t.Errorf("sysfs objects keep references:\n%s", strings.Join(leaks, "\n"))
			}
		}()
		refs.DoRepeatedLeakCheck()
	})
}

func TestInputSysfsDirentTypes(t *testing.T) {
	e := newInEnv(t, true)
	e.add(inUinputdCaps())
	e.mountWith(&sys.InternalData{Topologies: []sys.TopologyAddition{{
		DevChar: []sys.NodeSpec{{Name: "226:128", Kind: sys.NodeSymlink, Target: "../../devices/drm"}},
	}}})
	const (
		dir  = uint8(linux.DT_DIR)
		link = uint8(linux.DT_LNK)
		reg  = uint8(linux.DT_REG)
	)
	for _, c := range []struct {
		path string
		want map[string]uint8
	}{
		{"/devices/virtual", map[string]uint8{"input": dir}},
		{"/devices/virtual/input", map[string]uint8{"input0": dir}},
		{"/class/input", map[string]uint8{"input0": link, "event0": link}},
		{"/dev/char", map[string]uint8{"13:64": link, "226:128": link}},
		{inBase, map[string]uint8{
			"name": reg, "phys": reg, "uniq": reg, "properties": reg, "uevent": reg,
			"id": dir, "capabilities": dir, "event0": dir, "subsystem": link,
		}},
		{inBase + "/id", map[string]uint8{"bustype": reg, "vendor": reg, "product": reg, "version": reg}},
		{inBase + "/capabilities", map[string]uint8{
			"ev": reg, "key": reg, "rel": reg, "abs": reg, "msc": reg, "led": reg, "snd": reg, "ff": reg, "sw": reg,
		}},
		{inBase + "/event0", map[string]uint8{"dev": reg, "uevent": reg, "device": link, "subsystem": link}},
	} {
		got, err := e.listTypes(c.path)
		if err != nil {
			t.Errorf("list %s: %v", c.path, err)
			continue
		}
		if !maps.Equal(got, c.want) {
			t.Errorf("dirent types of %s = %v, want %v", c.path, got, c.want)
		}
	}
	if got, err := e.listTypes("/class"); err != nil || got["input"] != dir {
		t.Errorf("dirent type of /class/input = (%v, %v), want DT_DIR", got["input"], err)
	}
}

func TestInputUeventAcceptsEachWriteAtAnyOffset(t *testing.T) {
	// On a Linux kernel, two writes of change through one descriptor
	// both return 6.
	for _, file := range []string{inBase + "/uevent", inBase + "/event0/uevent"} {
		e := newInEnv(t, true)
		e.add(inUinputdCaps())
		e.mount("")
		fd, err := e.open(file, linux.O_WRONLY)
		if err != nil {
			t.Fatalf("open %s: %v", file, err)
		}
		for i := range 2 {
			n, err := fd.Write(e.ctx, usermem.BytesIOSequence([]byte("change")), vfs.WriteOptions{})
			if err != nil || n != 6 {
				t.Errorf("write %d of change to %s = (%d, %v), want (6, nil)", i+1, file, n, err)
			}
		}
		for _, offset := range []int64{1, 6, 4096} {
			n, err := fd.PWrite(e.ctx, usermem.BytesIOSequence([]byte("change")), offset, vfs.WriteOptions{})
			if err != nil || n != 6 {
				t.Errorf("pwrite of change at offset %d to %s = (%d, %v), want (6, nil)", offset, file, n, err)
			}
		}
		fd.DecRef(e.ctx)
		if got := len(e.uevents()); got != 2*5 {
			t.Errorf("five writes to %s sent %d events, want 10", file, got)
		}
	}
}

func TestInputSysfsCharFixedEntryWinsOverALink(t *testing.T) {
	e := newInEnv(t, true)
	e.mountWith(&sys.InternalData{Topologies: []sys.TopologyAddition{{
		DevChar: []sys.NodeSpec{
			{Name: "13:64", Kind: sys.NodeSymlink, Target: "../../devices/fixed"},
			{Name: "226:128", Kind: sys.NodeSymlink, Target: "../../devices/drm"},
		},
	}}})
	e.add(inOneKeyCaps("a"))
	e.add(inOneKeyCaps("b"))
	want := []string{"13:64", "13:65", "226:128"}
	ndRequireNames(t, e.ndEnv, "/dev/char", want)
	if got, err := e.readlink("/dev/char/13:64"); err != nil || got != "../../devices/fixed" {
		t.Errorf("readlink of the name of a fixed entry = (%q, %v), want ../../devices/fixed", got, err)
	}
	if got, err := e.readlink("/dev/char/13:65"); err != nil || got != "../../devices/virtual/input/input1/event1" {
		t.Errorf("readlink of the second device = (%q, %v)", got, err)
	}
	// The listing gives each name once at each stop of a partial read.
	for stop := 0; stop <= 2+3; stop++ {
		names, err := e.listWithStop("/dev/char", stop)
		if err != nil {
			t.Fatalf("stop %d: %v", stop, err)
		}
		if !slices.Equal(names, want) {
			t.Errorf("stop %d: names = %v, want %v", stop, names, want)
		}
	}
	if types, err := e.listTypes("/dev/char"); err != nil || len(types) != 3 {
		t.Errorf("types of /dev/char = (%v, %v), want 3 entries and no error", types, err)
	}
}

// TestInputSysfsExtensionEntriesHideTheDynamicOnes verifies that an extension may
// supply class/input or devices/virtual/input. The mount does not fail. The entries
// of the extension then hide the dynamic entries of that directory, and the other
// directory stays dynamic.
func TestInputSysfsExtensionEntriesHideTheDynamicOnes(t *testing.T) {
	extDir := []sys.NodeSpec{{Name: "ext", Kind: sys.NodeFile, Content: "x\n"}}
	for _, c := range []struct {
		name        string
		addition    sys.TopologyAddition
		hidden      string
		hiddenWant  []string
		dynamic     string
		dynamicWant []string
	}{
		{
			name:        "class input",
			addition:    sys.TopologyAddition{Class: []sys.NodeSpec{{Name: "input", Kind: sys.NodeDir, Children: extDir}}},
			hidden:      "/class/input",
			hiddenWant:  []string{"ext"},
			dynamic:     "/devices/virtual/input",
			dynamicWant: []string{"input0"},
		},
		{
			name: "virtual input",
			addition: sys.TopologyAddition{Devices: []sys.NodeSpec{{
				Name: "virtual", Kind: sys.NodeDir,
				Children: []sys.NodeSpec{{Name: "input", Kind: sys.NodeDir, Children: extDir}},
			}}},
			hidden:      "/devices/virtual/input",
			hiddenWant:  []string{"ext"},
			dynamic:     "/class/input",
			dynamicWant: []string{"event0", "input0"},
		},
		{
			name: "virtual without an input entry",
			addition: sys.TopologyAddition{Devices: []sys.NodeSpec{{
				Name: "virtual", Kind: sys.NodeDir,
				Children: []sys.NodeSpec{{Name: "other", Kind: sys.NodeDir}},
			}}},
			hidden:      "/devices/virtual",
			hiddenWant:  []string{"input", "other"},
			dynamic:     "/devices/virtual/input",
			dynamicWant: []string{"input0"},
		},
		{
			name:        "virtual is a file",
			addition:    sys.TopologyAddition{Devices: []sys.NodeSpec{{Name: "virtual", Kind: sys.NodeFile, Content: "x\n"}}},
			dynamic:     "/class/input",
			dynamicWant: []string{"event0", "input0"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newInEnv(t, true)
			if p := recovered(func() { e.mountWith(&sys.InternalData{Topologies: []sys.TopologyAddition{c.addition}}) }); p != nil {
				t.Fatalf("the mount panicked: %v", p)
			}
			e.add(inOneKeyCaps("a"))
			if c.hidden != "" {
				ndRequireNames(t, e.ndEnv, c.hidden, c.hiddenWant)
			}
			ndRequireNames(t, e.ndEnv, c.dynamic, c.dynamicWant)
			if c.name == "virtual is a file" {
				if got := ndMustRead(t, e.ndEnv, "/devices/virtual"); got != "x\n" {
					t.Errorf("read /devices/virtual = %q, want x", got)
				}
			}
		})
	}
}

func TestInputUeventReadOfARemovedDeviceGivesENOENT(t *testing.T) {
	e := newInEnv(t, true)
	h := e.add(inUinputdCaps())
	e.mount("")
	files := []string{inBase + "/uevent", inBase + "/event0/uevent"}
	fds := make([]*vfs.FileDescription, len(files))
	for i, file := range files {
		fd, err := e.open(file, linux.O_RDONLY)
		if err != nil {
			t.Fatalf("open %s: %v", file, err)
		}
		t.Cleanup(func() { fd.DecRef(e.ctx) })
		fds[i] = fd
		buf := make([]byte, 4096)
		if n, err := fd.PRead(e.ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != nil || n == 0 {
			t.Fatalf("read of %s before the remove = (%d, %v), want text", file, n, err)
		}
	}
	h.Remove()
	for i, file := range files {
		buf := make([]byte, 4096)
		n, err := fds[i].PRead(e.ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
		if !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("read of %s after the remove = (%d, %v, %q), want ENOENT", file, n, err, buf[:n])
		}
	}
}

func TestInputSysfsLinkCountsFollowTheDirectories(t *testing.T) {
	// A directory has 2 links and one more for each directory in it.
	e := newInEnv(t, true)
	e.add(inUinputdCaps())
	e.mountWith(&sys.InternalData{Topologies: []sys.TopologyAddition{{
		DevChar: []sys.NodeSpec{{Name: "fixed", Kind: sys.NodeDir}},
	}}})
	for path, want := range map[string]uint32{
		"/devices/virtual":       3, // input
		"/devices/virtual/input": 2, // the folders come from the table
		"/class":                 6, // block, net, power_supply, input
		"/class/input":           2,
		"/dev/char":              3, // the fixed directory
		inBase:                   5, // id, capabilities, event0
		inBase + "/id":           2,
		inBase + "/capabilities": 2,
		inBase + "/event0":       2,
	} {
		if got := e.nlink(path); got != want {
			t.Errorf("link count of %s = %d, want %d", path, got, want)
		}
	}

	// The directory virtual of the DMI code and of the named disks gets one more link.
	d := newInEnv(t, true)
	d.addNamed(ndLoop0(nil))
	d.mount("Test Product")
	for path, want := range map[string]uint32{
		"/devices/virtual": 5, // block, dmi, input
		"/class":           7, // block, dmi, net, power_supply, input
	} {
		if got := d.nlink(path); got != want {
			t.Errorf("with DMI and named disks: link count of %s = %d, want %d", path, got, want)
		}
	}

	// Another guest has no input directory in /sys/class.
	o := newInEnv(t, false)
	o.mount("")
	if got := o.nlink("/class"); got != 5 {
		t.Errorf("link count of /class without the flag = %d, want 5", got)
	}
}

// TestInputSysfsReferenceCountsBalance makes many lookups, reads, listings,
// removals, and reuses of an event number. After the test closed the mount, no
// folder of sysfs may keep a reference.
func TestInputSysfsReferenceCountsBalance(t *testing.T) {
	watchRefLeaks(t)
	e := newInEnv(t, true)
	e.mount("")
	readAll := func(names ...string) {
		for _, name := range names {
			for _, tail := range []string{"/name", "/uevent", "/capabilities/key", "/id/vendor", "/event0/dev", "/event0/uevent"} {
				_, _ = e.read("/devices/virtual/input/" + name + tail)
			}
			_, _ = e.read("/class/input/" + name + "/name")
		}
	}
	for round := range 40 {
		a := e.add(inUinputdCaps())
		b := e.add(inOneKeyCaps("b"))
		aName, bName := a.InputName(), b.InputName()
		readAll(aName, bName)
		for _, dir := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
			if _, err := e.list(dir); err != nil {
				t.Fatalf("list %s: %v", dir, err)
			}
		}
		_, _ = e.readlink("/dev/char/13:64")

		// Keep the entries of the first device in the cache while it goes.
		var held []*vfs.FileDescription
		for _, path := range []string{
			"/devices/virtual/input/" + aName,
			"/devices/virtual/input/" + aName + "/event0",
			"/class/input/" + aName,
			"/class/input/event0",
			"/dev/char/13:64",
		} {
			fd, err := e.open(path, linux.O_PATH|linux.O_NOFOLLOW)
			if err != nil {
				t.Fatalf("hold %s: %v", path, err)
			}
			held = append(held, fd)
		}
		a.Remove()
		readAll(aName)
		for _, fd := range held {
			fd.DecRef(e.ctx)
		}

		// A new device takes the free event number of the removed one.
		c := e.add(inOneKeyCaps("c"))
		if got, err := e.readlink("/class/input/event0"); err != nil || !strings.HasSuffix(got, "/"+c.InputName()+"/event0") {
			t.Fatalf("round %d: readlink of event0 = (%q, %v), want a link to %s", round, got, err, c.InputName())
		}
		if _, err := e.write("/devices/virtual/input/"+c.InputName()+"/uevent", "change"); err != nil {
			t.Fatalf("write change: %v", err)
		}
		b.RemoveThen(func() { readAll(bName) })
		c.Remove()
		for _, dir := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
			ndRequireNames(t, e.ndEnv, dir, nil)
		}
	}
}

// problemLog collects the failures that goroutines report.
type problemLog struct {
	mu   sync.Mutex
	list []string
}

func (p *problemLog) addf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.list) < 20 {
		p.list = append(p.list, fmt.Sprintf(format, args...))
	}
}

// TestInputSysfsLookupsRaceWithTableChanges runs lookups, reads, listings, and
// writes of sysfs while two goroutines add and remove devices. No call may
// panic, each result must be that of a live device or of a gone device, and no
// folder of sysfs may keep a reference.
func TestInputSysfsLookupsRaceWithTableChanges(t *testing.T) {
	// The faults that this test finds need goroutines that run at once.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	watchRefLeaks(t)
	e := newInEnv(t, true)
	e.mount("")
	const mutators, readers, minRounds, minHits = 2, 4, 100, 300
	// The mutators run until the readers read live devices often enough, so the
	// goroutines overlap. giveUp bounds the run when the readers see no device.
	giveUp := time.Now().Add(20 * time.Second)
	var hits atomic.Int64

	var problems problemLog
	guard := func(what string, f func()) {
		defer func() {
			if p := recover(); p != nil {
				problems.addf("%s panicked: %v", what, p)
			}
		}()
		f()
	}
	goneOr := func(what string, err error) {
		if err != nil && !errors.Is(err, linuxerr.ENOENT) {
			problems.addf("%s = %v, want nil or ENOENT", what, err)
		}
	}

	// useDevice reads the name of an input device and writes to its event file.
	useDevice := func(name string) {
		got, err := e.read("/devices/virtual/input/" + name + "/name")
		goneOr("read name of "+name, err)
		if err == nil {
			hits.Add(1)
		}
		if err == nil && got != "dev\n" {
			problems.addf("name of %s = %q, want dev", name, got)
		}
		_, err = e.write("/devices/virtual/input/"+name+"/event0/uevent", "change")
		goneOr("write change to "+name, err)
	}
	// listDir lists dir and uses each input device in it.
	listDir := func(dir string) {
		names, err := e.list(dir)
		if err != nil {
			problems.addf("list %s = %v", dir, err)
			return
		}
		for _, name := range names {
			if strings.HasPrefix(name, "input") {
				useDevice(name)
			}
		}
	}
	// readCharLink reads the link of an event file in /dev/char.
	readCharLink := func(minor int) {
		target, err := e.readlink(fmt.Sprintf("/dev/char/13:%d", minor))
		goneOr(fmt.Sprintf("readlink of 13:%d", minor), err)
		if err == nil && !strings.HasPrefix(target, "../../devices/virtual/input/input") {
			problems.addf("target of 13:%d = %q", minor, target)
		}
	}

	var stop atomic.Bool
	var readerWG, mutatorWG sync.WaitGroup
	for range readers {
		readerWG.Go(func() {
			guard("reader", func() {
				for !stop.Load() {
					for _, dir := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
						listDir(dir)
					}
					for minor := 64; minor < 66; minor++ {
						readCharLink(minor)
					}
				}
			})
		})
	}
	for range mutators {
		mutatorWG.Go(func() {
			guard("mutator", func() {
				for round := 0; (round < minRounds || hits.Load() < minHits) && time.Now().Before(giveUp); round++ {
					h, err := e.table.Add(inOneKeyCaps("dev"))
					if err != nil {
						problems.addf("Add = %v", err)
						return
					}
					runtime.Gosched()
					if round%2 == 0 {
						h.Remove()
						continue
					}
					name := h.InputName()
					h.RemoveThen(func() {
						// The device is gone for sysfs while its remove events leave.
						names, err := e.list("/class/input")
						if err != nil || slices.Contains(names, name) {
							problems.addf("during the remove of %s: list /class/input = (%v, %v)", name, names, err)
						}
						if err := e.table.Resend(e.ctx, name, "add"); !errors.Is(err, linuxerr.ENOENT) {
							problems.addf("Resend during the remove of %s = %v, want ENOENT", name, err)
						}
					})
				}
			})
		})
	}
	done := make(chan struct{})
	go func() {
		mutatorWG.Wait()
		stop.Store(true)
		readerWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("the goroutines did not finish: a lock is held across a call")
	}
	problems.mu.Lock()
	for _, p := range problems.list {
		t.Errorf("%s", p)
	}
	problems.mu.Unlock()
	if got := hits.Load(); got < minHits {
		t.Errorf("the readers read the name of a live device %d times, want at least %d", got, minHits)
	}
	for _, dir := range []string{"/devices/virtual/input", "/class/input", "/dev/char"} {
		ndRequireNames(t, e.ndEnv, dir, nil)
	}
}

// removeThenWaitsAtTheSendLock reports whether a goroutine is blocked in the send
// lock of RemoveThen. The goroutine dump gives the answer without a pause. A
// goroutine counts as blocked when the status of its header is not running or
// runnable, so a new wait reason text of the runtime does not change the result.
func removeThenWaitsAtTheSendLock() bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
	for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
		if !strings.Contains(g, "input.(*Handle).RemoveThen(") || !strings.Contains(g, "(*RWMutex).Lock(") {
			continue
		}
		header, _, _ := strings.Cut(g, "\n")
		if !strings.Contains(header, "[running") && !strings.Contains(header, "[runnable") {
			return true
		}
	}
	return false
}

// TestInputRemoveWaitsForAResendInFlight verifies that the remove events of a
// device leave after the events of a uevent write that began before the removal.
// The test needs no pause. The write waits in the sender. RemoveThen runs in a
// goroutine. The test waits until the goroutine dump shows RemoveThen blocked at
// the send lock. Until the test releases the sender, RemoveThen must not set the
// Removing mark, and it must not run its function.
func TestInputRemoveWaitsForAResendInFlight(t *testing.T) {
	e := newInEnv(t, true)
	h := e.add(inOneKeyCaps("a"))
	e.mount("")

	var (
		logMu   sync.Mutex
		log     []string
		blocked = make(chan struct{})
		release = make(chan struct{})
		once    sync.Once
	)
	record := func(s string) {
		logMu.Lock()
		defer logMu.Unlock()
		log = append(log, s)
	}
	snapshot := func() []string {
		logMu.Lock()
		defer logMu.Unlock()
		return slices.Clone(log)
	}
	e.table.SetEventSender(func(_ gvcontext.Context, fields []string) func(gvcontext.Context) {
		record(fields[0])
		once.Do(func() {
			close(blocked)
			<-release
		})
		return nil
	})

	written := make(chan error, 1)
	go func() {
		_, err := e.write("/devices/virtual/input/input0/uevent", "add")
		written <- err
	}()
	<-blocked

	removed := make(chan struct{})
	go func() {
		defer close(removed)
		h.RemoveThen(func() { record("remove function") })
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !removeThenWaitsAtTheSendLock() {
		if devices := e.table.Devices(); len(devices) == 1 && devices[0].Removing {
			t.Fatalf("RemoveThen set the Removing mark while a write was in the sender")
		}
		if got := snapshot(); len(got) != 1 {
			t.Fatalf("events while the write waits = %q, want the first event only", got)
		}
		if time.Now().After(deadline) {
			t.Fatalf("RemoveThen did not wait at the send lock: the goroutine dump shows no blocked RemoveThen in RWMutex.Lock")
		}
		runtime.Gosched()
	}
	if devices := e.table.Devices(); len(devices) != 1 || devices[0].Removing {
		t.Errorf("devices while RemoveThen waits = %+v, want one device without Removing", devices)
	}
	if got := snapshot(); len(got) != 1 {
		t.Errorf("events while RemoveThen waits = %q, want the first event only", got)
	}

	close(release)
	if err := <-written; err != nil {
		t.Errorf("write = %v, want nil", err)
	}
	<-removed
	want := []string{"add@/devices/virtual/input/input0", "add@/devices/virtual/input/input0/event0", "remove function"}
	if got := snapshot(); !slices.Equal(got, want) {
		t.Errorf("order of the events = %q, want %q", got, want)
	}
}
