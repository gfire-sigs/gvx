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
	"slices"
	"sort"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// ndEvent is one kernel event that a registry sent.
type ndEvent struct {
	disk   string
	action string
}

// ndEnv is a kernel whose VFS holds a registry of disks, and a sysfs mount of
// that VFS. Add the disks before a mount. A mount sees the named disks that
// exist at that time, as /sys/devices/virtual/block depends on them.
type ndEnv struct {
	t      *testing.T
	ctx    gvcontext.Context
	creds  *auth.Credentials
	vfs    *vfs.VirtualFilesystem
	reg    *blockdev.Registry
	root   vfs.VirtualDentry
	events []ndEvent
}

func newNDEnv(t *testing.T) *ndEnv {
	t.Helper()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	k := &kernel.Kernel{}
	ctx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		kernel.CtxKernel:          k,
		ktime.CtxRealtimeClock:    fixedClock{},
		auth.CtxCredentials:       creds,
		limits.CtxLimits:          limits.NewLimitSet(),
		uniqueid.CtxInotifyCookie: uint32(1),
	})
	v := k.VFS()
	if err := v.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { v.Release(ctx) })
	v.MustRegisterFilesystemType(sys.Name, sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	e := &ndEnv{t: t, ctx: ctx, creds: creds, vfs: v, reg: blockdev.Of(v)}
	e.reg.SetEventSender(func(_ gvcontext.Context, d *blockdev.Device, action string) {
		e.events = append(e.events, ndEvent{disk: d.Name, action: action})
	})
	return e
}

// addNamed adds a named disk and fails the test on an error.
func (e *ndEnv) addNamed(opts blockdev.NamedOptions) *blockdev.Device {
	e.t.Helper()
	d, err := e.reg.AddNamed(opts)
	if err != nil {
		e.t.Fatalf("AddNamed(%s): %v", opts.Name, err)
	}
	return d
}

// mount mounts sysfs at the root of the environment. A non-empty productName
// sets the DMI entries of the mount.
func (e *ndEnv) mount(productName string) {
	e.t.Helper()
	opts := &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true}}
	if productName != "" {
		opts.GetFilesystemOptions.InternalData = &sys.InternalData{ProductName: productName}
	}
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

func (e *ndEnv) pop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: e.root, Start: e.root, Path: fspath.Parse(path)}
}

func (e *ndEnv) open(path string, flags uint32) (*vfs.FileDescription, error) {
	return e.vfs.OpenAt(e.ctx, e.creds, e.pop(path), &vfs.OpenOptions{Flags: flags})
}

// read returns the text of a file, read from offset 0.
func (e *ndEnv) read(path string) (string, error) {
	fd, err := e.open(path, linux.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer fd.DecRef(e.ctx)
	buf := make([]byte, 4096)
	n, err := fd.PRead(e.ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// write writes text to a file at offset 0, and returns the count of the write.
func (e *ndEnv) write(path, text string) (int64, error) {
	fd, err := e.open(path, linux.O_WRONLY)
	if err != nil {
		return 0, err
	}
	defer fd.DecRef(e.ctx)
	return fd.Write(e.ctx, usermem.BytesIOSequence([]byte(text)), vfs.WriteOptions{})
}

// list returns the sorted names of a directory, without "." and "..".
func (e *ndEnv) list(path string) ([]string, error) {
	fd, err := e.open(path, linux.O_RDONLY|linux.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer fd.DecRef(e.ctx)
	var names []string
	err = fd.IterDirents(e.ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			names = append(names, d.Name)
		}
		return nil
	}))
	sort.Strings(names)
	return names, err
}

// mode returns the permission bits of a file.
func (e *ndEnv) mode(path string) (uint16, error) {
	st, err := e.vfs.StatAt(e.ctx, e.creds, e.pop(path), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	return st.Mode & 0o7777, err
}

func ndMustRead(t *testing.T, e *ndEnv, path string) string {
	t.Helper()
	got, err := e.read(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return got
}

func ndRequireNames(t *testing.T, e *ndEnv, path string, want []string) {
	t.Helper()
	got, err := e.list(path)
	if err != nil {
		t.Fatalf("list %s: %v", path, err)
	}
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("list %s = %v, want %v", path, got, want)
	}
}

// ndLoop0 is a named disk with the name loop0, the device number 7:0, and
// the capacity function sectors.
func ndLoop0(sectors func() uint64) blockdev.NamedOptions {
	return blockdev.NamedOptions{Name: "loop0", Major: 7, Minor: 0, Sectors: sectors}
}

func TestNamedDiskNewFilesReadTheirValues(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")
	const uevent = "MAJOR=7\nMINOR=0\nDEVNAME=loop0\nDEVTYPE=disk\n"
	for path, want := range map[string]string{
		"/block/loop0/uevent":              uevent,
		"/dev/block/7:0/uevent":            uevent,
		"/block/loop0/queue/read_ahead_kb": "128\n",
		"/block/loop0/queue/nr_requests":   "128\n",
		"/block/loop0/queue/scheduler":     "[none]\n",
		"/block/loop0/ro":                  "0\n",
		"/block/loop0/size":                "2048\n",
		"/block/loop0/dev":                 "7:0\n",
	} {
		if got := ndMustRead(t, e, path); got != want {
			t.Errorf("read %s = %q, want %q", path, got, want)
		}
	}
	for _, path := range []string{"/block/loop0/uevent", "/block/loop0/queue/read_ahead_kb", "/block/loop0/queue/nr_requests", "/block/loop0/queue/scheduler"} {
		if got, err := e.mode(path); err != nil || got != 0o644 {
			t.Errorf("mode %s = (%#o, %v), want 0644", path, got, err)
		}
	}
}

func TestNamedDiskUeventNumbersFollowTheDisk(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(blockdev.NamedOptions{Name: "loop3", Major: 7, Minor: 3})
	e.mount("")
	want := "MAJOR=7\nMINOR=3\nDEVNAME=loop3\nDEVTYPE=disk\n"
	if got := ndMustRead(t, e, "/block/loop3/uevent"); got != want {
		t.Errorf("uevent = %q, want %q", got, want)
	}
}

func TestNamedDiskVirtioDiskKeepsItsFilesAndValues(t *testing.T) {
	e := newNDEnv(t)
	e.reg.Add(blockdev.Options{SectorsCount: 2048, ReadOnly: true})
	e.mount("")
	ndRequireNames(t, e, "/block/vda", []string{"alignment_offset", "dev", "hidden", "queue", "removable", "ro", "size", "stat"})
	ndRequireNames(t, e, "/block/vda/queue", []string{"hw_sector_size", "logical_block_size", "physical_block_size", "rotational", "scheduler"})
	for path, want := range map[string]string{
		"/block/vda/dev":                  "254:0\n",
		"/block/vda/size":                 "2048\n",
		"/block/vda/ro":                   "1\n",
		"/block/vda/removable":            "0\n",
		"/block/vda/queue/scheduler":      "[none]\n",
		"/block/vda/queue/rotational":     "0\n",
		"/block/vda/queue/hw_sector_size": "512\n",
	} {
		if got := ndMustRead(t, e, path); got != want {
			t.Errorf("read %s = %q, want %q", path, got, want)
		}
	}
	for _, path := range []string{"/block/vda/uevent", "/block/vda/queue/read_ahead_kb", "/block/vda/queue/nr_requests"} {
		if _, err := e.read(path); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("read %s = %v, want ENOENT", path, err)
		}
	}
	if got, err := e.mode("/block/vda/queue/scheduler"); err != nil || got != 0o444 {
		t.Errorf("mode of the virtio scheduler = (%#o, %v), want 0444", got, err)
	}
}

func TestNamedDiskReadAheadAndRequestWritesFollowTheRanges(t *testing.T) {
	cases := []struct {
		path, text string
		ok         bool
	}{
		{"/block/loop0/queue/read_ahead_kb", "0", true},
		{"/block/loop0/queue/read_ahead_kb", "1048576", true},
		{"/block/loop0/queue/read_ahead_kb", "1048576\n", true},
		{"/block/loop0/queue/read_ahead_kb", "1048577", false},
		{"/block/loop0/queue/read_ahead_kb", "-1", false},
		{"/block/loop0/queue/read_ahead_kb", "", false},
		{"/block/loop0/queue/read_ahead_kb", "12x", false},
		{"/block/loop0/queue/read_ahead_kb", "128\n\n", false},
		{"/block/loop0/queue/nr_requests", "3", false},
		{"/block/loop0/queue/nr_requests", "4", true},
		{"/block/loop0/queue/nr_requests", "16384\n", true},
		{"/block/loop0/queue/nr_requests", "16385", false},
		{"/block/loop0/queue/nr_requests", "", false},
		{"/block/loop0/queue/scheduler", "none", true},
		{"/block/loop0/queue/scheduler", "none\n", true},
		{"/block/loop0/queue/scheduler", "mq-deadline", false},
		{"/block/loop0/queue/scheduler", "kyber", false},
		{"/block/loop0/queue/scheduler", "", false},
		{"/block/loop0/queue/scheduler", "none none", false},
	}
	for _, c := range cases {
		e := newNDEnv(t)
		e.addNamed(ndLoop0(func() uint64 { return 2048 }))
		e.mount("")
		before := ndMustRead(t, e, c.path)
		n, err := e.write(c.path, c.text)
		if c.ok {
			if err != nil || n != int64(len(c.text)) {
				t.Errorf("write %s %q = (%d, %v), want (%d, nil)", c.path, c.text, n, err, len(c.text))
			}
			continue
		}
		if !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("write %s %q = %v, want EINVAL", c.path, c.text, err)
		}
		if got := ndMustRead(t, e, c.path); got != before {
			t.Errorf("rejected write %s %q changed the value from %q to %q", c.path, c.text, before, got)
		}
	}
}

func TestNamedDiskQueueValuesReadBackAsWritten(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")
	if _, err := e.write("/block/loop0/queue/read_ahead_kb", "512\n"); err != nil {
		t.Fatalf("write read_ahead_kb: %v", err)
	}
	if _, err := e.write("/block/loop0/queue/nr_requests", "64"); err != nil {
		t.Fatalf("write nr_requests: %v", err)
	}
	if _, err := e.write("/block/loop0/queue/scheduler", "none"); err != nil {
		t.Fatalf("write scheduler: %v", err)
	}
	for _, path := range []string{"/block/loop0/queue/read_ahead_kb", "/dev/block/7:0/queue/read_ahead_kb"} {
		if got := ndMustRead(t, e, path); got != "512\n" {
			t.Errorf("read %s = %q, want 512", path, got)
		}
	}
	if got := ndMustRead(t, e, "/dev/block/7:0/queue/nr_requests"); got != "64\n" {
		t.Errorf("second lookup of nr_requests = %q, want 64", got)
	}
	if got := ndMustRead(t, e, "/block/loop0/queue/scheduler"); got != "[none]\n" {
		t.Errorf("scheduler after a write of none = %q, want [none]", got)
	}

	// A new mount makes new inodes. The value comes from the disk, not from the old inode.
	e.mount("")
	if got := ndMustRead(t, e, "/block/loop0/queue/read_ahead_kb"); got != "512\n" {
		t.Errorf("read_ahead_kb after a remount = %q, want 512", got)
	}
}

func TestNamedDiskQueueValuesStayInTheirSandbox(t *testing.T) {
	a := newNDEnv(t)
	a.addNamed(ndLoop0(func() uint64 { return 2048 }))
	a.mount("")
	b := newNDEnv(t)
	b.addNamed(ndLoop0(func() uint64 { return 2048 }))
	b.mount("")
	if _, err := a.write("/block/loop0/queue/read_ahead_kb", "64"); err != nil {
		t.Fatalf("write in sandbox a: %v", err)
	}
	if got := ndMustRead(t, a, "/block/loop0/queue/read_ahead_kb"); got != "64\n" {
		t.Errorf("sandbox a reads %q, want 64", got)
	}
	if got := ndMustRead(t, b, "/block/loop0/queue/read_ahead_kb"); got != "128\n" {
		t.Errorf("sandbox b reads %q, want the default 128", got)
	}
}

func TestNamedDiskUeventActionsReachTheSender(t *testing.T) {
	actions := []string{"add", "remove", "change", "move", "online", "offline", "bind", "unbind"}
	forms := []struct {
		name string
		text func(action string) string
	}{
		{"plain", func(a string) string { return a }},
		{"newline", func(a string) string { return a + "\n" }},
		{"uuid", func(a string) string { return a + " 1d3c-9a7f KEY=value\n" }},
	}
	for _, action := range actions {
		for _, form := range forms {
			e := newNDEnv(t)
			e.addNamed(ndLoop0(func() uint64 { return 2048 }))
			e.mount("")
			text := form.text(action)
			n, err := e.write("/block/loop0/uevent", text)
			if err != nil || n != int64(len(text)) {
				t.Errorf("write %s %s = (%d, %v), want (%d, nil)", action, form.name, n, err, len(text))
			}
			if len(e.events) != 1 || e.events[0] != (ndEvent{disk: "loop0", action: action}) {
				t.Errorf("events after %s %s = %v, want one event %s on loop0", action, form.name, e.events, action)
			}
		}
	}
}

func TestNamedDiskUeventRejectsOtherTextWithoutAnEvent(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")
	for _, text := range []string{"", "ad", "ADD", "addx", "unknown", "add \n", "add\n\n", "add\nx", " add"} {
		before := len(e.events)
		if _, err := e.write("/block/loop0/uevent", text); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("write %q = %v, want EINVAL", text, err)
		}
		if len(e.events) != before {
			t.Errorf("write %q sent %d events, want none", text, len(e.events)-before)
		}
	}
}

func TestNamedDiskUeventWriteLimitIsFourKiB(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")

	atLimit := "add " + strings.Repeat("x", 4096-len("add "))
	n, err := e.write("/block/loop0/uevent", atLimit)
	if err != nil || n != 4096 {
		t.Fatalf("write of 4096 bytes = (%d, %v), want (4096, nil)", n, err)
	}
	if len(e.events) != 1 || e.events[0].action != "add" {
		t.Fatalf("events after a 4096 byte write = %v, want one add", e.events)
	}

	overLimit := "add " + strings.Repeat("x", 4097-len("add "))
	before := len(e.events)
	if _, err := e.write("/block/loop0/uevent", overLimit); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("write of 4097 bytes = %v, want EINVAL", err)
	}
	if len(e.events) != before {
		t.Errorf("a write of 4097 bytes sent %d events, want none", len(e.events)-before)
	}
}

func TestNamedDiskRoFollowsTheReadOnlyFunction(t *testing.T) {
	e := newNDEnv(t)
	readOnly := false
	e.addNamed(blockdev.NamedOptions{
		Name: "loop0", Major: 7, Minor: 0,
		Sectors:  func() uint64 { return 2048 },
		ReadOnly: func() bool { return readOnly },
	})
	e.mount("")
	if got := ndMustRead(t, e, "/block/loop0/ro"); got != "0\n" {
		t.Errorf("ro = %q, want 0", got)
	}
	readOnly = true
	if got := ndMustRead(t, e, "/block/loop0/ro"); got != "1\n" {
		t.Errorf("ro after the change = %q, want 1", got)
	}
}

func TestNamedDiskSizeFollowsTheCapacityFunction(t *testing.T) {
	e := newNDEnv(t)
	sectors := uint64(2048)
	e.addNamed(ndLoop0(func() uint64 { return sectors }))
	e.mount("")
	if got := ndMustRead(t, e, "/block/loop0/size"); got != "2048\n" {
		t.Errorf("size = %q, want 2048", got)
	}
	sectors = 4096
	if got := ndMustRead(t, e, "/block/loop0/size"); got != "4096\n" {
		t.Errorf("size after the change = %q, want 4096", got)
	}
}

func TestNamedDiskBlockListsShowTheRightDisks(t *testing.T) {
	e := newNDEnv(t)
	e.reg.Add(blockdev.Options{SectorsCount: 2048})
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")
	ndRequireNames(t, e, "/block", []string{"vda", "loop0"})
	ndRequireNames(t, e, "/dev/block", []string{"254:0", "7:0"})
	ndRequireNames(t, e, "/devices/virtual/block", []string{"loop0"})
}

func TestNamedDiskWithoutNamedDisksHasNoVirtualBlock(t *testing.T) {
	e := newNDEnv(t)
	e.reg.Add(blockdev.Options{SectorsCount: 2048})
	e.mount("Pixel")
	if _, err := e.list("/devices/virtual/block"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("list /devices/virtual/block = %v, want ENOENT", err)
	}
	if got := ndMustRead(t, e, "/devices/virtual/dmi/id/product_name"); got != "Pixel\n" {
		t.Errorf("product_name = %q, want Pixel", got)
	}
	ndRequireNames(t, e, "/devices/virtual", []string{"dmi"})
}

func TestNamedDiskVirtualBlockKeepsTheDMIEntries(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("Pixel")
	ndRequireNames(t, e, "/devices/virtual/block", []string{"loop0"})
	ndRequireNames(t, e, "/devices/virtual", []string{"block", "dmi"})
	if got := ndMustRead(t, e, "/devices/virtual/dmi/id/product_name"); got != "Pixel\n" {
		t.Errorf("product_name = %q, want Pixel", got)
	}
}

func TestNamedDiskVirtualBlockWithoutDMIEntries(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")
	ndRequireNames(t, e, "/devices/virtual", []string{"block"})
	ndRequireNames(t, e, "/devices/virtual/block", []string{"loop0"})
}

// ndWriteFile is a file of a named disk that takes writes. The first text is
// valid for a write at offset 0. The second text is valid as the next write on
// the same open file.
type ndWriteFile struct {
	path, first, second string
}

var ndWriteFiles = []ndWriteFile{
	{"/block/loop0/uevent", "add", "remove"},
	{"/block/loop0/queue/read_ahead_kb", "512", "1024"},
	{"/block/loop0/queue/scheduler", "none", "none"},
}

// newNDLoop0 returns a sysfs mount with the named disk loop0 of capacity 2048.
func newNDLoop0(t *testing.T) *ndEnv {
	t.Helper()
	e := newNDEnv(t)
	e.addNamed(ndLoop0(func() uint64 { return 2048 }))
	e.mount("")
	return e
}

// TestNamedDiskPWriteAtNonzeroOffsetIsRejected checks that a pwrite at offset 1
// gives EINVAL, sends no event, and stores no value. A pwrite at offset 0 of
// the same text is accepted, so the offset causes the rejection.
func TestNamedDiskPWriteAtNonzeroOffsetIsRejected(t *testing.T) {
	for _, f := range ndWriteFiles {
		e := newNDLoop0(t)
		before := ndMustRead(t, e, f.path)
		fd, err := e.open(f.path, linux.O_WRONLY)
		if err != nil {
			t.Fatalf("open %s: %v", f.path, err)
		}
		_, err = fd.PWrite(e.ctx, usermem.BytesIOSequence([]byte(f.first)), 1, vfs.WriteOptions{})
		requireErrno(t, "pwrite "+f.path+" at offset 1", err, linuxerr.EINVAL)
		if len(e.events) != 0 {
			t.Errorf("pwrite %s at offset 1 sent %d events, want none", f.path, len(e.events))
		}
		if got := ndMustRead(t, e, f.path); got != before {
			t.Errorf("pwrite %s at offset 1 changed the value from %q to %q", f.path, before, got)
		}
		_, err = fd.PWrite(e.ctx, usermem.BytesIOSequence([]byte(f.first)), 0, vfs.WriteOptions{})
		fd.DecRef(e.ctx)
		if err != nil {
			t.Errorf("pwrite %s at offset 0 = %v, want nil", f.path, err)
		}
	}
}

// TestNamedDiskSecondWriteOnTheSameFileIsRejected checks that a second write
// on one open file gives EINVAL, because the file offset moved past zero. The
// first write is accepted. The second write sends no event and stores no value.
func TestNamedDiskSecondWriteOnTheSameFileIsRejected(t *testing.T) {
	for _, f := range ndWriteFiles {
		e := newNDLoop0(t)
		fd, err := e.open(f.path, linux.O_WRONLY)
		if err != nil {
			t.Fatalf("open %s: %v", f.path, err)
		}
		_, err = fd.Write(e.ctx, usermem.BytesIOSequence([]byte(f.first)), vfs.WriteOptions{})
		if err != nil {
			fd.DecRef(e.ctx)
			t.Fatalf("first write %s = %v, want nil", f.path, err)
		}
		afterFirst := ndMustRead(t, e, f.path)
		events := len(e.events)
		_, err = fd.Write(e.ctx, usermem.BytesIOSequence([]byte(f.second)), vfs.WriteOptions{})
		fd.DecRef(e.ctx)
		requireErrno(t, "second write "+f.path, err, linuxerr.EINVAL)
		if len(e.events) != events {
			t.Errorf("second write %s sent %d events, want none", f.path, len(e.events)-events)
		}
		if got := ndMustRead(t, e, f.path); got != afterFirst {
			t.Errorf("second write %s changed the value from %q to %q", f.path, afterFirst, got)
		}
	}
}

// ndLoopState is the binding state of a loop disk in a test. The disk reads
// the state on each call, so a test changes it between two reads.
type ndLoopState struct {
	bound bool
	info  blockdev.BackingInfo
	path  string
}

// ndLoopOpts returns the options of the named disk loop0 with the binding st.
func ndLoopOpts(st *ndLoopState) blockdev.NamedOptions {
	opts := ndLoop0(nil)
	opts.Backing = func() (blockdev.BackingInfo, bool) { return st.info, st.bound }
	opts.BackingPath = func(gvcontext.Context) (string, error) { return st.path, nil }
	return opts
}

// TestNamedDiskLoopFolderExistsOnlyWhileBound verifies that the loop folder of a
// named disk appears when the disk is bound, and that it disappears when the
// binding ends.
func TestNamedDiskLoopFolderExistsOnlyWhileBound(t *testing.T) {
	e := newNDEnv(t)
	st := &ndLoopState{path: "/c.img"}
	e.addNamed(ndLoopOpts(st))
	e.mount("")

	if names, err := e.list("/block/loop0"); err != nil || slices.Contains(names, "loop") {
		t.Fatalf("unbound: list /sys/block/loop0 = %v, %v; want no loop", names, err)
	}
	if _, err := e.read("/block/loop0/loop/offset"); err != linuxerr.ENOENT {
		t.Fatalf("unbound: read offset: %v, want ENOENT", err)
	}

	st.bound = true
	if names, err := e.list("/block/loop0"); err != nil || !slices.Contains(names, "loop") {
		t.Fatalf("bound: list /sys/block/loop0 = %v, %v; want loop", names, err)
	}
	if names, err := e.list("/devices/virtual/block/loop0"); err != nil || !slices.Contains(names, "loop") {
		t.Fatalf("bound: list /sys/devices/virtual/block/loop0 = %v, %v; want loop", names, err)
	}
	ndRequireNames(t, e, "/block/loop0", []string{"alignment_offset", "dev", "hidden", "loop", "queue", "removable", "ro", "size", "stat", "uevent"})
	if got := ndMustRead(t, e, "/block/loop0/loop/offset"); got != "0\n" {
		t.Fatalf("bound: offset = %q, want %q", got, "0\n")
	}

	st.bound = false
	if names, err := e.list("/block/loop0"); err != nil || slices.Contains(names, "loop") {
		t.Fatalf("cleared: list /sys/block/loop0 = %v, %v; want no loop", names, err)
	}
	ndRequireNames(t, e, "/block/loop0", []string{"alignment_offset", "dev", "hidden", "queue", "removable", "ro", "size", "stat", "uevent"})
	if _, err := e.read("/block/loop0/loop/offset"); err != linuxerr.ENOENT {
		t.Fatalf("cleared: read offset: %v, want ENOENT", err)
	}
}

// TestNamedDiskLoopFilesFormatTheBindingState verifies the text of the six files of
// the loop folder for a fake binding state. Each read gives the state at the time of
// the read. The real binding of a loop device is tested in the loopdev package.
func TestNamedDiskLoopFilesFormatTheBindingState(t *testing.T) {
	e := newNDEnv(t)
	st := &ndLoopState{
		bound: true,
		path:  "/a b/c.img",
		info:  blockdev.BackingInfo{Offset: 4096, SizeLimit: 1024, AutoClear: true, DirectIO: true},
	}
	e.addNamed(ndLoopOpts(st))
	e.mount("")

	want := map[string]string{
		"backing_file": "/a b/c.img\n",
		"offset":       "4096\n",
		"sizelimit":    "1024\n",
		"autoclear":    "1\n",
		"partscan":     "0\n",
		"dio":          "1\n",
	}
	for name, text := range want {
		if got := ndMustRead(t, e, "/block/loop0/loop/"+name); got != text {
			t.Errorf("%s = %q, want %q", name, got, text)
		}
	}
	ndRequireNames(t, e, "/block/loop0/loop", []string{"autoclear", "backing_file", "dio", "offset", "partscan", "sizelimit"})

	st.info.Offset = 512
	st.info.AutoClear = false
	if got := ndMustRead(t, e, "/block/loop0/loop/offset"); got != "512\n" {
		t.Fatalf("after a change: offset = %q, want %q", got, "512\n")
	}
	if got := ndMustRead(t, e, "/block/loop0/loop/autoclear"); got != "0\n" {
		t.Fatalf("after a change: autoclear = %q, want %q", got, "0\n")
	}
}

// TestNamedDiskLoopBackingPathWithoutAName verifies that backing_file gives
// ENOENT when the reader cannot name the file. The other files still read.
func TestNamedDiskLoopBackingPathWithoutAName(t *testing.T) {
	e := newNDEnv(t)
	st := &ndLoopState{bound: true}
	e.addNamed(ndLoopOpts(st))
	e.mount("")

	if _, err := e.read("/block/loop0/loop/backing_file"); err != linuxerr.ENOENT {
		t.Fatalf("read backing_file: %v, want ENOENT", err)
	}
	if got := ndMustRead(t, e, "/block/loop0/loop/offset"); got != "0\n" {
		t.Fatalf("offset = %q, want %q", got, "0\n")
	}
}

// TestNamedDiskWithoutBackingHasNoLoopFolder verifies that a named disk without
// the backing functions has no loop folder.
func TestNamedDiskWithoutBackingHasNoLoopFolder(t *testing.T) {
	e := newNDEnv(t)
	e.addNamed(ndLoop0(nil))
	e.mount("")

	if names, err := e.list("/block/loop0"); err != nil || slices.Contains(names, "loop") {
		t.Fatalf("list /sys/block/loop0 = %v, %v; want no loop", names, err)
	}
	if _, err := e.read("/block/loop0/loop/offset"); err != linuxerr.ENOENT {
		t.Fatalf("read offset: %v, want ENOENT", err)
	}
}
