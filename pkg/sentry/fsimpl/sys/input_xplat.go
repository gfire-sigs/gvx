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

package sys

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// /sys/devices/virtual/input, /sys/class/input, and the links 13:N of
// /sys/dev/char show the input devices of an Android guest. The table of the
// sandbox (package input) gives every name. Each lookup and each directory read
// asks the table, so a device that the guest adds or removes later shows at once.
// Every mount of sysfs of the guest shows the same table, also the mount that
// init makes. Other guests have none of these entries.
//
// The text of each file follows the entries that a Linux kernel gives.
// The folders have no modalias, inhibited, power, or mouse entries.

const (
	// inputDirName is the name of the directory of the input devices, in
	// /sys/devices/virtual and in /sys/class.
	inputDirName = "input"
	// inputClassLinkDir is the part of the link targets from /sys/class/input and
	// from /sys/dev/char to the folders of the devices.
	inputClassLinkDir = "../.." + input.SysfsDir + "/"
)

// inputListKind selects the directory that an inputListDir shows.
//
// +stateify savable
type inputListKind int

const (
	// inputListFolders is /sys/devices/virtual/input. It lists a folder for each device.
	inputListFolders inputListKind = iota
	// inputListClass is /sys/class/input. It lists a link for each input name and each event name.
	inputListClass
)

// inputTable returns the table of input devices of the sandbox of the reader.
func inputTable(ctx context.Context) *input.Registry {
	return input.Of(kernel.KernelFromContext(ctx).VFS())
}

// liveInputs returns the input devices that sysfs shows, in the order of their
// event numbers. A device whose removal started is gone for sysfs, although the
// table still lists it while its remove events leave.
func liveInputs(ctx context.Context) []input.DeviceInfo {
	var live []input.DeviceInfo
	for _, info := range inputTable(ctx).Devices() {
		if !info.Removing {
			live = append(live, info)
		}
	}
	return live
}

// findLiveInput returns the live device with the input name inputName.
func findLiveInput(ctx context.Context, inputName string) (input.DeviceInfo, bool) {
	for _, info := range liveInputs(ctx) {
		if info.InputName == inputName {
			return info, true
		}
	}
	return input.DeviceInfo{}, false
}

// charLinkName returns the name of the link of the event file of info in
// /sys/dev/char, the major and the minor number of the file.
func charLinkName(info input.DeviceInfo) string {
	return fmt.Sprintf("%d:%d", input.Major, info.Minor)
}

// eventLinkTarget returns the target of the links from /sys/class/input and
// from /sys/dev/char to the folder of the event file of info.
func eventLinkTarget(info input.DeviceInfo) string {
	return inputClassLinkDir + info.InputName + "/" + info.EventName
}

// inputEntry is one name that a directory of input devices lists on each read.
type inputEntry struct {
	name string
	typ  uint8
}

// iterInputEntries sends the entries after the first relOffset entries to cb.
// It follows the contract of kernfs.inodeDirectory.IterDirents: offset is the
// directory offset, and relOffset is the part of it that counts these entries.
func (fs *filesystem) iterInputEntries(cb vfs.IterDirentsCallback, offset, relOffset int64, entries []inputEntry) (int64, error) {
	base := offset - relOffset
	for i := max(int(relOffset), 0); i < len(entries); i++ {
		dirent := vfs.Dirent{
			Name:    entries[i].name,
			Type:    entries[i].typ,
			Ino:     fs.NextIno(),
			NextOff: base + int64(i) + 1,
		}
		if err := cb.Handle(dirent); err != nil {
			return base + int64(i), err
		}
	}
	return base + int64(len(entries)), nil
}

// inputListDir is a directory with one entry for each input device of the
// table. The entries come from the table on each lookup and on each read.
//
// +stateify savable
type inputListDir struct {
	dir

	fs    *filesystem
	creds *auth.Credentials
	kind  inputListKind
}

var _ kernfs.Inode = (*inputListDir)(nil)

func (fs *filesystem) newInputListDir(ctx context.Context, creds *auth.Credentials, kind inputListKind) kernfs.Inode {
	d := &inputListDir{fs: fs, creds: creds, kind: kind}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0o755)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
	return d
}

// Lookup implements kernfs.Inode.Lookup.
func (d *inputListDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	for _, info := range liveInputs(ctx) {
		switch name {
		case info.InputName:
			if d.kind == inputListFolders {
				return d.fs.newInputDir(ctx, d.creds, info), nil
			}
			return d.fs.newInputLink(ctx, d.creds, info.InputName, inputClassLinkDir+info.InputName), nil
		case info.EventName:
			if d.kind == inputListClass {
				return d.fs.newInputLink(ctx, d.creds, info.InputName, eventLinkTarget(info)), nil
			}
		}
	}
	return nil, linuxerr.ENOENT
}

// IterDirents implements kernfs.inodeDirectory.IterDirents.
func (d *inputListDir) IterDirents(ctx context.Context, mnt *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	var entries []inputEntry
	for _, info := range liveInputs(ctx) {
		if d.kind == inputListFolders {
			entries = append(entries, inputEntry{info.InputName, linux.DT_DIR})
			continue
		}
		entries = append(entries, inputEntry{info.InputName, linux.DT_LNK}, inputEntry{info.EventName, linux.DT_LNK})
	}
	return d.fs.iterInputEntries(cb, offset, relOffset, entries)
}

// inputCharDir is /sys/dev/char of an Android guest. It holds the fixed
// entries of the file system, and one link for each event file of the table.
// The static entries come first, and the links follow them.
//
// +stateify savable
type inputCharDir struct {
	dir

	fs    *filesystem
	creds *auth.Credentials
	// fixed holds the names of the fixed entries. The fixed entries never change.
	// A link with such a name is not listed, so the listing shows each name once.
	fixed []string
}

var _ kernfs.Inode = (*inputCharDir)(nil)

// newCharDir returns /sys/dev/char with the fixed entries contents. A guest
// that is not an Android guest gets a plain directory, so its tree is the tree of
// the upstream code.
func (fs *filesystem) newCharDir(ctx context.Context, creds *auth.Credentials, contents map[string]kernfs.Inode) kernfs.Inode {
	if !kernel.KernelFromContext(ctx).AndroidGuest() {
		return fs.newDir(ctx, creds, defaultSysDirMode, contents)
	}
	d := &inputCharDir{fs: fs, creds: creds, fixed: slices.Sorted(maps.Keys(contents))}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0o755)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
	d.IncLinks(d.OrderedChildren.Populate(contents))
	return d
}

// Lookup implements kernfs.Inode.Lookup. A fixed entry wins over a link of the same name.
func (d *inputCharDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	if child, err := d.OrderedChildren.Lookup(ctx, name); err == nil {
		return child, nil
	}
	for _, info := range liveInputs(ctx) {
		if charLinkName(info) == name {
			return d.fs.newInputLink(ctx, d.creds, info.InputName, eventLinkTarget(info)), nil
		}
	}
	return nil, linuxerr.ENOENT
}

// IterDirents implements kernfs.inodeDirectory.IterDirents. The links are the
// only entries that the directory lists on each read. A link whose name is the
// name of a fixed entry is left out, as Lookup gives the fixed entry.
func (d *inputCharDir) IterDirents(ctx context.Context, mnt *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	var entries []inputEntry
	for _, info := range liveInputs(ctx) {
		if name := charLinkName(info); !slices.Contains(d.fixed, name) {
			entries = append(entries, inputEntry{name, linux.DT_LNK})
		}
	}
	return d.fs.iterInputEntries(cb, offset, relOffset, entries)
}

// inputDir is a folder of one input device: the folder inputN, and each folder in
// it. The folder is valid while the device is live.
//
// +stateify savable
type inputDir struct {
	dir

	input string
}

var _ kernfs.Inode = (*inputDir)(nil)

// Valid implements kernfs.Inode.Valid.
func (d *inputDir) Valid(ctx context.Context, _ *kernfs.Dentry, _ string) bool {
	_, ok := findLiveInput(ctx, d.input)
	return ok
}

// newInputFolder returns a folder of the device inputName with the entries contents.
func (fs *filesystem) newInputFolder(ctx context.Context, creds *auth.Credentials, inputName string, contents map[string]kernfs.Inode) kernfs.Inode {
	d := &inputDir{input: inputName}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0o755)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
	d.IncLinks(d.OrderedChildren.Populate(contents))
	return d
}

// inputLink is a link that points to the folder of an input device. The link is
// valid while the device is live. An event number can go to a new device, so the
// name of the link alone cannot tell the old link from the new one.
//
// +stateify savable
type inputLink struct {
	kernfs.StaticSymlink

	input string
}

var _ kernfs.Inode = (*inputLink)(nil)

// Valid implements kernfs.Inode.Valid.
func (l *inputLink) Valid(ctx context.Context, _ *kernfs.Dentry, _ string) bool {
	_, ok := findLiveInput(ctx, l.input)
	return ok
}

// newInputLink returns a link to target that depends on the device inputName.
func (fs *filesystem) newInputLink(ctx context.Context, creds *auth.Credentials, inputName, target string) kernfs.Inode {
	l := &inputLink{input: inputName}
	l.StaticSymlink.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target)
	return l
}

// newInputDir returns the folder inputN of the device info, with the entries of
// a Linux kernel. Each text file is one line with a line feed. The
// capabilities of a device never change, so the files keep their text.
func (fs *filesystem) newInputDir(ctx context.Context, creds *auth.Credentials, info input.DeviceInfo) kernfs.Inode {
	c := &info.Caps
	line := func(text string) kernfs.Inode {
		return fs.newStaticFile(ctx, creds, defaultSysMode, text+"\n")
	}
	hex4 := func(v uint16) kernfs.Inode { return line(fmt.Sprintf("%04x", v)) }
	bitmap := func(m []byte) kernfs.Inode { return line(input.FormatBitmap(m)) }

	ids := fs.newInputFolder(ctx, creds, info.InputName, map[string]kernfs.Inode{
		"bustype": hex4(c.ID.Bustype),
		"vendor":  hex4(c.ID.Vendor),
		"product": hex4(c.ID.Product),
		"version": hex4(c.ID.Version),
	})
	capabilities := fs.newInputFolder(ctx, creds, info.InputName, map[string]kernfs.Inode{
		"ev":  bitmap(c.Types),
		"key": bitmap(c.Keys),
		"rel": bitmap(c.Rels),
		"abs": bitmap(c.Abs),
		"msc": bitmap(c.Msc),
		"led": bitmap(c.Led),
		"snd": bitmap(c.Snd),
		"ff":  bitmap(c.Ff),
		"sw":  bitmap(c.Sw),
	})
	event := fs.newInputFolder(ctx, creds, info.InputName, map[string]kernfs.Inode{
		"dev":       line(charLinkName(info)),
		"uevent":    fs.newInputUeventFile(ctx, creds, inputUeventOfEvent, info.InputName),
		"device":    fs.newInputLink(ctx, creds, info.InputName, "../../"+info.InputName),
		"subsystem": fs.newInputLink(ctx, creds, info.InputName, "../../../../../class/input"),
	})
	return fs.newInputFolder(ctx, creds, info.InputName, map[string]kernfs.Inode{
		"name":         line(c.Name),
		"phys":         line(c.Phys),
		"uniq":         line(c.Uniq),
		"properties":   bitmap(c.Props),
		"uevent":       fs.newInputUeventFile(ctx, creds, inputUeventOfInput, info.InputName),
		"id":           ids,
		"capabilities": capabilities,
		info.EventName: event,
		"subsystem":    fs.newInputLink(ctx, creds, info.InputName, "../../../../class/input"),
	})
}

// addInputDirs adds /sys/class/input and /sys/devices/virtual/input to classSub
// and devicesSub, the entries of /sys/class and /sys/devices. It adds nothing
// for a guest that is not an Android guest. The core sets the flag of the guest
// before the first mount, so the mount of the host and the mount of init both see
// the folders, also before the table has a device.
//
// An extension may supply class/input or devices/virtual/input. The mount does
// not fail then. The entry of the extension keeps its place, and its entries hide
// the dynamic entries of the table in that directory. The other directory stays
// dynamic.
func (fs *filesystem) addInputDirs(ctx context.Context, creds *auth.Credentials, classSub, devicesSub map[string]kernfs.Inode) {
	if !kernel.KernelFromContext(ctx).AndroidGuest() {
		return
	}
	if _, ok := classSub[inputDirName]; !ok {
		classSub[inputDirName] = fs.newInputListDir(ctx, creds, inputListClass)
	}
	virtual, ok := devicesSub["virtual"]
	if !ok {
		devicesSub["virtual"] = fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{
			inputDirName: fs.newInputListDir(ctx, creds, inputListFolders),
		})
		return
	}
	// The virtual directory comes from the DMI code, from the named disks, or from an
	// extension, and each of them makes it with newDir. Populate takes the reference
	// on the new child and counts the link, as newDir does.
	d, ok := virtual.(*dir)
	if !ok {
		return
	}
	exists := false
	d.OrderedChildren.ForEachChild(func(name string, _ kernfs.Inode) {
		exists = exists || name == inputDirName
	})
	if exists {
		return
	}
	d.IncLinks(d.OrderedChildren.Populate(map[string]kernfs.Inode{
		inputDirName: fs.newInputListDir(ctx, creds, inputListFolders),
	}))
}

// inputUeventKind selects the device node that a uevent file belongs to.
//
// +stateify savable
type inputUeventKind int

const (
	// inputUeventOfInput is the uevent file of the folder inputN.
	inputUeventOfInput inputUeventKind = iota
	// inputUeventOfEvent is the uevent file of the folder eventM.
	inputUeventOfEvent
)

// inputUeventFile is a uevent file of an input device. It lists the variables of
// the kernel event, and a write of an action sends the two events again.
//
// +stateify savable
type inputUeventFile struct {
	kernfs.DynamicBytesFile

	kind  inputUeventKind
	input string
}

var _ vfs.WritableDynamicBytesSource = (*inputUeventFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate. The file has the
// variables of the event, one on each line. It leaves out the variables that
// only the message of the event has: ACTION, DEVPATH, and SUBSYSTEM.
func (f *inputUeventFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	info, ok := findLiveInput(ctx, f.input)
	if !ok {
		return linuxerr.ENOENT
	}
	inputFields, eventFields := input.UeventFields("add", info)
	fields := inputFields
	if f.kind == inputUeventOfEvent {
		fields = eventFields
	}
	for _, field := range fields {
		key, _, ok := strings.Cut(field, "=")
		if !ok || key == "ACTION" || key == "DEVPATH" || key == "SUBSYSTEM" {
			continue
		}
		buf.WriteString(field)
		buf.WriteByte('\n')
	}
	return nil
}

// isInputUeventAction reports whether word is an action that a write to the
// uevent file of an input device sends again.
func isInputUeventAction(word string) bool {
	switch word {
	case "add", "remove", "change":
		return true
	}
	return false
}

// Write implements vfs.WritableDynamicBytesSource.Write. The text follows the
// uevent file of a named disk, but only add, remove, and change send events.
// Linux accepts each write at any offset, so a second
// write on one descriptor works, and the offset has no meaning here. The table
// sends the two events of the device. No lock of sysfs is held while the events
// leave.
func (f *inputUeventFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, _ int64) (int64, error) {
	n := src.NumBytes()
	text, err := copyInNamedText(ctx, src)
	if err != nil {
		return 0, err
	}
	action, ok := parseUeventAction(text)
	if !ok || !isInputUeventAction(action) {
		return 0, linuxerr.EINVAL
	}
	if err := inputTable(ctx).Resend(ctx, f.input, action); err != nil {
		return 0, err
	}
	return int64(n), nil
}

// newInputUeventFile returns the uevent file of the device inputName. The mode is 0644.
func (fs *filesystem) newInputUeventFile(ctx context.Context, creds *auth.Credentials, kind inputUeventKind, inputName string) kernfs.Inode {
	f := &inputUeventFile{kind: kind, input: inputName}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, 0o644)
	return f
}
