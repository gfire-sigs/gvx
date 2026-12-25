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

// Package binderfs provides the binderfs file system. Each mount holds binder
// devices that user space creates with BINDER_CTL_ADD. Each mount has its own
// devices and its own binder domains.
package binderfs

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

const (
	// Name is the name of the file system type, as used by mount(2).
	Name = "binder"

	// majorKey identifies the shared dynamic major number of binderfs. The
	// keys of the other users are small numbers, so this key does not collide.
	majorKey vfs.SharedDynamicCharDevMajorKey = 0x62696e64

	// defaultMaxDevices is the default of max and its largest value.
	defaultMaxDevices = 1048576

	// minDevices is the number of default devices. A mount needs room for them.
	minDevices = 3

	// defaultMaxCachedDentries is the size of the dentry cache of a mount.
	defaultMaxCachedDentries = uint64(1000)

	// nameSize is the size of the name field of BINDER_CTL_ADD.
	nameSize = 256

	// ctlArgSize is the size of the argument of BINDER_CTL_ADD: the name, the
	// major number, and the minor number.
	ctlArgSize = nameSize + 8

	// controlName is the name of the control device.
	controlName = "binder-control"

	// controlMinor is the minor number of binder-control. The first device of
	// each mount has minor 1.
	controlMinor = 0

	featuresName = "features"
	logsName     = "binder_logs"
)

// defaultDevices are the devices that every mount creates, in this order.
var defaultDevices = []string{"binder", "hwbinder", "vndbinder"}

// ctlMemory is the guest memory that BINDER_CTL_ADD uses. A task implements
// it. Tests pass a fake.
type ctlMemory interface {
	CopyInBytes(addr hostarch.Addr, dst []byte) (int, error)
	CopyOutBytes(addr hostarch.Addr, src []byte) (int, error)
}

// FilesystemType implements vfs.FilesystemType for binderfs.
type FilesystemType struct{}

var _ vfs.FilesystemType = FilesystemType{}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string {
	return Name
}

// Release implements vfs.FilesystemType.Release.
func (FilesystemType) Release(context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem. The mount data
// sets max and stats.
func (t FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, _ string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	o, err := parseOptions(opts.Data)
	if err != nil {
		return nil, nil, err
	}
	if o.max < minDevices {
		return nil, nil, linuxerr.ENOSPC
	}
	// The shared major number is kept for the life of the sentry, as its key
	// says. Only the anonymous minor of the mount is released.
	major, err := vfsObj.GetSharedDynamicCharDevMajor(majorKey)
	if err != nil {
		return nil, nil, err
	}
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}
	fs := &filesystem{devMinor: devMinor, major: major, opts: o, nextMinor: controlMinor + 1}
	fs.MaxCachedDentries = defaultMaxCachedDentries
	fs.VFSFilesystem().Init(vfsObj, &t, fs)

	// The steps before the default devices cannot fail. Only the insert of a
	// default device can fail. Its failure releases the file system: Release
	// puts the anonymous minor, and the root reference is dropped first.
	root := fs.newDirInode(ctx, creds, true)
	fs.root = root
	children := map[string]kernfs.Inode{
		controlName:  fs.newControlInode(ctx, creds),
		featuresName: fs.newFeaturesDir(ctx, creds),
	}
	if o.stats {
		children[logsName] = fs.newLogsDir(ctx, creds)
	}
	root.IncLinks(root.OrderedChildren.Populate(children))

	var rootD kernfs.Dentry
	rootD.InitRoot(&fs.Filesystem, root)
	for _, name := range defaultDevices {
		fs.devMu.Lock()
		minor := fs.reserveLocked()
		fs.devMu.Unlock()
		if err := root.OrderedChildren.Insert(name, fs.newDevice(ctx, creds, minor)); err != nil {
			// Insert fails only with EEXIST, which a new directory cannot have.
			rootD.DecRef(ctx)
			fs.VFSFilesystem().DecRef(ctx)
			return nil, nil, err
		}
	}
	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// options are the mount options of binderfs.
type options struct {
	// max is the largest number of binder devices. binder-control is not counted.
	max uint32
	// stats is true when the mount has the directory binder_logs.
	stats bool
}

// parseOptions parses the mount data. The data is a comma separated list of
// max=N and stats=global. An empty element is ignored. Any other element
// returns EINVAL.
func parseOptions(data string) (options, error) {
	o := options{max: defaultMaxDevices}
	for elem := range strings.SplitSeq(data, ",") {
		if elem == "" {
			continue
		}
		key, value, ok := strings.Cut(elem, "=")
		if !ok || value == "" {
			return options{}, linuxerr.EINVAL
		}
		switch key {
		case "max":
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil || n > defaultMaxDevices {
				return options{}, linuxerr.EINVAL
			}
			o.max = uint32(n)
		case "stats":
			if value != "global" {
				return options{}, linuxerr.EINVAL
			}
			o.stats = true
		default:
			return options{}, linuxerr.EINVAL
		}
	}
	return o, nil
}

// parseDeviceName returns the device name in the name field b. The name ends
// at the first zero byte. A field of 256 bytes without a zero byte is not a
// name. The name must not be empty, ".", "..", or contain "/".
func parseDeviceName(b []byte) (string, error) {
	if len(b) > nameSize {
		b = b[:nameSize]
	}
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", linuxerr.EINVAL
	}
	name := string(b[:i])
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return "", linuxerr.EINVAL
	}
	return name, nil
}

// filesystem is one binderfs mount. It owns the devices of the mount.
type filesystem struct {
	kernfs.Filesystem

	// devMinor is the anonymous device minor of the mount.
	devMinor uint32
	// major is the shared major number of the binder devices.
	major uint32
	// opts are the mount options.
	opts options
	// root is the root directory of the mount.
	root *dirInode

	// devMu protects devices and nextMinor. It is never held during a copy to
	// or from guest memory.
	devMu sync.Mutex
	// devices counts the binder devices, from the reservation of a device until
	// its insert. binder-control is not counted.
	// +checklocks:devMu
	devices uint32
	// nextMinor is the first minor number that no device has used yet.
	// +checklocks:devMu
	nextMinor uint32
	// freeMinors holds the minor numbers of the removed devices, in ascending
	// order. A minor number that a failed call reserved is not in this list.
	// +checklocks:devMu
	freeMinors []uint32
}

// Release implements vfs.FilesystemImpl.Release. It frees the anonymous device
// minor of the mount.
func (fs *filesystem) Release(ctx context.Context) {
	fs.Filesystem.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.Filesystem.Release(ctx)
}

// MountOptions implements vfs.FilesystemImpl.MountOptions. It reports only the
// options that differ from the defaults.
func (fs *filesystem) MountOptions() string {
	var parts []string
	if fs.opts.max != defaultMaxDevices {
		parts = append(parts, "max="+strconv.FormatUint(uint64(fs.opts.max), 10))
	}
	if fs.opts.stats {
		parts = append(parts, "stats=global")
	}
	return strings.Join(parts, ",")
}

// newFeaturesDir returns the directory features. It holds two fixed files.
func (fs *filesystem) newFeaturesDir(ctx context.Context, creds *auth.Credentials) *dirInode {
	d := fs.newDirInode(ctx, creds, false)
	d.OrderedChildren.Populate(map[string]kernfs.Inode{
		"oneway_spam_detection": fs.newFileInode(ctx, creds, "1\n"),
		"extended_error":        fs.newFileInode(ctx, creds, "1\n"),
	})
	return d
}

// newLogsDir returns the directory binder_logs. It holds five empty files.
func (fs *filesystem) newLogsDir(ctx context.Context, creds *auth.Credentials) *dirInode {
	d := fs.newDirInode(ctx, creds, false)
	d.OrderedChildren.Populate(map[string]kernfs.Inode{
		"stats":                  fs.newFileInode(ctx, creds, ""),
		"state":                  fs.newFileInode(ctx, creds, ""),
		"transactions":           fs.newFileInode(ctx, creds, ""),
		"transaction_log":        fs.newFileInode(ctx, creds, ""),
		"failed_transaction_log": fs.newFileInode(ctx, creds, ""),
	})
	return d
}

// reserveLocked takes the lowest freed minor number, or the next new one when no
// freed number is left. It counts one device.
//
// +checklocks:fs.devMu
func (fs *filesystem) reserveLocked() uint32 {
	fs.devices++
	if len(fs.freeMinors) > 0 {
		minor := fs.freeMinors[0]
		fs.freeMinors = slices.Delete(fs.freeMinors, 0, 1)
		return minor
	}
	minor := fs.nextMinor
	fs.nextMinor++
	return minor
}

// freeMinorLocked returns the minor number of a removed device to the pool.
//
// +checklocks:fs.devMu
func (fs *filesystem) freeMinorLocked(minor uint32) {
	i, _ := slices.BinarySearch(fs.freeMinors, minor)
	fs.freeMinors = slices.Insert(fs.freeMinors, i, minor)
}

// reserve checks that name is free and that the mount has room. If both hold,
// it counts the device and returns its minor number. The check and the count
// share one lock, so parallel adds cannot pass the limit.
func (fs *filesystem) reserve(ctx context.Context, name string) (uint32, error) {
	fs.devMu.Lock()
	defer fs.devMu.Unlock()
	if child, err := fs.root.OrderedChildren.Lookup(ctx, name); err == nil {
		child.DecRef(ctx)
		return 0, linuxerr.EEXIST
	}
	if fs.devices >= fs.opts.max {
		return 0, linuxerr.ENOSPC
	}
	return fs.reserveLocked(), nil
}

// unreserve gives back the count of a device that was not inserted. Its minor
// number stays used.
func (fs *filesystem) unreserve() {
	fs.devMu.Lock()
	defer fs.devMu.Unlock()
	fs.devices--
}

// addDevice runs BINDER_CTL_ADD. It reserves the name, and then it writes the
// numbers to the guest before the device exists. A failed step gives the count
// back. The device is inserted last, so a failed call leaves no device behind.
func (fs *filesystem) addDevice(ctx context.Context, creds *auth.Credentials, mem ctlMemory, arg hostarch.Addr) error {
	var b [ctlArgSize]byte
	if _, err := mem.CopyInBytes(arg, b[:]); err != nil {
		return linuxerr.EFAULT
	}
	name, err := parseDeviceName(b[:nameSize])
	if err != nil {
		return err
	}

	minor, err := fs.reserve(ctx, name)
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(b[nameSize:], fs.major)
	binary.LittleEndian.PutUint32(b[nameSize+4:], minor)
	if _, err := mem.CopyOutBytes(arg+nameSize, b[nameSize:]); err != nil {
		fs.unreserve()
		return linuxerr.EFAULT
	}

	if err := fs.root.OrderedChildren.Insert(name, fs.newDevice(ctx, creds, minor)); err != nil {
		// A parallel add of the same name inserted first.
		fs.unreserve()
		return err
	}
	return nil
}
