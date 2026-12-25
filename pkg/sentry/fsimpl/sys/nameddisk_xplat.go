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
	"strconv"
	"strings"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// A named disk has the files of a virtio disk, plus the writable files below.
// Its queue directory holds read_ahead_kb and nr_requests. Its scheduler takes
// the write of none. Its uevent file takes the kernel events of the disk.

const (
	// maxNamedWriteLen is the longest write that a named disk file takes, in
	// bytes.
	maxNamedWriteLen = 4096
	// defaultReadAheadKB is the read ahead of a named disk, in KiB.
	defaultReadAheadKB = 128
	// maxReadAheadKB is the largest read ahead of a named disk, in KiB.
	maxReadAheadKB = 1 << 20
	// defaultNrRequests is the request queue depth of a named disk.
	defaultNrRequests = 128
	// minNrRequests and maxNrRequests bound the request queue depth.
	minNrRequests = 4
	maxNrRequests = 1 << 14
)

// queueParams holds the values of the queue files of one named disk.
type queueParams struct {
	readAheadKB atomicbitops.Uint64
	nrRequests  atomicbitops.Uint64
}

// queues holds the queue values of each named disk. The disk is a weak key, so
// the values last as long as the disk. Each registry has its own disks, so the
// values of one sandbox never reach another sandbox.
var queues weakmap.Map[blockdev.Device, *queueParams]

// queueOf returns the queue values of disk. The first call stores the defaults.
func queueOf(disk *blockdev.Device) *queueParams {
	p, _ := queues.LoadOrStore(disk, func() *queueParams {
		q := &queueParams{}
		q.readAheadKB.Store(defaultReadAheadKB)
		q.nrRequests.Store(defaultNrRequests)
		return q
	})
	return p
}

// namedDiskFileKind selects the file of a named disk.
//
// +stateify savable
type namedDiskFileKind int

const (
	namedDiskUevent namedDiskFileKind = iota
	namedDiskReadAheadKB
	namedDiskNrRequests
	namedDiskScheduler
)

// namedDiskFile is a writable file of a named disk. Like diskFile, it finds
// its disk by name on each call.
//
// +stateify savable
type namedDiskFile struct {
	kernfs.DynamicBytesFile

	kind     namedDiskFileKind
	diskName string
}

var _ vfs.WritableDynamicBytesSource = (*namedDiskFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *namedDiskFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	disk := blockDisks(ctx).Find(f.diskName)
	if disk == nil {
		return linuxerr.ENOENT
	}
	switch f.kind {
	case namedDiskUevent:
		fmt.Fprintf(buf, "MAJOR=%d\nMINOR=%d\nDEVNAME=%s\nDEVTYPE=disk\n", disk.Major, disk.Minor, disk.Name)
	case namedDiskReadAheadKB:
		fmt.Fprintf(buf, "%d\n", queueOf(disk).readAheadKB.Load())
	case namedDiskNrRequests:
		fmt.Fprintf(buf, "%d\n", queueOf(disk).nrRequests.Load())
	case namedDiskScheduler:
		buf.WriteString("[none]\n")
	default:
		return linuxerr.EINVAL
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *namedDiskFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	n := src.NumBytes()
	text, err := copyInNamedText(ctx, src)
	if err != nil {
		return 0, err
	}
	registry := blockDisks(ctx)
	disk := registry.Find(f.diskName)
	if disk == nil {
		return 0, linuxerr.ENOENT
	}
	switch f.kind {
	case namedDiskUevent:
		action, ok := parseUeventAction(text)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		registry.SendEvent(ctx, disk, action)
	case namedDiskReadAheadKB:
		v, ok := parseQueueValue(text, 0, maxReadAheadKB)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		queueOf(disk).readAheadKB.Store(v)
	case namedDiskNrRequests:
		v, ok := parseQueueValue(text, minNrRequests, maxNrRequests)
		if !ok {
			return 0, linuxerr.EINVAL
		}
		queueOf(disk).nrRequests.Store(v)
	case namedDiskScheduler:
		if strings.TrimSuffix(text, "\n") != "none" {
			return 0, linuxerr.EINVAL
		}
	default:
		return 0, linuxerr.EINVAL
	}
	return int64(n), nil
}

// copyInNamedText copies the text of a write. It returns EINVAL for a write
// longer than maxNamedWriteLen.
func copyInNamedText(ctx context.Context, src usermem.IOSequence) (string, error) {
	n := src.NumBytes()
	if n > maxNamedWriteLen {
		return "", linuxerr.EINVAL
	}
	buf := make([]byte, n)
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

// isUeventAction reports whether word is an action of a uevent file.
func isUeventAction(word string) bool {
	switch word {
	case "add", "remove", "change", "move", "online", "offline", "bind", "unbind":
		return true
	}
	return false
}

// parseUeventAction returns the action word of a write to a uevent file. The
// write holds the word and an optional trailing newline. It may also hold the
// word, one space, and more text, such as a UUID and KEY=VALUE pairs. Any other
// text gives false.
func parseUeventAction(text string) (string, bool) {
	text = strings.TrimSuffix(text, "\n")
	word, rest, hasRest := strings.Cut(text, " ")
	if hasRest && rest == "" {
		return "", false
	}
	if !isUeventAction(word) {
		return "", false
	}
	return word, true
}

// parseQueueValue parses the decimal number of a queue file. The text may end
// with one newline. It gives false for other text, or for a number outside
// the range from lo to hi.
func parseQueueValue(text string, lo, hi uint64) (uint64, bool) {
	v, err := strconv.ParseUint(strings.TrimSuffix(text, "\n"), 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

// newNamedDiskFile returns a writable file of the named disk diskName. The mode
// of each such file is 0644.
func (fs *filesystem) newNamedDiskFile(ctx context.Context, creds *auth.Credentials, kind namedDiskFileKind, diskName string) kernfs.Inode {
	f := &namedDiskFile{kind: kind, diskName: diskName}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, 0o644)
	return f
}

// The loop folder of a named disk with a backing file holds the path of the file
// that the loop device is bound to, and the state of the binding. It exists only
// while the binding exists. All six files of the folder are read-only.

// loopDirName is the name of the loop folder of a named disk.
const loopDirName = "loop"

// diskHasBacking reports whether the disk named diskName has a backing file, which
// gives the disk its loop folder. It reports false for a disk that does not exist.
// It takes no lock of the VFS, so a lookup may call it under a lock of sysfs.
func diskHasBacking(ctx context.Context, diskName string) bool {
	disk := blockDisks(ctx).Find(diskName)
	if disk == nil {
		return false
	}
	_, ok := disk.Backing()
	return ok
}

// loopFileKind selects the file of a loop folder.
//
// +stateify savable
type loopFileKind int

const (
	loopFileBackingFile loopFileKind = iota
	loopFileOffset
	loopFileSizeLimit
	loopFileAutoClear
	loopFilePartScan
	loopFileDirectIO
)

// loopFile is a read-only file of the loop folder of a named disk. Like
// namedDiskFile, it finds its disk by name on each read.
//
// +stateify savable
type loopFile struct {
	kernfs.DynamicBytesFile

	kind     loopFileKind
	diskName string
}

var _ vfs.DynamicBytesSource = (*loopFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate. backing_file names the file
// as seen from the root of the reader. The other files show the binding.
func (f *loopFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	disk := blockDisks(ctx).Find(f.diskName)
	if disk == nil {
		return linuxerr.ENOENT
	}
	if f.kind == loopFileBackingFile {
		path, err := disk.BackingPath(ctx)
		if err != nil {
			return err
		}
		if path == "" {
			return linuxerr.ENOENT
		}
		buf.WriteString(path)
		buf.WriteByte('\n')
		return nil
	}
	info, ok := disk.Backing()
	if !ok {
		return linuxerr.ENOENT
	}
	switch f.kind {
	case loopFileOffset:
		fmt.Fprintf(buf, "%d\n", info.Offset)
	case loopFileSizeLimit:
		fmt.Fprintf(buf, "%d\n", info.SizeLimit)
	case loopFileAutoClear:
		writeFlag(buf, info.AutoClear)
	case loopFilePartScan:
		writeFlag(buf, info.PartScan)
	case loopFileDirectIO:
		writeFlag(buf, info.DirectIO)
	default:
		return linuxerr.EINVAL
	}
	return nil
}

// writeFlag writes 1 for a set flag and 0 for a clear flag, each with a newline.
func writeFlag(buf *bytes.Buffer, set bool) {
	if set {
		buf.WriteString("1\n")
		return
	}
	buf.WriteString("0\n")
}

// newLoopFile returns a read-only file of the loop folder of the disk diskName.
func (fs *filesystem) newLoopFile(ctx context.Context, creds *auth.Credentials, kind loopFileKind, diskName string) kernfs.Inode {
	f := &loopFile{kind: kind, diskName: diskName}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, 0o444)
	return f
}

// loopDir is the loop folder of a named disk with a backing file. The folder is
// valid while the disk keeps the file.
//
// +stateify savable
type loopDir struct {
	dir

	diskName string
}

var _ kernfs.Inode = (*loopDir)(nil)

// Valid implements kernfs.Inode.Valid. The folder is valid while the disk has a
// backing file.
func (d *loopDir) Valid(ctx context.Context, _ *kernfs.Dentry, _ string) bool {
	return diskHasBacking(ctx, d.diskName)
}

// newLoopDir returns the loop folder of the disk diskName. It holds the six files
// of a loop device.
func (fs *filesystem) newLoopDir(ctx context.Context, creds *auth.Credentials, diskName string) kernfs.Inode {
	contents := map[string]kernfs.Inode{
		"backing_file": fs.newLoopFile(ctx, creds, loopFileBackingFile, diskName),
		"offset":       fs.newLoopFile(ctx, creds, loopFileOffset, diskName),
		"sizelimit":    fs.newLoopFile(ctx, creds, loopFileSizeLimit, diskName),
		"autoclear":    fs.newLoopFile(ctx, creds, loopFileAutoClear, diskName),
		"partscan":     fs.newLoopFile(ctx, creds, loopFilePartScan, diskName),
		"dio":          fs.newLoopFile(ctx, creds, loopFileDirectIO, diskName),
	}
	d := &loopDir{diskName: diskName}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0o755)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
	d.IncLinks(d.OrderedChildren.Populate(contents))
	return d
}
