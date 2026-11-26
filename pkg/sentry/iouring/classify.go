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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// execSite identifies where one request runs its Issue callback.
type execSite uint8

const (
	// siteInline executes directly on the submission goroutine.
	siteInline execSite = iota
	// sitePoll tries a non-blocking Issue and arms readiness on ErrWouldBlock.
	sitePoll
	// siteWorker dispatches to the per-sandbox bounded worker pool.
	siteWorker
	// siteWait captures identity, registers in-flight, and arms a timer or
	// wait-queue operation without blocking the submitter.
	siteWait
)

// isMemoryBackedFS reports whether fsName names an in-memory Sentry filesystem
// whose regular-file I/O never blocks on host storage.
func isMemoryBackedFS(fsName string) bool {
	switch fsName {
	case "tmpfs", "proc", "sysfs", "cgroup2", "devtmpfs":
		return true
	default:
		return false
	}
}

// isBlockingFileType reports whether a stat mode identifies a regular file,
// block device, or directory.
func isBlockingFileType(mode uint16) bool {
	switch mode & linux.S_IFMT {
	case linux.S_IFREG, linux.S_IFBLK, linux.S_IFDIR:
		return true
	default:
		return false
	}
}

// fileTypeAndFS inspects file to determine its POSIX file type bits and mount
// filesystem name.
func fileTypeAndFS(ctx context.Context, file *vfs.FileDescription) (mode uint16, fsName string) {
	if file == nil {
		return 0, ""
	}
	if mnt := file.Mount(); mnt != nil {
		if fs := mnt.Filesystem(); fs != nil {
			if fst := fs.FilesystemType(); fst != nil {
				fsName = fst.Name()
			}
		}
	}
	st, err := file.Stat(ctx, vfs.StatOptions{
		Mask: linux.STATX_TYPE,
		Sync: linux.AT_STATX_DONT_SYNC,
	})
	if err == nil {
		mode = st.Mode
	}
	return mode, fsName
}

// classifyTarget chooses the execution site from file type, filesystem name,
// opcode descriptor, and IOSQE_ASYNC.
func classifyTarget(mode uint16, fsName string, desc OpDesc, asyncFlag bool) execSite {
	switch desc.Class {
	case ClassInline:
		if asyncFlag && !desc.NeedsTask {
			return siteWorker
		}
		return siteInline
	case ClassPoll:
		return sitePoll
	case ClassWait:
		return siteWait
	case ClassWorker:
		if desc.Caps&OpCapNeedPath != 0 {
			return siteWorker
		}
		if desc.PollMask != 0 && !isBlockingFileType(mode) {
			return sitePoll
		}
		if asyncFlag || !isMemoryBackedFS(fsName) {
			return siteWorker
		}
		return siteInline
	default:
		return siteInline
	}
}

// classify determines the execution site and whether file is a regular file.
func classify(ctx context.Context, file *vfs.FileDescription, desc OpDesc, asyncFlag bool) (site execSite, isRegular bool) {
	site, isRegular, _ = classifyWithMode(ctx, file, desc, asyncFlag)
	return site, isRegular
}

// classifyWithMode determines the execution site and whether file is a regular
// file or a socket.
func classifyWithMode(ctx context.Context, file *vfs.FileDescription, desc OpDesc, asyncFlag bool) (site execSite, isRegular bool, isSocket bool) {
	if file == nil {
		return classifyTarget(0, "", desc, asyncFlag), false, false
	}
	mode, fsName := fileTypeAndFS(ctx, file)
	ft := mode & linux.S_IFMT
	return classifyTarget(mode, fsName, desc, asyncFlag), ft == linux.S_IFREG, ft == linux.S_IFSOCK
}
