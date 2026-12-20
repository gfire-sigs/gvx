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

//go:build linux

package hostfs

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

// probeCaseInsensitive reports false: the Linux development build runs on
// case-sensitive file systems. It exists so that the package builds on Linux.
func probeCaseInsensitive(*os.File) (bool, error) {
	return false, nil
}

// volumeTrust has no state on Linux. The birth time check in statxToHostInfo
// decides entry identity; the statToHostInfo fallback leaves fidOK false.
type volumeTrust struct{}

func newVolumeTrust(*os.File) (*volumeTrust, error) { return &volumeTrust{}, nil }

func (h *hostRoot) markVolumeFD(info hostInfo, _ int) hostInfo { return info }

func (h *hostRoot) markVolumeAt(info hostInfo, _ int, _ string) hostInfo { return info }

// statxMask asks for the fields of stat and the birth time. The kernel clears
// STATX_BTIME in the result when the file system keeps no birth time.
const statxMask = unix.STATX_BASIC_STATS | unix.STATX_BTIME

// lstatatInfo reads the metadata of name inside the directory dirfd without
// following a link. The flags are the only value that the seccomp rule of the
// host file system allows for a call that names a path.
func lstatatInfo(dirfd int, name string) (hostInfo, error) {
	return statxInfo(dirfd, name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
}

// lstatatCachedInfo is lstatatInfo with AT_STATX_DONT_SYNC, so a network file
// system may answer from its attribute cache. embedderRules in
// pkg/gvx/syscallfilter_linux.go allows these flags when host directories are
// mounted.
func lstatatCachedInfo(dirfd int, name string) (hostInfo, error) {
	return statxInfo(dirfd, name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT|unix.AT_STATX_DONT_SYNC)
}

// fstatInfo reads the metadata of the open descriptor fd. The base seccomp rule
// allows statx on a descriptor with AT_EMPTY_PATH and an empty name.
func fstatInfo(fd int) (hostInfo, error) {
	return statxInfo(fd, "", unix.AT_EMPTY_PATH)
}

// fstatCreatedInfo reads the metadata of a file just created through fd.
// AT_STATX_DONT_SYNC lets a network file system answer from the attributes
// that the create and its reply left in the client cache. The base seccomp
// rule allows it: it checks only the AT_EMPTY_PATH bit.
func fstatCreatedInfo(fd int) (hostInfo, error) {
	return statxInfo(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC)
}

// statxMissing records that the kernel has no statx, which Linux added in
// 4.11, so that later calls go straight to fstatatInfo.
var statxMissing atomic.Bool

// statxInfo reads the metadata with statx, or with fstatat on a kernel without
// statx.
func statxInfo(dirfd int, name string, flags int) (hostInfo, error) {
	if !statxMissing.Load() {
		var st unix.Statx_t
		err := retryEINTR(func() error { return unix.Statx(dirfd, name, flags, statxMask, &st) })
		if !errors.Is(err, unix.ENOSYS) {
			if err != nil {
				return hostInfo{}, err
			}
			return statxToHostInfo(&st), nil
		}
		statxMissing.Store(true)
	}
	return fstatatInfo(dirfd, name, flags)
}

// fstatatInfo is statxInfo for a kernel without statx. fstatat reports no
// birth time, so the entry has no identity, and the volume keeps its records
// by path.
func fstatatInfo(dirfd int, name string, flags int) (hostInfo, error) {
	var st unix.Stat_t
	var err error
	if useFstat, atFlags := fstatatCall(name, flags); useFstat {
		err = retryEINTR(func() error { return unix.Fstat(dirfd, &st) })
	} else {
		err = retryEINTR(func() error { return unix.Fstatat(dirfd, name, &st, atFlags) })
	}
	if err != nil {
		return hostInfo{}, err
	}
	return statToHostInfo(&st), nil
}

// fstatatCall picks the call that replaces statx(name, flags). A descriptor
// takes fstat, which the base seccomp rules allow. A name takes fstatat with
// the statx flags but without AT_STATX_DONT_SYNC and AT_STATX_FORCE_SYNC,
// which fstatat rejects before Linux 4.11. embedderRules in pkg/gvx/syscallfilter_linux.go
// allows those flags.
func fstatatCall(name string, flags int) (useFstat bool, atFlags int) {
	if flags&unix.AT_EMPTY_PATH != 0 && name == "" {
		return true, 0
	}
	return false, flags &^ (unix.AT_STATX_DONT_SYNC | unix.AT_STATX_FORCE_SYNC)
}

// statxToHostInfo converts a statx result. The device number has the glibc
// layout, which equals st_dev.
func statxToHostInfo(st *unix.Statx_t) hostInfo {
	dev := unix.Mkdev(st.Dev_major, st.Dev_minor)
	ctime := time.Unix(st.Ctime.Sec, int64(st.Ctime.Nsec))
	btime := st.Btime.Sec*int64(time.Second) + int64(st.Btime.Nsec)
	fidOK := st.Mask&unix.STATX_BTIME != 0 && btime != 0
	info := hostInfo{
		kind:   hostKindOfMode(uint32(st.Mode)),
		id:     hostID{dev: dev, ino: st.Ino},
		fid:    fileKey{dev: dev, ino: st.Ino, btime: btime},
		fidOK:  fidOK,
		size:   int64(st.Size),
		blocks: int64(st.Blocks),
		nlink:  st.Nlink,
		perm:   uint32(st.Mode) & 0o7777,
		uid:    st.Uid,
		gid:    st.Gid,
		atime:  time.Unix(st.Atime.Sec, int64(st.Atime.Nsec)),
		mtime:  time.Unix(st.Mtime.Sec, int64(st.Mtime.Nsec)),
		ctime:  ctime,
		btime:  ctime,
	}
	if fidOK {
		info.btime = time.Unix(st.Btime.Sec, int64(st.Btime.Nsec))
	}
	return info
}

// statToHostInfo converts a stat result. It has no birth time, so fidOK is
// false and btime holds the change time, as in statxToHostInfo.
func statToHostInfo(st *unix.Stat_t) hostInfo {
	dev := uint64(st.Dev)
	ctime := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	return hostInfo{
		kind:   hostKindOfMode(st.Mode),
		id:     hostID{dev: dev, ino: st.Ino},
		fid:    fileKey{dev: dev, ino: st.Ino},
		size:   st.Size,
		blocks: st.Blocks,
		nlink:  uint32(st.Nlink),
		perm:   st.Mode & 0o7777,
		uid:    st.Uid,
		gid:    st.Gid,
		atime:  time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec)),
		mtime:  time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec)),
		ctime:  ctime,
		btime:  ctime,
	}
}

func (h *hostRoot) chmodAt(dir hostDirHandle, name string, mode uint32, openFD *os.File) error {
	mode &= 0o7777
	if openFD != nil {
		if err := withFileFD(openFD, func(fd int) error {
			return retryEINTR(func() error { return unix.Fchmod(fd, mode) })
		}); err != nil {
			return fmt.Errorf("hostfs: fchmod: %w", err)
		}
		return nil
	}
	if name == "." {
		if err := retryEINTR(func() error { return unix.Fchmod(int(dir), mode) }); err != nil {
			return fmt.Errorf("hostfs: chmod %q: %w", name, err)
		}
		return nil
	}
	if err := checkChildName(name); err != nil {
		return err
	}
	if runtime.GOOS != "android" {
		err := retryEINTR(func() error {
			return unix.Fchmodat(int(dir), name, mode, unix.AT_SYMLINK_NOFOLLOW)
		})
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EOPNOTSUPP) {
			return fmt.Errorf("hostfs: chmod %q: %w", name, err)
		}
	}
	// Fallback for Android and Linux kernels before 6.6 (without fchmodat2):
	// open without following symlinks and call fchmod on the descriptor.
	fd, err := openatRetry(int(dir), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.EACCES) {
		if wfd, werr := openatRetry(int(dir), name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0); werr == nil || !errors.Is(werr, unix.EISDIR) {
			fd, err = wfd, werr
		}
	}
	if err != nil {
		if isLinkRefusal(int(dir), name, err) {
			return ErrPathTraversal
		}
		return fmt.Errorf("hostfs: chmod %q: %w", name, err)
	}
	defer func() { _ = unix.Close(fd) }()
	info, serr := fstatInfo(fd)
	if serr != nil {
		return fmt.Errorf("hostfs: fstat %q: %w", name, serr)
	}
	if info.kind != hostKindRegular && info.kind != hostKindDir {
		return ErrPathTraversal
	}
	if err := retryEINTR(func() error { return unix.Fchmod(fd, mode) }); err != nil {
		return fmt.Errorf("hostfs: chmod %q: %w", name, err)
	}
	return nil
}

func (h *hostRoot) chownAt(dir hostDirHandle, name string, uid, gid int, openFD *os.File) error {
	const flags = unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW
	if openFD != nil {
		if err := withFileFD(openFD, func(fd int) error {
			return retryEINTR(func() error { return unix.Fchownat(fd, "", uid, gid, flags) })
		}); err != nil {
			return fmt.Errorf("hostfs: fchown: %w", err)
		}
		return nil
	}
	if name == "." {
		if err := retryEINTR(func() error { return unix.Fchownat(int(dir), "", uid, gid, flags) }); err != nil {
			return fmt.Errorf("hostfs: chown %q: %w", name, err)
		}
		return nil
	}
	if err := checkChildName(name); err != nil {
		return err
	}
	if err := retryEINTR(func() error { return unix.Fchownat(int(dir), name, uid, gid, flags) }); err != nil {
		return fmt.Errorf("hostfs: chown %q: %w", name, err)
	}
	return nil
}
