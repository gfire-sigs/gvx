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

package hostlockdown

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

const (
	landlockABIV1AccessFS = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM

	landlockDirReadAccessFS = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR

	landlockDirWriteAccessFS = landlockDirReadAccessFS |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_REFER |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE

	landlockFileReadAccessFS = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE

	landlockFileWriteAccessFS = landlockFileReadAccessFS |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE
)

// landlockRulesetAttrFS holds only handled_access_fs (8 bytes). Kernels on
// every Landlock ABI version from v1 upward accept an 8-byte ruleset header.
type landlockRulesetAttrFS struct {
	handledAccessFS uint64
}

// landlockHandledAccessFS returns the filesystem access mask that the running
// Landlock ABI supports.
func landlockHandledAccessFS(abi int) uint64 {
	if abi < 1 {
		return 0
	}
	access := uint64(landlockABIV1AccessFS)
	if abi >= 2 {
		access |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		access |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		access |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return access
}

// landlockMountAccessFS returns the Landlock access rights for one host mount,
// masked to handled. A file mount receives only file-applicable bits so the
// kernel accepts the rule on a regular-file descriptor.
func landlockMountAccessFS(handled uint64, readOnly, isFile bool) uint64 {
	if isFile {
		if readOnly {
			return landlockFileReadAccessFS & handled
		}
		return landlockFileWriteAccessFS & handled
	}
	if readOnly {
		return landlockDirReadAccessFS & handled
	}
	return landlockDirWriteAccessFS & handled
}

// landlockDeviceAccessFS is the access of a device mount: read, write, and
// device ioctl. Landlock handles IOCTL_DEV from ABI v5 on; the mask drops it
// on older kernels, where Landlock does not restrict ioctl(2) at all.
const landlockDeviceAccessFS = unix.LANDLOCK_ACCESS_FS_READ_FILE |
	unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
	unix.LANDLOCK_ACCESS_FS_IOCTL_DEV

// landlockRuleAccessFS returns the Landlock access rights for m, masked to
// handled. A device mount receives landlockDeviceAccessFS; every other mount
// receives landlockMountAccessFS.
func landlockRuleAccessFS(handled uint64, m HostMount) uint64 {
	if m.Device {
		return landlockDeviceAccessFS & handled
	}
	return landlockMountAccessFS(handled, m.ReadOnly, m.File)
}

var (
	errProbeAfterLockdown = errors.New("hostlockdown: cannot probe Landlock after lockdown")

	landlockProbeDone      atomic.Bool
	syscallFilterAttempted atomic.Bool
	landlockProbeABI       int
	landlockProbeErr       error
)

// ProbeLandlockABI reports the Landlock ABI version (abi >= 1) of the running
// Linux kernel without creating a ruleset or mutating process state. On
// non-Linux hosts, Android, and kernels without Landlock, it returns 0 and an
// error wrapping ErrUnsupported (plus ENOSYS, EOPNOTSUPP, or EPERM on Linux).
// It caches non-EINTR results and is safe for concurrent use, so calls after
// Apply never invoke Landlock syscalls under seccomp.
func ProbeLandlockABI() (int, error) {
	if landlockProbeDone.Load() {
		return landlockProbeABI, landlockProbeErr
	}
	if syscallFilterAttempted.Load() {
		if landlockProbeDone.Load() {
			return landlockProbeABI, landlockProbeErr
		}
		return 0, errProbeAfterLockdown
	}
	lockdownMu.Lock()
	defer lockdownMu.Unlock()
	return probeLandlockABILocked()
}

// probeLandlockABILocked queries and caches the Landlock ABI version.
//
// Preconditions: lockdownMu must be held.
func probeLandlockABILocked() (int, error) {
	if landlockProbeDone.Load() {
		return landlockProbeABI, landlockProbeErr
	}
	// The untrusted_app seccomp policy of Android Zygote sends SIGSYS on
	// Landlock calls. Android confines the app with SELinux and mount
	// namespaces instead.
	if runtime.GOOS == "android" {
		landlockProbeABI = 0
		landlockProbeErr = fmt.Errorf("%w: Android Zygote seccomp traps Landlock calls", ErrUnsupported)
		landlockProbeDone.Store(true)
		return landlockProbeABI, landlockProbeErr
	}
	if syscallFilterAttempted.Load() {
		return 0, errProbeAfterLockdown
	}
	abi, errno := queryLandlockABI()
	probedABI, err := interpretLandlockProbe(abi, errno)
	if errno == unix.EINTR {
		return 0, err
	}
	landlockProbeABI = probedABI
	landlockProbeErr = err
	landlockProbeDone.Store(true)
	return landlockProbeABI, landlockProbeErr
}

func queryLandlockABI() (int, syscall.Errno) {
	for range 32 {
		abiRaw, _, errno := unix.Syscall(
			unix.SYS_LANDLOCK_CREATE_RULESET,
			0,
			0,
			unix.LANDLOCK_CREATE_RULESET_VERSION,
		)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		return int(abiRaw), 0
	}
	return 0, unix.EINTR
}

func isLandlockUnavailableErrno(errno syscall.Errno) bool {
	return errno == unix.ENOSYS || errno == unix.EOPNOTSUPP || errno == unix.EPERM
}

func interpretLandlockProbe(abi int, errno syscall.Errno) (int, error) {
	if isLandlockUnavailableErrno(errno) {
		return 0, fmt.Errorf("%w: %w", ErrUnsupported, errno)
	}
	if errno != 0 {
		return 0, fmt.Errorf("hostlockdown: query Landlock ABI version: %w", errno)
	}
	if abi < 1 {
		return 0, fmt.Errorf("hostlockdown: unsupported Landlock ABI version %d", abi)
	}
	return abi, nil
}

func formatLandlockMountError(cause error) error {
	return fmt.Errorf(
		"%w: Linux host mounts require Landlock LSM (use a named ext4lite volume, pass --allow-bind-attach to keep seccomp without kernel path confinement, or pass -lockdown=false): %w",
		ErrUnsupported,
		cause,
	)
}

// applyLandlock confines filesystem path lookups to mounts before seccomp
// blocks the Landlock system calls. It returns the symlink-resolved mount
// paths in order and the ABI version of the enforced ruleset, or zero when it
// enforced none.
//
// Preconditions: lockdownMu must be held.
func applyLandlock(mounts []HostMount) ([]string, int, error) {
	mountsReal := make([]string, 0, len(mounts))
	for _, m := range mounts {
		_, real, err := resolveMountPath(m.Path)
		if err != nil {
			return nil, 0, err
		}
		mountsReal = append(mountsReal, real)
	}

	// Android skips Landlock even with host mounts; prime the cache only.
	if runtime.GOOS == "android" {
		_, _ = probeLandlockABILocked()
		return mountsReal, 0, nil
	}

	abi, err := probeLandlockABILocked()
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && isLandlockUnavailableErrno(errno) {
			if len(mounts) == 0 {
				return mountsReal, 0, nil
			}
			return nil, 0, formatLandlockMountError(errno)
		}
		return nil, 0, err
	}

	handled := landlockHandledAccessFS(abi)
	if handled == 0 {
		return nil, 0, fmt.Errorf("hostlockdown: unsupported Landlock ABI version %d", abi)
	}

	attr := landlockRulesetAttrFS{handledAccessFS: handled}
	fdRaw, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	runtime.KeepAlive(&attr)
	if errno != 0 {
		return nil, 0, fmt.Errorf("hostlockdown: create Landlock ruleset: %w", errno)
	}
	rulesetFD := int(fdRaw)
	defer unix.Close(rulesetFD)

	for i, m := range mounts {
		if err := addLandlockMountRule(rulesetFD, mountsReal[i], handled, m); err != nil {
			return nil, 0, err
		}
	}

	if err := restrictProcessLandlock(rulesetFD); err != nil {
		return nil, 0, err
	}
	return mountsReal, abi, nil
}

func openatRetry(dirfd int, name string, openFlags int) (int, error) {
	for range 32 {
		fd, err := unix.Openat(dirfd, name, openFlags, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return -1, err
		}
		return fd, nil
	}
	return -1, unix.EINTR
}

func fstatRetry(fd int, st *unix.Stat_t) error {
	for range 32 {
		err := unix.Fstat(fd, st)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
	return unix.EINTR
}

// openMountNoSymlinksWalk resolves a clean non-root absolute path component by
// component from "/" without traversing any symbolic link.
func openMountNoSymlinksWalk(realPath string, openFlags int) (int, error) {
	if !filepath.IsAbs(realPath) || realPath != filepath.Clean(realPath) || filepath.Dir(realPath) == realPath {
		return -1, unix.EINVAL
	}
	parts := strings.Split(strings.TrimPrefix(realPath, "/"), "/")
	if len(parts) == 0 {
		return -1, unix.EINVAL
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return -1, unix.EINVAL
		}
	}

	dirFD, err := openatRetry(unix.AT_FDCWD, "/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return -1, err
	}
	const dirFlags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_CLOEXEC
	for _, seg := range parts[:len(parts)-1] {
		nextFD, err := openatRetry(dirFD, seg, dirFlags)
		if err != nil {
			if errors.Is(err, unix.ENOTDIR) {
				var st unix.Stat_t
				if statErr := unix.Fstatat(dirFD, seg, &st, unix.AT_SYMLINK_NOFOLLOW); statErr == nil && (st.Mode&unix.S_IFMT) == unix.S_IFLNK {
					err = unix.ELOOP
				}
			}
			_ = unix.Close(dirFD)
			return -1, err
		}
		_ = unix.Close(dirFD)
		dirFD = nextFD
	}

	fd, err := openatRetry(dirFD, parts[len(parts)-1], openFlags)
	_ = unix.Close(dirFD)
	if err != nil {
		return -1, err
	}
	return fd, nil
}

// openMountNoSymlinks opens realPath without traversing symbolic links.
// It uses openat2 with RESOLVE_NO_SYMLINKS on Linux and walks components with
// openat on Android or when openat2 returns ENOSYS or EPERM.
func openMountNoSymlinks(realPath string, openFlags int) (int, error) {
	if runtime.GOOS == "android" {
		return openMountNoSymlinksWalk(realPath, openFlags)
	}
	how := unix.OpenHow{
		Flags:   uint64(uint32(openFlags)),
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	}
	for range 32 {
		fd, err := unix.Openat2(unix.AT_FDCWD, realPath, &how)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			return openMountNoSymlinksWalk(realPath, openFlags)
		}
		if err != nil {
			return -1, err
		}
		return fd, nil
	}
	return -1, unix.EINTR
}

// openLandlockMountPath opens realPath without following symbolic links and
// verifies that the opened descriptor matches the expected file or directory
// mount type.
func openLandlockMountPath(realPath string, isFile bool) (int, error) {
	return openLandlockMountPathType(realPath, isFile, false)
}

// openLandlockMountPathType is openLandlockMountPath that also accepts a
// character device when isDevice is set.
func openLandlockMountPathType(realPath string, isFile, isDevice bool) (int, error) {
	if !filepath.IsAbs(realPath) || realPath != filepath.Clean(realPath) || filepath.Dir(realPath) == realPath {
		return -1, fmt.Errorf("hostlockdown: mount path %q for Landlock must be a clean non-root absolute path", realPath)
	}
	openFlags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !isFile && !isDevice {
		openFlags |= unix.O_DIRECTORY
	}
	pathFD, err := openMountNoSymlinks(realPath, openFlags)
	if err != nil {
		return -1, fmt.Errorf("hostlockdown: open mount %q for Landlock: %w", realPath, err)
	}
	var st unix.Stat_t
	if err := fstatRetry(pathFD, &st); err != nil {
		_ = unix.Close(pathFD)
		return -1, fmt.Errorf("hostlockdown: stat mount %q for Landlock: %w", realPath, err)
	}
	fileType := st.Mode & unix.S_IFMT
	if fileType == unix.S_IFLNK {
		_ = unix.Close(pathFD)
		return -1, fmt.Errorf("hostlockdown: open mount %q for Landlock: %w", realPath, unix.ELOOP)
	}
	if isDevice {
		if fileType != unix.S_IFCHR {
			_ = unix.Close(pathFD)
			return -1, fmt.Errorf("hostlockdown: device mount %q is not a character device (mode %#o)", realPath, fileType)
		}
		return pathFD, nil
	}
	if isFile && fileType != unix.S_IFREG {
		_ = unix.Close(pathFD)
		return -1, fmt.Errorf("hostlockdown: file mount %q is not a regular file (mode %#o)", realPath, fileType)
	}
	if !isFile && fileType != unix.S_IFDIR {
		_ = unix.Close(pathFD)
		return -1, fmt.Errorf("hostlockdown: directory mount %q is not a directory (mode %#o)", realPath, fileType)
	}
	return pathFD, nil
}

func addLandlockMountRule(rulesetFD int, realPath string, handled uint64, m HostMount) error {
	pathFD, err := openLandlockMountPathType(realPath, m.File, m.Device)
	if err != nil {
		return err
	}
	defer unix.Close(pathFD)

	rule := unix.LandlockPathBeneathAttr{
		Allowed_access: landlockRuleAccessFS(handled, m),
		Parent_fd:      int32(pathFD),
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFD),
		unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&rule)),
		0,
		0,
		0,
	)
	runtime.KeepAlive(&rule)
	if errno != 0 {
		return fmt.Errorf("hostlockdown: add Landlock rule for %q: %w", realPath, errno)
	}
	return nil
}

// restrictProcessLandlock applies rulesetFD to every OS thread in the process.
// It tries LANDLOCK_RESTRICT_SELF_TSYNC first and falls back to AllThreadsSyscall.
// Under cgo on kernels older than Linux 6.16, it signals every task in /proc/self/task.
func restrictProcessLandlock(rulesetFD int) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("hostlockdown: set PR_SET_NO_NEW_PRIVS: %w", err)
	}
	_, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_RESTRICT_SELF,
		uintptr(rulesetFD),
		unix.LANDLOCK_RESTRICT_SELF_TSYNC,
		0,
	)
	if errno == 0 {
		return nil
	}
	if errno != unix.EINVAL {
		return fmt.Errorf("hostlockdown: restrict process with Landlock TSYNC: %w", errno)
	}

	if _, _, allErr := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); allErr == 0 {
		if _, _, rErr := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0); rErr != 0 {
			return fmt.Errorf("hostlockdown: restrict threads with Landlock: %w", rErr)
		}
		return nil
	} else if allErr != unix.ENOTSUP {
		return fmt.Errorf("hostlockdown: set PR_SET_NO_NEW_PRIVS on threads: %w", allErr)
	}

	return restrictCgoThreadsLandlock(rulesetFD)
}
