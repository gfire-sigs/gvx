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

package hostfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// checkWritableLocked rejects mutations of read-only workspaces and of the
// hidden metadata names.
func (w *Workspace) checkWritableLocked(rels ...string) error {
	if w.readOnly {
		return ErrReadOnly
	}
	if w.closed || w.closing {
		return os.ErrClosed
	}
	for _, rel := range rels {
		if w.isReservedPath(rel) {
			return errReservedName
		}
		if w.single != "" && rel != "." {
			return fs.ErrNotExist
		}
	}
	return nil
}

// checkParentDirLocked verifies that the parent of rel is a host directory. It
// opens or finds the pinned handle of that directory.
func (w *Workspace) checkParentDirLocked(rel string) error {
	pin, err := w.parentPinLocked(rel)
	if err != nil {
		return err
	}
	w.releasePin(pin)
	return nil
}

// createTargetLocked returns the host path and the stored name for a new entry
// at rel. It fails with fs.ErrExist when an entry that the guest can see, or a
// virtual symlink, holds the name. A hidden host clutter file at the name goes
// away first. Callers hold w.mu for writing.
func (w *Workspace) createTargetLocked(rel string) (hostRel, leaf string, err error) {
	if _, r := w.virtualAtLocked(rel); r != nil {
		return "", "", fs.ErrExist
	}
	p, err := w.locateLocked(rel)
	if err != nil {
		return "", "", err
	}
	if p.found {
		if !p.clutter {
			return "", "", fs.ErrExist
		}
		hostRel, err = w.hostPath(rel)
		if err != nil {
			return "", "", err
		}
		leaf = leafOf(hostRel)
		pin, err := w.parentPinLocked(rel)
		if err != nil {
			return "", "", err
		}
		defer w.releasePin(pin)
		if err := w.host.unlinkAt(pin.h, leaf); err != nil && !isNotExist(err) {
			return "", "", err
		}
		return hostRel, leaf, nil
	}
	if p.collided && !w.stateful {
		// The host holds the name under another case, and hostfs cannot tell
		// it apart.
		return "", "", fs.ErrExist
	}
	parent, _ := splitParent(rel)
	hostDir, err := w.hostPath(parent)
	if err != nil {
		return "", "", err
	}
	return hostChild(hostDir, p.create), p.create, nil
}

func hostOpenFlags(flags int) (int, error) {
	const allowed = os.O_RDONLY | os.O_WRONLY | os.O_RDWR | os.O_CREATE | os.O_EXCL | os.O_TRUNC
	if flags&^allowed != 0 {
		return 0, fmt.Errorf("hostfs: unsupported open flags %#x: %w", flags&^allowed, fs.ErrInvalid)
	}
	return flags, nil
}

// OpenFile opens a regular file inside the pinned workspace. Unlike os.OpenFile
// it never follows links. A created file gets the virtual mode mode and owner
// 0:0.
func (w *Workspace) OpenFile(relPath string, flags int, mode uint32) (*os.File, error) {
	cleanRel, err := CleanRelativePath(relPath)
	if err != nil {
		return nil, err
	}
	if _, err := hostOpenFlags(flags); err != nil {
		return nil, err
	}
	w.maybeRefreshMeta(true)
	if flags&os.O_CREATE != 0 {
		f, _, err := w.createFile(cleanRel, mode&0o7777, 0, 0)
		if err == nil || flags&os.O_EXCL != 0 || !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
	if w.readOnly && flags&(os.O_WRONLY|os.O_RDWR|os.O_TRUNC) != 0 {
		return nil, ErrReadOnly
	}
	f, _, err := w.openRegular(cleanRel, flags)
	return f, err
}

// openRegular opens an existing regular file.
func (w *Workspace) openRegular(rel string, flags int) (*os.File, entry, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.openRegularLocked(rel, flags)
}

// openRegularLocked is openRegular for a caller that holds w.mu.
func (w *Workspace) openRegularLocked(rel string, flags int) (*os.File, entry, error) {
	e, err := w.lookupLocked(rel)
	if err != nil {
		return nil, entry{}, err
	}
	if e.isDir() {
		return nil, entry{}, errIsDir
	}
	f, err := w.openRegularWithAttrLocked(rel, e, flags)
	if err != nil {
		return nil, entry{}, err
	}
	return f, e, nil
}

// createFile creates a regular file that must not exist and returns it open for
// reading and writing. Host files stay owner-only: guest permissions are
// virtual, and the sentry process must always be able to reopen them.
func (w *Workspace) createFile(rel string, perm, uid, gid uint32) (*os.File, entry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.createFileLocked(rel, perm, uid, gid)
}

// createFileLocked is createFile for a caller that holds w.mu for writing.
func (w *Workspace) createFileLocked(rel string, perm, uid, gid uint32) (*os.File, entry, error) {
	if err := w.checkWritableLocked(rel); err != nil {
		return nil, entry{}, err
	}
	if rel == "." {
		return nil, entry{}, errIsDir
	}
	if w.plainNames() {
		f, e, done, err := w.createFirstLocked(rel, perm, uid, gid)
		if done {
			return f, e, err
		}
	}
	_, leaf, err := w.createTargetLocked(rel)
	if err != nil {
		return nil, entry{}, err
	}
	if err := w.checkMetaRoom(recKey{}); err != nil {
		return nil, entry{}, err
	}
	pin, err := w.parentPinLocked(rel)
	if err != nil {
		return nil, entry{}, err
	}
	defer w.releasePin(pin)
	f, info, hostPerm, err := w.openNewFileLocked(pin, leaf, perm)
	if err != nil {
		return nil, entry{}, err
	}
	return w.finishCreateLocked(rel, leaf, pin, f, info, hostPerm, perm, uid, gid)
}

// openNewFileLocked creates leaf exclusively in the directory that pin holds
// and returns it open with its host attributes. hostPerm is the host mode the
// file must carry in PermHost mode.
func (w *Workspace) openNewFileLocked(pin *dirPin, leaf string, perm uint32) (*os.File, hostInfo, uint32, error) {
	openPerm := os.FileMode(0o600)
	var hostPerm uint32
	if w.permMode == PermHost {
		hostPerm = sanitizeHostMode(perm, false)
		openPerm = os.FileMode(hostPerm)
	}
	if opener, ok := w.host.(childInfoOpener); ok {
		f, info, err := opener.openChildAtInfo(pin.h, leaf, os.O_RDWR|os.O_CREATE|os.O_EXCL, openPerm)
		return f, info, hostPerm, err
	}
	f, err := w.host.openChildAt(pin.h, leaf, os.O_RDWR|os.O_CREATE|os.O_EXCL, openPerm)
	if err != nil {
		return nil, hostInfo{}, 0, err
	}
	info, err := w.host.fstat(f)
	if err != nil {
		_ = f.Close()
		_ = w.host.unlinkAt(pin.h, leaf)
		return nil, hostInfo{}, 0, err
	}
	return f, info, hostPerm, nil
}

// createFirstLocked tries the exclusive host create before any host lookup of
// the name. done is false when the caller must take the lookup path: the name
// exists and may be host clutter, or the create failed for another reason that
// the lookup path classifies (NFS can report EACCES for an existing name when
// O_EXCL skips its lookup).
//
// Preconditions: w.mu is held for writing and w.plainNames().
func (w *Workspace) createFirstLocked(rel string, perm, uid, gid uint32) (f *os.File, e entry, done bool, err error) {
	if _, r := w.virtualAtLocked(rel); r != nil {
		return nil, entry{}, true, fs.ErrExist
	}
	if err := w.checkMetaRoom(recKey{}); err != nil {
		// Fall through to createTargetLocked so an existing entry still
		// reports fs.ErrExist before errMetaFull is returned.
		return nil, entry{}, false, nil
	}
	parent, name := splitParent(rel)
	leaf, err := w.hostLeaf(parent, name)
	if err != nil {
		return nil, entry{}, false, nil
	}
	pin, err := w.parentPinLocked(rel)
	if err != nil {
		return nil, entry{}, false, nil
	}
	defer w.releasePin(pin)
	f, info, hostPerm, err := w.openNewFileLocked(pin, leaf, perm)
	if err != nil {
		if errors.Is(err, fs.ErrExist) && !w.clutter.candidate(leaf) {
			return nil, entry{}, true, fs.ErrExist
		}
		return nil, entry{}, false, nil
	}
	f, e, err = w.finishCreateLocked(rel, leaf, pin, f, info, hostPerm, perm, uid, gid)
	return f, e, true, err
}

// finishCreateLocked records a file that openNewFileLocked just created at
// leaf in the directory that pin holds. On failure it removes the file. The
// caller keeps the pin.
//
// Preconditions: w.mu is held for writing.
func (w *Workspace) finishCreateLocked(rel, leaf string, pin *dirPin, f *os.File, info hostInfo, hostPerm, perm, uid, gid uint32) (*os.File, entry, error) {
	var err error
	var attr POSIXAttr
	key := w.keyOf(rel, info)
	if w.permMode == PermHost {
		// Honor the guest's post-umask creation mode even when the host process
		// carries a stricter umask (for example host 0022 with guest --umask=0002).
		if info.perm&0o777 != hostPerm {
			if cerr := w.host.chmodAt(pin.h, leaf, hostPerm, f); cerr != nil {
				_ = f.Close()
				_ = w.host.unlinkAt(pin.h, leaf)
				return nil, entry{}, cerr
			}
			info, err = w.host.fstat(f)
			if err != nil {
				_ = f.Close()
				_ = w.host.unlinkAt(pin.h, leaf)
				return nil, entry{}, err
			}
		}
		attr = POSIXAttr{Mode: linux.S_IFREG | defaultPerm(info), UID: info.uid, GID: info.gid}
	} else {
		attr = POSIXAttr{Mode: linux.S_IFREG | perm&0o7777, UID: uid, GID: gid}
		w.putRec(key, attr, rel)
	}
	parent, name := splitParent(rel)
	w.setAlt(parent, name, leaf)
	w.addDirNameLocked(parent, name, leaf)
	return f, entry{attr: attr, info: info, key: key}, nil
}

// WriteFile writes data to relPath inside the workspace root and records mode
// in .gvx_meta.
func (w *Workspace) WriteFile(relPath string, data []byte, mode uint32) error {
	cleanRel, err := CleanRelativePath(relPath)
	if err != nil {
		return err
	}
	f, _, err := w.createFile(cleanRel, mode, 0, 0)
	created := err == nil
	if errors.Is(err, fs.ErrExist) {
		if w.readOnly {
			return ErrReadOnly
		}
		f, _, err = w.openRegular(cleanRel, os.O_WRONLY|os.O_TRUNC)
	}
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if !created {
		return w.Chmod(cleanRel, mode)
	}
	return nil
}

// ReadFile reads the contents of relPath inside the workspace root.
func (w *Workspace) ReadFile(relPath string) ([]byte, error) {
	f, err := w.OpenFile(relPath, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()
	return io.ReadAll(f)
}

// MkdirAll creates a directory hierarchy inside the pinned workspace.
func (w *Workspace) MkdirAll(relPath string, mode uint32) error {
	cleanRel, err := CleanRelativePath(relPath)
	if err != nil {
		return err
	}
	if w.readOnly {
		return ErrReadOnly
	}
	if cleanRel == "." {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(cleanRel, "/") {
		cur = joinRelPath(cur, part)
		err := w.mkdir(cur, mode, 0, 0)
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if errors.Is(err, fs.ErrExist) {
			e, lerr := w.lookup(cur)
			if lerr != nil {
				return lerr
			}
			if !e.isDir() {
				return errNotDir
			}
		}
	}
	return nil
}

// mkdir creates one directory with the virtual mode, owner, and group.
func (w *Workspace) mkdir(rel string, mode, uid, gid uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.checkWritableLocked(rel); err != nil {
		return err
	}
	if rel == "." {
		return fs.ErrExist
	}
	if err := w.checkMetaRoom(recKey{}); err != nil {
		return err
	}
	_, leaf, err := w.createTargetLocked(rel)
	if err != nil {
		return err
	}
	pin, err := w.parentPinLocked(rel)
	if err != nil {
		return err
	}
	defer w.releasePin(pin)
	if w.permMode == PermHost {
		hostPerm := sanitizeHostMode(mode, true)
		createPerm := hostPerm & 0o777
		if createPerm&0o500 != 0o500 {
			// Create owner-accessible first so openDirAt can pin the directory
			// before applying restrictive modes such as 0111 or 0000.
			createPerm = 0o700
		}
		if err := w.host.mkdirModeAt(pin.h, leaf, createPerm); err != nil {
			return err
		}
		childDir, info, err := w.host.openDirAt(pin.h, leaf)
		if err != nil {
			_ = w.host.rmdirAt(pin.h, leaf)
			return err
		}
		// Preserve host-inherited S_ISGID while applying requested directory
		// permissions and sticky/SGID bits regardless of host process umask.
		// Using the pinned directory FD eliminates any path TOCTOU window.
		wantPerm := hostPerm | (info.perm & linux.S_ISGID)
		if info.perm&0o3777 != wantPerm {
			if cerr := w.host.chmodAt(childDir, ".", wantPerm, nil); cerr != nil {
				// macOS Seatbelt denies file-write-setugid even on directories;
				// fall back to clearing S_ISGID when only the inherited SGID
				// bit triggers EPERM so mkdir inside a 2775 directory succeeds.
				if wantPerm&linux.S_ISGID != 0 && linuxerr.Equals(linuxerr.EPERM, translateHostError(cerr)) {
					plainPerm := wantPerm &^ linux.S_ISGID
					if info.perm&0o3777 != plainPerm {
						cerr = w.host.chmodAt(childDir, ".", plainPerm, nil)
					} else {
						cerr = nil
					}
				}
				if cerr != nil {
					_ = w.host.closeDir(childDir)
					_ = w.host.rmdirAt(pin.h, leaf)
					return cerr
				}
			}
		}
		_ = w.host.closeDir(childDir)
	} else {
		if err := w.host.mkdirAt(pin.h, leaf); err != nil {
			return err
		}
		key := recKey{kind: kindPath, path: rel}
		if !w.pathKeys {
			// mkdir returns no identity, so one stat of the new directory reads it.
			info, err := w.host.lstatAt(pin.h, leaf)
			if err != nil {
				_ = w.host.rmdirAt(pin.h, leaf)
				return err
			}
			key = w.keyOf(rel, info)
		}
		w.putRec(key, POSIXAttr{Mode: linux.S_IFDIR | mode&0o7777, UID: uid, GID: gid}, rel)
	}
	parent, name := splitParent(rel)
	w.setAlt(parent, name, leaf)
	w.addDirNameLocked(parent, name, leaf)
	return nil
}

// Mkdir creates a single directory at relPath inside the pinned workspace.
func (w *Workspace) Mkdir(relPath string, mode uint32) error {
	cleanRel, err := CleanRelativePath(relPath)
	if err != nil {
		return err
	}
	return w.mkdir(cleanRel, mode, 0, 0)
}

// Chmod updates the virtual POSIX mode bits for relPath. The host file mode
// never changes: the sentry process must keep access to the file.
func (w *Workspace) Chmod(relPath string, mode uint32) error {
	cleanRel, err := CleanRelativePath(relPath)
	if err != nil {
		return err
	}
	m := mode & 0o7777
	return w.setAttr(cleanRel, &m, nil, nil)
}

// Chown updates the virtual POSIX UID and GID for relPath.
func (w *Workspace) Chown(relPath string, uid, gid uint32) error {
	cleanRel, err := CleanRelativePath(relPath)
	if err != nil {
		return err
	}
	return w.setAttr(cleanRel, nil, &uid, &gid)
}

// setAttr changes virtual attributes (or host attributes in PermHost mode). A
// hard-linked file keeps one set of attributes: all its names share one record,
// except for an entry without a file identity, where setAttr copies the change
// to every other recorded path of the same host file.
func (w *Workspace) setAttr(rel string, mode, uid, gid *uint32) error {
	return w.setAttrWithHandle(rel, mode, uid, gid, nil)
}

func (w *Workspace) setAttrWithHandle(rel string, mode, uid, gid *uint32, openH *hostHandle) error {
	w.maybeRefreshMeta(false)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.checkWritableLocked(rel); err != nil {
		return err
	}
	if w.permMode == PermHost {
		return w.setHostAttrLocked(rel, mode, uid, gid, openH)
	}
	e, err := w.lookupLocked(rel)
	if err != nil {
		return err
	}
	now := time.Now().UnixNano()
	cur := e.attr
	if e.virtual {
		if uid != nil {
			cur.UID = *uid
		}
		if gid != nil {
			cur.GID = *gid
		}
		cur.Ctime = now
		w.putRec(e.key, cur, rel)
		return nil
	}
	if e.isSymlink() {
		// Symbolic links always report mode 0777 on Linux; ignore mode
		// (including ClearPrivs masks from lchown) and keep Symlink empty in
		// host-symlink records so the target always comes from the host OS.
		if uid != nil {
			cur.UID = *uid
		}
		if gid != nil {
			cur.GID = *gid
		}
		cur.Mode = linux.S_IFLNK | 0o777
		cur.Symlink = ""
		cur.Ctime = now
		if err := w.checkMetaRoom(e.key); err != nil {
			return err
		}
		w.putRec(e.key, cur, rel)
		return nil
	}
	if mode != nil {
		cur.Mode = cur.Mode&linux.S_IFMT | *mode&0o7777
	}
	if uid != nil {
		cur.UID = *uid
	}
	if gid != nil {
		cur.GID = *gid
	}
	cur.Ctime = now
	if err := w.checkMetaRoom(e.key); err != nil {
		return err
	}
	w.putRec(e.key, cur, rel)
	if e.key.isPath() && e.info.nlink > 1 && !e.isDir() {
		if err := w.propagateLinkAttrLocked(rel, e.info.id, cur); err != nil {
			return err
		}
	}
	return nil
}

// setHostAttrLocked applies mode and owner updates directly to the host entry
// at rel in PermHost mode. Callers hold w.mu for writing.
func (w *Workspace) setHostAttrLocked(rel string, mode, uid, gid *uint32, openH *hostHandle) error {
	e, probe, err := w.lookupProbeLocked(rel)
	if err != nil {
		return err
	}
	if uid != nil && *uid == math.MaxUint32 {
		return fs.ErrInvalid
	}
	if gid != nil && *gid == math.MaxUint32 {
		return fs.ErrInvalid
	}
	var openFD *os.File
	if openH != nil && !e.isDir() && !e.isSymlink() {
		f, aerr := openH.acquire()
		if aerr != nil {
			return aerr
		}
		defer openH.release()
		openFD = f
	}
	var (
		dir  hostDirHandle
		leaf string
	)
	if openFD == nil {
		if rel == "." {
			dir = w.host.rootDir()
			leaf = "."
		} else {
			pin, perr := w.parentPinLocked(rel)
			if perr != nil {
				return perr
			}
			defer w.releasePin(pin)
			dir = pin.h
			leaf = probe.leaf
		}
	}
	if (uid != nil || gid != nil) && !w.callerOwns {
		hostUID, hostGID := -1, -1
		if uid != nil {
			hostUID = int(*uid)
		}
		if gid != nil {
			hostGID = int(*gid)
		}
		if err := w.host.chownAt(dir, leaf, hostUID, hostGID, openFD); err != nil {
			return err
		}
	}
	if mode != nil && !e.isSymlink() {
		hostMode := sanitizeHostMode(*mode, e.isDir())
		if e.isDir() && hostMode&0o3000 != 0 && leaf != "." {
			// Pin the target directory with O_DIRECTORY|O_NOFOLLOW before
			// setting S_ISGID or sticky bits so a concurrent replacement with a
			// regular file can never receive special mode bits.
			childDir, _, oerr := w.host.openDirAt(dir, leaf)
			if oerr != nil {
				return oerr
			}
			cerr := w.host.chmodAt(childDir, ".", hostMode, nil)
			_ = w.host.closeDir(childDir)
			if cerr != nil {
				return cerr
			}
		} else if err := w.host.chmodAt(dir, leaf, hostMode, openFD); err != nil {
			return err
		}
	}
	return nil
}

// setHandleAttr applies mode and owner updates directly to an open regular
// file handle in PermHost mode, supporting unlinked open files and O_TMPFILE.
func (w *Workspace) setHandleAttr(openH *hostHandle, mode, uid, gid *uint32) (hostInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.readOnly {
		return hostInfo{}, ErrReadOnly
	}
	if w.closed || w.closing {
		return hostInfo{}, os.ErrClosed
	}
	if uid != nil && *uid == math.MaxUint32 {
		return hostInfo{}, fs.ErrInvalid
	}
	if gid != nil && *gid == math.MaxUint32 {
		return hostInfo{}, fs.ErrInvalid
	}
	f, err := openH.acquire()
	if err != nil {
		return hostInfo{}, err
	}
	defer openH.release()
	if (uid != nil || gid != nil) && !w.callerOwns {
		hostUID, hostGID := -1, -1
		if uid != nil {
			hostUID = int(*uid)
		}
		if gid != nil {
			hostGID = int(*gid)
		}
		if err := w.host.chownAt(0, "", hostUID, hostGID, f); err != nil {
			return hostInfo{}, err
		}
	}
	if mode != nil {
		if err := w.host.chmodAt(0, "", sanitizeHostMode(*mode, false), f); err != nil {
			return hostInfo{}, err
		}
	}
	return w.host.fstat(f)
}

// propagateLinkAttrLocked copies attr to every other recorded path that names
// the same host file. Only entries without file identities need it.
func (w *Workspace) propagateLinkAttrLocked(skip string, id hostID, attr POSIXAttr) error {
	if id == (hostID{}) {
		return nil
	}
	for _, k := range w.meta.keys() {
		if k.kind != kindPath || k.path == skip {
			continue
		}
		hostRel, err := w.hostPath(k.path)
		if err != nil {
			continue
		}
		info, err := w.host.lstat(hostRel)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotDir) {
				continue
			}
			return err
		}
		if info.id == id && info.kind == hostKindRegular {
			w.putRec(k, attr, k.path)
		}
	}
	return nil
}

// isSymlinkFallbackError reports whether a symlinkAt error means the host
// cannot store target natively and hostfs should fall back to a virtual record.
func isSymlinkFallbackError(err error) bool {
	if errors.Is(err, errHostUnsupported) {
		return true
	}
	errno, ok := hostErrno(err)
	if !ok {
		return false
	}
	return errno == linuxerr.ENAMETOOLONG || errno == linuxerr.EILSEQ || errno == linuxerr.EOPNOTSUPP
}

// Symlink creates a guest symbolic link at linkRelPath. In default
// SymlinkVirtual mode, the link lives only in .gvx_meta. In SymlinkContained
// mode (or SymlinkHost with PermVirtual) on Unix hosts, eligible contained
// targets materialize via symlinkat(2) and other targets fall back to
// .gvx_meta. When PermHost and SymlinkHost are both active, valid link names
// materialize verbatim on the host with their target unchanged.
func (w *Workspace) Symlink(target, linkRelPath string) error {
	cleanLink, err := CleanRelativePath(linkRelPath)
	if err != nil {
		return err
	}
	return w.symlink(target, cleanLink, 0, 0)
}

func (w *Workspace) symlink(target, rel string, uid, gid uint32) error {
	if err := validateGuestSymlinkTarget(target); err != nil {
		return err
	}
	w.maybeRefreshMeta(false)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.checkWritableLocked(rel); err != nil {
		return err
	}
	if rel == "." {
		return fs.ErrExist
	}
	if err := w.checkParentDirLocked(rel); err != nil {
		return err
	}
	_, leaf, err := w.createTargetLocked(rel)
	if err != nil {
		return err
	}
	if w.permMode == PermHost && w.symlinkMode == SymlinkHost {
		return w.hostSymlinkVerbatimLocked(target, rel, leaf)
	}
	if _, ok := w.canMaterializeSymlinkLocked(rel, leaf, target); ok {
		if err := w.materializeSymlinkLocked(target, rel, leaf, uid, gid); err == nil {
			return nil
		} else if w.permMode == PermHost || !errors.Is(err, errFallbackVirtual) {
			return err
		}
	} else if w.permMode == PermHost {
		return ErrPathTraversal
	}
	if err := w.checkMetaRoom(recKey{}); err != nil {
		return err
	}
	key, err := w.nameKeyLocked(rel)
	if err != nil {
		return err
	}
	now := time.Now().UnixNano()
	w.putRec(key, POSIXAttr{
		Mode:    linux.S_IFLNK | 0o777,
		UID:     uid,
		GID:     gid,
		Symlink: target,
		Atime:   now,
		Mtime:   now,
		Ctime:   now,
	}, rel)
	parent, _ := splitParent(rel)
	w.touchDirLocked(parent, now)
	return nil
}

// hostSymlinkVerbatimLocked creates a host symbolic link at leaf with target
// unchanged, absolute and escaping targets included. PermHost with SymlinkHost
// has no virtual store to fall back to, and SymlinkHost resolves every host
// link in the guest mount view. Link paths still reject hidden/internal
// ancestors and obey validPlainComponentLocked so guests cannot plant hidden
// ephemeral or un-renamable codec-escaped links. The owner is the host user.
// Callers hold w.mu for writing.
func (w *Workspace) hostSymlinkVerbatimLocked(target, rel, leaf string) error {
	parent, name := splitParent(rel)
	if leaf != name || w.targetsHiddenPathLocked(rel) || !w.validPlainComponentLocked(parent, name) {
		return ErrPathTraversal
	}
	pin, err := w.parentFreshPinLocked(rel)
	if err != nil {
		return err
	}
	defer w.releasePin(pin)
	if err := w.host.symlinkAt(pin.h, leaf, target); err != nil {
		return err
	}
	w.setAlt(parent, name, leaf)
	w.addDirNameLocked(parent, name, leaf)
	return nil
}

// materializeSymlinkLocked creates a contained host symbolic link under the
// cross-sandbox metadata lock using a freshly validated parent directory pin.
// Callers hold w.mu for writing.
func (w *Workspace) materializeSymlinkLocked(target, rel, leaf string, uid, gid uint32) error {
	if uid != 0 || gid != 0 {
		if err := w.checkMetaRoom(recKey{}); err != nil {
			return err
		}
	}
	return w.withMetaExclusiveLocked(func(lf *os.File) error {
		if err := w.syncMetaIfChangedLocked(lf); err != nil {
			return err
		}
		if _, r := w.virtualAtLocked(rel); r != nil {
			return fs.ErrExist
		}
		if _, ok := w.canMaterializeSymlinkLocked(rel, leaf, target); !ok {
			if w.permMode == PermHost {
				return ErrPathTraversal
			}
			return errFallbackVirtual
		}
		pin, err := w.parentFreshPinLocked(rel)
		if err != nil {
			return err
		}
		defer w.releasePin(pin)
		if err := w.host.symlinkAt(pin.h, leaf, target); err != nil {
			if w.permMode != PermHost && isSymlinkFallbackError(err) && len(leaf) <= maxFilenameLen {
				return errFallbackVirtual
			}
			return err
		}
		if w.permMode != PermHost && (uid != 0 || gid != 0) {
			info, lerr := w.host.lstatAt(pin.h, leaf)
			if lerr != nil {
				_ = w.host.unlinkAt(pin.h, leaf)
				return lerr
			}
			key := w.keyOf(rel, info)
			w.putRec(key, POSIXAttr{
				Mode: linux.S_IFLNK | 0o777,
				UID:  uid,
				GID:  gid,
			}, rel)
		}
		parent, name := splitParent(rel)
		w.setAlt(parent, name, leaf)
		w.addDirNameLocked(parent, name, leaf)
		return nil
	})
}

func validateSymlinkTarget(linkRelPath, target string) error {
	targetSlash := target
	if hostSeparatorIsBackslash {
		targetSlash = strings.ReplaceAll(target, "\\", "/")
	}
	if strings.HasPrefix(targetSlash, "/") {
		return ErrPathTraversal
	}
	linkDir := path.Dir(linkRelPath)
	joined := path.Clean(path.Join(linkDir, targetSlash))
	if joined == ".." || strings.HasPrefix(joined, "../") || path.IsAbs(joined) {
		return ErrPathTraversal
	}
	return nil
}
