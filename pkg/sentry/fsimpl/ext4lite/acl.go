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

package ext4lite

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// A POSIX ACL is stored as the extended attribute with the name index
// xattrIndexPosixAcc (access) or xattrIndexPosixDef (default). The value uses
// the ext4 layout, and every number is little endian. The value starts with a
// header of four bytes, which holds the version 1. Each ACL entry follows in
// the order of the tag values. An entry of ACL_USER_OBJ, ACL_GROUP_OBJ,
// ACL_MASK, or ACL_OTHER has four bytes: e_tag and e_perm. An entry of
// ACL_USER or ACL_GROUP has eight bytes: e_tag, e_perm, and e_id.
const (
	ext4ACLVersion    = 1
	ext4ACLHeaderSize = 4
	ext4ACLShortSize  = 4
	ext4ACLFullSize   = 8
)

// initialUserNS maps each ID to itself. An ACL on disk holds IDs of the
// initial user namespace, so the decoder uses this mapping. The mapping never
// changes.
var initialUserNS = auth.NewRootUserNamespace()

// encodeExt4ACL returns the ext4 layout of a. The caller ensures that a is a
// valid ACL, as vfs.ParsePosixACL does for a value from userspace.
func encodeExt4ACL(a *vfs.PosixACL) []byte {
	size := ext4ACLHeaderSize + 2*ext4ACLShortSize + ext4ACLShortSize
	size += (len(a.Users) + len(a.Groups)) * ext4ACLFullSize
	if a.Mask != nil {
		size += ext4ACLShortSize
	}
	buf := make([]byte, size)
	le.PutUint32(buf, ext4ACLVersion)
	off := ext4ACLHeaderSize
	putShort := func(tag uint16, perm uint16) {
		le.PutUint16(buf[off:], tag)
		le.PutUint16(buf[off+2:], perm)
		off += ext4ACLShortSize
	}
	putFull := func(tag uint16, perm uint16, id uint32) {
		le.PutUint16(buf[off:], tag)
		le.PutUint16(buf[off+2:], perm)
		le.PutUint32(buf[off+4:], id)
		off += ext4ACLFullSize
	}
	putShort(linux.ACL_USER_OBJ, uint16(a.UserPerms()))
	for _, u := range a.Users {
		putFull(linux.ACL_USER, uint16(u.Perms), uint32(u.UID))
	}
	putShort(linux.ACL_GROUP_OBJ, uint16(a.GroupPerms()))
	for _, g := range a.Groups {
		putFull(linux.ACL_GROUP, uint16(g.Perms), uint32(g.GID))
	}
	if a.Mask != nil {
		putShort(linux.ACL_MASK, uint16(*a.Mask))
	}
	putShort(linux.ACL_OTHER, uint16(a.OtherPerms()))
	return buf
}

// decodeExt4ACL parses the ext4 layout into an ACL. It converts the value to
// the user-space format, and vfs.ParsePosixACL checks the entries. An empty
// value is no ACL. A damaged value gives EUCLEAN.
func decodeExt4ACL(b []byte) (*vfs.PosixACL, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < ext4ACLHeaderSize || le.Uint32(b) != ext4ACLVersion {
		return nil, corrupt("POSIX ACL has a bad header")
	}
	var entries []linux.PosixACLXattrEntry
	off := ext4ACLHeaderSize
	for off < len(b) {
		if off+ext4ACLShortSize > len(b) {
			return nil, corrupt("POSIX ACL entry runs past the value")
		}
		e := linux.PosixACLXattrEntry{Tag: le.Uint16(b[off:]), Perm: le.Uint16(b[off+2:]), ID: linux.ACL_UNDEFINED_ID}
		switch e.Tag {
		case linux.ACL_USER_OBJ, linux.ACL_GROUP_OBJ, linux.ACL_MASK, linux.ACL_OTHER:
			off += ext4ACLShortSize
		case linux.ACL_USER, linux.ACL_GROUP:
			if off+ext4ACLFullSize > len(b) {
				return nil, corrupt("POSIX ACL named entry runs past the value")
			}
			e.ID = le.Uint32(b[off+4:])
			off += ext4ACLFullSize
		default:
			return nil, corrupt("POSIX ACL has unknown tag %#x", e.Tag)
		}
		entries = append(entries, e)
	}
	x := linux.PosixACLXattr{Version: linux.POSIX_ACL_XATTR_VERSION, Entries: entries}
	buf := make([]byte, x.SizeBytes())
	x.MarshalBytes(buf)
	acl, err := vfs.ParsePosixACL(buf, initialUserNS)
	if err != nil {
		return nil, corrupt("POSIX ACL is not valid: %v", err)
	}
	return acl, nil
}

// refreshACL decodes the POSIX ACL entries into the cache. The first entry of
// each name index wins, as the lookup of an attribute does. An entry of another
// name that the parser cannot use is skipped, so that it cannot block the
// permission checks. The cache stays not ready while the block of the node is
// not loaded. The caller holds the write lock of the node.
func (x *xattrData) refreshACL() {
	if !x.blockLoaded {
		x.acl = aclCache{}
		return
	}
	c := aclCache{ready: true}
	var seenAccess, seenDef bool
	for _, e := range x.entries {
		if e.name != "" {
			continue
		}
		switch {
		case e.index == xattrIndexPosixAcc && !seenAccess:
			seenAccess = true
			c.access, c.accessErr = decodeACLEntry(e)
		case e.index == xattrIndexPosixDef && !seenDef:
			seenDef = true
			c.def, c.defErr = decodeACLEntry(e)
		}
	}
	x.acl = c
}

// decodeACLEntry decodes the value of an ACL entry. A damaged entry gives an
// error, so that the ACL is never read as absent.
func decodeACLEntry(e xattrEntry) (*vfs.PosixACL, error) {
	if e.damaged {
		return nil, corrupt("POSIX ACL value is out of bounds")
	}
	return decodeExt4ACL(e.value)
}

// aclsLocked returns the ACL cache of the node, and it loads the attributes
// when they are not loaded yet. A node without attributes holds no ACL. The
// caller holds the write lock of the node.
func (n *node) aclsLocked() (aclCache, error) {
	if n.xa == nil && n.fileACL == 0 {
		return aclCache{ready: true}, nil
	}
	xa, err := n.xattrsLocked()
	if err != nil {
		return aclCache{}, err
	}
	return xa.acl, nil
}

// cachedACLsRLocked returns the ACL cache when it is ready. The caller holds
// the read lock of the node.
func (n *node) cachedACLsRLocked() (aclCache, bool) {
	if n.xa == nil {
		return aclCache{ready: true}, n.fileACL == 0
	}
	return n.xa.acl, n.xa.acl.ready
}

// readACLs returns the mode, the owner, and the ACL cache of the node. A ready
// cache is read under the read lock, so a permission check takes no write
// lock. The write lock is taken only once per node, to load the attributes.
func (n *node) readACLs() (linux.FileMode, auth.KUID, auth.KGID, aclCache, error) {
	n.mu.RLock()
	if c, ok := n.cachedACLsRLocked(); ok {
		mode, uid, gid := linux.FileMode(n.mode), auth.KUID(n.uid), auth.KGID(n.gid)
		n.mu.RUnlock()
		if c.err != nil {
			return 0, 0, 0, aclCache{}, toLinuxErr(c.err)
		}
		return mode, uid, gid, c, nil
	}
	n.mu.RUnlock()

	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := n.aclsLocked()
	if err != nil {
		return 0, 0, 0, aclCache{}, toLinuxErr(err)
	}
	return linux.FileMode(n.mode), auth.KUID(n.uid), auth.KGID(n.gid), c, nil
}

// setACLLocked stores acl under the name index idx. A nil acl removes the
// attribute, and it gives ENODATA when the attribute is absent. A new access
// ACL also sets the permission bits of the mode, as chmod does. A caller that
// is not in the group of the file and has no CAP_FSETID clears the set-group-ID
// bit, as chmod does. The caller holds n.mu.
func (n *node) setACLLocked(creds *auth.Credentials, idx uint8, acl *vfs.PosixACL, create, replace bool, policy allocPolicy) error {
	if acl == nil {
		return n.removeEntryLocked(idx, "", policy)
	}
	if err := n.setEntryLocked(idx, "", encodeExt4ACL(acl), create, replace, policy); err != nil {
		return err
	}
	if idx == xattrIndexPosixAcc {
		perm, _ := acl.Mode()
		mode := (n.mode &^ 0o777) | (perm & 0o777)
		if vfs.ShouldClearSGID(creds, linux.FileMode(mode), auth.KUID(n.uid), auth.KGID(n.gid)) {
			mode &^= uint16(linux.ModeSetGID)
		}
		n.mode = mode
		n.markDirtyLocked()
	}
	return nil
}

// chmodACLLocked applies the permission bits of a chmod to the access ACL. It
// updates the mask, or the group entry when the ACL has no mask, as
// posix_acl_chmod does. It returns the permission bits that the mode takes. A
// node without an access ACL takes perm unchanged. The caller holds n.mu.
func (n *node) chmodACLLocked(perm uint16, policy allocPolicy) (uint16, error) {
	c, err := n.aclsLocked()
	if err != nil {
		return 0, err
	}
	if c.accessErr != nil {
		return 0, c.accessErr
	}
	acl := c.access
	if acl == nil {
		return perm, nil
	}
	next := acl.Chmod(perm)
	if err := n.setEntryLocked(xattrIndexPosixAcc, "", encodeExt4ACL(&next), false, false, policy); err != nil {
		return 0, err
	}
	newPerm, _ := next.Mode()
	return newPerm & 0o777, nil
}

// ownerACL returns the mode, the owner, and the access ACL of the node. The
// ACL is nil when the node has none. A damaged ACL gives an error, so that the
// permission check never passes on a value that it cannot read.
func (i *inode) ownerACL() (linux.FileMode, auth.KUID, auth.KGID, *vfs.PosixACL, error) {
	mode, uid, gid, c, err := i.n.readACLs()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if c.accessErr != nil {
		return 0, 0, 0, nil, toLinuxErr(c.accessErr)
	}
	return mode, uid, gid, c.access, nil
}

// aclsState returns the mode of the node and its ACL cache. Each ACL of the
// cache has its own error, so that a caller reads only the ACL it asks for.
func (i *inode) aclsState() (linux.FileMode, aclCache, error) {
	mode, _, _, c, err := i.n.readACLs()
	return mode, c, err
}

// inheritedACLs returns the mode of a new node and the ACLs that it takes from
// the default ACL of the directory i. It follows posix_acl_create() in Linux.
// The access ACL is nil when the masked ACL has the same meaning as the mode.
// The default ACL is set only for a new directory. A symbolic link takes no
// ACL. The caller holds no lock of a node.
//
// The syscall layer applies the umask before the VFS call. Linux skips the
// umask when the parent has a default ACL. So here the default ACL is masked
// with the umasked mode. tmpfs has the same gap (gVisor issue 13688). The
// result is only stricter, never more permissive.
func (i *inode) inheritedACLs(mode uint16) (uint16, *vfs.PosixACL, *vfs.PosixACL, error) {
	_, _, _, c, err := i.n.readACLs()
	if err != nil {
		return 0, nil, nil, err
	}
	if c.defErr != nil {
		return 0, nil, nil, toLinuxErr(c.defErr)
	}
	def := c.def
	if def == nil || mode&modeTypeMask == modeSymlink {
		return mode, nil, nil, nil
	}
	masked := def.MaskNewFileMode(mode)
	perm, equiv := masked.Mode()
	newMode := (perm & 0o777) | (mode &^ 0o777)
	var access, inheritedDef *vfs.PosixACL
	if !equiv {
		access = &masked
	}
	if mode&modeTypeMask == modeDir {
		inheritedDef = def
	}
	return newMode, access, inheritedDef, nil
}

// installInheritedACLs stores the ACLs that a new node inherits. The node is
// not linked yet, and the caller holds no lock of it. The caller runs inside a
// guest operation.
func installInheritedACLs(n *node, access, def *vfs.PosixACL, policy allocPolicy) error {
	if access == nil && def == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if access != nil {
		if err := n.setEntryLocked(xattrIndexPosixAcc, "", encodeExt4ACL(access), false, false, policy); err != nil {
			return err
		}
	}
	if def != nil {
		if err := n.setEntryLocked(xattrIndexPosixDef, "", encodeExt4ACL(def), false, false, policy); err != nil {
			return err
		}
	}
	return nil
}

// isNoData reports whether err is ENODATA.
func isNoData(err error) bool {
	return linuxerr.Equals(linuxerr.ENODATA, err)
}

// setPosixACLXattr sets or removes an access or default ACL of the node for
// setxattr. A nil ACL removes the attribute, and an absent attribute is not an
// error for this call, because setxattr with an empty value clears an ACL.
// Clearing a default ACL on a non-directory is a no-op without changing ctime.
func (i *inode) setPosixACLXattr(creds *auth.Credentials, mnt *vfs.Mount, opts *vfs.SetXattrOptions) error {
	create := opts.Flags&linux.XATTR_CREATE != 0
	replace := opts.Flags&linux.XATTR_REPLACE != 0
	return i.fs.writeOp(mnt, func(policy allocPolicy) error {
		n := i.n
		n.v.gate.enterInner()
		defer n.v.gate.exit()
		n.mu.Lock()
		defer n.mu.Unlock()

		// Read mode and owner under n.mu so the ownership check and mutation
		// serialize against concurrent chown/chmod.
		mode := linux.FileMode(n.mode)
		uid := auth.KUID(n.uid)
		acl, aclType, err := vfs.ACLSetXattr(creds, opts, mode, uid)
		if err != nil {
			return err
		}
		if acl == nil && aclType == vfs.DefaultACL && mode.FileType() != linux.ModeDirectory {
			return nil
		}
		idx := uint8(xattrIndexPosixAcc)
		if aclType == vfs.DefaultACL {
			idx = xattrIndexPosixDef
		}
		err = n.setACLLocked(creds, idx, acl, create, replace, policy)
		if acl == nil && isNoData(err) {
			err = nil
		}
		if err != nil {
			return toWriteOpErr(err)
		}
		n.ctime = i.fs.now()
		n.markDirtyLocked()
		return nil
	})
}

// getPosixACLXattr returns an access or default ACL in the user-space format.
func (i *inode) getPosixACLXattr(creds *auth.Credentials, opts *vfs.GetXattrOptions) (string, error) {
	mode, c, err := i.aclsState()
	if err != nil {
		return "", err
	}
	// The error of the other ACL does not matter for this name.
	var access, def *vfs.PosixACL
	if opts.Name == linux.XATTR_NAME_POSIX_ACL_ACCESS {
		if c.accessErr != nil {
			return "", toLinuxErr(c.accessErr)
		}
		access = c.access
	} else {
		if c.defErr != nil {
			return "", toLinuxErr(c.defErr)
		}
		def = c.def
	}
	raw, err := vfs.ACLGetXattr(creds, opts, mode, access, def)
	if err != nil {
		return "", err
	}
	return fsutilx.FinishGetXattr(creds, opts, []byte(raw))
}

// removePosixACLXattr removes an access or default ACL for removexattr. A
// default ACL on a file that is not a directory is a no-op, as in Linux, after
// writeOp verifies the mount and volume are writable.
func (i *inode) removePosixACLXattr(creds *auth.Credentials, mnt *vfs.Mount, name string) error {
	return i.fs.writeOp(mnt, func(policy allocPolicy) error {
		n := i.n
		n.v.gate.enterInner()
		defer n.v.gate.exit()
		n.mu.Lock()
		defer n.mu.Unlock()

		mode := linux.FileMode(n.mode)
		uid := auth.KUID(n.uid)
		aclType, err := vfs.ACLRemoveXattr(creds, name, mode, uid)
		if err != nil {
			return err
		}
		if aclType == vfs.DefaultACL && mode.FileType() != linux.ModeDirectory {
			return nil
		}
		idx := uint8(xattrIndexPosixAcc)
		if aclType == vfs.DefaultACL {
			idx = xattrIndexPosixDef
		}
		if err := n.setACLLocked(creds, idx, nil, false, false, policy); err != nil {
			return toWriteOpErr(err)
		}
		n.ctime = i.fs.now()
		n.markDirtyLocked()
		return nil
	})
}
