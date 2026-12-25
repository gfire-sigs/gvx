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
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// nodeOf returns the node of p. The caller calls putNode.
func (e *env) nodeOf(p string) *node {
	e.t.Helper()
	st := e.mustStat(p)
	n, err := e.vol.v.getNode(uint32(st.Ino))
	if err != nil {
		e.t.Fatalf("getNode(%s): %v", p, err)
	}
	return n
}

// nodeBlockState is the part of a node that a failed write must not change.
type nodeBlockState struct {
	// fileACL is the number of the xattr block, or 0 when the node has none.
	fileACL uint64
	nblocks uint64
	mode    uint16
}

// blockStateOf returns the xattr block, the block count, and the mode of p.
func (e *env) blockStateOf(p string) nodeBlockState {
	e.t.Helper()
	n := e.nodeOf(p)
	defer e.vol.v.putNode(n)
	n.mu.RLock()
	defer n.mu.RUnlock()
	return nodeBlockState{fileACL: n.fileACL, nblocks: n.nblocks, mode: n.mode}
}

// addDuplicateXattr appends a second entry with the name of an attribute that
// already exists on p. The volume stores such a block only when it is damaged.
func (e *env) addDuplicateXattr(p, name, value string) {
	e.t.Helper()
	n := e.nodeOf(p)
	defer e.vol.v.putNode(n)
	n.v.gate.enterInner()
	defer n.v.gate.exit()
	n.mu.Lock()
	defer n.mu.Unlock()
	xa, err := n.xattrsLocked()
	if err != nil {
		e.t.Fatal(err)
	}
	idx, short, ok := splitXattrName(name)
	if !ok {
		e.t.Fatalf("bad name %q", name)
	}
	next := append(append([]xattrEntry(nil), xa.entries...), xattrEntry{index: idx, name: short, value: []byte(value)})
	if err := n.installXattrsLocked(next, allocReuseHeld); err != nil {
		e.t.Fatal(err)
	}
}

// damageBlockAndRemount unmounts the volume, changes the xattr block blk in the
// image file with damage, and mounts the image again.
func (e *env) damageBlockAndRemount(blk uint64, damage func(buf []byte)) *env {
	e.t.Helper()
	e.unmount()
	f, err := os.OpenFile(e.path, os.O_RDWR, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	buf := make([]byte, blockSize)
	if _, err := f.ReadAt(buf, int64(blk)*blockSize); err != nil {
		e.t.Fatal(err)
	}
	damage(buf)
	if _, err := f.WriteAt(buf, int64(blk)*blockSize); err != nil {
		e.t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		e.t.Fatal(err)
	}
	return openEnv(e.t, e.path, VolumeOptions{}, vfs.MountOptions{})
}

// damagedFolderEnv returns an env where folder d has the user attribute user.a
// and the file d/f with mode 0644. The block of d is damaged by damage after
// the volume is mounted again.
func damagedFolderEnv(t *testing.T, damage func(buf []byte)) *env {
	t.Helper()
	e := newEnv(t)
	e.mustMkdir("d")
	e.writeFile("d/f", []byte("x"))
	if err := e.setStat("d/f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := e.vfsObj.SetXattrAt(e.ctx, e.creds, e.fpop("d"), &vfs.SetXattrOptions{Name: "user.a", Value: "alpha"}); err != nil {
		t.Fatal(err)
	}
	blk := e.blockStateOf("d").fileACL
	if blk == 0 {
		t.Fatal("d has no xattr block")
	}
	return e.damageBlockAndRemount(blk, damage)
}

// TestPOSIXACLDamagedUserAttributeKeepsTraversal checks that a damaged user
// attribute in the block of a folder keeps the traversal and the permission
// checks of that folder working. The attribute itself gives EUCLEAN.
func TestPOSIXACLDamagedUserAttributeKeepsTraversal(t *testing.T) {
	e := damagedFolderEnv(t, func(buf []byte) {
		// The only entry of the block is user.a. Its value size is out of range.
		le.PutUint32(buf[xattrHeaderSize+8:], 0xffffffff)
	})
	user := userCreds(1000, 1000)
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayExec, e.fpop("d")); err != nil {
		t.Fatalf("search of d by a user: %v", err)
	}
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, e.fpop("d/f")); err != nil {
		t.Fatalf("read of d/f through the damaged folder: %v", err)
	}
	if err := e.vfsObj.AccessAt(e.ctx, e.creds, vfs.MayExec, e.fpop("d")); err != nil {
		t.Fatalf("search of d by root: %v", err)
	}
	_, err := e.vfsObj.GetXattrAt(e.ctx, e.creds, e.fpop("d"), &vfs.GetXattrOptions{Name: "user.a", Size: 1 << 16})
	wantErrno(t, "get of the damaged user attribute", err, linuxerr.EUCLEAN)
}

// TestPOSIXACLDamagedBlockHeaderFailsClosed checks that an unreadable block
// fails the permission checks of its node, so the access stays closed.
func TestPOSIXACLDamagedBlockHeaderFailsClosed(t *testing.T) {
	e := damagedFolderEnv(t, func(buf []byte) {
		le.PutUint32(buf[0:], 0) // the magic number
	})
	user := userCreds(1000, 1000)
	err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayExec, e.fpop("d"))
	if !linuxerr.Equals(linuxerr.EUCLEAN, err) {
		t.Fatalf("search of d with a bad block header = %v, want EUCLEAN", err)
	}
}

// TestPOSIXACLDamagedACLEntryFailsClosed checks that a damaged access ACL fails
// the permission checks of its node. The ACL must not be read as absent.
func TestPOSIXACLDamagedACLEntryFailsClosed(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	e.writeFile("d/f", []byte("x"))
	if err := e.setStat("d/f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := e.setACL(e.creds, "d", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	blk := e.blockStateOf("d").fileACL
	e = e.damageBlockAndRemount(blk, func(buf []byte) {
		le.PutUint32(buf[xattrHeaderSize+8:], 0xffffffff)
	})
	user := userCreds(1000, 1000)
	err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayExec, e.fpop("d"))
	if !linuxerr.Equals(linuxerr.EUCLEAN, err) {
		t.Fatalf("search of d with a damaged access ACL = %v, want EUCLEAN", err)
	}
}

// TestPOSIXACLDuplicateNameSetAndRemoveUseFirstMatch checks that set and
// remove act on the first entry of a name, as get does. A block with a
// duplicate name is damaged, but the choice must still be the same for every
// call.
func TestPOSIXACLDuplicateNameSetAndRemoveUseFirstMatch(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	set := func(v string) {
		t.Helper()
		if err := e.vfsObj.SetXattrAt(e.ctx, e.creds, e.fpop("f"), &vfs.SetXattrOptions{Name: "user.dup", Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	get := func() string {
		t.Helper()
		v, err := e.vfsObj.GetXattrAt(e.ctx, e.creds, e.fpop("f"), &vfs.GetXattrOptions{Name: "user.dup", Size: 1 << 16})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	set("A")
	e.addDuplicateXattr("f", "user.dup", "B")
	if got := get(); got != "A" {
		t.Fatalf("get with a duplicate = %q, want the first entry A", got)
	}
	set("C")
	if got := get(); got != "C" {
		t.Fatalf("get after set = %q, want C from the first entry", got)
	}
	if err := e.vfsObj.RemoveXattrAt(e.ctx, e.creds, e.fpop("f"), "user.dup"); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != "B" {
		t.Fatalf("get after remove = %q, want B, the entry that the remove did not reach", got)
	}
}

// TestPOSIXACLSetClearsSetGIDForNonGroupCaller checks that setting an access
// ACL clears the set-group-ID bit for a caller that is not in the group of the
// file and has no CAP_FSETID. A caller with CAP_FSETID keeps the bit.
func TestPOSIXACLSetClearsSetGIDForNonGroupCaller(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE, UID: 1000, GID: 50, Mode: 0o2644}); err != nil {
		t.Fatal(err)
	}
	if st := e.mustStat("f"); st.Mode&linux.S_ISGID == 0 {
		t.Fatalf("setgid bit is not set before the test: mode %o", st.Mode)
	}
	if err := e.setACL(e.creds, "f", testACLAccess, minimalACL()); err != nil {
		t.Fatal(err)
	}
	if st := e.mustStat("f"); st.Mode&linux.S_ISGID == 0 {
		t.Fatalf("root with CAP_FSETID lost the setgid bit: mode %o", st.Mode)
	}
	user := userCreds(1000, 1000)
	if err := e.setACL(user, "f", testACLAccess, minimalACL()); err != nil {
		t.Fatalf("set by the owner outside the group: %v", err)
	}
	if st := e.mustStat("f"); st.Mode&linux.S_ISGID != 0 {
		t.Fatalf("setgid bit kept after the set by a caller outside the group: mode %o", st.Mode)
	}
}

// TestPOSIXACLSetStatTruncateFailureKeepsACL checks that a chmod with a size
// change leaves the access ACL and the mode alone when the size change fails.
// A directory has no size to change, so the truncate step gives EISDIR.
func TestPOSIXACLSetStatTruncateFailureKeepsACL(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	if err := e.setACL(e.creds, "d", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	before := e.blockStateOf("d")
	err := e.setStat("d", linux.Statx{Mask: linux.STATX_MODE | linux.STATX_SIZE, Mode: 0o700, Size: 0})
	wantErrno(t, "chmod with a size change of a directory", err, linuxerr.EISDIR)
	if got, err := e.getACL(e.creds, "d", testACLAccess); err != nil || got != namedACL() {
		t.Fatalf("access ACL after the refused chmod = (%x, %v), want the named ACL", got, err)
	}
	if after := e.blockStateOf("d"); after != before {
		t.Fatalf("node state after the refused chmod = %+v, want %+v", after, before)
	}
}

// bigNamedACL returns an access ACL with users named users. Its value is
// larger than one xattr block.
func bigNamedACL(users int) string {
	entries := []linux.PosixACLXattrEntry{aclBase(linux.ACL_USER_OBJ, 6)}
	for i := range users {
		entries = append(entries, aclUser(uint32(2000+i), 4))
	}
	entries = append(
		entries,
		aclBase(linux.ACL_GROUP_OBJ, 4),
		aclBase(linux.ACL_MASK, 6),
		aclBase(linux.ACL_OTHER, 0),
	)
	return aclUserBytes(entries...)
}

// TestPOSIXACLOversizedValueGivesENOSPCWithoutPartialState checks that an ACL
// over the limit of one xattr block gives ENOSPC. The earlier ACL stays, and
// the block and the mode of the node do not change.
func TestPOSIXACLOversizedValueGivesENOSPCWithoutPartialState(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setACL(e.creds, "f", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	before := e.blockStateOf("f")
	wantErrno(t, "set of an ACL over one block", e.setACL(e.creds, "f", testACLAccess, bigNamedACL(600)), linuxerr.ENOSPC)
	if got, err := e.getACL(e.creds, "f", testACLAccess); err != nil || got != namedACL() {
		t.Fatalf("access ACL after the refused set = (%x, %v), want the named ACL", got, err)
	}
	if after := e.blockStateOf("f"); after != before {
		t.Fatalf("node state after the refused set = %+v, want %+v", after, before)
	}
}

// TestPOSIXACLTmpfileInheritsDefaultACL checks that an unnamed file made with
// O_TMPFILE takes the access ACL of the default ACL of its folder, as a named
// file does.
func TestPOSIXACLTmpfileInheritsDefaultACL(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("dir")
	if err := e.setACL(e.creds, "dir", testACLDefault, aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 7),
		aclUser(1000, 6),
		aclBase(linux.ACL_GROUP_OBJ, 5),
		aclBase(linux.ACL_MASK, 7),
		aclBase(linux.ACL_OTHER, 0),
	)); err != nil {
		t.Fatal(err)
	}
	fd := e.mustOpenTmpfile("dir", linux.O_RDWR, 0o666)
	want := aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclUser(1000, 6),
		aclBase(linux.ACL_GROUP_OBJ, 5),
		aclBase(linux.ACL_MASK, 6),
		aclBase(linux.ACL_OTHER, 0),
	)
	got, err := fd.GetXattr(e.ctx, &vfs.GetXattrOptions{Name: testACLAccess, Size: 1 << 16})
	if err != nil || got != want {
		t.Fatalf("access ACL of the O_TMPFILE file = (%x, %v), want the masked default", got, err)
	}
	if _, err := fd.GetXattr(e.ctx, &vfs.GetXattrOptions{Name: testACLDefault, Size: 1 << 16}); !linuxerr.Equals(linuxerr.ENODATA, err) {
		t.Fatalf("default ACL of a file = %v, want ENODATA", err)
	}
}

// TestPOSIXACLNamedGroupWithMask checks that a named group entry grants access
// to its members, and that the mask limits the entry.
func TestPOSIXACLNamedGroupWithMask(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if err := e.setACL(e.creds, "f", testACLAccess, aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclBase(linux.ACL_GROUP_OBJ, 0),
		aclEntry(linux.ACL_GROUP, 6, 4321),
		aclBase(linux.ACL_MASK, 6),
		aclBase(linux.ACL_OTHER, 0),
	)); err != nil {
		t.Fatal(err)
	}
	outsider := userCreds(1000, 1000)
	member := auth.NewUserCredentials(1000, 1000, []auth.KGID{4321}, nil, auth.NewRootUserNamespace())
	wantErrno(t, "write by a caller outside the named group", e.openForWrite(outsider, "f"), linuxerr.EACCES)
	if err := e.openForWrite(member, "f"); err != nil {
		t.Fatalf("write by a member of the named group: %v", err)
	}

	// A mask of r-- limits the named group to read.
	if err := e.setACL(e.creds, "f", testACLAccess, aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclBase(linux.ACL_GROUP_OBJ, 0),
		aclEntry(linux.ACL_GROUP, 6, 4321),
		aclBase(linux.ACL_MASK, 4),
		aclBase(linux.ACL_OTHER, 0),
	)); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, "write by a member under a mask of r--", e.openForWrite(member, "f"), linuxerr.EACCES)
	if err := e.vfsObj.AccessAt(e.ctx, member, vfs.MayRead, e.fpop("f")); err != nil {
		t.Fatalf("read by a member under a mask of r--: %v", err)
	}
}

// TestPOSIXACLChownKeepsACL checks that a change of the owner keeps the ACL
// entries, and that the new owner gets the owner entry of the ACL.
func TestPOSIXACLChownKeepsACL(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setACL(e.creds, "f", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: 1000, GID: 1000}); err != nil {
		t.Fatal(err)
	}
	if st := e.mustStat("f"); st.UID != 1000 || st.GID != 1000 {
		t.Fatalf("owner after chown = %d:%d, want 1000:1000", st.UID, st.GID)
	}
	if got, err := e.getACL(e.creds, "f", testACLAccess); err != nil || got != namedACL() {
		t.Fatalf("access ACL after chown = (%x, %v), want the named ACL", got, err)
	}
	if err := e.vfsObj.AccessAt(e.ctx, userCreds(1000, 1000), vfs.MayWrite, e.fpop("f")); err != nil {
		t.Fatalf("write by the new owner: %v", err)
	}
}

// TestPOSIXACLDamagedDefaultACLKeepsAccessChecks checks that a damaged default
// ACL fails only the get of that default ACL. The traversal and the get of the
// access ACL keep working. A new file in the folder fails, because it cannot
// inherit the default ACL, so it fails closed.
func TestPOSIXACLDamagedDefaultACLKeepsAccessChecks(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	e.writeFile("d/f", []byte("x"))
	// The access ACL is mode 0755: other may search d. Its stored value has
	// three entries, as the minimal ACL has, so the block offsets match.
	access := aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 7),
		aclBase(linux.ACL_GROUP_OBJ, 5),
		aclBase(linux.ACL_OTHER, 5),
	)
	if err := e.setACL(e.creds, "d", testACLAccess, access); err != nil {
		t.Fatal(err)
	}
	if err := e.setACL(e.creds, "d", testACLDefault, namedACL()); err != nil {
		t.Fatal(err)
	}
	blk := e.blockStateOf("d").fileACL
	e = e.damageBlockAndRemount(blk, func(buf []byte) {
		// The entry headers come first in the block, and the values are kept at
		// its end. The access ACL is the first entry, and the default ACL is the
		// second one. Each header of a name of zero bytes is 16 bytes long.
		off := xattrHeaderSize + xattrEntryLen(0)
		le.PutUint32(buf[off+8:], 0xffffffff)
	})
	user := userCreds(1000, 1000)
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayExec, e.fpop("d")); err != nil {
		t.Fatalf("search of d with a damaged default ACL: %v", err)
	}
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, e.fpop("d/f")); err != nil {
		t.Fatalf("read of d/f with a damaged default ACL: %v", err)
	}
	if got, err := e.getACL(e.creds, "d", testACLAccess); err != nil || got != access {
		t.Fatalf("access ACL with a damaged default ACL = (%x, %v), want the mode 0755 ACL", got, err)
	}
	_, err := e.getACL(e.creds, "d", testACLDefault)
	wantErrno(t, "get of the damaged default ACL", err, linuxerr.EUCLEAN)
	_, err = e.vfsObj.OpenAt(e.ctx, e.creds, e.fpop("d/g"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
	wantErrno(t, "create in a folder with a damaged default ACL", err, linuxerr.EUCLEAN)
}

// TestPOSIXACLDamagedBlockOwnerTraverses verifies the owner skip of the permission check. The
// folder d belongs to uid 1000 and its block is damaged. The owner searches d and reads d/f,
// and a caller that is not the owner gets EUCLEAN, because the access ACL can still decide.
func TestPOSIXACLDamagedBlockOwnerTraverses(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	e.writeFile("d/f", []byte("x"))
	if err := e.setStat("d/f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := e.setStat("d", linux.Statx{Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID, Mode: 0o750, UID: 1000, GID: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := e.vfsObj.SetXattrAt(e.ctx, e.creds, e.fpop("d"), &vfs.SetXattrOptions{Name: "user.a", Value: "alpha"}); err != nil {
		t.Fatal(err)
	}
	blk := e.blockStateOf("d").fileACL
	if blk == 0 {
		t.Fatal("d has no xattr block")
	}
	e = e.damageBlockAndRemount(blk, func(buf []byte) {
		le.PutUint32(buf[0:], 0) // the magic number
	})
	owner := userCreds(1000, 1000)
	if err := e.vfsObj.AccessAt(e.ctx, owner, vfs.MayExec, e.fpop("d")); err != nil {
		t.Fatalf("search of d by its owner: %v", err)
	}
	if err := e.vfsObj.AccessAt(e.ctx, owner, vfs.MayRead, e.fpop("d/f")); err != nil {
		t.Fatalf("read of d/f by the owner of d: %v", err)
	}
	stranger := userCreds(2000, 2000)
	wantErrno(t, "search of d by a caller that is not its owner", e.vfsObj.AccessAt(e.ctx, stranger, vfs.MayExec, e.fpop("d")), linuxerr.EUCLEAN)
}

// TestPOSIXACLDamagedBlockRootOwnerTraverses verifies that root, as the owner of a folder with a
// damaged block, searches the folder. The owner class of acl(5) needs no ACL.
func TestPOSIXACLDamagedBlockRootOwnerTraverses(t *testing.T) {
	e := damagedFolderEnv(t, func(buf []byte) {
		le.PutUint32(buf[0:], 0) // the magic number
	})
	if err := e.vfsObj.AccessAt(e.ctx, e.creds, vfs.MayExec, e.fpop("d")); err != nil {
		t.Fatalf("search of d by root, the owner: %v", err)
	}
	if err := e.vfsObj.AccessAt(e.ctx, e.creds, vfs.MayRead, e.fpop("d/f")); err != nil {
		t.Fatalf("read of d/f by root, the owner of d: %v", err)
	}
}

// TestPOSIXACLRemoveOnReadOnlyMountReturnsEROFS verifies that removexattr on a
// read-only mount returns EROFS before non-directory or ownership checks.
func TestPOSIXACLRemoveOnReadOnlyMountReturnsEROFS(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", []byte("x"))
	if err := e.vfsObj.SetMountReadOnly(e.root.Mount(), true); err != nil {
		t.Fatalf("SetMountReadOnly: %v", err)
	}
	stranger := userCreds(1000, 1000)
	wantErrno(t, "remove default ACL on read-only file by owner", e.vfsObj.RemoveXattrAt(e.ctx, e.creds, e.fpop("f"), testACLDefault), linuxerr.EROFS)
	wantErrno(t, "remove default ACL on read-only file by stranger", e.vfsObj.RemoveXattrAt(e.ctx, stranger, e.fpop("f"), testACLDefault), linuxerr.EROFS)
	wantErrno(t, "remove access ACL on read-only file by stranger", e.vfsObj.RemoveXattrAt(e.ctx, stranger, e.fpop("f"), testACLAccess), linuxerr.EROFS)
}

// TestPOSIXACLClearDefaultOnNonDirKeepsCtime verifies that clearing a default
// ACL on a regular file via setxattr with an empty value does not touch ctime.
func TestPOSIXACLClearDefaultOnNonDirKeepsCtime(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", []byte("x"))
	vd, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.fpop("f"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(f): %v", err)
	}
	in := vd.Dentry().Impl().(*dentry).inode
	in.mutate(func(n *node) { n.ctime = tstamp{sec: 1_000_000} })
	vd.DecRef(e.ctx)

	before := e.mustStat("f").Ctime
	emptyACL := aclUserBytes()
	stranger := userCreds(1000, 1000)
	if err := e.setACL(stranger, "f", testACLDefault, emptyACL); err != nil {
		t.Fatalf("clear default ACL on regular file: %v", err)
	}
	if after := e.mustStat("f").Ctime; after != before {
		t.Fatalf("ctime changed from %+v to %+v on no-op default ACL clear", before, after)
	}
}
