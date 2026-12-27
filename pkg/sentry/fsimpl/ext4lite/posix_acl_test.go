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
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	testACLAccess  = "system.posix_acl_access"
	testACLDefault = "system.posix_acl_default"
)

// aclUserBytes encodes entries in the user-space format of posix_acl_xattr,
// version 2.
func aclUserBytes(entries ...linux.PosixACLXattrEntry) string {
	x := linux.PosixACLXattr{Version: linux.POSIX_ACL_XATTR_VERSION, Entries: entries}
	buf := make([]byte, x.SizeBytes())
	x.MarshalBytes(buf)
	return string(buf)
}

// aclEntry returns one entry of a user-space ACL. The ID is the user or group
// of a named entry, and it is ignored for an entry without a name.
func aclEntry(tag, perm uint16, id uint32) linux.PosixACLXattrEntry {
	return linux.PosixACLXattrEntry{Tag: tag, Perm: perm, ID: id}
}

// aclUser returns a named ACL_USER entry.
func aclUser(uid uint32, perm uint16) linux.PosixACLXattrEntry {
	return aclEntry(linux.ACL_USER, perm, uid)
}

// aclBase returns an entry without a name: ACL_USER_OBJ, ACL_GROUP_OBJ,
// ACL_MASK, or ACL_OTHER.
func aclBase(tag, perm uint16) linux.PosixACLXattrEntry {
	return aclEntry(tag, perm, linux.ACL_UNDEFINED_ID)
}

// The mode 0644 as an access ACL, in the POSIX ACL xattr layout: a version
// header of 1, then one short entry for each base entry.
var wantMinimalACLBytes = []byte{
	0x01, 0x00, 0x00, 0x00, // a_version = 1
	0x01, 0x00, 0x06, 0x00, // ACL_USER_OBJ rw-
	0x04, 0x00, 0x04, 0x00, // ACL_GROUP_OBJ r--
	0x20, 0x00, 0x04, 0x00, // ACL_OTHER r--
}

// A named user 1000 with r--, under a mask of rw-. The full entry of the named
// user has the ID in little endian: 1000 is 0x3e8.
var wantNamedACLBytes = []byte{
	0x01, 0x00, 0x00, 0x00, // a_version = 1
	0x01, 0x00, 0x06, 0x00, // ACL_USER_OBJ rw-
	0x02, 0x00, 0x04, 0x00, 0xe8, 0x03, 0x00, 0x00, // ACL_USER 1000 r--
	0x04, 0x00, 0x04, 0x00, // ACL_GROUP_OBJ r--
	0x10, 0x00, 0x06, 0x00, // ACL_MASK rw-
	0x20, 0x00, 0x00, 0x00, // ACL_OTHER ---
}

// namedACL is the user-space form of wantNamedACLBytes.
func namedACL() string {
	return aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclUser(1000, 4),
		aclBase(linux.ACL_GROUP_OBJ, 4),
		aclBase(linux.ACL_MASK, 6),
		aclBase(linux.ACL_OTHER, 0),
	)
}

// minimalACL is the user-space form of the mode 0644 ACL.
func minimalACL() string {
	return aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclBase(linux.ACL_GROUP_OBJ, 4),
		aclBase(linux.ACL_OTHER, 4),
	)
}

// setACL sets an ACL name on p as creds and returns the error.
func (e *env) setACL(creds *auth.Credentials, p, name, value string) error {
	return e.vfsObj.SetXattrAt(e.ctx, creds, e.fpop(p), &vfs.SetXattrOptions{Name: name, Value: value})
}

// getACL returns the value of an ACL name of p as creds.
func (e *env) getACL(creds *auth.Credentials, p, name string) (string, error) {
	return e.vfsObj.GetXattrAt(e.ctx, creds, e.fpop(p), &vfs.GetXattrOptions{Name: name, Size: 1 << 16})
}

// rawXattr returns the bytes that the volume stores for an attribute of p.
func (e *env) rawXattr(p, name string) []byte {
	e.t.Helper()
	st := e.mustStat(p)
	n, err := e.vol.v.getNode(uint32(st.Ino))
	if err != nil {
		e.t.Fatalf("getNode(%s): %v", p, err)
	}
	defer e.vol.v.putNode(n)
	raw, err := n.getXattr(name)
	if err != nil {
		e.t.Fatalf("stored %s of %s: %v", name, p, err)
	}
	return raw
}

// openForWrite opens p for writing as creds and returns the error.
func (e *env) openForWrite(creds *auth.Credentials, p string) error {
	fd, err := e.vfsObj.OpenAt(e.ctx, creds, e.fpop(p), &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err == nil {
		fd.DecRef(e.ctx)
	}
	return err
}

// TestPOSIXACLSetGetListRemove verifies the set, get, list, and remove calls of
// both ACL names, and the errors of the default ACL on a file.
func TestPOSIXACLSetGetListRemove(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	e.mustMkdir("d")
	root := e.creds

	if err := e.setACL(root, "f", testACLAccess, minimalACL()); err != nil {
		t.Fatalf("set the access ACL: %v", err)
	}
	if got, err := e.getACL(root, "f", testACLAccess); err != nil || got != minimalACL() {
		t.Fatalf("get the access ACL = (%x, %v), want the minimal ACL", got, err)
	}
	wantErrno(t, "set a default ACL on a file", e.setACL(root, "f", testACLDefault, namedACL()), linuxerr.EACCES)
	if _, err := e.getACL(root, "f", testACLDefault); err == nil {
		t.Fatal("a file has a default ACL after the refused set")
	}

	if err := e.setACL(root, "d", testACLDefault, namedACL()); err != nil {
		t.Fatalf("set the default ACL of a folder: %v", err)
	}
	if got, err := e.getACL(root, "d", testACLDefault); err != nil || got != namedACL() {
		t.Fatalf("get the default ACL = (%x, %v), want the named ACL", got, err)
	}

	e.wantListed("d", testACLDefault, true)
	e.wantListed("f", testACLAccess, true)

	if err := e.vfsObj.RemoveXattrAt(e.ctx, root, e.fpop("f"), testACLAccess); err != nil {
		t.Fatalf("remove the access ACL: %v", err)
	}
	if _, err := e.getACL(root, "f", testACLAccess); !linuxerr.Equals(linuxerr.ENODATA, err) {
		t.Fatalf("get after remove = %v, want ENODATA", err)
	}
	e.wantListed("f", testACLAccess, false)
}

// wantListed verifies whether the attribute list of p holds name.
func (e *env) wantListed(p, name string, want bool) {
	e.t.Helper()
	names, err := e.vfsObj.ListXattrAt(e.ctx, e.creds, e.fpop(p), 0)
	if err != nil || slices.Contains(names, name) != want {
		e.t.Fatalf("list of %s = %v, %v; %s in the list must be %t", p, names, err, name, want)
	}
}

// TestPOSIXACLStoredLayout verifies the bytes that the volume stores for an ACL.
// The expected bytes follow the POSIX ACL xattr layout, and they are written
// out by hand.
func TestPOSIXACLStoredLayout(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	e.mustMkdir("d")
	root := e.creds

	if err := e.setACL(root, "f", testACLAccess, minimalACL()); err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "stored minimal access ACL", e.rawXattr("f", testACLAccess), wantMinimalACLBytes)

	if err := e.setACL(root, "d", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "stored named access ACL", e.rawXattr("d", testACLAccess), wantNamedACLBytes)
	if err := e.setACL(root, "d", testACLDefault, namedACL()); err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "stored default ACL", e.rawXattr("d", testACLDefault), wantNamedACLBytes)
}

// TestPOSIXACLSurvivesRemount verifies that the ACLs and the mode of a file stay
// after the volume is unmounted and mounted again.
func TestPOSIXACLSurvivesRemount(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setACL(e.creds, "f", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	e = e.remount()
	if got, err := e.getACL(e.creds, "f", testACLAccess); err != nil || got != namedACL() {
		t.Fatalf("get after remount = (%x, %v), want the named ACL", got, err)
	}
	if st := e.mustStat("f"); st.Mode&0o777 != 0o660 {
		t.Fatalf("mode after remount = %o, want 0660 from the mask", st.Mode&0o777)
	}
}

// TestPOSIXACLPermissionChecks checks that a named user entry grants access,
// and that the mask limits it.
func TestPOSIXACLPermissionChecks(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "write by the named user without an ACL", e.openForWrite(user, "f"), linuxerr.EACCES)

	if err := e.setACL(e.creds, "f", testACLAccess, aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclUser(1000, 6),
		aclBase(linux.ACL_GROUP_OBJ, 0),
		aclBase(linux.ACL_MASK, 6),
		aclBase(linux.ACL_OTHER, 0),
	)); err != nil {
		t.Fatal(err)
	}
	if err := e.openForWrite(user, "f"); err != nil {
		t.Fatalf("write by the named user with rw- and mask rw-: %v", err)
	}

	// A mask of r-- takes away the write right of the named user.
	if err := e.setACL(e.creds, "f", testACLAccess, aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclUser(1000, 6),
		aclBase(linux.ACL_GROUP_OBJ, 0),
		aclBase(linux.ACL_MASK, 4),
		aclBase(linux.ACL_OTHER, 0),
	)); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, "write by the named user under a mask of r--", e.openForWrite(user, "f"), linuxerr.EACCES)
}

// TestPOSIXACLChmodUpdatesMask checks that chmod changes the mask of an ACL
// with a mask, and the group entry of an ACL without a mask.
func TestPOSIXACLChmodUpdatesMask(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	e.mustMkdir("d")
	root := e.creds

	if err := e.setACL(root, "f", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	if st := e.mustStat("f"); st.Mode&0o777 != 0o660 {
		t.Fatalf("mode after the ACL = %o, want 0660 from the mask", st.Mode&0o777)
	}
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640}); err != nil {
		t.Fatal(err)
	}
	if st := e.mustStat("f"); st.Mode&0o777 != 0o640 {
		t.Fatalf("mode after chmod 0640 = %o", st.Mode&0o777)
	}
	want := aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclUser(1000, 4),
		aclBase(linux.ACL_GROUP_OBJ, 4),
		aclBase(linux.ACL_MASK, 4),
		aclBase(linux.ACL_OTHER, 0),
	)
	if got, err := e.getACL(root, "f", testACLAccess); err != nil || got != want {
		t.Fatalf("access ACL after chmod = (%x, %v), want the mask r--", got, err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "write by the named user after chmod 0640", e.openForWrite(user, "f"), linuxerr.EACCES)

	// Without a mask, chmod changes the group entry.
	if err := e.setACL(root, "d", testACLAccess, minimalACL()); err != nil {
		t.Fatal(err)
	}
	if err := e.setStat("d", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	wantGroup := aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclBase(linux.ACL_GROUP_OBJ, 0),
		aclBase(linux.ACL_OTHER, 0),
	)
	if got, err := e.getACL(root, "d", testACLAccess); err != nil || got != wantGroup {
		t.Fatalf("access ACL of d after chmod 0600 = (%x, %v), want group::---", got, err)
	}
}

// TestPOSIXACLInheritance checks the default ACL that a new file and a new
// folder take from their parent, with the create mode applied.
func TestPOSIXACLInheritance(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("dir")
	root := e.creds
	parentDefault := aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 7),
		aclUser(1000, 6),
		aclBase(linux.ACL_GROUP_OBJ, 5),
		aclBase(linux.ACL_MASK, 7),
		aclBase(linux.ACL_OTHER, 0),
	)
	if err := e.setACL(root, "dir", testACLDefault, parentDefault); err != nil {
		t.Fatal(err)
	}

	// A new file takes the default ACL as its access ACL. The mask becomes
	// the group bits of the create mode, 0666, which are rw-.
	fd, err := e.vfsObj.OpenAt(e.ctx, root, e.fpop("dir/f"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o666})
	if err != nil {
		t.Fatal(err)
	}
	fd.DecRef(e.ctx)
	wantFile := aclUserBytes(
		aclBase(linux.ACL_USER_OBJ, 6),
		aclUser(1000, 6),
		aclBase(linux.ACL_GROUP_OBJ, 5),
		aclBase(linux.ACL_MASK, 6),
		aclBase(linux.ACL_OTHER, 0),
	)
	if got, err := e.getACL(root, "dir/f", testACLAccess); err != nil || got != wantFile {
		t.Fatalf("access ACL of the new file = (%x, %v), want the masked default", got, err)
	}
	if got, err := e.getACL(root, "dir/f", testACLDefault); !linuxerr.Equals(linuxerr.ENODATA, err) {
		t.Fatalf("a new file has a default ACL = (%x, %v), want ENODATA", got, err)
	}
	if st := e.mustStat("dir/f"); st.Mode&0o777 != 0o660 {
		t.Fatalf("mode of the new file = %o, want 0660", st.Mode&0o777)
	}

	// A new folder takes the default ACL as its default ACL, and the masked
	// default ACL as its access ACL.
	e.mustMkdirAs(root, "dir/sub", 0o777)
	if got, err := e.getACL(root, "dir/sub", testACLDefault); err != nil || got != parentDefault {
		t.Fatalf("default ACL of the new folder = (%x, %v), want the default of the parent", got, err)
	}
	if got, err := e.getACL(root, "dir/sub", testACLAccess); err != nil || got != parentDefault {
		t.Fatalf("access ACL of the new folder = (%x, %v), want the masked default", got, err)
	}
	if st := e.mustStat("dir/sub"); st.Mode&0o777 != 0o770 {
		t.Fatalf("mode of the new folder = %o, want 0770", st.Mode&0o777)
	}
}

// mustMkdirAs creates the folder p as creds with the mode perm.
func (e *env) mustMkdirAs(creds *auth.Credentials, p string, perm linux.FileMode) {
	e.t.Helper()
	if err := e.vfsObj.MkdirAt(e.ctx, creds, e.pop(p), &vfs.MkdirOptions{Mode: perm}); err != nil {
		e.t.Fatalf("mkdir %s: %v", p, err)
	}
}

// TestPOSIXACLNonOwnerRefused checks that only the owner, or a caller with
// CAP_FOWNER, may set an access ACL. Anyone may read it.
func TestPOSIXACLNonOwnerRefused(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o666}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "set by a non-owner", e.setACL(user, "f", testACLAccess, minimalACL()), linuxerr.EPERM)
	if _, err := e.getACL(user, "f", testACLAccess); !linuxerr.Equals(linuxerr.ENODATA, err) {
		t.Fatalf("get by a non-owner without an ACL = %v, want ENODATA", err)
	}
}

// TestPOSIXACLOtherNamesStayRefused checks that the ACL names do not open
// the rest of the system namespace.
func TestPOSIXACLOtherNamesStayRefused(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	wantErrno(t, "set system.foo", e.setACL(e.creds, "f", "system.foo", "x"), linuxerr.EOPNOTSUPP)
	_, err := e.getACL(e.creds, "f", "system.foo")
	wantErrno(t, "get system.foo", err, linuxerr.EOPNOTSUPP)
	if err := e.vfsObj.SetXattrAt(e.ctx, e.creds, e.fpop("f"), &vfs.SetXattrOptions{Name: "user.a", Value: "v"}); err != nil {
		t.Fatalf("set user.a: %v", err)
	}
}
