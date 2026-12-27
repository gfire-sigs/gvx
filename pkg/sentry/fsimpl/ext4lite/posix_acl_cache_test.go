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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// cachedACLs returns the access and default ACLs that the cache of the node of
// p holds. A node without attributes holds no ACL.
func (e *env) cachedACLs(p string) (*vfs.PosixACL, *vfs.PosixACL) {
	e.t.Helper()
	st := e.mustStat(p)
	n, err := e.vol.v.getNode(uint32(st.Ino))
	if err != nil {
		e.t.Fatalf("getNode(%s): %v", p, err)
	}
	defer e.vol.v.putNode(n)
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.xa == nil {
		return nil, nil
	}
	return n.xa.acl.access, n.xa.acl.def
}

// wantCachedMask checks the mask of the cached access ACL of p.
func (e *env) wantCachedMask(p string, want vfs.AccessTypes) {
	e.t.Helper()
	access, _ := e.cachedACLs(p)
	if access == nil || access.Mask == nil || *access.Mask != want {
		e.t.Fatalf("cached access ACL of %s = %v, want a mask of %o", p, access, want)
	}
}

// wantNoCachedACL verifies that the cache holds no access ACL for p. The string when names
// the state of p.
func (e *env) wantNoCachedACL(p, when string) {
	e.t.Helper()
	if access, _ := e.cachedACLs(p); access != nil {
		e.t.Fatalf("cached access ACL %s = %v", when, access)
	}
}

// TestPOSIXACLCacheFollowsChanges checks that the cache of the permission
// checks follows each change of an ACL: set, chmod, remove, inheritance, and a
// remount that loads the ACL from the volume again.
func TestPOSIXACLCacheFollowsChanges(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)

	// Without an ACL the cache holds no access ACL.
	wantErrno(t, "write without an ACL", e.openForWrite(user, "f"), linuxerr.EACCES)
	e.wantNoCachedACL("f", "without an ACL")

	// A set fills the cache, and the named user gets write access.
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
		t.Fatalf("write after the set: %v", err)
	}
	e.wantCachedMask("f", 6)

	// A chmod changes the mask in the cache, so the write right goes away.
	if err := e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640}); err != nil {
		t.Fatal(err)
	}
	e.wantCachedMask("f", 4)
	wantErrno(t, "write after chmod 0640", e.openForWrite(user, "f"), linuxerr.EACCES)
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, e.fpop("f")); err != nil {
		t.Fatalf("read after chmod 0640: %v", err)
	}

	// A remove empties the cache, and the user falls back to the mode bits.
	if err := e.vfsObj.RemoveXattrAt(e.ctx, e.creds, e.fpop("f"), testACLAccess); err != nil {
		t.Fatal(err)
	}
	e.wantNoCachedACL("f", "after remove")
	wantErrno(t, "read after remove, mode 0640", e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, e.fpop("f")), linuxerr.EACCES)

	// A default ACL on a folder is cached, and a new file in it gets an
	// access ACL in the cache.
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
	if _, def := e.cachedACLs("dir"); def == nil {
		t.Fatal("the default ACL of dir is not cached after the set")
	}
	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.fpop("dir/g"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o666})
	if err != nil {
		t.Fatal(err)
	}
	fd.DecRef(e.ctx)
	e.wantCachedMask("dir/g", 6)
	if err := e.openForWrite(user, "dir/g"); err != nil {
		t.Fatalf("write of the inherited file by the named user: %v", err)
	}

	// After a remount the cache starts cold. The first check loads the ACL of
	// the volume, and the result stays the same.
	e.writeFile("h", nil)
	if err := e.setACL(e.creds, "h", testACLAccess, namedACL()); err != nil {
		t.Fatal(err)
	}
	e = e.remount()
	user = userCreds(1000, 1000)
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, e.fpop("h")); err != nil {
		t.Fatalf("read after remount: %v", err)
	}
	e.wantCachedMask("h", 6)
	if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, e.fpop("dir/g")); err != nil {
		t.Fatalf("read of the inherited file after remount: %v", err)
	}
	e.wantCachedMask("dir/g", 6)
}
