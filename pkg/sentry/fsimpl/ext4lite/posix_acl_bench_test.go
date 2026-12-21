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
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// BenchmarkPOSIXACLPermissionCheck measures a lookup of a file at path depth
// four. Each folder on the path is checked for search permission, so one call
// makes several permission checks. The ACL case gives each folder a named user
// entry for uid 1000. The plain case has no ACL.
func BenchmarkPOSIXACLPermissionCheck(b *testing.B) {
	b.Run("no ACL", func(b *testing.B) { benchmarkLookup(b, false) })
	b.Run("named ACL on three folders", func(b *testing.B) { benchmarkLookup(b, true) })
}

// benchmarkLookup prepares the path and times the lookups of it by uid 1000.
func benchmarkLookup(b *testing.B, withACL bool) {
	e := newEnv(b)
	dir := "plain"
	if withACL {
		dir = "acl"
	}
	e.mustMkdir(dir)
	e.mustMkdir(dir + "/a")
	e.mustMkdir(dir + "/a/b")
	e.writeFile(dir+"/a/b/f", []byte("x"))
	if err := e.setStat(dir+"/a/b/f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o644}); err != nil {
		b.Fatal(err)
	}
	if withACL {
		for _, p := range []string{dir, dir + "/a", dir + "/a/b"} {
			if err := e.setACL(e.creds, p, testACLAccess, aclUserBytes(
				aclBase(linux.ACL_USER_OBJ, 7),
				aclUser(1000, 5),
				aclBase(linux.ACL_GROUP_OBJ, 5),
				aclBase(linux.ACL_MASK, 5),
				aclBase(linux.ACL_OTHER, 5),
			)); err != nil {
				b.Fatal(err)
			}
		}
	}

	user := userCreds(1000, 1000)
	pop := e.fpop(dir + "/a/b/f")
	b.ResetTimer()
	for range b.N {
		if err := e.vfsObj.AccessAt(e.ctx, user, vfs.MayRead, pop); err != nil {
			b.Fatalf("AccessAt: %v", err)
		}
	}
}
