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

package loopdev

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// TestLoopChildNamespaceCapability verifies that CAP_SYS_ADMIN in a child user namespace does
// not allow the ioctls that need the capability in the root user namespace.
func TestLoopChildNamespaceCapability(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/child", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	// The child namespace maps its root user and group to the root of the parent, so that the
	// root user keeps its capabilities across exec. Without the mapping, exec drops them.
	childNS, err := f.creds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	ctx := auth.ContextWithCredentials(f.sctx, f.creds)
	entry := []auth.IDMapEntry{{FirstID: 0, FirstParentID: 0, Length: 1}}
	if err := childNS.SetUIDMap(ctx, entry); err != nil {
		t.Fatalf("SetUIDMap: %v", err)
	}
	if err := childNS.SetGIDMap(ctx, entry); err != nil {
		t.Fatalf("SetGIDMap: %v", err)
	}

	// The task has every capability in the child namespace, and none in the root namespace.
	child := f.startWorker(t, auth.NewRootCredentials(childNS))

	_, err = child.ioctl(blk, BLKRASET, lpVal(256))
	lpWant(t, "BLKRASET with CAP_SYS_ADMIN in a child namespace", err, linuxerr.EACCES)
	_, err = child.ioctl(blk, BLKFLSBUF, 0)
	lpWant(t, "BLKFLSBUF with CAP_SYS_ADMIN in a child namespace", err, linuxerr.EACCES)
	lpWant(t, "BLKROSET with CAP_SYS_ADMIN in a child namespace", lpSetReadOnly(t, child, blk, 1), linuxerr.EACCES)
	if reg.Device(0).ReadOnly() {
		t.Fatalf("BLKROSET from a child namespace set the read-only state")
	}
	size, err := lpGetU(t, child, blk, BLKGETSIZE64)
	lpWant(t, "BLKGETSIZE64 from a child namespace", err, nil)
	if size != 4096 {
		t.Fatalf("BLKGETSIZE64 = %d, want 4096", size)
	}

	// The root worker keeps the capability.
	_, err = w.ioctl(blk, BLKRASET, lpVal(256))
	lpWant(t, "BLKRASET with CAP_SYS_ADMIN in the root namespace", err, nil)
}
