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
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// selinuxOwnerUID is the user that owns the files of the tests.
const selinuxOwnerUID = auth.KUID(1000)

// selinuxSetOwner makes the file at p owned by selinuxOwnerUID with the given permission bits.
func selinuxSetOwner(t *testing.T, e *env, p string, perm uint16) {
	t.Helper()
	stat := linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE, UID: uint32(selinuxOwnerUID), GID: uint32(selinuxOwnerUID), Mode: perm}
	if err := e.setStat(p, stat); err != nil {
		t.Fatalf("setStat(%s): %v", p, err)
	}
}

func selinuxSetAs(e *env, creds *auth.Credentials, p, value string) error {
	return e.vfsObj.SetXattrAt(e.ctx, creds, e.fpop(p), &vfs.SetXattrOptions{Name: "security.selinux", Value: value})
}

func selinuxGetAs(e *env, creds *auth.Credentials, p string) (string, error) {
	return e.vfsObj.GetXattrAt(e.ctx, creds, e.fpop(p), &vfs.GetXattrOptions{Name: "security.selinux", Size: 1 << 16})
}

// TestSELinuxXattrOwnerAndCapFowner checks that the owner and a CAP_FOWNER caller
// may set, read, remove, and keep security.selinux on ext4lite across a remount.
func TestSELinuxXattrOwnerAndCapFowner(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", nil)
	e.writeFile("g", nil)
	e.writeFile("h", nil)
	owner := userCreds(selinuxOwnerUID, 1000)
	fowner := auth.NewUserCredentials(2000, 2000, nil, &auth.TaskCapabilities{
		PermittedCaps: auth.CapabilitySetOf(linux.CAP_FOWNER),
		EffectiveCaps: auth.CapabilitySetOf(linux.CAP_FOWNER),
	}, auth.NewRootUserNamespace())
	selinuxSetOwner(t, e, "f", 0o644)
	selinuxSetOwner(t, e, "g", 0o644)
	// A caller with only CAP_FOWNER also needs write permission on the file,
	// so the file that it labels is writable by others.
	selinuxSetOwner(t, e, "h", 0o666)

	const label = "system_u:object_r:etc_t:s0"
	longLabel := strings.Repeat("l", 255)
	if err := selinuxSetAs(e, owner, "f", label); err != nil {
		t.Fatalf("owner sets security.selinux: %v", err)
	}
	if err := selinuxSetAs(e, owner, "g", longLabel); err != nil {
		t.Fatalf("owner sets a 255-byte security.selinux: %v", err)
	}
	if got, err := selinuxGetAs(e, owner, "f"); err != nil || got != label {
		t.Fatalf("owner reads security.selinux = (%q, %v), want %q", got, err, label)
	}

	e = e.remount()
	if got, err := selinuxGetAs(e, owner, "f"); err != nil || got != label {
		t.Fatalf("security.selinux after remount = (%q, %v), want %q", got, err, label)
	}
	if got, err := selinuxGetAs(e, owner, "g"); err != nil || got != longLabel {
		t.Fatalf("255-byte security.selinux after remount = (%d bytes, %v)", len(got), err)
	}
	if err := selinuxSetAs(e, fowner, "h", label+"2"); err != nil {
		t.Fatalf("CAP_FOWNER sets security.selinux: %v", err)
	}
	if got, err := selinuxGetAs(e, fowner, "h"); err != nil || got != label+"2" {
		t.Fatalf("CAP_FOWNER reads security.selinux = (%q, %v)", got, err)
	}
	if err := e.vfsObj.RemoveXattrAt(e.ctx, owner, e.fpop("f"), "security.selinux"); err != nil {
		t.Fatalf("owner removes security.selinux: %v", err)
	}
	_, err := selinuxGetAs(e, owner, "f")
	wantErrno(t, "read after the owner removes security.selinux", err, linuxerr.ENODATA)
}

// TestSELinuxXattrDenied checks the callers that may not set security.selinux on ext4lite.
func TestSELinuxXattrDenied(t *testing.T) {
	e := newEnv(t)
	e.writeFile("open", nil)
	e.writeFile("shut", nil)
	owner := userCreds(selinuxOwnerUID, 1000)
	other := userCreds(3000, 3000)
	selinuxSetOwner(t, e, "open", 0o666)
	selinuxSetOwner(t, e, "shut", 0o644)

	wantErrno(t, "other user sets security.selinux on mode 0666", selinuxSetAs(e, other, "open", "x"), linuxerr.EPERM)
	wantErrno(t, "other user sets security.selinux on mode 0644", selinuxSetAs(e, other, "shut", "x"), linuxerr.EACCES)
	wantErrno(t, "owner sets security.foo", e.vfsObj.SetXattrAt(e.ctx, owner, e.fpop("open"), &vfs.SetXattrOptions{Name: "security.foo", Value: "x"}), linuxerr.EOPNOTSUPP)

	if err := selinuxSetAs(e, owner, "open", "ctx"); err != nil {
		t.Fatalf("owner sets security.selinux: %v", err)
	}
	wantErrno(t, "other user overwrites security.selinux", selinuxSetAs(e, other, "open", "no"), linuxerr.EPERM)
	if got, err := selinuxGetAs(e, owner, "open"); err != nil || got != "ctx" {
		t.Fatalf("owner reads security.selinux after a denied write = (%q, %v), want ctx", got, err)
	}
}
