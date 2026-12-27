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

package fsutilx

import (
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// TestXattrPolicyPOSIXACLNames checks that only a file system that opts in
// accepts the POSIX ACL names. The package functions keep the refusal of hostfs.
func TestXattrPolicyPOSIXACLNames(t *testing.T) {
	var off XattrPolicy
	on := XattrPolicy{POSIXACL: true}
	for _, name := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		if err := off.CheckPrefix(name); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Errorf("opted out: CheckPrefix(%q) = %v, want EOPNOTSUPP", name, err)
		}
		if err := on.CheckPrefix(name); err != nil {
			t.Errorf("opted in: CheckPrefix(%q) = %v, want nil", name, err)
		}
		if err := CheckXattrPrefix(name); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Errorf("CheckXattrPrefix(%q) = %v, want EOPNOTSUPP", name, err)
		}
	}
	for _, name := range []string{"system.foo", "system.posix_acl_other", "system.data", "system.posix_acl_access.x"} {
		if err := on.CheckPrefix(name); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Errorf("opted in: CheckPrefix(%q) = %v, want EOPNOTSUPP", name, err)
		}
	}
	for _, name := range []string{"user.a", "trusted.t", "security.s"} {
		if err := off.CheckPrefix(name); err != nil {
			t.Errorf("CheckPrefix(%q) = %v, want nil", name, err)
		}
	}
}

// TestXattrPolicyFilterListKeepsACLNames checks the names of a list. A file
// system that opts in lists the ACL names, and the other file systems do not.
func TestXattrPolicyFilterListKeepsACLNames(t *testing.T) {
	all := []string{"user.a", "system.posix_acl_access", "system.posix_acl_default", "system.foo", "trusted.t"}
	root := auth.NewRootCredentials(auth.NewRootUserNamespace())
	user := auth.NewUserCredentials(1000, 1000, nil, nil, auth.NewRootUserNamespace())

	got, err := XattrPolicy{POSIXACL: true}.FilterList(all, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"user.a", "system.posix_acl_access", "system.posix_acl_default", "trusted.t"}; !slices.Equal(got, want) {
		t.Errorf("opted in, root: list = %v, want %v", got, want)
	}
	got, err = XattrPolicy{POSIXACL: true}.FilterList(all, user, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"user.a", "system.posix_acl_access", "system.posix_acl_default"}; !slices.Equal(got, want) {
		t.Errorf("opted in, user: list = %v, want %v", got, want)
	}
	got, err = FilterXattrList(all, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"user.a", "trusted.t"}; !slices.Equal(got, want) {
		t.Errorf("opted out: list = %v, want %v", got, want)
	}
}
