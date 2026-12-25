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

package vfs

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// TestSELinuxXattrPermissions checks CheckXattrPermissions for security.selinux.
// The owner of a file, and a caller with CAP_FOWNER, may write the label.
func TestSELinuxXattrPermissions(t *testing.T) {
	ns := auth.NewRootUserNamespace()
	const fileKUID = auth.KUID(1000)
	owner := auth.NewUserCredentials(fileKUID, 1000, nil, nil, ns)
	fowner := auth.NewUserCredentials(2000, 2000, nil, &auth.TaskCapabilities{
		PermittedCaps: auth.CapabilitySetOf(linux.CAP_FOWNER),
		EffectiveCaps: auth.CapabilitySetOf(linux.CAP_FOWNER),
	}, ns)
	other := auth.NewUserCredentials(3000, 3000, nil, nil, ns)
	const mode = linux.ModeRegular | 0o644

	for _, tc := range []struct {
		desc  string
		creds *auth.Credentials
		ats   AccessTypes
		name  string
		want  *gverrors.Error
	}{
		{"owner writes security.selinux", owner, MayWrite, "security.selinux", nil},
		{"CAP_FOWNER writes security.selinux", fowner, MayWrite, "security.selinux", nil},
		{"other user writes security.selinux", other, MayWrite, "security.selinux", linuxerr.EPERM},
		{"other user reads security.selinux", other, MayRead, "security.selinux", nil},
		{"owner writes security.foo", owner, MayWrite, "security.foo", linuxerr.EOPNOTSUPP},
		{"other user writes security.foo", other, MayWrite, "security.foo", linuxerr.EOPNOTSUPP},
		{"owner writes security.capability", owner, MayWrite, "security.capability", nil},
		{"owner reads security.foo", owner, MayRead, "security.foo", nil},
	} {
		err := CheckXattrPermissions(tc.creds, tc.ats, mode, fileKUID, tc.name)
		if tc.want == nil {
			if err != nil {
				t.Errorf("%s: CheckXattrPermissions = %v, want nil", tc.desc, err)
			}
			continue
		}
		if !linuxerr.Equals(tc.want, err) {
			t.Errorf("%s: CheckXattrPermissions = %v, want %v", tc.desc, err, tc.want)
		}
	}
}
