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

package exttest

import (
	"context"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/internal/testspawn"
)

// SpawnHelper starts a helper process with the spawn that a sandbox gives to PreLockdownEnv.SpawnHelper.
// On Windows the helper runs in its Job Object with a low-integrity restricted token. A test of an
// extension worker uses it to run the worker under its real confinement. SpawnHelper fails t when the
// spawn fails. It closes the helper when t ends, which ends the helper if it still runs. No sandbox
// tracks the helper.
func SpawnHelper(t testing.TB, ctx context.Context, spec gvx.HelperSpec) *gvx.HelperProcess {
	t.Helper()
	if testspawn.Spawn == nil {
		t.Fatal("exttest.SpawnHelper: package gvx did not set the test spawn")
		return nil
	}
	v, err := testspawn.Spawn(ctx, spec)
	if err != nil {
		t.Fatalf("exttest.SpawnHelper %q: %v", spec.Name, err)
		return nil
	}
	hp, ok := v.(*gvx.HelperProcess)
	if !ok || hp == nil {
		t.Fatalf("exttest.SpawnHelper %q: the spawn returned a %T, want a *gvx.HelperProcess", spec.Name, v)
		return nil
	}
	t.Cleanup(func() { _ = hp.Close() })
	return hp
}
