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
	"encoding/json"
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
)

// SpawnHelper starts a helper process through the public gvx.Extension
// PreLockdownEnv.SpawnHelper hook so extension worker tests exercise the exact
// sandbox confinement path (Job Object and low-integrity restricted token on
// Windows) without production test-only hooks. It closes the sandbox and helper
// when t ends.
func SpawnHelper(t testing.TB, ctx context.Context, spec gvx.HelperSpec) *gvx.HelperProcess {
	t.Helper()
	ext := &helperSpawnExtension{spec: spec}
	sb, err := gvx.New(ctx, gvx.Config{
		Entrypoint:             []string{"/bin/true"},
		NetworkMode:            gvx.NetworkNone,
		DisableHostLockdown:    true,
		AllowUnconfinedSystrap: true,
		Extensions:             []gvx.Extension{ext},
	})
	if err != nil {
		if errors.Is(err, gvx.ErrPlatformUnavailable) {
			t.Skipf("exttest.SpawnHelper %q: %v", spec.Name, err)
		}
		t.Fatalf("exttest.SpawnHelper %q: %v", spec.Name, err)
		return nil
	}
	t.Cleanup(func() { _ = sb.Close() })
	return ext.hp
}

type helperSpawnExtension struct {
	spec gvx.HelperSpec
	hp   *gvx.HelperProcess
}

func (*helperSpawnExtension) Name() string {
	return "exttest-spawn"
}

func (*helperSpawnExtension) NeedsHelperSpawn() bool { return true }

func (*helperSpawnExtension) Validate(gvx.ValidationEnv) error {
	return nil
}

func (e *helperSpawnExtension) OpenPreLockdown(ctx context.Context, env gvx.PreLockdownEnv) (gvx.BoundExtension, error) {
	hp, err := env.SpawnHelper(ctx, e.spec)
	if err != nil {
		return nil, err
	}
	e.hp = hp
	return helperSpawnBound{}, nil
}

type helperSpawnBound struct{}

func (helperSpawnBound) NeedsHelperSpawn() bool {
	return true
}

func (helperSpawnBound) LockdownRequirements() gvx.ExtensionLockdown {
	return gvx.ExtensionLockdown{}
}

func (helperSpawnBound) CheckpointPolicy() gvx.CheckpointPolicy {
	return gvx.CheckpointUnsupported
}

func (helperSpawnBound) SysfsTopologies() []sys.TopologyAddition {
	return nil
}

func (helperSpawnBound) AttachKernel(context.Context, *gvx.KernelEnv) error {
	return nil
}

func (helperSpawnBound) AbortPending() {}

func (helperSpawnBound) Close(bool) error {
	return nil
}

func (helperSpawnBound) Inspect() (json.RawMessage, error) {
	return nil, nil
}

func (helperSpawnBound) Stats() (json.RawMessage, error) {
	return nil, nil
}
