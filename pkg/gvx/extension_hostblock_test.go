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

package gvx

import (
	"context"
	"testing"
)

type hostBlockExtension struct {
	*conformanceExtension
	hostBlockSize uint64
}

func (e *hostBlockExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	e.hostBlockSize = env.HostBlockSize
	return e.conformanceExtension.OpenPreLockdown(ctx, env)
}

func TestOpenExtensionsResolvedHostBlockSize(t *testing.T) {
	const blockSize = 16 << 10
	ext := &hostBlockExtension{conformanceExtension: &conformanceExtension{name: "capture"}}
	sb := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		plat:     fakeHostBlockPlatform{blockSize: blockSize},
		platName: "systrap",
	}
	if err := sb.openExtensions(t.Context()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	if got := ext.hostBlockSize; got != blockSize {
		t.Errorf("PreLockdownEnv.HostBlockSize = %d, want %d", got, blockSize)
	}
}
