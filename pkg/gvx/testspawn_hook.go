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
	"fmt"

	"z.gfire.dev/gvx/pkg/gvx/internal/testspawn"
)

// init gives pkg/gvx/exttest the spawn of a helper process. The hook lives in an internal package, so
// only pkg/gvx and pkg/gvx/exttest can reach it.
func init() {
	testspawn.Spawn = func(ctx context.Context, spec any) (any, error) {
		s, ok := spec.(HelperSpec)
		if !ok {
			return nil, fmt.Errorf("gvx: test spawn: the spec is a %T, want a HelperSpec", spec)
		}
		hp, err := spawnHelperProcess(ctx, s)
		if err != nil {
			return nil, err
		}
		return hp, nil
	}
}
