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

package hostfs

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// TestCreateReadsCachedAttributes verifies that exclusive file creation uses
// openChildAtInfo on Unix (avoiding a separate hostBackend.fstat call) and
// falls back to hostBackend.fstat when childInfoOpener is unavailable.
func TestCreateReadsCachedAttributes(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	e.mkdirChain("a/b")
	ch.reset()
	fd := e.mustOpen("a/b/new", linux.O_CREAT|linux.O_WRONLY)
	fd.DecRef(e.ctx)
	if got := ch.got("openChildAt"); got != 1 {
		t.Errorf("create made %d openChildAt calls %s, want 1", got, ch.dump())
	}
	wantFstat := 1
	if _, ok := ch.hostBackend.(childInfoOpener); ok {
		wantFstat = 0
	}
	if got := ch.got("fstat"); got != wantFstat {
		t.Errorf("create made %d fstat calls %s, want %d", got, ch.dump(), wantFstat)
	}
}
