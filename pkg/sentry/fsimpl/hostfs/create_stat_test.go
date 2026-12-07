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

// TestCreateReadsCachedAttributes checks that a create takes the new file's
// metadata from the exclusive open, which reads it with fstatCreatedInfo and
// may answer from the client cache, and makes no separate fstat, which costs
// an NFS GETATTR per create.
func TestCreateReadsCachedAttributes(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	e.mkdirChain("a/b")
	ch.reset()
	fd := e.mustOpen("a/b/new", linux.O_CREAT|linux.O_WRONLY)
	fd.DecRef(e.ctx)
	if got := ch.got("openChildAt"); got != 1 {
		t.Errorf("create made %d openChildAt calls %s, want 1", got, ch.dump())
	}
	if got := ch.got("fstat"); got != 0 {
		t.Errorf("create made %d fstat calls %s, want 0", got, ch.dump())
	}
	wantCreated := 1
	if _, ok := ch.hostBackend.(childInfoOpener); ok {
		wantCreated = 0
	}
	if got := ch.got("fstatCreated"); got != wantCreated {
		t.Errorf("create made %d fstatCreated calls %s, want %d", got, ch.dump(), wantCreated)
	}
}
