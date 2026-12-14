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

import "testing"

func TestWorkspaceSetDirectMmap(t *testing.T) {
	e := newEnv(t)
	if got, want := e.ws.DirectMmap(), directMmapHostSupported(); got != want {
		t.Fatalf("initial DirectMmap() = %v, want %v", got, want)
	}
	e.ws.SetDirectMmap(false)
	if e.ws.DirectMmap() {
		t.Fatal("DirectMmap() = true after SetDirectMmap(false)")
	}
	e.ws.SetDirectMmap(true)
	if got, want := e.ws.DirectMmap(), directMmapHostSupported(); got != want {
		t.Fatalf("DirectMmap() after SetDirectMmap(true) = %v, want %v", got, want)
	}
}
