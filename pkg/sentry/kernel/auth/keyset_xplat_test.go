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

package auth

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

func TestRemoveKeyringsPreservesSameSerialReplacement(t *testing.T) {
	stale := &Key{ID: 1}
	replacement := &Key{ID: stale.ID}
	unused := &Key{ID: 2}
	set := KeySet{keys: map[KeySerial]*Key{replacement.ID: replacement, unused.ID: unused}}
	set.RemoveKeyrings(map[*Key]struct{}{stale: {}, unused: {}})
	if got, err := set.Lookup(stale.ID); got != replacement || err != nil {
		t.Fatalf("lookup of reused serial = (%v, %v), want %v", got, err, replacement)
	}
	if _, err := set.Lookup(unused.ID); !linuxerr.Equals(linuxerr.ENOKEY, err) {
		t.Fatalf("lookup of removed key: %v, want ENOKEY", err)
	}
}
