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

package overlay

import "testing"

// roImpl is a file system implementation with the read-only marker.
type roImpl struct {
	ro bool
}

// ReadOnlyImage implements readOnlyImage.ReadOnlyImage.
func (r roImpl) ReadOnlyImage() bool {
	return r.ro
}

// plainImpl is a file system implementation without the marker.
type plainImpl struct{}

// TestIsReadOnlyImage verifies that the overlay refuses an upper layer that is a read-only image.
func TestIsReadOnlyImage(t *testing.T) {
	for _, tc := range []struct {
		name string
		impl any
		want bool
	}{
		{"read-only image", roImpl{ro: true}, true},
		{"marker reports writable", roImpl{ro: false}, false},
		{"file system without the marker", plainImpl{}, false},
		{"no implementation", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isReadOnlyImage(tc.impl); got != tc.want {
				t.Fatalf("isReadOnlyImage = %v, want %v", got, tc.want)
			}
		})
	}
}
