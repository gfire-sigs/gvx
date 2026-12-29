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

package fsconfigfd

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

func TestLowerDirsAreLimited(t *testing.T) {
	var dirs FSParameter
	for i := range maxLowerDirs {
		var err error
		if dirs, err = addParam("lowerdir+", dirs, FSParameter{Value: FSValueString("/l")}); err != nil {
			t.Fatalf("directory %d: %v", i+1, err)
		}
	}
	if got := len(strings.Split(string(dirs.Value.(FSValueString)), "\x00")); got != maxLowerDirs {
		t.Errorf("got %d directories, want %d", got, maxLowerDirs)
	}
	if _, err := addParam("lowerdir+", dirs, FSParameter{Value: FSValueString("/l")}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("one more directory: got %v, want EINVAL", err)
	}
}
