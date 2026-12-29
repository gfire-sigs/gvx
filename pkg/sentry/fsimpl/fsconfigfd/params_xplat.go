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

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// maxLowerDirs is OVL_MAX_STACK of fs/overlayfs/params.h, the most lower
// directories that Linux takes.
const maxLowerDirs = 500

// addParam returns the parameter that replaces old for key. The overlay option
// "lowerdir+" adds a directory each time that it is set; the values have a zero
// byte in between, which no path contains. Another option keeps its last value.
func addParam(key string, old, param FSParameter) (FSParameter, error) {
	if key != "lowerdir+" {
		return param, nil
	}
	before, ok := old.Value.(FSValueString)
	next, isString := param.Value.(FSValueString)
	if ok && isString {
		if strings.Count(string(before), "\x00")+1 >= maxLowerDirs {
			return FSParameter{}, linuxerr.EINVAL
		}
		param.Value = before + "\x00" + next
	}
	return param, nil
}
