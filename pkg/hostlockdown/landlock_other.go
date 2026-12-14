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

//go:build !linux

package hostlockdown

import "fmt"

var errLandlockLinuxOnly = fmt.Errorf("%w: Landlock is Linux-only", ErrUnsupported)

// ProbeLandlockABI reports the Landlock ABI version on Linux. On non-Linux
// hosts it always returns 0 and an error wrapping ErrUnsupported. It is safe
// for concurrent use.
func ProbeLandlockABI() (int, error) {
	return 0, errLandlockLinuxOnly
}
