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

package linuxerr

import "z.gfire.dev/gvx/pkg/abi/linux/errno"

// FromErrno returns the canonical linuxerr singleton for raw Linux errno e, or
// nil when e is 0 or not a defined Linux errno.
func FromErrno(e uint32) error {
	if e == 0 || int(e) >= len(errorSlice) {
		return nil
	}
	err := errorSlice[errno.Errno(e)]
	if err == errNotValidError || err == noError {
		return nil
	}
	return err
}
