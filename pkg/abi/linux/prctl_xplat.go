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

package linux

// Lock bits of PR_SET_SECUREBITS. Each lock bit locks the flag of the same
// name without the suffix.
const (
	// SECBIT_NO_SETUID_FIXUP_LOCKED locks SECBIT_NO_SETUID_FIXUP.
	SECBIT_NO_SETUID_FIXUP_LOCKED = 1 << 3

	// SECBIT_KEEP_CAPS_LOCKED locks SECBIT_KEEP_CAPS.
	SECBIT_KEEP_CAPS_LOCKED = 1 << 5
)
