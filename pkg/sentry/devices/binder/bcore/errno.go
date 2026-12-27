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

package bcore

// Errno values that the protocol reports. They are positive, as the design
// tables write them. A failed step stores the negative value in ExtendedError.
const (
	errPERM  int32 = 1
	errSRCH  int32 = 3
	errBADF  int32 = 9
	errNOMEM int32 = 12
	errFAULT int32 = 14
	errINVAL int32 = 22
	errNOSPC int32 = 28
	errPROTO int32 = 71
)

// Errno values that the glue passes to FailTransact. They name the same values
// as the constants above, so the glue needs no literal of its own.
const (
	ErrnoFAULT = errFAULT
	ErrnoINVAL = errINVAL
	ErrnoNOSPC = errNOSPC
)
