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

package gvx

import "z.gfire.dev/gvx/pkg/hostlockdown"

// applyHostLockdown applies OS-native host containment on non-Linux hosts.
func (s *Sandbox) applyHostLockdown() (hostlockdown.Status, error) {
	return hostlockdown.Apply(s.lockdownOptions())
}

// syscallFilter is nil on Windows and macOS. Their lockdown does not use
// seccomp.
func (s *Sandbox) syscallFilter() func() error { return nil }
