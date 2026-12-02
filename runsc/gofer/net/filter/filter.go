//go:build linux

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

// Package filter defines all syscalls the netgofer is allowed to make, and
// installs seccomp filters to prevent prohibited syscalls in case it's
// compromised.
package filter

import (
	goferfilter "z.gfire.dev/gvx/runsc/gofer/filter"
	"z.gfire.dev/gvx/runsc/gofer/net/filter/config"
)

// Options is a re-export of the config Options type under this package.
type Options = config.Options

// Mode selects which netgofer seccomp allowlist to install. It is re-exported
// here because the config package is private to runsc/gofer/net/filter.
type Mode = config.Mode

// Valid Mode values, re-exported here because the config package is private to
// runsc/gofer/net/filter.
const (
	ProxyMode = config.ProxyMode
	PasstMode = config.PasstMode
)

// Install installs seccomp filters.
func Install(opt Options) error {
	return goferfilter.Install(opt, GetPrecompiled, ListPrecompiled)
}
