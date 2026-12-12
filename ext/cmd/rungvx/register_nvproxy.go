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

//go:build linux && !android && nvproxy && (ext_nvproxy || ext_all)

// The plugin needs the nvproxy device proxy and its seccomp rules, which only
// Linux builds with -tags nvproxy carry. Other builds leave it out, so
// ext_all alone keeps the default extension set.

package main

import "z.gfire.dev/gvx/ext/extensions/nvproxy"

func init() {
	registeredPlugins = append(registeredPlugins, nvproxy.NewCLIPlugin())
}
