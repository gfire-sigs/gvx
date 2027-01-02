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

package socket

import "fmt"

// ProviderTypes returns the type names of the registered providers of each
// address family, in registration order. Packages register providers in
// init functions, so the result depends on what the binary links.
func ProviderTypes() map[int][]string {
	types := make(map[int][]string, len(families))
	for family, providers := range families {
		for _, p := range providers {
			types[family] = append(types[family], fmt.Sprintf("%T", p))
		}
	}
	return types
}
