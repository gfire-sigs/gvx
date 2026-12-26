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

package gpurender

// locate is locateFile for the renderer name without a suffix. The search tests use the same file names
// on every host.
func locate(explicit, envValue, exePath string, isRenderer func(string) bool) (string, []string, error) {
	return locateFile(explicit, envValue, exePath, rendererName, isRenderer)
}
