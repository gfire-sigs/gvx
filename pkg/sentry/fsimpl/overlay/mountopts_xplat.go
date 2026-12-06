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

package overlay

// stripBenignMountOptions removes Linux overlayfs mount options whose behavior
// matches gVisor's overlay implementation as a no-op, while reporting any
// unsupported option value so the caller returns EINVAL.
func stripBenignMountOptions(mopts map[string]string) (badKey, badVal string, ok bool) {
	for _, key := range []string{"index", "metacopy"} {
		val, present := mopts[key]
		if !present {
			continue
		}
		if val != "off" {
			return key, val, false
		}
		delete(mopts, key)
	}
	if val, present := mopts["redirect_dir"]; present {
		if val != "off" && val != "nofollow" {
			return "redirect_dir", val, false
		}
		delete(mopts, "redirect_dir")
	}
	if val, present := mopts["xino"]; present {
		if val != "off" && val != "auto" {
			return "xino", val, false
		}
		delete(mopts, "xino")
	}
	if val, present := mopts["volatile"]; present {
		if val != "" {
			return "volatile", val, false
		}
		delete(mopts, "volatile")
	}
	return "", "", true
}
