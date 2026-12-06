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

package cpuid

import (
	"fmt"
	"strings"
)

// PortableProfileName selects the profile with the smallest baseline of the
// architecture: x86-64-v2 on amd64 and armv8.0 on arm64.
const PortableProfileName = "portable"

// Profile is a named baseline of CPU features. A FeatureSet that
// RestrictToProfile limits to a profile holds no feature outside the baseline,
// so CheckHostCompatible accepts it on every host that has the baseline.
type Profile struct {
	name string
	arch archProfile
}

// Name returns the name that selects p, such as "x86-64-v2" or "armv8.1".
func (p Profile) Name() string {
	return p.name
}

// LookupProfile returns the profile that name selects on this architecture.
// PortableProfileName selects the first entry of ProfileNames.
func LookupProfile(name string) (Profile, bool) {
	if name == PortableProfileName {
		return profiles[0], true
	}
	for _, p := range profiles {
		if p.name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// ProfileNames returns the profile names of this architecture, ordered from
// the smallest baseline to the largest.
func ProfileNames() []string {
	names := make([]string, len(profiles))
	for i, p := range profiles {
		names[i] = p.name
	}
	return names
}

// ProfileError reports the features that a profile requires and a FeatureSet
// lacks.
type ProfileError struct {
	// Profile is the name of the profile.
	Profile string
	// Missing lists the absent features by their /proc/cpuinfo names.
	Missing []string
}

// Error implements error.Error.
func (e *ProfileError) Error() string {
	return fmt.Sprintf("CPU profile %s requires absent features: %s", e.Profile, strings.Join(e.Missing, " "))
}
