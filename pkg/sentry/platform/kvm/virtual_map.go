//go:build linux

// Copyright 2018 The gVisor Authors.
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

package kvm

import (
	"fmt"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/selfmaps"
)

type virtualRegion struct {
	region
	accessType hostarch.AccessType
	shared     bool
	offset     uintptr
	filename   string
}

var excludeVvarRegion bool

// excludeVirtualRegion returns true if these regions should be excluded from
// the physical map. Virtual regions need to be excluded if get_user_pages will
// fail on those addresses, preventing KVM from satisfying EPT faults.
//
// This is called by the physical map functions, not applyVirtualRegions.
func excludeVirtualRegion(r virtualRegion) bool {
	return excludeVvarRegion && (strings.HasPrefix(r.filename, "[vvar") || strings.HasPrefix(r.filename, "[vdso"))
}

// mmioVirtualRegion returns true if r should be included in the physical map,
// but not actually mapped in the physical address space. This ensures that
// accesses to this region cause MMIO exits.
//
// This is called by the physical map functions, not applyVirtualRegions.
func mmioVirtualRegion(r virtualRegion) bool {
	return r.virtual == ioeventfdMMIO.mapping
}

// applyVirtualRegions applies `fn` over the mappings in `maps`.
//
// Takes a function that's called on each virtualRegion. If function returns
// true, stops iteration.
//
// Unlike mappedRegions, these are not consistent over time.
func applyVirtualRegions(maps *selfmaps.File, fn func(vr virtualRegion) bool) error {
	mappings, err := maps.Mappings()
	if err != nil {
		return err
	}
	for _, m := range mappings {
		if stop := fn(virtualRegion{
			region: region{
				virtual: m.Start,
				length:  m.End - m.Start,
			},
			accessType: m.AccessType,
			shared:     m.Shared,
			offset:     m.Offset,
			filename:   m.Name,
		}); stop {
			break
		}
	}

	return nil
}

func findRegionStartingWith(maps *selfmaps.File, name string) (region, error) {
	var r region
	var found bool
	err := applyVirtualRegions(maps, func(vr virtualRegion) bool {
		if strings.HasPrefix(vr.filename, name) {
			r = vr.region
			found = true
			return true
		}
		return false
	})
	if err != nil {
		return region{}, err
	}
	if !found {
		return region{}, fmt.Errorf("region %s not found", name)
	}
	return r, nil
}
