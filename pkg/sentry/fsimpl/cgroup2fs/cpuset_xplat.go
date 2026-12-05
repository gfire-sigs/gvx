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

package cgroup2fs

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// cpusetCpusEffective implements read-only cpuset.cpus.effective.
//
// +stateify savable
type cpusetCpusEffective struct {
	cs *cpuset
}

// intersectCPUs intersects eff with cs.cpus when non-empty. When cs.cpus is
// unset, empty, or disjoint from eff, it keeps eff unchanged, matching Linux
// update_cpumasks_hier fallback to the parent effective mask.
func (cs *cpuset) intersectCPUs(eff []bool, cores uint32) []bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.cpus == nil || cs.cpus.IsEmpty() {
		return eff
	}
	next := make([]bool, len(eff))
	any := false
	cs.cpus.ForEach(0, cores, func(idx uint32) bool {
		if int(idx) < len(eff) && eff[idx] {
			next[idx] = true
			any = true
		}
		return true
	})
	if !any {
		return eff
	}
	return next
}

func formatCPUList(eff []bool) string {
	var b strings.Builder
	first := true
	for i := 0; i < len(eff); {
		if !eff[i] {
			i++
			continue
		}
		start := i
		for i+1 < len(eff) && eff[i+1] {
			i++
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(strconv.Itoa(start))
		if i > start {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(i))
		}
		i++
	}
	return b.String()
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (ce *cpusetCpusEffective) Generate(ctx context.Context, buf *bytes.Buffer) error {
	cores := 1
	if k := kernel.KernelFromContext(ctx); k != nil && k.ApplicationCores() > 0 {
		cores = int(k.ApplicationCores())
	}
	var chain []*cpuset
	for cur := ce.cs; cur != nil; cur = cur.parent {
		chain = append(chain, cur)
	}
	eff := make([]bool, cores)
	for i := range eff {
		eff[i] = true
	}
	for i := len(chain) - 1; i >= 0; i-- {
		eff = chain[i].intersectCPUs(eff, uint32(cores))
	}
	fmt.Fprintf(buf, "%s\n", formatCPUList(eff))
	return nil
}

// cpusetMemsEffective implements read-only cpuset.mems.effective.
//
// +stateify savable
type cpusetMemsEffective struct {
	cs *cpuset
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (*cpusetMemsEffective) Generate(_ context.Context, buf *bytes.Buffer) error {
	// Sentry models a single NUMA node 0, matching maxMems in cpuset.go.
	buf.WriteString("0\n")
	return nil
}
