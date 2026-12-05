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

package sys

import (
	"strconv"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// withNodeCPULinks adds a link cpuN -> ../../cpu/cpuN to the entries of
// /sys/devices/system/node/node0 for each of the cores CPUs, as
// drivers/base/node.c:register_cpu_under_node() does. cAdvisor counts these
// links to find the CPUs of the machine. A node directory without them makes
// the kubelet report a CPU capacity of 0, so no pod that requests CPU can run.
func (fs *filesystem) withNodeCPULinks(ctx context.Context, creds *auth.Credentials, cores uint, entries map[string]kernfs.Inode) map[string]kernfs.Inode {
	for i := range cores {
		name := "cpu" + strconv.FormatUint(uint64(i), 10)
		entries[name] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "../../cpu/"+name)
	}
	return entries
}
