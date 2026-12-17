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

//go:build darwin || windows || linux

package e2e

import "testing"

func TestE2ERungvxNFTablesOutputDrop(t *testing.T) {
	const script = `set -ex
apk add --no-cache nftables
ip addr add 127.0.0.2/32 dev lo
nft add table ip probe
nft 'add chain ip probe output { type filter hook output priority 0; policy accept; }'
ping -c 1 -W 2 127.0.0.1

nft add rule ip probe output ip daddr 127.0.0.1 drop
rules=$(nft -a -n list chain ip probe output)
printf '%s\n' "$rules"
handle=$(printf '%s\n' "$rules" | awk '$1 == "ip" && $2 == "daddr" && $3 == "127.0.0.1" && $4 == "drop" {print $NF}')
test -n "$handle"
if ping -c 1 -W 2 127.0.0.1; then
    printf '%s\n' 'Ping to 127.0.0.1 succeeded with the drop rule installed' >&2
    exit 1
fi
ping -c 1 -W 2 127.0.0.2

nft delete rule ip probe output handle "$handle"
ping -c 1 -W 2 127.0.0.1
`
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			requireRegistry(t)
			rungvx := toolPath(t, rungvxPkg)
			stdout, stderr, code := runTool(t, rungvx, "run", "--nftables", "--backend="+string(b.plat),
				"--cache-dir="+sharedCacheDir(t), "alpine:3.20", "sh", "-c", script)
			if code != 0 {
				t.Fatalf("guest nftables probe exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
		})
	}
}
