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

package rungvx

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestParseDNSStubFlagRunAndRestore(t *testing.T) {
	rc, code, done, stderr := parse(t, "--dns-stub", "127.0.0.11,127.0.0.11:5353", "-image=x")
	if done || code != 0 {
		t.Fatalf("parseRunArgs = (done %v, code %d, %q), want success", done, code, stderr)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.11:53"),
		netip.MustParseAddrPort("127.0.0.11:5353"),
	}
	if len(rc.cfg.DNSStubAddrs) != len(want) || rc.cfg.DNSStubAddrs[0] != want[0] || rc.cfg.DNSStubAddrs[1] != want[1] {
		t.Fatalf("run DNSStubAddrs = %v, want %v", rc.cfg.DNSStubAddrs, want)
	}

	_, code, done, stderr = parse(t, "--dns-stub", "127.0.0.11:0", "-image=x")
	if !done || code != 2 || !strings.Contains(stderr, "--dns-stub") {
		t.Fatalf("parseRunArgs invalid = (done %v, code %d, %q), want usage error naming --dns-stub", done, code, stderr)
	}

	var rOut, rErr bytes.Buffer
	rc2, code, done := parseRestoreArgs([]string{"-checkpoint-dir", t.TempDir(), "--dns-stub", "127.0.0.11"}, nil, &rOut, &rErr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs = (done %v, code %d, %q), want success", done, code, rErr.String())
	}
	if len(rc2.cfg.DNSStubAddrs) != 1 || rc2.cfg.DNSStubAddrs[0] != want[0] {
		t.Fatalf("restore DNSStubAddrs = %v, want [%v]", rc2.cfg.DNSStubAddrs, want[0])
	}
	_, code, done, stderr = parse(t, "--dns-stub", "127.0.0.11", "-net=none", "-image=x")
	if !done || code != 2 {
		t.Fatalf("parseRunArgs non-NAT = (done %v, code %d, %q), want usage error", done, code, stderr)
	}
}
