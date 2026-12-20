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

package gvx

import (
	"errors"
	"net/netip"
	"testing"
)

func TestConfigNormalizeDNSStubAddrs(t *testing.T) {
	addrs, err := ParseDNSStubAddrs([]string{"127.0.0.11", "127.0.0.11:5353"})
	if err != nil {
		t.Fatalf("ParseDNSStubAddrs: %v", err)
	}
	if len(addrs) != 2 || addrs[0] != netip.MustParseAddrPort("127.0.0.11:53") {
		t.Fatalf("ParseDNSStubAddrs = %v, want [127.0.0.11:53 127.0.0.11:5353]", addrs)
	}

	cfg := Config{
		BinaryPath:   "/bin/true",
		OCICacheDir:  t.TempDir(),
		NetworkMode:  NetModeNAT,
		DNSStubAddrs: addrs,
	}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize(NAT + DNSStubAddrs): %v", err)
	}

	for _, mode := range []NetworkMode{NetModeNone, NetModeWireGuard, NetModeLink} {
		bad := Config{
			BinaryPath:   "/bin/true",
			OCICacheDir:  t.TempDir(),
			NetworkMode:  mode,
			DNSStubAddrs: addrs,
		}
		if err := bad.normalize(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("normalize(%s + DNSStubAddrs) = %v, want ErrInvalidConfig", mode, err)
		}
	}
}
