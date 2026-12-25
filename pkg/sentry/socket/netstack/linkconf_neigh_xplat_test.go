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

package netstack

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// TestNeighIPv6LinkValueDefaults verifies that a link without a value returns
// the default of the caller.
func TestNeighIPv6LinkValueDefaults(t *testing.T) {
	s := ethtoolStack(t, "lo", "veth")
	for id := int32(1); id <= 2; id++ {
		got, err := s.LinkConfValue(id, NeighDirIPv6, "retrans_time_ms", 1000)
		if err != nil || got != 1000 {
			t.Errorf("LinkConfValue(%d, retrans_time_ms) = %d, %v, want 1000, nil", id, got, err)
		}
	}
}

// TestNeighIPv6LinkValuesBelongToOneLink verifies that a value stays with its
// link and with its directory. The IPv4 neigh directory has its own values.
func TestNeighIPv6LinkValuesBelongToOneLink(t *testing.T) {
	s := ethtoolStack(t, "lo", "veth")
	if err := s.SetLinkConfValue(2, NeighDirIPv6, "retrans_time_ms", 750); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLinkConfValue(2, NeighDirIPv4, "retrans_time_ms", 7); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   int32
		dir  string
		want int32
	}{
		{2, NeighDirIPv6, 750},
		{1, NeighDirIPv6, 1000},
		{2, NeighDirIPv4, 7},
		{1, NeighDirIPv4, 1000},
	} {
		got, err := s.LinkConfValue(tc.id, tc.dir, "retrans_time_ms", 1000)
		if err != nil || got != tc.want {
			t.Errorf("LinkConfValue(%d, %s, retrans_time_ms) = %d, %v, want %d, nil", tc.id, tc.dir, got, err, tc.want)
		}
	}
}

// TestNeighIPv6LinkValueOfAMissingLink verifies that the store refuses a link
// that the stack does not have.
func TestNeighIPv6LinkValueOfAMissingLink(t *testing.T) {
	s := ethtoolStack(t, "lo")
	if _, err := s.LinkConfValue(9, NeighDirIPv6, "retrans_time_ms", 1000); err == nil {
		t.Error("LinkConfValue of a missing link returned nil error, want an error")
	}
	if err := s.SetLinkConfValue(9, NeighDirIPv6, "retrans_time_ms", 5); err == nil {
		t.Error("SetLinkConfValue of a missing link returned nil error, want an error")
	}
}

// TestNeighIPv6LinkValueEndsWithTheLink verifies that the removal of a link
// drops its values. A link that takes the same index starts from the defaults.
func TestNeighIPv6LinkValueEndsWithTheLink(t *testing.T) {
	s := ethtoolStack(t, "lo", "veth")
	if err := s.SetLinkConfValue(2, NeighDirIPv6, "base_reachable_time_ms", 5000); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveInterface(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	s.linkConf.mu.RLock()
	_, kept := s.linkConf.values[2]
	s.linkConf.mu.RUnlock()
	if kept {
		t.Error("values of the removed link 2 are still in the store")
	}
	if err := s.Stack.CreateNICWithOptions(2, loopback.New(), stack.NICOptions{Name: "veth2"}); err != nil {
		t.Fatalf("CreateNICWithOptions(2): %v", err)
	}
	got, err := s.LinkConfValue(2, NeighDirIPv6, "base_reachable_time_ms", 30000)
	if err != nil || got != 30000 {
		t.Errorf("LinkConfValue(2, base_reachable_time_ms) = %d, %v, want 30000, nil", got, err)
	}
}
