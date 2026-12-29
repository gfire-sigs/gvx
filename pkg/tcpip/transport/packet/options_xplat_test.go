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

package packet

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

func newTestEndpoint(t *testing.T, s *stack.Stack) *endpoint {
	t.Helper()
	ep := NewEndpoint(s, false /* cooked */, header.IPv4ProtocolNumber, &waiter.Queue{})
	t.Cleanup(ep.Close)
	return ep.(*endpoint)
}

// TestFanoutPerStack checks that two sandboxes in one process share neither
// fanout groups nor the identifiers that the kernel chooses.
func TestFanoutPerStack(t *testing.T) {
	const unique = fanoutUniqueID << 16
	first, second := stack.New(stack.Options{}), stack.New(stack.Options{})
	t.Cleanup(first.Destroy)
	t.Cleanup(second.Destroy)

	a, b, other := newTestEndpoint(t, first), newTestEndpoint(t, first), newTestEndpoint(t, second)
	for _, ep := range []*endpoint{a, b, other} {
		if err := ep.JoinFanout(unique); err != nil {
			t.Fatalf("JoinFanout: %v", err)
		}
	}
	if a.Fanout() == b.Fanout() {
		t.Errorf("two groups of a stack have the identifier %d", a.Fanout())
	}
	if other.Fanout() != a.Fanout() {
		t.Errorf("the first identifier of the second stack is %d, want %d as in the first", other.Fanout(), a.Fanout())
	}

	const group = 7
	one, two, elsewhere := newTestEndpoint(t, first), newTestEndpoint(t, first), newTestEndpoint(t, second)
	if err := one.JoinFanout(group); err != nil {
		t.Fatalf("JoinFanout: %v", err)
	}
	if err := two.JoinFanout(group); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("a second member: got %v, want ENOSPC", err)
	}
	if err := elsewhere.JoinFanout(group); err != nil {
		t.Errorf("the same group in another stack: %v", err)
	}
	one.Close()
	if err := two.JoinFanout(group); err != nil {
		t.Errorf("after the member left: %v", err)
	}
}
