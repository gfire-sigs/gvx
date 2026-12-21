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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// localRouteMessage builds "ip route add local 0.0.0.0/0 [dev OIF] [via GW] table 100".
func localRouteMessage(t *testing.T, msgType uint16, oif int32, gateway []byte) *nlmsg.Message {
	t.Helper()
	return buildRouteNetlinkMessage(t, msgType, linux.NLM_F_CREATE|linux.NLM_F_EXCL, linux.RouteMessage{
		Family:   linux.AF_INET,
		Protocol: linux.RTPROT_BOOT,
		Scope:    linux.RT_SCOPE_HOST,
		Type:     linux.RTN_LOCAL,
	}, func(m *nlmsg.Message) {
		tbl := primitive.Uint32(100)
		m.PutAttr(linux.RTA_TABLE, &tbl)
		if oif != 0 {
			o := primitive.Int32(oif)
			m.PutAttr(linux.RTA_OIF, &o)
		}
		if gateway != nil {
			m.PutAttr(linux.RTA_GATEWAY, primitive.AsByteSlice(gateway))
		}
	})
}

// istio-cni adds "local 0.0.0.0/0 dev lo table 100" to every ambient pod. It
// must be accepted, listed with its type and table, and deleted again.
func TestNewRouteAcceptsLocalRoute(t *testing.T) {
	ctx := context.Background()
	s := ethtoolStack(t, "lo", "veth", "bridge")
	const lo = 1

	if err := s.NewRoute(ctx, localRouteMessage(t, linux.RTM_NEWROUTE, lo, nil)); err != nil {
		t.Fatalf("NewRoute(local 0.0.0.0/0 dev lo table 100): %v", err)
	}
	found := false
	for _, rt := range s.RouteTable() {
		if rt.Table == 100 && rt.DstLen == 0 {
			found = true
			if rt.Type != linux.RTN_LOCAL || rt.OutputInterface != lo || rt.Scope != linux.RT_SCOPE_HOST {
				t.Errorf("listed route = type %d oif %d scope %d, want type %d oif %d scope %d", rt.Type, rt.OutputInterface, rt.Scope, linux.RTN_LOCAL, lo, linux.RT_SCOPE_HOST)
			}
		}
	}
	if !found {
		t.Fatalf("local route missing from the route table")
	}
	if err := s.RemoveRoute(ctx, localRouteMessage(t, linux.RTM_DELROUTE, lo, nil)); err != nil {
		t.Fatalf("RemoveRoute(local route): %v", err)
	}
}

// As fib_create_info() and fib_check_nh(): a local route needs a device and
// takes no gateway.
func TestNewRouteRejectsLocalRouteWithoutDeviceOrWithGateway(t *testing.T) {
	ctx := context.Background()
	s := ethtoolStack(t, "lo", "veth", "bridge")
	if got := s.NewRoute(ctx, localRouteMessage(t, linux.RTM_NEWROUTE, 0, nil)); got != syserr.ErrNoDevice {
		t.Errorf("NewRoute(local route without dev) = %v, want %v", got, syserr.ErrNoDevice)
	}
	if got := s.NewRoute(ctx, localRouteMessage(t, linux.RTM_NEWROUTE, 1, []byte{127, 0, 0, 2})); got != syserr.ErrInvalidArgument {
		t.Errorf("NewRoute(local route via gateway) = %v, want %v", got, syserr.ErrInvalidArgument)
	}
}
