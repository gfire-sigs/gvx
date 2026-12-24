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
	"bytes"
	stdcontext "context"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

type savedRootChildNSBundle struct {
	RootNS  *inet.Namespace
	ChildNS *inet.Namespace
	Clock   *faketime.ManualClock
}

func (*savedRootChildNSBundle) StateTypeName() string {
	return "pkg/sentry/socket/netstack.savedRootChildNSBundle"
}

func (*savedRootChildNSBundle) StateFields() []string {
	return []string{"RootNS", "ChildNS", "Clock"}
}

func (b *savedRootChildNSBundle) StateSave(sink state.Sink) {
	sink.Save(0, &b.RootNS)
	sink.Save(1, &b.ChildNS)
	sink.Save(2, &b.Clock)
}

func (b *savedRootChildNSBundle) StateLoad(_ stdcontext.Context, src state.Source) {
	src.Load(0, &b.RootNS)
	src.Load(1, &b.ChildNS)
	src.Load(2, &b.Clock)
}

func init() {
	state.RegisterNoHooks((*savedRootChildNSBundle)(nil))
}

func newTestNetstackWithClock(clock *faketime.ManualClock, id uint64) *Stack {
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
		RawFactory:      &raw.EndpointFactory{},
		Clock:           clock,
		HandleLocal:     true,
		DefaultIPTables: netfilter.DefaultLinuxTables,
	})
	return NewStack(st, id)
}

func assertNoRawDefaultTargets(t *testing.T, label string, it *stack.IPTables) {
	t.Helper()
	if it == nil {
		t.Fatalf("%s: IPTables() = nil", label)
	}
	count := 0
	it.VisitTargets(func(tgt stack.Target) stack.Target {
		count++
		switch tgt.(type) {
		case *stack.AcceptTarget, *stack.ErrorTarget, *stack.DropTarget, *stack.ReturnTarget, *stack.UserChainTarget:
			t.Errorf("%s: found unwrapped raw target %T", label, tgt)
		}
		return tgt
	})
	if count == 0 {
		t.Fatalf("%s: IPTables has 0 targets", label)
	}
}

func buildDefaultReplaceBlob(name string, table stack.Table, ipv6 bool) []byte {
	entrySize := uint32(linux.SizeOfIPTEntry)
	if ipv6 {
		entrySize = uint32(linux.SizeOfIP6TEntry)
	}
	stdEntrySize := entrySize + uint32(linux.SizeOfXTStandardTarget)
	errEntrySize := entrySize + uint32(linux.SizeOfXTErrorTarget)

	var replace linux.IPTReplace
	copy(replace.Name[:], name)
	replace.ValidHooks = table.ValidHooks()
	replace.NumEntries = uint32(len(table.Rules))
	replace.NumCounters = replace.NumEntries

	var entriesBuf []byte
	var offset uint32
	for ruleIdx := range table.Rules {
		for hook, idx := range table.BuiltinChains {
			if idx == ruleIdx {
				replace.HookEntry[hook] = offset
			}
		}
		for hook, idx := range table.Underflows {
			if idx == ruleIdx {
				replace.Underflow[hook] = offset
			}
		}

		isLast := ruleIdx == len(table.Rules)-1
		var nextOff uint16
		var targetBytes []byte
		if isLast {
			nextOff = uint16(errEntrySize)
			xt := linux.XTErrorTarget{
				Target: linux.XTEntryTarget{
					TargetSize: linux.SizeOfXTErrorTarget,
				},
			}
			copy(xt.Target.Name[:], netfilter.ErrorTargetName)
			copy(xt.Name[:], netfilter.ErrorTargetName)
			targetBytes = make([]byte, linux.SizeOfXTErrorTarget)
			xt.MarshalUnsafe(targetBytes)
		} else {
			nextOff = uint16(stdEntrySize)
			xt := linux.XTStandardTarget{
				Target: linux.XTEntryTarget{
					TargetSize: linux.SizeOfXTStandardTarget,
				},
				Verdict: -linux.NF_ACCEPT - 1,
			}
			targetBytes = make([]byte, linux.SizeOfXTStandardTarget)
			xt.MarshalUnsafe(targetBytes)
		}

		if ipv6 {
			entry := linux.IP6TEntry{
				TargetOffset: uint16(entrySize),
				NextOffset:   nextOff,
			}
			hdr := make([]byte, linux.SizeOfIP6TEntry)
			entry.MarshalUnsafe(hdr)
			entriesBuf = append(entriesBuf, hdr...)
		} else {
			entry := linux.IPTEntry{
				TargetOffset: uint16(entrySize),
				NextOffset:   nextOff,
			}
			hdr := make([]byte, linux.SizeOfIPTEntry)
			entry.MarshalUnsafe(hdr)
			entriesBuf = append(entriesBuf, hdr...)
		}
		entriesBuf = append(entriesBuf, targetBytes...)
		offset += uint32(nextOff)
	}
	replace.Size = offset

	out := make([]byte, linux.SizeOfIPTReplace, linux.SizeOfIPTReplace+len(entriesBuf))
	replace.MarshalBytes(out)
	return append(out, entriesBuf...)
}

func assertDefaultSetEntriesKeepsUnmodified(t *testing.T, label string, st *stack.Stack) {
	t.Helper()
	tables := []struct {
		name string
		id   stack.TableID
	}{
		{name: "filter", id: stack.FilterID},
		{name: "nat", id: stack.NATID},
		{name: "mangle", id: stack.MangleID},
		{name: "raw", id: stack.RawID},
	}
	for _, isV6 := range []bool{false, true} {
		for _, tc := range tables {
			blob := buildDefaultReplaceBlob(tc.name, st.IPTables().GetTable(tc.id, isV6), isV6)
			if err := netfilter.SetEntries(nil, st, blob, isV6); err != nil {
				t.Fatalf("%s SetEntries(%s, ipv6=%v): %v", label, tc.name, isV6, err)
			}
			if st.IPTables().Modified() {
				t.Fatalf("%s SetEntries(%s, ipv6=%v) flipped IPTables.Modified() to true on no-op default install", label, tc.name, isV6)
			}
		}
	}
}

func TestRestoredRootAndChildStacksHaveWrappedLinuxIPTables(t *testing.T) {
	prevGraph := state.GraphEngineEnabled()
	defer state.EnableGraphEngine(prevGraph)

	for _, useGraph := range []bool{true, false} {
		name := "legacy-state"
		if useGraph {
			name = "graph-state"
		}
		t.Run(name, func(t *testing.T) {
			state.EnableGraphEngine(useGraph)
			ctx := context.Background()
			clock := faketime.NewManualClock()
			userNS := auth.NewRootUserNamespace()

			rootStack := newTestNetstackWithClock(clock, 1)
			rootNS := inet.NewRootNamespace(rootStack, NewStackCreator(rootStack), userNS)
			defer rootNS.Destroy(ctx)

			childNS := inet.NewNamespace(rootNS, userNS)
			defer childNS.Destroy(ctx)

			rootStack.SetRemoveConf(true)
			rootStack.Pause()
			orig := savedRootChildNSBundle{
				RootNS:  rootNS,
				ChildNS: childNS,
				Clock:   clock,
			}
			var buf bytes.Buffer
			if _, err := state.Save(ctx, &buf, &orig); err != nil {
				rootStack.Resume()
				t.Fatalf("state.Save: %v", err)
			}
			rootStack.Resume()

			var restored savedRootChildNSBundle
			if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			defer restored.ChildNS.Destroy(ctx)
			defer restored.RootNS.Destroy(ctx)

			// Simulate gvx.Restore: root calls ResetConfig then Restore (which
			// restores child namespaces without calling ResetConfig on them).
			restoredRoot := restored.RootNS.Stack().(*Stack)
			restoredChild := restored.ChildNS.Stack().(*Stack)
			restoredRoot.ResetConfig()
			restoredRoot.Restore()

			assertNoRawDefaultTargets(t, "restored root", restoredRoot.Stack.IPTables())
			assertNoRawDefaultTargets(t, "restored child", restoredChild.Stack.IPTables())

			assertDefaultSetEntriesKeepsUnmodified(t, "restored root", restoredRoot.Stack)
			assertDefaultSetEntriesKeepsUnmodified(t, "restored child", restoredChild.Stack)

			// Verify a mutating install arms the conntrack reaper on the live
			// restored clock without panicking on a nil clock or leaking host timers.
			for _, item := range []struct {
				label string
				st    *stack.Stack
			}{
				{label: "restored root", st: restoredRoot.Stack},
				{label: "restored child", st: restoredChild.Stack},
			} {
				it := item.st.IPTables()
				it.ForceReplaceTable(stack.FilterID, it.GetTable(stack.FilterID, false), false)
				if !it.Modified() {
					t.Fatalf("%s: IPTables.Modified() = false after ForceReplaceTable", item.label)
				}
			}
			restored.Clock.Advance(6 * time.Second)
		})
	}
}

func TestRestoredStackCreatorUsesWrappedLinuxIPTables(t *testing.T) {
	clock := faketime.NewManualClock()
	root := newTestNetstackWithClock(clock, 1)
	defer root.Destroy()

	created, err := NewStackCreator(root).CreateStack()
	if err != nil {
		t.Fatalf("CreateStack: %v", err)
	}
	defer created.Destroy()

	child := created.(*Stack)
	assertNoRawDefaultTargets(t, "restoredStackCreator", child.Stack.IPTables())
	assertDefaultSetEntriesKeepsUnmodified(t, "restoredStackCreator", child.Stack)
}
