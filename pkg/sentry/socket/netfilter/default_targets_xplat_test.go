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

package netfilter

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func tableNameFor(name string) linux.TableName {
	var tn linux.TableName
	copy(tn[:], name)
	return tn
}

func assertEntries4Equal(t *testing.T, table string, gotE linux.KernelIPTGetEntries, gotI linux.IPTGetinfo, wantE linux.KernelIPTGetEntries, wantI linux.IPTGetinfo) {
	t.Helper()
	if gotI != wantI {
		t.Fatalf("%s IPv4 info = %+v, want %+v", table, gotI, wantI)
	}
	if gotE.Name != wantE.Name || gotE.Size != wantE.Size || len(gotE.Entrytable) != len(wantE.Entrytable) {
		t.Fatalf("%s IPv4 entries header = (name=%q size=%d len=%d), want (name=%q size=%d len=%d)",
			table, gotE.Name.String(), gotE.Size, len(gotE.Entrytable),
			wantE.Name.String(), wantE.Size, len(wantE.Entrytable))
	}
	for i := range gotE.Entrytable {
		if gotE.Entrytable[i].Entry != wantE.Entrytable[i].Entry {
			t.Fatalf("%s IPv4 entry[%d] = %+v, want %+v", table, i, gotE.Entrytable[i].Entry, wantE.Entrytable[i].Entry)
		}
		if !bytes.Equal(gotE.Entrytable[i].Elems, wantE.Entrytable[i].Elems) {
			t.Fatalf("%s IPv4 entry[%d].Elems = %x, want %x", table, i, gotE.Entrytable[i].Elems, wantE.Entrytable[i].Elems)
		}
	}
}

func assertEntries6Equal(t *testing.T, table string, gotE linux.KernelIP6TGetEntries, gotI linux.IPTGetinfo, wantE linux.KernelIP6TGetEntries, wantI linux.IPTGetinfo) {
	t.Helper()
	if gotI != wantI {
		t.Fatalf("%s IPv6 info = %+v, want %+v", table, gotI, wantI)
	}
	if gotE.Name != wantE.Name || gotE.Size != wantE.Size || len(gotE.Entrytable) != len(wantE.Entrytable) {
		t.Fatalf("%s IPv6 entries header = (name=%q size=%d len=%d), want (name=%q size=%d len=%d)",
			table, gotE.Name.String(), gotE.Size, len(gotE.Entrytable),
			wantE.Name.String(), wantE.Size, len(wantE.Entrytable))
	}
	for i := range gotE.Entrytable {
		if gotE.Entrytable[i].Entry != wantE.Entrytable[i].Entry {
			t.Fatalf("%s IPv6 entry[%d] = %+v, want %+v", table, i, gotE.Entrytable[i].Entry, wantE.Entrytable[i].Entry)
		}
		if !bytes.Equal(gotE.Entrytable[i].Elems, wantE.Entrytable[i].Elems) {
			t.Fatalf("%s IPv6 entry[%d].Elems = %x, want %x", table, i, gotE.Entrytable[i].Elems, wantE.Entrytable[i].Elems)
		}
	}
}

func TestRawDefaultTablesMarshalMatchesDefaultLinuxTables(t *testing.T) {
	rawTables := stack.DefaultTables(faketime.NewManualClock(), rand.New(rand.NewSource(1)))
	wrappedTables := DefaultLinuxTables(faketime.NewManualClock(), rand.New(rand.NewSource(1)))

	tables := []struct {
		name string
		id   stack.TableID
	}{
		{name: filterTable, id: stack.FilterID},
		{name: natTable, id: stack.NATID},
		{name: mangleTable, id: stack.MangleID},
		{name: rawTable, id: stack.RawID},
	}

	for _, tc := range tables {
		tn := tableNameFor(tc.name)
		t.Run(tc.name+"/ipv4", func(t *testing.T) {
			gotE, gotI := getEntries4(rawTables.GetTable(tc.id, false), tn)
			wantE, wantI := getEntries4(wrappedTables.GetTable(tc.id, false), tn)
			assertEntries4Equal(t, tc.name, gotE, gotI, wantE, wantI)
		})
		t.Run(tc.name+"/ipv6", func(t *testing.T) {
			gotE, gotI := getEntries6(rawTables.GetTable(tc.id, true), tn)
			wantE, wantI := getEntries6(wrappedTables.GetTable(tc.id, true), tn)
			assertEntries6Equal(t, tc.name, gotE, gotI, wantE, wantI)
		})
	}
}

func TestRestoredRawStackConvertNetstackToBinary(t *testing.T) {
	clock := faketime.NewManualClock()
	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		Clock:            clock,
	})
	t.Cleanup(stk.Destroy)

	stk.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &stk); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored *stack.Stack
	if _, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	t.Cleanup(restored.Destroy)

	// Calling Restore on a raw *stack.Stack populates tables via
	// prepareRestoreLocked() with stack.DefaultTables.
	restored.Restore()

	wantTables := DefaultLinuxTables(faketime.NewManualClock(), rand.New(rand.NewSource(1)))
	for _, tc := range []struct {
		name string
		id   stack.TableID
	}{
		{name: filterTable, id: stack.FilterID},
		{name: natTable, id: stack.NATID},
		{name: mangleTable, id: stack.MangleID},
		{name: rawTable, id: stack.RawID},
	} {
		tn := tableNameFor(tc.name)
		gotE4, gotI4, err := convertNetstackToBinary4(restored, tn)
		if err != nil {
			t.Fatalf("convertNetstackToBinary4(%s): %v", tc.name, err)
		}
		wantE4, wantI4 := getEntries4(wantTables.GetTable(tc.id, false), tn)
		assertEntries4Equal(t, tc.name, gotE4, gotI4, wantE4, wantI4)

		gotE6, gotI6, err := convertNetstackToBinary6(restored, tn)
		if err != nil {
			t.Fatalf("convertNetstackToBinary6(%s): %v", tc.name, err)
		}
		wantE6, wantI6 := getEntries6(wantTables.GetTable(tc.id, true), tn)
		assertEntries6Equal(t, tc.name, gotE6, gotI6, wantE6, wantI6)
	}
}

func TestMarshalTargetForWireNegativeCases(t *testing.T) {
	capturePanic := func(fn func()) (recovered any) {
		defer func() {
			recovered = recover()
		}()
		fn()
		return nil
	}

	cases := []struct {
		name       string
		tgt        stack.Target
		wantSubstr string
	}{
		{
			name:       "untyped nil",
			tgt:        nil,
			wantSubstr: "interface is nil, not netfilter.target",
		},
		{
			name:       "typed nil AcceptTarget",
			tgt:        (*stack.AcceptTarget)(nil),
			wantSubstr: "*stack.AcceptTarget is not netfilter.target",
		},
		{
			name:       "typed nil ErrorTarget",
			tgt:        (*stack.ErrorTarget)(nil),
			wantSubstr: "*stack.ErrorTarget is not netfilter.target",
		},
		{
			name:       "AcceptTarget zero protocol",
			tgt:        &stack.AcceptTarget{NetworkProtocol: 0},
			wantSubstr: "*stack.AcceptTarget is not netfilter.target",
		},
		{
			name:       "AcceptTarget non-IP protocol",
			tgt:        &stack.AcceptTarget{NetworkProtocol: tcpip.NetworkProtocolNumber(0x9999)},
			wantSubstr: "*stack.AcceptTarget is not netfilter.target",
		},
		{
			name:       "ErrorTarget zero protocol",
			tgt:        &stack.ErrorTarget{NetworkProtocol: 0},
			wantSubstr: "*stack.ErrorTarget is not netfilter.target",
		},
		{
			name:       "ErrorTarget non-IP protocol",
			tgt:        &stack.ErrorTarget{NetworkProtocol: tcpip.NetworkProtocolNumber(0x9999)},
			wantSubstr: "*stack.ErrorTarget is not netfilter.target",
		},
		{
			name:       "non-default raw DropTarget",
			tgt:        &stack.DropTarget{NetworkProtocol: header.IPv4ProtocolNumber},
			wantSubstr: "*stack.DropTarget is not netfilter.target",
		},
		{
			name:       "typed nil GotoTarget",
			tgt:        (*GotoTarget)(nil),
			wantSubstr: "cannot marshal a nil GotoTarget",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := capturePanic(func() {
				_ = marshalTargetForWire(tc.tgt)
			})
			if r == nil {
				t.Fatalf("marshalTargetForWire(%#v) did not panic", tc.tgt)
			}
			msg := fmt.Sprint(r)
			if !strings.Contains(msg, tc.wantSubstr) {
				t.Fatalf("panic = %q, want substring %q", msg, tc.wantSubstr)
			}
		})
	}
}
