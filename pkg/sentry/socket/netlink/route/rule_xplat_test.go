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

package route

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// ruleDumpRequest returns an RTM_GETRULE dump request whose body has bodyLen
// bytes, the first of which is the family.
func ruleDumpRequest(t *testing.T, family uint8, bodyLen int) *nlmsg.Message {
	t.Helper()
	buf := make([]byte, linux.NetlinkMessageHeaderSize+bodyLen)
	binary.NativeEndian.PutUint32(buf[0:], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:], linux.RTM_GETRULE)
	binary.NativeEndian.PutUint16(buf[6:], linux.NLM_F_REQUEST|linux.NLM_F_DUMP)
	if bodyLen > 0 {
		buf[linux.NetlinkMessageHeaderSize] = family
	}
	msg, _, ok := nlmsg.ParseMessage(buf)
	if !ok {
		t.Fatalf("ParseMessage failed")
	}
	return msg
}

// TestRuleDumpReadsOnlyTheFamily checks that a dump request with the body of
// struct rtgenmsg, which is one byte, works, as fib_nl_dumprule needs only the
// family. busybox "ip rule" and libnl send that body.
func TestRuleDumpReadsOnlyTheFamily(t *testing.T) {
	for _, tc := range []struct {
		name    string
		bodyLen int
		wantOK  bool
	}{
		{"no body", 0, false},
		{"rtgenmsg", 1, true},
		{"rtgenmsg with padding", 4, true},
		{"ifinfomsg", 16, true},
		{"fib_rule_hdr", 12, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, ok := parseRuleMessage(ruleDumpRequest(t, linux.AF_INET6, tc.bodyLen), false)
			if ok != tc.wantOK {
				t.Fatalf("parseRuleMessage ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && h.family != linux.AF_INET6 {
				t.Errorf("family = %d, want %d", h.family, linux.AF_INET6)
			}
		})
	}
}

func TestPutRuleFlagsForDumpAndNotifications(t *testing.T) {
	r := stack.PolicyRule{
		Priority:          5270,
		Action:            stack.RuleActionToTable,
		Table:             52,
		Mark:              0x80000,
		MarkMask:          0xff0000,
		Invert:            true,
		SuppressPrefixLen: -1,
	}

	// Dump replies set NLM_F_MULTI through ms.Multi.
	dumpMS := nlmsg.NewMessageSet(42, 7)
	dumpMS.Multi = true
	putRule(dumpMS, linux.RTM_NEWRULE, linux.AF_INET, r, nil)
	if len(dumpMS.Messages) != 1 {
		t.Fatalf("dump message count = %d, want 1", len(dumpMS.Messages))
	}
	dumpMsg, _, ok := nlmsg.ParseMessage(dumpMS.Messages[0].Finalize())
	if !ok {
		t.Fatalf("ParseMessage(dump) failed")
	}
	dh := dumpMsg.Header()
	if dh.Type != linux.RTM_NEWRULE || dh.Flags != linux.NLM_F_MULTI || dh.PortID != 42 || dh.Seq != 7 {
		t.Fatalf("dump hdr = %+v, want Type=RTM_NEWRULE Flags=NLM_F_MULTI PortID=42 Seq=7", dh)
	}

	// Multicast notifications clear NLM_F_MULTI and carry origin PortID and Seq.
	for _, typ := range []uint16{linux.RTM_NEWRULE, linux.RTM_DELRULE} {
		notifyMS := nlmsg.NewMessageSet(99, 13)
		putRule(notifyMS, typ, linux.AF_INET6, r, nil)
		if len(notifyMS.Messages) != 1 {
			t.Fatalf("notify(%d) message count = %d, want 1", typ, len(notifyMS.Messages))
		}
		nMsg, _, ok := nlmsg.ParseMessage(notifyMS.Messages[0].Finalize())
		if !ok {
			t.Fatalf("ParseMessage(notify %d) failed", typ)
		}
		nh := nMsg.Header()
		if nh.Type != typ || nh.Flags != 0 || nh.PortID != 99 || nh.Seq != 13 {
			t.Fatalf("notify(%d) hdr = %+v, want Type=%d Flags=0 PortID=99 Seq=13", typ, nh, typ)
		}
		h, attrs, ok := parseRuleMessage(nMsg, true)
		if !ok {
			t.Fatalf("parseRuleMessage(notify %d) failed", typ)
		}
		if h.family != linux.AF_INET6 || h.table != 52 || h.action != uint8(stack.RuleActionToTable) || h.flags != fibRuleInvert {
			t.Fatalf("notify(%d) fibRuleHdr = %+v, want AF_INET6 table=52 action=1 flags=%#x", typ, h, fibRuleInvert)
		}
		prioView := attrs[fraPriority]
		if prio, ok := prioView.Uint32(); !ok || prio != 5270 {
			t.Fatalf("notify(%d) FRA_PRIORITY = (%d, %v), want (5270, true)", typ, prio, ok)
		}
		markView := attrs[fraFwmark]
		if mark, ok := markView.Uint32(); !ok || mark != 0x80000 {
			t.Fatalf("notify(%d) FRA_FWMARK = (%#x, %v), want (0x80000, true)", typ, mark, ok)
		}
	}
}

// ruleTestFamilies lists the address families of the routing rule tests.
var ruleTestFamilies = []struct {
	name   string
	family uint8
}{
	{"AF_INET", linux.AF_INET},
	{"AF_INET6", linux.AF_INET6},
}

// newRuleTestStack returns a stack with the IPv4 and IPv6 rule tables. A rule
// does not need a network interface.
func newRuleTestStack(t *testing.T) *netstack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
	})
	t.Cleanup(s.Close)
	return &netstack.Stack{Stack: s}
}

// ruleTestGuest returns the guest flag of a rule request that runs on a kernel.
// The kernel runs an Android guest when android is true.
func ruleTestGuest(android bool) bool {
	k := &kernel.Kernel{}
	if android {
		k.SetAndroidGuest()
	}
	return ruleAndroidGuest(context.WithValue(context.Background(), kernel.CtxKernel, k))
}

// uidRangeValue returns the value of FRA_UID_RANGE, which is struct
// fib_rule_uid_range, for the range start-end. Both u32 fields use the host
// byte order.
func uidRangeValue(start, end uint32) nlmsg.BytesView {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint32(b[0:], start)
	binary.NativeEndian.PutUint32(b[4:], end)
	return b
}

// uint32Value returns a u32 attribute value in the host byte order.
func uint32Value(v uint32) nlmsg.BytesView {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

// uidRangeRule returns the attributes of a rule from lo to eth0 that looks up
// table 1002 at priority 11000. The rule has the FRA_UID_RANGE value uid.
func uidRangeRule(uid nlmsg.BytesView) map[uint16]nlmsg.BytesView {
	return map[uint16]nlmsg.BytesView{
		fraPriority: uint32Value(11000),
		fraTable:    uint32Value(1002),
		fraIifname:  nlmsg.BytesView("lo\x00"),
		fraOifname:  nlmsg.BytesView("eth0\x00"),
		fraUIDRange: uid,
	}
}

// rulesOfTable1002 returns the rules of the family that look up table 1002, the
// table of the tests. The stack also holds its default rules, which it skips.
func rulesOfTable1002(st *netstack.Stack, family uint8) []stack.PolicyRule {
	proto, _ := ruleProtocol(family)
	var rules []stack.PolicyRule
	for _, r := range st.Stack.Rules(proto) {
		if r.Table == 1002 {
			rules = append(rules, r)
		}
	}
	return rules
}

// addTable1002Rule adds the rule of uidRangeRule without FRA_UID_RANGE to the
// stack. The test adds it directly, so the stack holds it before the request.
func addTable1002Rule(t *testing.T, st *netstack.Stack, family uint8) {
	t.Helper()
	proto, _ := ruleProtocol(family)
	if err := st.Stack.AddRule(proto, stack.PolicyRule{
		Action:     stack.RuleActionToTable,
		Table:      1002,
		Priority:   11000,
		InputName:  "lo",
		OutputName: "eth0",
	}, stack.RuleInsert{}); err != nil {
		t.Fatalf("AddRule = %v, want nil", err)
	}
}

// TestRuleUIDRangeGuestFlagComesFromKernel verifies that the guest flag of a
// rule request is the Android flag of the kernel in its context. A context
// without a kernel gives a guest without Android.
func TestRuleUIDRangeGuestFlagComesFromKernel(t *testing.T) {
	androidKernel := &kernel.Kernel{}
	androidKernel.SetAndroidGuest()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{"Android kernel", context.WithValue(context.Background(), kernel.CtxKernel, androidKernel), true},
		{"other kernel", context.WithValue(context.Background(), kernel.CtxKernel, &kernel.Kernel{}), false},
		{"no kernel", context.Background(), false},
	} {
		if got := ruleAndroidGuest(tc.ctx); got != tc.want {
			t.Errorf("%s: ruleAndroidGuest = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestRuleUIDRangeZeroIsAcceptedOnAndroid adds a rule with the UID range 0-0
// on an Android guest, verifies its other attributes and its dump, and deletes
// it with the same range. The rule applies to every UID, so the stack ignores
// the range.
func TestRuleUIDRangeZeroIsAcceptedOnAndroid(t *testing.T) {
	for _, fam := range ruleTestFamilies {
		t.Run(fam.name, func(t *testing.T) {
			st := newRuleTestStack(t)
			h := fibRuleHdr{family: fam.family, action: uint8(stack.RuleActionToTable)}
			android := ruleTestGuest(true)
			if _, err := newRule(st, linux.NLM_F_CREATE|linux.NLM_F_EXCL, h, uidRangeRule(uidRangeValue(0, 0)), android); err != nil {
				t.Fatalf("newRule with UID range 0-0 = %v, want nil", err)
			}
			rules := rulesOfTable1002(st, fam.family)
			if len(rules) != 1 {
				t.Fatalf("rules of table 1002 after the add = %d, want 1", len(rules))
			}
			if r := rules[0]; r.Priority != 11000 || r.InputName != "lo" || r.OutputName != "eth0" {
				t.Errorf("rule = priority %d, iif %q, oif %q; want 11000, lo, eth0", r.Priority, r.InputName, r.OutputName)
			}

			ms := nlmsg.NewMessageSet(0, 0)
			(&Protocol{}).dumpRules(st, fam.family, ms)
			inDump := 0
			for _, m := range ms.Messages {
				_, attrs, ok := parseRuleMessage(m, true)
				if !ok {
					t.Fatal("parseRuleMessage of the dump failed")
				}
				// The dump has no FRA_UID_RANGE. This is a known limit: the
				// rule engine has no UID field.
				if _, has := attrs[fraUIDRange]; has {
					t.Error("dump has FRA_UID_RANGE, want no UID attribute")
				}
				table := attrs[fraTable]
				if v, ok := table.Uint32(); ok && v == 1002 {
					inDump++
				}
			}
			if inDump != 1 {
				t.Errorf("dump has %d rules of table 1002, want 1", inDump)
			}

			if _, err := deleteRule(st, h, uidRangeRule(uidRangeValue(0, 0)), android); err != nil {
				t.Fatalf("deleteRule with UID range 0-0 = %v, want nil", err)
			}
			if n := len(rulesOfTable1002(st, fam.family)); n != 0 {
				t.Errorf("rules of table 1002 after the delete = %d, want 0", n)
			}
		})
	}
}

// TestRuleUIDRangeZeroIsRefusedOnOtherGuests verifies that a guest without
// Android keeps EOPNOTSUPP for the range 0-0, for an add and for a delete.
// Neither request changes the rules of the stack.
func TestRuleUIDRangeZeroIsRefusedOnOtherGuests(t *testing.T) {
	android := ruleTestGuest(false)
	for _, fam := range ruleTestFamilies {
		t.Run(fam.name, func(t *testing.T) {
			h := fibRuleHdr{family: fam.family, action: uint8(stack.RuleActionToTable)}
			zeroRange := uidRangeRule(uidRangeValue(0, 0))

			st := newRuleTestStack(t)
			if _, err := newRule(st, linux.NLM_F_CREATE, h, zeroRange, android); err != syserr.ErrNotSupported {
				t.Fatalf("newRule with UID range 0-0 on a guest without Android = %v, want EOPNOTSUPP", err)
			}
			if n := len(rulesOfTable1002(st, fam.family)); n != 0 {
				t.Fatalf("rules of table 1002 after the add = %d, want 0", n)
			}

			st = newRuleTestStack(t)
			addTable1002Rule(t, st, fam.family)
			if _, err := deleteRule(st, h, zeroRange, android); err != syserr.ErrNotSupported {
				t.Fatalf("deleteRule with UID range 0-0 on a guest without Android = %v, want EOPNOTSUPP", err)
			}
			if n := len(rulesOfTable1002(st, fam.family)); n != 1 {
				t.Errorf("rules of table 1002 after the delete = %d, want 1", n)
			}
		})
	}
}

// TestRuleUIDRangeOtherRangesKeepEOPNOTSUPP verifies that a range other than 0-0
// fails with EOPNOTSUPP on an Android guest, for an add and for a delete.
// Neither request changes the rule that the stack already holds.
func TestRuleUIDRangeOtherRangesKeepEOPNOTSUPP(t *testing.T) {
	android := ruleTestGuest(true)
	for _, tc := range []struct {
		name       string
		start, end uint32
	}{
		{"0-1", 0, 1},
		{"10000-10999", 10000, 10999},
	} {
		for _, fam := range ruleTestFamilies {
			t.Run(tc.name+" "+fam.name, func(t *testing.T) {
				st := newRuleTestStack(t)
				h := fibRuleHdr{family: fam.family, action: uint8(stack.RuleActionToTable)}
				addTable1002Rule(t, st, fam.family)
				other := uidRangeRule(uidRangeValue(tc.start, tc.end))
				if _, err := newRule(st, linux.NLM_F_CREATE, h, other, android); err != syserr.ErrNotSupported {
					t.Fatalf("newRule with UID range %s = %v, want EOPNOTSUPP", tc.name, err)
				}
				if n := len(rulesOfTable1002(st, fam.family)); n != 1 {
					t.Fatalf("rules of table 1002 after the add = %d, want 1", n)
				}
				if _, err := deleteRule(st, h, other, android); err != syserr.ErrNotSupported {
					t.Fatalf("deleteRule with UID range %s = %v, want EOPNOTSUPP", tc.name, err)
				}
				if n := len(rulesOfTable1002(st, fam.family)); n != 1 {
					t.Errorf("rules of table 1002 after the delete = %d, want 1", n)
				}
			})
		}
	}
}

// TestRuleUIDRangeMalformedValueIsInvalid verifies that a FRA_UID_RANGE value
// with another length than 8 bytes, or with start above end, fails with EINVAL
// on every guest, for an add and for a delete. An add then adds no rule.
func TestRuleUIDRangeMalformedValueIsInvalid(t *testing.T) {
	for _, guest := range []struct {
		name    string
		android bool
	}{
		{"Android", true},
		{"other guest", false},
	} {
		for _, tc := range []struct {
			name  string
			value nlmsg.BytesView
		}{
			{"length 0", nlmsg.BytesView{}},
			{"length 4", nlmsg.BytesView{0, 0, 0, 0}},
			{"length 12", make(nlmsg.BytesView, 12)},
			{"start above end", uidRangeValue(1, 0)},
		} {
			for _, fam := range ruleTestFamilies {
				t.Run(guest.name+" "+tc.name+" "+fam.name, func(t *testing.T) {
					st := newRuleTestStack(t)
					h := fibRuleHdr{family: fam.family, action: uint8(stack.RuleActionToTable)}
					android := ruleTestGuest(guest.android)
					if _, err := newRule(st, linux.NLM_F_CREATE, h, uidRangeRule(tc.value), android); err != syserr.ErrInvalidArgument {
						t.Fatalf("newRule = %v, want EINVAL", err)
					}
					if n := len(rulesOfTable1002(st, fam.family)); n != 0 {
						t.Fatalf("rules of table 1002 after the add = %d, want 0", n)
					}
					if _, err := deleteRule(st, h, uidRangeRule(tc.value), android); err != syserr.ErrInvalidArgument {
						t.Errorf("deleteRule = %v, want EINVAL", err)
					}
				})
			}
		}
	}
}

// TestRuleAttributeErrnoIsStable verifies that a request with two bad attributes
// gives one errno in every run. The attributes are read in type order, so
// FRA_UID_RANGE (20) decides before FRA_IPPROTO (22).
func TestRuleAttributeErrnoIsStable(t *testing.T) {
	const runs = 200
	h := fibRuleHdr{family: linux.AF_INET}
	for _, android := range []bool{false, true} {
		counts := make(map[*syserr.Error]int)
		for range runs {
			attrs := map[uint16]nlmsg.BytesView{
				fraUIDRange: make(nlmsg.BytesView, 4),
				fraIPProto:  {linux.IPPROTO_TCP},
			}
			_, err := readRuleAttrs(h, dropRootUIDRange(attrs, android))
			counts[err]++
		}
		if len(counts) != 1 || counts[syserr.ErrInvalidArgument] != runs {
			t.Errorf("android=%v: errno over %d runs = %v, want EINVAL in every run", android, runs, counts)
		}
	}
}
