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

package nftables

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// rejectOp corresponds to the reject expression. It drops a packet and
// answers its sender with an ICMP error or a TCP reset.
type rejectOp struct {
	rejectType uint32
	icmpCode   uint8
}

var _ operation = (*rejectOp)(nil)

// rejectIPv4Codes maps codes of an ICMPv4 destination unreachable message to
// the errors that the IPv4 stack can send.
var rejectIPv4Codes = map[uint8]stack.RejectIPv4WithICMPType{
	0:  stack.RejectIPv4WithICMPNetUnreachable,
	1:  stack.RejectIPv4WithICMPHostUnreachable,
	3:  stack.RejectIPv4WithICMPPortUnreachable,
	9:  stack.RejectIPv4WithICMPNetProhibited,
	10: stack.RejectIPv4WithICMPHostProhibited,
	13: stack.RejectIPv4WithICMPAdminProhibited,
}

// rejectIPv6Codes maps codes of an ICMPv6 destination unreachable message to
// the errors that the IPv6 stack can send.
var rejectIPv6Codes = map[uint8]stack.RejectIPv6WithICMPType{
	0: stack.RejectIPv6WithICMPNoRoute,
	1: stack.RejectIPv6WithICMPAdminProhibited,
	3: stack.RejectIPv6WithICMPAddrUnreachable,
	4: stack.RejectIPv6WithICMPPortUnreachable,
}

// rejectICMPXCodes maps the family-independent codes to the ICMPv4 and ICMPv6
// codes. Ref: net/netfilter/nft_reject.c:icmp_code_v4 and icmp_code_v6
var rejectICMPXCodes = [...]struct{ v4, v6 uint8 }{
	linux.NFT_REJECT_ICMPX_NO_ROUTE:         {0, 0},
	linux.NFT_REJECT_ICMPX_PORT_UNREACH:     {3, 4},
	linux.NFT_REJECT_ICMPX_HOST_UNREACH:     {1, 3},
	linux.NFT_REJECT_ICMPX_ADMIN_PROHIBITED: {13, 1},
}

// rejectHooks maps the hooks where Linux accepts the expression.
// Ref: net/netfilter/nft_reject.c:nft_reject_validate()
var rejectHooks = map[stack.NFHook]stack.Hook{
	stack.NFPrerouting: stack.Prerouting,
	stack.NFInput:      stack.Input,
	stack.NFForward:    stack.Forward,
	stack.NFOutput:     stack.Output,
}

// evaluate implements operation.evaluate. An answer that cannot be sent leaves
// the packet dropped, as in Linux.
func (r *rejectOp) evaluate(regs *registerSet, evalCtx opEvalCtx) {
	regs.verdict.Code = VC(linux.NF_DROP)
	pkt := evalCtx.pkt
	hook, ok := rejectHooks[evalCtx.hook]
	if !ok {
		return
	}
	proto := evalCtx.nftState.stack.NetworkProtocolInstance(pkt.NetworkProtocolNumber)
	code4, code6 := r.icmpCode, r.icmpCode
	if r.rejectType == linux.NFT_REJECT_ICMPX_UNREACH {
		code4, code6 = rejectICMPXCodes[r.icmpCode].v4, rejectICMPXCodes[r.icmpCode].v6
	}
	switch pkt.NetworkProtocolNumber {
	case header.IPv4ProtocolNumber:
		with, ok := rejectIPv4Codes[code4]
		if r.rejectType == linux.NFT_REJECT_TCP_RST {
			with, ok = stack.RejectIPv4WithTCPReset, true
		}
		if handler, isHandler := proto.(stack.RejectIPv4WithHandler); ok && isHandler {
			_ = handler.SendRejectionError(pkt, with, hook)
		}
	case header.IPv6ProtocolNumber:
		with, ok := rejectIPv6Codes[code6]
		if r.rejectType == linux.NFT_REJECT_TCP_RST {
			with, ok = stack.RejectIPv6WithTCPReset, true
		}
		if handler, isHandler := proto.(stack.RejectIPv6WithHandler); ok && isHandler {
			_ = handler.SendRejectionError(pkt, with, hook)
		}
	}
}

// GetExprName implements operation.GetExprName.
func (r *rejectOp) GetExprName() string { return OpTypeReject.String() }

// deepCopy implements operation.deepCopy.
func (r *rejectOp) deepCopy() operation {
	opCopy := *r
	return &opCopy
}

// updateReferences implements operation.updateReferences.
func (r *rejectOp) updateReferences(table *Table, sourceTable *Table, sourceOp operation) {}

// destroy implements operation.destroy.
func (r *rejectOp) destroy() {}

// Dump implements operation.Dump.
func (r *rejectOp) Dump() ([]byte, *syserr.AnnotatedError) {
	msg := &nlmsg.Message{}
	msg.PutAttr(linux.NFTA_REJECT_TYPE, nlmsg.PutU32(nlmsg.HostToNetU32(r.rejectType)))
	if r.rejectType != linux.NFT_REJECT_TCP_RST {
		code := nlmsg.PutU8(r.icmpCode)
		msg.PutAttr(linux.NFTA_REJECT_ICMP_CODE, code)
	}
	return msg.Buffer(), nil
}

// checkCompatibility implements operation.checkCompatibility.
func (r *rejectOp) checkCompatibility(cCtx *opCompatCtx) *syserr.AnnotatedError {
	chain := cCtx.chain
	if !chain.IsBaseChain() {
		return nil
	}
	if _, ok := rejectHooks[chain.baseChainInfo.Hook]; !ok {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "reject expression is not valid in this hook")
	}
	return nil
}

// Ref: net/netfilter/nft_reject.c:nft_reject_policy
var rejectAttrPolicy = []NlaPolicy{
	linux.NFTA_REJECT_TYPE:      {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
	linux.NFTA_REJECT_ICMP_CODE: {nlaType: linux.NLA_U8},
}

// initRejectOp parses a reject expression. It refuses a code that the stack
// cannot send, so that a rule never answers with another error than it names.
// Ref: net/netfilter/nft_reject.c:nft_reject_init()
func initRejectOp(tab *Table, exprInfo ExprInfo) (*rejectOp, *syserr.AnnotatedError) {
	attrs, err := NfParseWithOpts(exprInfo.ExprData, &NfParseOpts{Policy: rejectAttrPolicy})
	if err != nil {
		return nil, err
	}
	family := tab.GetAddressFamily()
	if family != stack.IP && family != stack.IP6 && family != stack.Inet {
		return nil, syserr.NewAnnotatedError(syserr.ErrNotSupported, "reject expression needs an ip, ip6, or inet table")
	}
	op := &rejectOp{}
	var ok bool
	if op.rejectType, ok = AttrNetToHost[uint32](linux.NFTA_REJECT_TYPE, attrs); !ok {
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "reject expression has no type")
	}
	if op.rejectType == linux.NFT_REJECT_TCP_RST {
		return op, nil
	}
	code, ok := attrs[linux.NFTA_REJECT_ICMP_CODE]
	if !ok || len(code) < 1 {
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "reject expression has no ICMP code")
	}
	op.icmpCode = code[0]
	switch op.rejectType {
	case linux.NFT_REJECT_ICMP_UNREACH:
		_, v4 := rejectIPv4Codes[op.icmpCode]
		_, v6 := rejectIPv6Codes[op.icmpCode]
		if (family == stack.IP && !v4) || (family == stack.IP6 && !v6) || (!v4 && !v6) {
			return nil, syserr.NewAnnotatedError(syserr.ErrNotSupported, "unsupported ICMP code in a reject expression")
		}
	case linux.NFT_REJECT_ICMPX_UNREACH:
		if family != stack.Inet || int(op.icmpCode) >= len(rejectICMPXCodes) {
			return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "invalid icmpx code in a reject expression")
		}
	default:
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "unknown type of a reject expression")
	}
	return op, nil
}
