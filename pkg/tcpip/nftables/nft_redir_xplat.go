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
	"encoding/binary"
	"net/netip"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// redirOp corresponds to the redir expression. It sends a connection to a
// local port of this network stack.
type redirOp struct {
	// sregProtoMinIdx and sregProtoMaxIdx index the registers that hold the
	// bounds of the port range. They are -1 when the rule keeps the port.
	sregProtoMinIdx int8
	sregProtoMaxIdx int8
	flags           uint32
}

var _ operation = (*redirOp)(nil)

// evaluate implements operation.evaluate.
// Ref: net/netfilter/nf_nat_redirect.c:nf_nat_redirect_ipv4()
func (r *redirOp) evaluate(regs *registerSet, evalCtx opEvalCtx) {
	addr, ok := redirectAddress(evalCtx)
	if !ok {
		regs.verdict.Code = VC(linux.NF_DROP)
		return
	}
	var ports stack.PortOrIdentRange
	changePort := r.sregProtoMinIdx >= 0
	if changePort {
		lo := binary.BigEndian.Uint16(regs.data[r.sregProtoMinIdx:])
		hi := binary.BigEndian.Uint16(regs.data[r.sregProtoMaxIdx:])
		if hi < lo {
			lo, hi = hi, lo
		}
		ports = stack.PortOrIdentRange{Start: lo, Size: uint32(hi-lo) + 1}
	}
	if !evalCtx.pkt.ConfigureNAT(ports, addr, stack.DNAT, changePort, true /* changeAddress */) {
		regs.verdict.Code = VC(linux.NF_DROP)
		return
	}
	regs.verdict.Code = VC(linux.NF_ACCEPT)
}

// redirectAddress returns the new destination: loopback for a packet of this
// host, or the primary address of the interface that received the packet. It
// reports false when that interface has no address.
func redirectAddress(evalCtx opEvalCtx) (netip.Addr, bool) {
	pkt := evalCtx.pkt
	if evalCtx.hook == stack.NFOutput {
		if pkt.NetworkProtocolNumber == header.IPv6ProtocolNumber {
			return header.IPv6Loopback, true
		}
		return netip.AddrFrom4([4]byte{127, 0, 0, 1}), true
	}
	prefix, err := evalCtx.nftState.stack.GetMainNICAddress(pkt.InputNICID, pkt.NetworkProtocolNumber)
	if err != nil || !prefix.IsValid() || prefix.Addr().IsUnspecified() {
		return netip.Addr{}, false
	}
	return prefix.Addr(), true
}

// GetExprName implements operation.GetExprName.
func (r *redirOp) GetExprName() string { return OpTypeRedir.String() }

// deepCopy implements operation.deepCopy.
func (r *redirOp) deepCopy() operation {
	opCopy := *r
	return &opCopy
}

// updateReferences implements operation.updateReferences.
func (r *redirOp) updateReferences(table *Table, sourceTable *Table, sourceOp operation) {}

// destroy implements operation.destroy.
func (r *redirOp) destroy() {}

// Dump implements operation.Dump.
func (r *redirOp) Dump() ([]byte, *syserr.AnnotatedError) {
	msg := &nlmsg.Message{}
	if r.sregProtoMinIdx >= 0 {
		msg.PutAttr(linux.NFTA_REDIR_REG_PROTO_MIN, formatRegIdxForDump(int(r.sregProtoMinIdx)))
		msg.PutAttr(linux.NFTA_REDIR_REG_PROTO_MAX, formatRegIdxForDump(int(r.sregProtoMaxIdx)))
	}
	if r.flags != 0 {
		msg.PutAttr(linux.NFTA_REDIR_FLAGS, nlmsg.PutU32(nlmsg.HostToNetU32(r.flags)))
	}
	return msg.Buffer(), nil
}

// checkCompatibility implements operation.checkCompatibility.
// Ref: net/netfilter/nft_redir.c:nft_redir_validate()
func (r *redirOp) checkCompatibility(cCtx *opCompatCtx) *syserr.AnnotatedError {
	chain := cCtx.chain
	if !chain.IsBaseChain() {
		return nil
	}
	if hook := chain.baseChainInfo.Hook; hook != stack.NFPrerouting && hook != stack.NFOutput {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "redir expression is only valid in prerouting and output hooks")
	}
	if chain.baseChainInfo.BcType != BaseChainTypeNat {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "redir expression is only valid in NAT chains")
	}
	return nil
}

// Ref: net/netfilter/nft_redir.c:nft_redir_policy
var redirAttrPolicy = []NlaPolicy{
	linux.NFTA_REDIR_REG_PROTO_MIN: {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
	linux.NFTA_REDIR_REG_PROTO_MAX: {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
	linux.NFTA_REDIR_FLAGS:         {nlaType: linux.NLA_BE32, validator: AttrMaskValidator[uint32](linux.NF_NAT_RANGE_MASK)},
}

// initRedirOp parses a redir expression.
// Ref: net/netfilter/nft_redir.c:nft_redir_init()
func initRedirOp(exprInfo ExprInfo) (*redirOp, *syserr.AnnotatedError) {
	attrs, err := NfParseWithOpts(exprInfo.ExprData, &NfParseOpts{Policy: redirAttrPolicy})
	if err != nil {
		return nil, err
	}
	op := &redirOp{sregProtoMinIdx: -1, sregProtoMaxIdx: -1}
	op.flags, _ = AttrNetToHost[uint32](linux.NFTA_REDIR_FLAGS, attrs)
	regMin, ok := AttrNetToHost[uint32](linux.NFTA_REDIR_REG_PROTO_MIN, attrs)
	if !ok {
		return op, nil
	}
	regMax, ok := AttrNetToHost[uint32](linux.NFTA_REDIR_REG_PROTO_MAX, attrs)
	if !ok {
		regMax = regMin
	}
	lo, err := regNumToIdx(uint8(regMin), linux.SizeOfNfConntrackManProto)
	if err != nil {
		return nil, err
	}
	hi, err := regNumToIdx(uint8(regMax), linux.SizeOfNfConntrackManProto)
	if err != nil {
		return nil, err
	}
	op.sregProtoMinIdx, op.sregProtoMaxIdx = int8(lo), int8(hi)
	return op, nil
}
