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

package tcp

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func TestRACKIgnoresInvalidRanges(t *testing.T) {
	s := &sender{ep: &Endpoint{tcpRecovery: tcpip.TCPRACKLossDetection}}
	s.ep.mu.Lock()
	defer s.ep.mu.Unlock()
	s.SndUna, s.SndNxt = 1000, 1010
	s.writeList.set = make(map[*segment]struct{})
	s.MaxPayloadSize = 1460
	s.ep.scoreboard = NewSACKScoreboard(1460, s.SndUna)
	out := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 1})
	out.TransportHeader().Push(1)
	pkt := out.CloneToInbound()
	out.DecRef()
	defer pkt.DecRef()
	first := &segment{pkt: pkt, sequenceNumber: 1000, xmitCount: 1}
	second := &segment{pkt: pkt, sequenceNumber: 1004, xmitCount: 1}
	last := &segment{pkt: pkt, sequenceNumber: 1008, xmitCount: 1}
	s.writeList.PushBack(first)
	s.writeList.PushBack(second)
	s.writeList.PushBack(last)
	ack := &segment{ackNumber: 1000}
	ack.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: 999, End: 1001}, {Start: 1003, End: 1011}}
	s.updateSACK(ack)
	if first.acked || second.acked || last.acked || s.SackedOut != 0 {
		t.Fatalf("invalid SACK changed RACK state: SackedOut=%d", s.SackedOut)
	}
	ack.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: 1008, End: 1009}, {Start: 1004, End: 1005}}
	s.updateSACK(ack)
	if first.acked || !second.acked || !last.acked || s.SackedOut != 2 {
		t.Fatalf("out-of-order valid blocks: SackedOut=%d, want 2", s.SackedOut)
	}
}

func TestRACKPartialGSO(t *testing.T) {
	s := &sender{ep: &Endpoint{tcpRecovery: tcpip.TCPRACKLossDetection}}
	s.ep.mu.Lock()
	defer s.ep.mu.Unlock()
	s.SndUna, s.SndNxt, s.MaxPayloadSize = 1000, 1020, 4
	s.ep.scoreboard = NewSACKScoreboard(4, s.SndUna)
	s.writeList.set = make(map[*segment]struct{})
	out := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 16})
	out.TransportHeader().Push(16)
	pkt := out.CloneToInbound()
	out.DecRef()
	defer pkt.DecRef()
	seg := &segment{pkt: pkt, sequenceNumber: 1004, xmitCount: 1}
	s.writeList.PushBack(seg)
	ack := &segment{ackNumber: 1000}
	ack.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: 1004, End: 1005}, {Start: 1012, End: 1016}}
	s.updateSACK(ack)
	if seg.acked || s.SackedOut != 1 {
		t.Fatalf("partial first packet: acked=%t SackedOut=%d", seg.acked, s.SackedOut)
	}
	ack.parsedOptions.SACKBlocks[0].End = 1008
	s.updateSACK(ack)
	if seg.acked || s.SackedOut != 2 {
		t.Fatalf("disjoint packets: acked=%t SackedOut=%d", seg.acked, s.SackedOut)
	}
	ack.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: 1008, End: 1020}}
	s.updateSACK(ack)
	if !seg.acked || s.SackedOut != 4 {
		t.Fatalf("complete GSO: acked=%t SackedOut=%d", seg.acked, s.SackedOut)
	}
}

func TestDSACKRequiresDuplicateBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		blocks []header.SACKBlock
		want   bool
	}{
		{"empty", []header.SACKBlock{{Start: 3, End: 3}}, false},
		{"reversed", []header.SACKBlock{{Start: 4, End: 3}}, false},
		{"straddles ACK", []header.SACKBlock{{Start: 4, End: 6}}, false},
		{"one byte", []header.SACKBlock{{Start: 4, End: 5}}, true},
		{"wraparound", []header.SACKBlock{{Start: 0xfffffffe, End: 2}}, true},
		{"empty within second", []header.SACKBlock{{Start: 8, End: 8}, {Start: 7, End: 10}}, false},
		{"outer crosses ACK", []header.SACKBlock{{Start: 8, End: 9}, {Start: 4, End: 10}}, false},
		{"outer starts at ACK", []header.SACKBlock{{Start: 8, End: 9}, {Start: 5, End: 10}}, false},
		{"outer beyond sent", []header.SACKBlock{{Start: 8, End: 9}, {Start: 7, End: 11}}, false},
		{"within second", []header.SACKBlock{{Start: 8, End: 9}, {Start: 7, End: 10}}, true},
	} {
		seg := segment{ackNumber: 5}
		seg.parsedOptions.SACKBlocks = tc.blocks
		if got := checkDSACK(&seg, 10); got != tc.want {
			t.Errorf("%s: checkDSACK = %t, want %t", tc.name, got, tc.want)
		}
	}
}
