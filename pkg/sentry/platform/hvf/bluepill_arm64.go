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

package hvf

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

const (
	vectorSlotCount          = hvcommon.VectorSlots
	vectorSlotSize           = hvcommon.VectorSlotSize
	vectorCommonOffset       = hvcommon.VectorCommonOffset
	vectorReloadOffset       = 0x8b8
	vectorCounterProbeOffset = 0xf00

	vecCurrentELSPxSync = hvcommon.SlotCurrentSPxSync
	vecLowerELSync      = hvcommon.SlotLowerSync
	vecLowerELIRQ       = hvcommon.SlotLowerIRQ
	vecLowerELSError    = hvcommon.SlotLowerSError
)

const (
	commOffFlags = unsafe.Offsetof(CommPage{}.Flags)
	commOffRoot  = unsafe.Offsetof(CommPage{}.Root)
	commOffVRegs = unsafe.Offsetof(CommPage{}.VRegs)
	commOffFPSR  = unsafe.Offsetof(CommPage{}.FPSR)
	commOffFPCR  = unsafe.Offsetof(CommPage{}.FPCR)
)

const (
	flagFlushTLB    = hvcommon.A64FlagReloadTTBR0
	flagFlushICache = hvcommon.A64FlagFlushICache
)

func buildVectorPage() []byte {
	page, _, reloadOff, reloadEnd := hvcommon.BuildA64VectorPage(hvcommon.A64StubOptions{
		SpillFP:     true,
		ReloadTTBR0: true,
		OffFlags:    int(commOffFlags),
		OffRoot:     int(commOffRoot),
		OffVRegs:    int(commOffVRegs),
		OffFPSR:     int(commOffFPSR),
		OffFPCR:     int(commOffFPCR),
	})
	if reloadOff != vectorReloadOffset {
		panic(fmt.Sprintf("hvf: vector spill routine ends at %#x, want %#x", reloadOff, vectorReloadOffset))
	}
	if reloadEnd > vectorCounterProbeOffset {
		panic(fmt.Sprintf("hvf: reload routine end %#x overlaps counter probe at %#x", reloadEnd, vectorCounterProbeOffset))
	}
	// Emit a 3-instruction EL1 probe that reads the real guest CNTVCT_EL0 into
	// X0 and returns via HVC #0 without touching CommPage or TTBR0.
	probe := [3]uint32{
		hvcommon.ISB,
		hvcommon.MRS(0, hvcommon.MakeSysReg(3, 3, 14, 0, 2)), // MRS X0, CNTVCT_EL0
		hvcommon.HVC(0),
	}
	for i, insn := range probe {
		off := vectorCounterProbeOffset + i*4
		binary.LittleEndian.PutUint32(page[off:off+4], insn)
	}
	return page
}
