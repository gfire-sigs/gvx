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

package cxproxy

import (
	"math"
	"math/bits"
)

// mlx5_ib_create_user_cq allocates roundup_pow_of_two(entries + 1) slots.
// create_cq_user multiplies this number by cqe_size in u32 arithmetic.
func cqBufferSize(entries, cqeSize uint32) (uint64, bool) {
	if entries == 0 || (cqeSize != 64 && cqeSize != 128) {
		return 0, false
	}
	length := uint64(cqeSize) << bits.Len32(entries)
	if length > math.MaxUint32 {
		return 0, false
	}
	return length, true
}

// validateQPCreate excludes the two separate-send-buffer modes. In the
// combined buffer, set_user_buf_size puts the 64-byte send WQEs after the RQ.
func qpBufferSize(sqCount, rqCount, rqShift uint32) (uint64, bool) {
	// The QPC encodes log_rq_stride as rqShift-4 in a 3-bit field.
	if rqShift >= 31 || (rqCount != 0 && (rqShift < 4 || rqShift > 11)) {
		return 0, false
	}
	length := (uint64(rqCount) << rqShift) + uint64(sqCount)*64
	if length > math.MaxInt32 {
		return 0, false
	}
	return length, true
}

// mlx5_ib_create_srq rounds max_wr+1 up to a power of two. Each entry
// holds a 16-byte next segment plus max_sge 16-byte data segments, rounded
// up to a power of two with a 32-byte minimum. The final buffer must fit
// the signed int passed to create_srq_user.
func srqBufferSize(maxWR, maxSGE uint32) (uint64, bool) {
	shift := bits.Len32(maxWR) + max(5, 4+bits.Len32(maxSGE))
	if shift >= 31 {
		return 0, false
	}
	return uint64(1) << shift, true
}
