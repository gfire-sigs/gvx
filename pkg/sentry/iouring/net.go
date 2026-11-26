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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
)

// PostSendZCResult posts the intermediate result CQE (with IORING_CQE_F_MORE)
// for a completed SEND_ZC or SENDMSG_ZC request using overflow-safe NODROP
// posting. The caller then returns the matching IORING_CQE_F_NOTIF Result so
// the notification CQE always follows the result CQE in strict order even when
// the CQ ring is full.
//
// +checklocksexclude:r.mu
func (r *Ring) PostSendZCResult(ic *IssueContext, req *Request, res int32, flags uint32) bool {
	if r == nil || req == nil {
		return false
	}
	r.registry.addInflight(1)
	wrote := r.postCQE(linux.IOUringCqe{
		UserData: req.SQE.UserData,
		Res:      res,
		Flags:    flags | linux.IORING_CQE_F_MORE,
	})
	if wrote {
		if ic != nil {
			ic.WroteToCQ = true
		}
		// Wake waiters when posting outside initial Submit so a waiter never
		// stalls if the subsequent F_NOTIF CQE lands in the overflow queue.
		r.NotifyMultishot(ic, req)
	}
	return wrote
}

// PostSendZCError posts an error result CQE with IORING_CQE_F_MORE for a
// SEND_ZC or SENDMSG_ZC request that fails at issue time (Linux v6.12
// io_uring/net.c:io_send_zc, io_sendmsg_zc, and io_sendrecv_fail). The caller
// returns the matching IORING_CQE_F_NOTIF Result with LinkFail set.
//
// +checklocksexclude:r.mu
func (r *Ring) PostSendZCError(ic *IssueContext, req *Request, err error) bool {
	if r == nil || req == nil {
		return false
	}
	cqe := errorCQE(req.SQE.UserData, err)
	return r.PostSendZCResult(ic, req, cqe.Res, 0)
}
