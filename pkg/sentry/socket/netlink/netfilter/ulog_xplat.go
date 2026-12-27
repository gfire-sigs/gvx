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
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// This file implements the subsystem NFNL_SUBSYS_ULOG of NETLINK_NETFILTER for
// an Android guest. Android netd sends a configuration message of this
// subsystem when it starts. gvx never logs a packet. The configuration message
// succeeds, so that netd can start. The netlink socket sends the
// acknowledgement when the message sets NLM_F_ACK.

// nfulnlMsgConfig is the message type NFULNL_MSG_CONFIG.
const nfulnlMsgConfig = 1

// processULog handles one message of the subsystem NFNL_SUBSYS_ULOG on an
// Android guest. It returns nil for the configuration message. It returns
// EINVAL for any other message type.
func processULog(msg *nlmsg.Message) *syserr.Error {
	hdr := msg.Header()
	if hdr.NetFilterMsgType() != nfulnlMsgConfig {
		return syserr.ErrInvalidArgument
	}
	return nil
}
