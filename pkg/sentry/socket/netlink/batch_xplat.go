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

package netlink

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/syserr"
)

// SendBatchAcks sends each acknowledgement or error in ms in its own datagram,
// as Linux netlink_ack does for netfilter batches.
func (s *Socket) SendBatchAcks(ctx context.Context, ms *nlmsg.MessageSet) *syserr.Error {
	if len(ms.Messages) == 0 {
		return nil
	}
	cms := transport.ControlMessages{Credentials: kernelCreds}
	var bufs [1][]byte
	for _, m := range ms.Messages {
		bufs[0] = m.Finalize()
		if err := s.sendBufs(ctx, bufs[:], cms, 0 /* srcPort */); err != nil {
			return err
		}
	}
	return nil
}
