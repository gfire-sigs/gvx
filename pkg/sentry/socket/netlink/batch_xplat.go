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

// SendResponseEach sends every message of ms in a datagram of its own.
//
// Linux answers each request of a netfilter batch through netlink_ack, which
// allocates one datagram for each acknowledgement or error. A client such as
// google/nftables reads one datagram for each request that it sent. It waits
// forever when several answers share a datagram.
func (s *Socket) SendResponseEach(ctx context.Context, ms *nlmsg.MessageSet) *syserr.Error {
	cms := transport.ControlMessages{Credentials: kernelCreds}
	for _, m := range ms.Messages {
		if err := s.sendBufs(ctx, [][]byte{m.Finalize()}, cms, 0 /* srcPort */); err != nil {
			return err
		}
	}
	return nil
}
