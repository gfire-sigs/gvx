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

package unix

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
)

// init registers seqpacketProvider before the provider of unix.go. socket.New
// asks the providers of a family in the order of registration. The init
// functions of a package run in the order of the file names, and this file
// name sorts before unix.go.
func init() {
	socket.RegisterProvider(linux.AF_UNIX, seqpacketProvider{})
}

// seqpacketProvider creates the AF_UNIX SOCK_SEQPACKET sockets, so that a
// connect gives them the peer credentials that Linux gives them. It returns
// no socket for the other types, and socket.New then asks the provider of
// unix.go.
type seqpacketProvider struct{}

// Socket implements socket.Provider.Socket.
func (seqpacketProvider) Socket(t *kernel.Task, stype linux.SockType, protocol int) (*vfs.FileDescription, *syserr.Error) {
	if stype != linux.SOCK_SEQPACKET {
		return nil, nil
	}
	if protocol != 0 && protocol != linux.AF_UNIX /* PF_UNIX */ {
		return nil, syserr.ErrProtocolNotSupported
	}
	ep := transport.NewSeqpacketConnectioned(t, t.Kernel())
	f, err := NewSockfsFile(t, ep, stype)
	if err != nil {
		ep.Close(t)
		return nil, err
	}
	return f, nil
}

// Pair implements socket.Provider.Pair. A socket pair has no connect, so the
// provider of unix.go creates every pair.
func (seqpacketProvider) Pair(*kernel.Task, linux.SockType, int) (*vfs.FileDescription, *vfs.FileDescription, *syserr.Error) {
	return nil, nil, nil
}
