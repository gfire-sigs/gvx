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

package linux

import (
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix" // Registers the AF_UNIX socket providers.
)

// sxUnixAddr returns the sockaddr_un of the file path p.
func sxUnixAddr(p string) []byte {
	b := make([]byte, 2+len(p))
	hostarch.ByteOrder.PutUint16(b, linux.AF_UNIX)
	copy(b[2:], p)
	return b
}

// sxUnixSocket creates an AF_UNIX socket of stype for task through
// socket.New, as socket(2) does. The fixture releases the socket.
func sxUnixSocket(f *sxFixture, task *kernel.Task, stype linux.SockType) (socket.Socket, error) {
	fd, err := socket.New(task, linux.AF_UNIX, stype, 0)
	if err != nil {
		return nil, err.ToError()
	}
	f.track(fd)
	sock, ok := fd.Impl().(socket.Socket)
	if !ok {
		return nil, fmt.Errorf("socket.New returned %T", fd.Impl())
	}
	return sock, nil
}

// sxPeerCreds returns the SO_PEERCRED value of sock, as task reads it.
func sxPeerCreds(task *kernel.Task, sock socket.Socket) (*linux.ControlMessageCredentials, error) {
	v, err := sock.GetSockOpt(task, linux.SOL_SOCKET, linux.SO_PEERCRED, 0, linux.SizeOfControlMessageCredentials)
	if err != nil {
		return nil, err.ToError()
	}
	creds, ok := v.(*linux.ControlMessageCredentials)
	if !ok {
		return nil, fmt.Errorf("SO_PEERCRED returned %T", v)
	}
	return creds, nil
}

// TestUnixPeerCredsAfterConnect connects a client of UID 1000 to a listener
// of UID 0 through the AF_UNIX socket providers. SO_PEERCRED of the accepted
// socket must name the client, and SO_PEERCRED of the client must name the
// listener. Linux gives these values to SOCK_STREAM and SOCK_SEQPACKET.
func TestUnixPeerCredsAfterConnect(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stype linux.SockType
	}{
		{name: "stream", stype: linux.SOCK_STREAM},
		{name: "seqpacket", stype: linux.SOCK_SEQPACKET},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSxFixture(t, false)
			server := f.a
			client := f.newUserWorker(t, 1000)
			addr := sxUnixAddr("/peercred-" + tc.name)

			var listener socket.Socket
			var err error
			server.run(func(task *kernel.Task) {
				if listener, err = sxUnixSocket(f, task, tc.stype); err != nil {
					return
				}
				if serr := listener.Bind(task, addr); serr != nil {
					err = fmt.Errorf("bind: %w", serr.ToError())
					return
				}
				if serr := listener.Listen(task, 1); serr != nil {
					err = fmt.Errorf("listen: %w", serr.ToError())
				}
			})
			if err != nil {
				t.Fatalf("listener: %v", err)
			}

			var conn socket.Socket
			client.run(func(task *kernel.Task) {
				if conn, err = sxUnixSocket(f, task, tc.stype); err != nil {
					return
				}
				if serr := conn.Connect(task, addr, false); serr != nil {
					err = fmt.Errorf("connect: %w", serr.ToError())
				}
			})
			if err != nil {
				t.Fatalf("client: %v", err)
			}

			var acceptedCreds *linux.ControlMessageCredentials
			server.run(func(task *kernel.Task) {
				nfd, _, _, serr := listener.Accept(task, false, 0, false)
				if serr != nil {
					err = fmt.Errorf("accept: %w", serr.ToError())
					return
				}
				file := task.GetFile(nfd)
				if file == nil {
					err = fmt.Errorf("accept returned fd %d, which the task does not hold", nfd)
					return
				}
				defer file.DecRef(task)
				accepted, ok := file.Impl().(socket.Socket)
				if !ok {
					err = fmt.Errorf("accepted file is %T", file.Impl())
					return
				}
				acceptedCreds, err = sxPeerCreds(task, accepted)
			})
			if err != nil {
				t.Fatalf("accepted socket: %v", err)
			}

			var clientCreds *linux.ControlMessageCredentials
			client.run(func(task *kernel.Task) {
				clientCreds, err = sxPeerCreds(task, conn)
			})
			if err != nil {
				t.Fatalf("client socket: %v", err)
			}

			pidns := f.k.RootPIDNamespace()
			wantAccepted := linux.ControlMessageCredentials{PID: int32(pidns.IDOfThreadGroup(client.tg)), UID: 1000, GID: 1000}
			if *acceptedCreds != wantAccepted {
				t.Errorf("SO_PEERCRED of the accepted socket = %+v, want the client %+v", *acceptedCreds, wantAccepted)
			}
			wantClient := linux.ControlMessageCredentials{PID: int32(pidns.IDOfThreadGroup(server.tg)), UID: 0, GID: 0}
			if *clientCreds != wantClient {
				t.Errorf("SO_PEERCRED of the client = %+v, want the listener %+v", *clientCreds, wantClient)
			}
		})
	}
}
