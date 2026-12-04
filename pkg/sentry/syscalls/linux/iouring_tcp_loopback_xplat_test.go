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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// loopbackTCPPair returns a connected TCP client on 127.0.0.1 and its
// accepted server end. Zero-copy sends need such a socket: of the gvx
// netstack sockets, only TCP and UDP get the Linux v6.12 SOCK_SUPPORT_ZC
// behavior (net/ipv4/tcp.c:474, net/ipv4/udp.c:1612). The task must boot
// with withIOUringTestNetwork.
// page is task memory that holds the socket address.
func loopbackTCPPair(task *kernel.Task, page hostarch.Addr) (client, server int32, err error) {
	e := &offTaskEnv{argPage: page}
	client, server, listener, err := e.tcpPair(task, linux.AF_INET)
	if err != nil {
		return -1, -1, fmt.Errorf("loopback TCP pair: %w", err)
	}
	if f := task.FDTable().Remove(task, listener); f != nil {
		f.DecRef(task)
	}
	return client, server, nil
}

// readFull reads len(buf) bytes from a socket file. TCP on the netstack
// delivers loopback segments asynchronously, so a read can find no data
// right after the send completes. readFull retries until a bound expires.
func readFull(task *kernel.Task, file *vfs.FileDescription, buf []byte) error {
	deadline := time.Now().Add(2 * time.Second)
	for done := 0; done < len(buf); {
		n, err := file.Read(task, usermem.BytesIOSequence(buf[done:]), vfs.ReadOptions{})
		done += int(n)
		switch {
		case err == nil && n == 0:
			return fmt.Errorf("read %d of %d bytes: end of stream", done, len(buf))
		case err == nil:
		case linuxerr.Equals(linuxerr.ErrWouldBlock, err):
			if time.Now().After(deadline) {
				return fmt.Errorf("read %d of %d bytes: %w", done, len(buf), err)
			}
			time.Sleep(time.Millisecond)
		default:
			return err
		}
	}
	return nil
}
