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
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// withIOUringTestNetwork installs a netstack root network namespace with a
// loopback interface (127.0.0.1 and ::1).
func withIOUringTestNetwork(t *testing.T) ioUringBootOption {
	return func(o *ioUringBootOptions) {
		o.rootNetworkNamespace = func(userNS *auth.UserNamespace) *inet.Namespace {
			st, err := netstack.NewStackCreator(nil).CreateStack()
			if err != nil {
				t.Fatalf("CreateStack: %v", err)
			}
			s := st.(*netstack.Stack)
			return inet.NewRootNamespace(s, netstack.NewStackCreator(s), userNS)
		}
	}
}

// netTestPages is the size of the memory that a netTest places data in.
const netTestPages = 16

// netTest drives socket requests of one task on one ring. Its methods end the
// test through netFailure, so a test body states only requests and results.
type netTest struct {
	*taskRingHelper
	next hostarch.Addr
	end  hostarch.Addr
}

// netFailure carries the error of a failed netTest step to runNetTest.
type netFailure struct{ err error }

// netCQE is the content that a test expects in one CQE.
type netCQE struct {
	userData uint64
	res      int32
	flags    uint32
}

// runNetTest runs fn on the task of h with a new ring.
func runNetTest(t *testing.T, h *ioUringTaskHarness, ringFlags uint32, fn func(*netTest)) {
	t.Helper()
	h.run(t, func(task *kernel.Task) (err error) {
		defer recoverNetFailure(&err)
		ring, err := newTaskRingHelper(task, h.scratch, 64, ringFlags)
		if err != nil {
			return err
		}
		mem, err := mmapTaskAnonPages(task, netTestPages)
		if err != nil {
			return err
		}
		fn(&netTest{taskRingHelper: ring, next: mem, end: mem + netTestPages*hostarch.Addr(hostarch.PageSize)})
		return nil
	})
}

// recoverNetFailure stores the error of a failed netTest step in err. Defer it
// around code that calls netTest methods.
func recoverNetFailure(err *error) {
	switch r := recover().(type) {
	case nil:
	case netFailure:
		*err = r.err
	default:
		panic(r)
	}
}

// netErrno returns the CQE result of a request that fails with err.
func netErrno(err error) int32 {
	return -int32(kernel.ExtractErrno(err, -1))
}

// netBufferFlags returns the CQE flags that report provided buffer bid.
func netBufferFlags(bid uint32) uint32 {
	return linux.IORING_CQE_F_BUFFER | bid<<linux.IORING_CQE_BUFFER_SHIFT
}

func (n *netTest) failf(format string, args ...any) {
	panic(netFailure{fmt.Errorf(format, args...)})
}

func (n *netTest) check(step string, err error) {
	if err != nil {
		panic(netFailure{fmt.Errorf("%s: %w", step, err)})
	}
}

// reserve returns the address of size unused zero bytes.
func (n *netTest) reserve(size int) hostarch.Addr {
	addr := n.next
	n.next += hostarch.Addr((size + 63) &^ 63)
	if n.next > n.end {
		n.failf("test memory has no room for %d bytes", size)
	}
	return addr
}

// poke replaces the bytes at addr.
func (n *netTest) poke(addr hostarch.Addr, data []byte) {
	_, err := n.task.CopyOutBytes(addr, data)
	n.check("write test memory", err)
}

// put copies data to unused memory and returns its address.
func (n *netTest) put(data []byte) hostarch.Addr {
	addr := n.reserve(len(data))
	n.poke(addr, data)
	return addr
}

func (n *netTest) str(s string) hostarch.Addr { return n.put([]byte(s)) }

func (n *netTest) u32(v uint32) hostarch.Addr {
	return n.put(hostarch.ByteOrder.AppendUint32(nil, v))
}

// peek returns size bytes at addr.
func (n *netTest) peek(addr hostarch.Addr, size int) []byte {
	b := make([]byte, size)
	_, err := n.task.CopyInBytes(addr, b)
	n.check("read test memory", err)
	return b
}

func (n *netTest) peekU32(addr hostarch.Addr) uint32 {
	return hostarch.ByteOrder.Uint32(n.peek(addr, 4))
}

func (n *netTest) wantBytes(step string, addr hostarch.Addr, want string) {
	if got := n.peek(addr, len(want)); string(got) != want {
		n.failf("%s: data = %q, want %q", step, got, want)
	}
}

// iov places an iovec array. Each segment is an address and a length.
func (n *netTest) iov(segs ...[2]uint64) uint64 {
	var b []byte
	for _, s := range segs {
		b = hostarch.ByteOrder.AppendUint64(b, s[0])
		b = hostarch.ByteOrder.AppendUint64(b, s[1])
	}
	return uint64(n.put(b))
}

// msg places a msghdr.
func (n *netTest) msg(m MessageHeader64) hostarch.Addr {
	b := make([]byte, m.SizeBytes())
	m.MarshalUnsafe(b)
	return n.put(b)
}

// bufMsg places a msghdr with one iovec for the size bytes at buf.
func (n *netTest) bufMsg(buf hostarch.Addr, size uint64) hostarch.Addr {
	return n.msg(MessageHeader64{Iov: n.iov([2]uint64{uint64(buf), size}), IovLen: 1})
}

func (n *netTest) peekMsg(addr hostarch.Addr) MessageHeader64 {
	var m MessageHeader64
	m.UnmarshalUnsafe(n.peek(addr, m.SizeBytes()))
	return m
}

// rights places an SCM_RIGHTS control message for fd and returns its address
// and length.
func (n *netTest) rights(fd int32) (addr, length uint64) {
	b := hostarch.ByteOrder.AppendUint64(nil, 20)
	b = hostarch.ByteOrder.AppendUint32(b, linux.SOL_SOCKET)
	b = hostarch.ByteOrder.AppendUint32(b, linux.SCM_RIGHTS)
	b = hostarch.ByteOrder.AppendUint32(b, uint32(fd))
	return uint64(n.put(b)), uint64(len(b))
}

// syscall runs a system call handler that must succeed and returns its result.
func (n *netTest) syscall(step string, fn kernel.SyscallFn, args ...uintptr) int32 {
	ret := n.syscallResult(fn, args...)
	if ret < 0 {
		n.failf("%s: errno %d", step, -ret)
	}
	return ret
}

// syscallResult runs a system call handler and returns its result or its
// negative errno.
func (n *netTest) syscallResult(fn kernel.SyscallFn, args ...uintptr) int32 {
	var sa arch.SyscallArguments
	for i, a := range args {
		sa[i].Value = a
	}
	ret, _, err := fn(n.task, 0, sa)
	if err != nil {
		return netErrno(err)
	}
	return int32(ret)
}

func (n *netTest) register(step string, op uint32, arg hostarch.Addr, nrArgs uint32) {
	n.check(step, registerIOUringOp(n.task, n.ringFD, op, arg, nrArgs))
}

// pair returns a connected AF_UNIX socket pair.
func (n *netTest) pair(stype linux.SockType) (a, b int32) {
	fds := n.reserve(8)
	n.syscall("socketpair", SocketPair, linux.AF_UNIX, uintptr(stype), 0, uintptr(fds))
	return int32(n.peekU32(fds)), int32(n.peekU32(fds + 4))
}

// tcp returns a connected TCP client on 127.0.0.1 and its accepted server end.
// The task must boot with withIOUringTestNetwork. Zero-copy sends need such a
// socket: AF_UNIX sockets lack SOCK_SUPPORT_ZC.
func (n *netTest) tcp() (client, server int32) {
	listener, addr := n.tcpListener()
	client = n.tcpDial(addr)
	server = n.syscall("accept", Accept4, uintptr(listener), 0, 0, 0)
	n.closeFD(listener)
	return client, server
}

// tcpListener returns a listening TCP socket and the address of its struct
// sockaddr_in.
func (n *netTest) tcpListener() (fd int32, addr hostarch.Addr) {
	fd, addr = n.boundIP(linux.SOCK_STREAM)
	n.syscall("listen", Listen, uintptr(fd), 8)
	return fd, addr
}

// tcpDial returns a TCP socket that is connected to addr.
func (n *netTest) tcpDial(addr hostarch.Addr) int32 {
	fd := n.syscall("socket", Socket, linux.AF_INET, uintptr(linux.SOCK_STREAM), 0)
	n.syscall("connect", Connect, uintptr(fd), uintptr(addr), 16)
	return fd
}

// boundIP returns a socket that is bound to a free port of 127.0.0.1 and the
// address of its struct sockaddr_in.
func (n *netTest) boundIP(stype linux.SockType) (fd int32, addr hostarch.Addr) {
	addr = n.put([]byte{linux.AF_INET, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0})
	fd = n.syscall("socket", Socket, linux.AF_INET, uintptr(stype), 0)
	n.syscall("bind", Bind, uintptr(fd), uintptr(addr), 16)
	n.syscall("getsockname", GetSockName, uintptr(fd), uintptr(addr), uintptr(n.u32(16)))
	return fd, addr
}

// netUnixAddr returns the abstract AF_UNIX address of name.
func netUnixAddr(name string) []byte {
	return append(hostarch.ByteOrder.AppendUint16(nil, linux.AF_UNIX), "\x00"+name...)
}

// listener returns an AF_UNIX stream socket that listens on name.
func (n *netTest) listener(name string) int32 {
	sa := netUnixAddr(name)
	fd := n.syscall("socket", Socket, linux.AF_UNIX, uintptr(linux.SOCK_STREAM), 0)
	n.syscall("bind", Bind, uintptr(fd), uintptr(n.put(sa)), uintptr(len(sa)))
	n.syscall("listen", Listen, uintptr(fd), 8)
	return fd
}

// dial returns an AF_UNIX stream socket that is connected to name.
func (n *netTest) dial(name string) int32 {
	sa := netUnixAddr(name)
	fd := n.syscall("socket", Socket, linux.AF_UNIX, uintptr(linux.SOCK_STREAM), 0)
	n.syscall("connect", Connect, uintptr(fd), uintptr(n.put(sa)), uintptr(len(sa)))
	return fd
}

func (n *netTest) eventfd() int32 {
	return n.syscall("eventfd2", Eventfd2, 0, 0)
}

func (n *netTest) closeFD(fd int32) {
	if f := n.task.FDTable().Remove(n.task, fd); f != nil {
		f.DecRef(n.task)
	}
}

func (n *netTest) file(fd int32) *vfs.FileDescription {
	f := n.task.GetFile(fd)
	if f == nil {
		n.failf("descriptor %d is not in the FDTable", fd)
	}
	return f
}

// write writes data to fd outside the ring.
func (n *netTest) write(fd int32, data string) {
	f := n.file(fd)
	defer f.DecRef(n.task)
	_, err := f.Write(n.task, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
	n.check("write", err)
}

// read reads up to size bytes from fd outside the ring. It returns fewer bytes
// once fd stays empty for the bound that loopback TCP delivery needs.
func (n *netTest) read(fd int32, size int) string {
	f := n.file(fd)
	defer f.DecRef(n.task)
	buf := make([]byte, size)
	done := 0
	for idle := 0; done < size && idle < 50; {
		c, err := f.Read(n.task, usermem.BytesIOSequence(buf[done:]), vfs.ReadOptions{})
		done += int(c)
		switch {
		case linuxerr.Equals(linuxerr.ErrWouldBlock, err):
			idle++
			time.Sleep(time.Millisecond)
		case err != nil:
			n.check("read", err)
		case c == 0:
			return string(buf[:done])
		}
	}
	return string(buf[:done])
}

// fill writes to the stream socket fd until it accepts no more data, and
// returns the number of bytes in it.
func (n *netTest) fill(fd int32) int {
	// A delayed TCP acknowledgment frees room about 40 ms after the first
	// EAGAIN. The socket counts as full after 20 polls, at least 200 ms.
	const chunk, fullPolls = 4096, 20
	buf, total := n.reserve(chunk), 0
	for full := 0; full < fullPolls; {
		ret, _, err := SendTo(n.task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)}, {Value: uintptr(buf)}, {Value: chunk}, {Value: linux.MSG_DONTWAIT},
		})
		switch {
		case err == nil:
			full, total = 0, total+int(ret)
		case linuxerr.Equals(linuxerr.ErrWouldBlock, err):
			full++
			time.Sleep(10 * time.Millisecond)
		default:
			n.check("fill", err)
		}
	}
	return total
}

// buffers registers buffer ring bgid with one buffer for each size and returns
// their addresses. Buffer IDs count from 0.
func (n *netTest) buffers(bgid uint16, sizes ...uint32) []hostarch.Addr {
	n.next = n.next.MustRoundUp()
	ring := n.reserve(int(hostarch.PageSize))
	reg := linux.IOUringBufReg{RingAddr: uint64(ring), RingEntries: 128, Bgid: bgid}
	raw := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(raw)
	n.register("REGISTER_PBUF_RING", linux.IORING_REGISTER_PBUF_RING, n.put(raw), 1)
	addrs := make([]hostarch.Addr, len(sizes))
	for i, size := range sizes {
		addrs[i] = n.reserve(int(size))
		b := hostarch.ByteOrder.AppendUint64(nil, uint64(addrs[i]))
		b = hostarch.ByteOrder.AppendUint32(b, size)
		b = hostarch.ByteOrder.AppendUint16(b, uint16(i))
		n.poke(ring+hostarch.Addr(16*i), b)
	}
	// The ring tail overlays the reserved field of entry 0.
	n.poke(ring+14, hostarch.ByteOrder.AppendUint16(nil, uint16(len(sizes))))
	return addrs
}

// submit submits sqes with one enter call and does not wait.
func (n *netTest) submit(sqes ...rawIOUringSQE) {
	n.check("submit", n.submitBatch(sqes))
}

// want waits for one CQE for each of want and compares them in order.
func (n *netTest) want(step string, want ...netCQE) {
	got := make([]netCQE, 0, len(want))
	for range want {
		cqe, err := n.waitOne()
		if err != nil {
			n.failf("%s: CQEs = %+v, want %+v: %w", step, got, want, err)
		}
		got = append(got, netCQE{cqe.UserData, cqe.Res, cqe.Flags})
	}
	if !slices.Equal(got, want) {
		n.failf("%s: CQEs = %+v, want %+v", step, got, want)
	}
}

// wantSet is want for CQEs that can arrive in any order.
func (n *netTest) wantSet(step string, want ...netCQE) {
	got := make([]netCQE, 0, len(want))
	for range want {
		cqe, err := n.waitOne()
		n.check(step, err)
		got = append(got, netCQE{cqe.UserData, cqe.Res, cqe.Flags})
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			n.failf("%s: CQEs = %+v, want %+v in any order", step, got, want)
		}
	}
}

// netQuiet is how long a request that must wait stays under observation.
const netQuiet = 30 * time.Millisecond

// wantNone fails when a CQE arrives within netQuiet.
func (n *netTest) wantNone(step string) {
	if _, err := ioUringEnterWithin(n.task, n.ringFD, 0, 1, 0, netQuiet); err == nil {
		cqe, err := getUserCQE(n.task, n.ringsAddr, n.params, n.cqHead)
		n.check(step, err)
		n.failf("%s: early CQE = %+v", step, cqe)
	}
}

// expect submits sqe and requires one CQE with result res and CQE flags.
func (n *netTest) expect(step string, sqe rawIOUringSQE, res int32, flags uint32) {
	n.submit(sqe)
	n.want(step, netCQE{sqe.userData, res, flags})
}

// expectNotif submits a zero-copy send and requires its result CQE and its
// notification CQE.
func (n *netTest) expectNotif(step string, sqe rawIOUringSQE, res, notif int32) {
	n.submit(sqe)
	n.want(step, netCQE{sqe.userData, res, linux.IORING_CQE_F_MORE}, netCQE{sqe.userData, notif, netNotifFlag()})
}

// netNotifFlag returns IORING_CQE_F_NOTIF.
func netNotifFlag() uint32 { return linux.IORING_CQE_F_NOTIF }

// netUsageCopied returns the notification result of a send that copied its data.
func netUsageCopied() int32 {
	usage := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
	return int32(usage)
}

// netFileIndexAlloc returns IORING_FILE_INDEX_ALLOC as an SQE field.
func netFileIndexAlloc() int32 {
	index := uint32(linux.IORING_FILE_INDEX_ALLOC)
	return int32(index)
}

// expectFD submits sqe and returns the descriptor or slot in its CQE.
func (n *netTest) expectFD(step string, sqe rawIOUringSQE) int32 {
	cqe, err := n.submitAndWait(sqe)
	n.check(step, err)
	if cqe.UserData != sqe.userData || cqe.Res < 0 {
		n.failf("%s: CQE = %+v, want a descriptor", step, cqe)
	}
	return cqe.Res
}

// cancel cancels request userData and requires its CQEs after the CQE of the
// ASYNC_CANCEL or before it.
func (n *netTest) cancel(step string, userData uint64, want ...netCQE) {
	const cancelUD = 0xcace1
	n.submit(rawIOUringSQE{opcode: linux.IORING_OP_ASYNC_CANCEL, fd: -1, addr: userData, userData: cancelUD})
	var got []netCQE
	for range len(want) + 1 {
		cqe, err := n.waitOne()
		n.check(step, err)
		switch {
		case cqe.UserData != cancelUD:
			got = append(got, netCQE{cqe.UserData, cqe.Res, cqe.Flags})
		case cqe.Res != 0:
			n.failf("%s: ASYNC_CANCEL = %d, want 0", step, cqe.Res)
		}
	}
	if !slices.Equal(got, want) {
		n.failf("%s: CQEs = %+v, want %+v", step, got, want)
	}
}

// netSQE returns a request on memory [addr, addr+length).
func netSQE(op uint8, fd int32, addr hostarch.Addr, length uint32) rawIOUringSQE {
	return rawIOUringSQE{opcode: op, fd: fd, addr: uint64(addr), length: length, userData: 1}
}

// netMsgSQE returns a SENDMSG or RECVMSG request. liburing sets len to 1.
func netMsgSQE(op uint8, fd int32, msg hostarch.Addr) rawIOUringSQE {
	return netSQE(op, fd, msg, 1)
}

// netMultishot returns the multishot form of a receive that selects its
// buffers from bgid.
func netMultishot(sqe rawIOUringSQE, bgid uint16) rawIOUringSQE {
	sqe.ioPrio |= linux.IORING_RECV_MULTISHOT
	sqe.flags |= linux.IOSQE_BUFFER_SELECT
	sqe.bufIndex = bgid
	return sqe
}

// netLinked returns sqe linked to the request after it.
func netLinked(sqe rawIOUringSQE) rawIOUringSQE {
	sqe.flags |= linux.IOSQE_IO_LINK
	return sqe
}

// netNOP returns a NOP with user data 2.
func netNOP() rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_NOP, fd: -1, userData: 2}
}
