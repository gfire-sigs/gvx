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

//go:build linux

// Command dmaheapprobe runs the steps of the DMA heap in an Android guest. Each
// step prints one line: "<step> ok" when it passes, or "<step> FAILED: <error>"
// when it fails. The probe stops at the first failing step and exits with 1.
// It exits with 0 only when every step passes.
//
// Usage:
//
//	dmaheapprobe [-case off]
//
// The default case runs the DMA heap steps. It needs the Android devices. The
// case off verifies a guest without the Android devices: the heap node is
// absent. The flag -child is internal. The probe starts itself with -child for
// the step that passes a buffer to the child.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// heapPath is the DMA heap node.
	heapPath = "/dev/dma_heap/system"

	// Requests of the heap and of its buffers. The values follow the ioctl
	// encoding of the DMA heap ABI.
	heapAlloc    = 0xC0184800
	bufSync      = 0x40086200
	bufSetName32 = 0x40046201
	bufSetName64 = 0x40086201

	// The layout of struct dma_heap_allocation_data, in bytes.
	allocLen          = 24
	allocLenOff       = 0
	allocFDOff        = 8
	allocFDFlagsOff   = 12
	allocHeapFlagsOff = 16

	// The flags of DMA_BUF_IOCTL_SYNC.
	syncRead  = 1
	syncWrite = 2
	syncEnd   = 4

	// nameBufLen is the size of a name buffer, with the zero byte.
	nameBufLen = 32
	// bufLen is the size of the buffers of the default steps.
	bufLen = 8192
	// childData is the data that the parent writes for the child.
	childData = "child data"
	// caseOff is the case that runs without the Android devices.
	caseOff = "off"
)

// allocation holds the fields of struct dma_heap_allocation_data.
type allocation struct {
	length    uint64
	fd        uint32
	fdFlags   uint32
	heapFlags uint64
}

// probe holds the descriptors and mappings that the steps share.
type probe struct {
	heap   int
	buf    int
	mapA   []byte
	mapB   []byte
	pageSz int
}

// step is one verification of the probe.
type step struct {
	name string
	run  func(*probe) error
}

func main() {
	caseName := flag.String("case", "", "the case to run; \"off\" verifies a guest without the Android devices")
	child := flag.Bool("child", false, "internal: receive a buffer from the parent")
	flag.Parse()
	if *child {
		if err := runChild(); err != nil {
			fmt.Fprintf(os.Stderr, "child: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	var steps []step
	switch *caseName {
	case "":
		steps = defaultSteps()
	case caseOff:
		steps = []step{{"heap absent", (*probe).heapAbsent}}
	default:
		fmt.Fprintf(os.Stderr, "dmaheapprobe: unknown case %q\n", *caseName)
		os.Exit(2)
	}

	p := &probe{heap: -1, buf: -1, pageSz: os.Getpagesize()}
	for _, s := range steps {
		if err := s.run(p); err != nil {
			fmt.Printf("%s FAILED: %v\n", s.name, err)
			os.Exit(1)
		}
		fmt.Printf("%s ok\n", s.name)
	}
}

// defaultSteps lists the steps of the default case, in order.
func defaultSteps() []step {
	return []step{
		{"open heap", (*probe).openHeap},
		{"node mode", (*probe).nodeMode},
		{"alloc", (*probe).alloc},
		{"size rounds", (*probe).sizeRounds},
		{"lseek", (*probe).lseek},
		{"lseek refused", (*probe).lseekRefused},
		{"mmap shared", (*probe).mmapShared},
		{"mmap bounds refused", (*probe).mmapBounds},
		{"sync", (*probe).sync},
		{"sync refused", (*probe).syncRefused},
		{"name", (*probe).name},
		{"name refused", (*probe).nameRefused},
		{"read write refused", (*probe).readWriteRefused},
		{"alloc flags refused", (*probe).allocFlagsRefused},
		{"alloc heap flags refused", (*probe).allocHeapFlagsRefused},
		{"alloc zero refused", (*probe).allocZeroRefused},
		{"alloc too large refused", (*probe).allocTooLargeRefused},
		{"alloc fault", (*probe).allocFault},
		{"two buffers", (*probe).twoBuffers},
		{"child reads", (*probe).childReads},
		{"heap closed", (*probe).heapClosed},
	}
}

// ioctl runs the request req on fd with the argument p. It returns the errno.
func ioctl(fd int, req uintptr, p unsafe.Pointer) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(p))
	return errno
}

// errnoOf returns the errno of err, or 0 when err is nil.
func errnoOf(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return errno
	}
	return syscall.EIO
}

// expectErrno returns an error unless got equals want. A want of 0 means success.
func expectErrno(got, want syscall.Errno) error {
	if got != want {
		wantText := want.Error() // only text, because want is not a cause of the error
		return fmt.Errorf("got %w, want %s", got, wantText)
	}
	return nil
}

// expectEINVAL returns an error unless err, the result of the call what, is
// EINVAL. A nil err means that the call succeeded.
func expectEINVAL(what string, err error) error {
	if err == nil {
		return fmt.Errorf("%s gives <nil>, want EINVAL", what)
	}
	if errnoOf(err) != syscall.EINVAL {
		return fmt.Errorf("%s gives %w, want EINVAL", what, err)
	}
	return nil
}

// allocate sends an ALLOC request with the fields of a to heap. It returns the
// request that the kernel wrote back and the errno of the ioctl.
func allocate(heap int, a allocation) (allocation, syscall.Errno) {
	var raw [allocLen]byte
	binary.LittleEndian.PutUint64(raw[allocLenOff:], a.length)
	binary.LittleEndian.PutUint32(raw[allocFDOff:], a.fd)
	binary.LittleEndian.PutUint32(raw[allocFDFlagsOff:], a.fdFlags)
	binary.LittleEndian.PutUint64(raw[allocHeapFlagsOff:], a.heapFlags)
	errno := ioctl(heap, heapAlloc, unsafe.Pointer(&raw[0]))
	return allocation{
		length:    binary.LittleEndian.Uint64(raw[allocLenOff:]),
		fd:        binary.LittleEndian.Uint32(raw[allocFDOff:]),
		fdFlags:   binary.LittleEndian.Uint32(raw[allocFDFlagsOff:]),
		heapFlags: binary.LittleEndian.Uint64(raw[allocHeapFlagsOff:]),
	}, errno
}

// mapBuffer maps length bytes of fd at offset off, shared, with read and write.
func mapBuffer(fd int, off int64, length int) ([]byte, error) {
	return syscall.Mmap(fd, off, length, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
}

// sync sends DMA_BUF_IOCTL_SYNC with flags to fd. It returns the errno.
func syncFlags(fd int, flags uint64) syscall.Errno {
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], flags)
	return ioctl(fd, bufSync, unsafe.Pointer(&raw[0]))
}

// setName sends the name ioctl req with the zero-terminated name to fd.
func setName(fd int, req uintptr, name string) syscall.Errno {
	b := append([]byte(name), 0)
	return ioctl(fd, req, unsafe.Pointer(&b[0]))
}

func (p *probe) openHeap() error {
	fd, err := syscall.Open(heapPath, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	p.heap = fd
	return nil
}

func (p *probe) heapAbsent() error {
	_, err := syscall.Open(heapPath, syscall.O_RDONLY, 0)
	return expectErrno(errnoOf(err), syscall.ENOENT)
}

func (p *probe) nodeMode() error {
	var st syscall.Stat_t
	if err := syscall.Stat(heapPath, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFCHR {
		return fmt.Errorf("mode %#o is not a character device", st.Mode)
	}
	if perm := st.Mode & 0o777; perm != 0o444 {
		return fmt.Errorf("permissions %#o, want 0444", perm)
	}
	return nil
}

func (p *probe) alloc() error {
	got, errno := allocate(p.heap, allocation{length: bufLen, fdFlags: syscall.O_RDWR | syscall.O_CLOEXEC})
	if err := expectErrno(errno, 0); err != nil {
		return err
	}
	if got.length != bufLen {
		return fmt.Errorf("copy back length %d, want %d", got.length, bufLen)
	}
	if got.fd == 0 {
		return errors.New("copy back gives descriptor 0")
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(got.fd), syscall.F_GETFD, 0)
	if err := expectErrno(errno, 0); err != nil {
		return err
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		return errors.New("descriptor lacks close-on-exec")
	}
	p.buf = int(got.fd)
	return nil
}

func (p *probe) sizeRounds() error {
	got, errno := allocate(p.heap, allocation{length: 1, fdFlags: syscall.O_RDWR})
	if err := expectErrno(errno, 0); err != nil {
		return err
	}
	defer syscall.Close(int(got.fd))
	size, err := syscall.Seek(int(got.fd), 0, 2)
	if err != nil {
		return err
	}
	if size != int64(p.pageSz) {
		return fmt.Errorf("size %d for one byte, want %d", size, p.pageSz)
	}
	return nil
}

func (p *probe) lseek() error {
	size, err := syscall.Seek(p.buf, 0, 2)
	if err != nil {
		return err
	}
	if size != bufLen {
		return fmt.Errorf("SEEK_END gives %d, want %d", size, bufLen)
	}
	pos, err := syscall.Seek(p.buf, 0, 0)
	if err != nil {
		return err
	}
	if pos != 0 {
		return fmt.Errorf("SEEK_SET gives %d, want 0", pos)
	}
	return nil
}

func (p *probe) lseekRefused() error {
	_, err := syscall.Seek(p.buf, 0, 1)
	if err := expectEINVAL("SEEK_CUR", err); err != nil {
		return err
	}
	_, err = syscall.Seek(p.buf, int64(p.pageSz), 0)
	return expectEINVAL("SEEK_SET with an offset", err)
}

func (p *probe) mmapShared() error {
	a, err := mapBuffer(p.buf, 0, bufLen)
	if err != nil {
		return err
	}
	b, err := mapBuffer(p.buf, 0, bufLen)
	if err != nil {
		return err
	}
	copy(a, "alpha")
	if got := string(b[:5]); got != "alpha" {
		return fmt.Errorf("second mapping reads %q, want %q", got, "alpha")
	}
	p.mapA, p.mapB = a, b
	return nil
}

func (p *probe) mmapBounds() error {
	_, err := mapBuffer(p.buf, 0, bufLen+p.pageSz)
	if err := expectEINVAL("map past the end", err); err != nil {
		return err
	}
	_, err = mapBuffer(p.buf, int64(p.pageSz), bufLen)
	return expectEINVAL("map with an offset past the end", err)
}

func (p *probe) sync() error {
	for _, flags := range []uint64{syncRead, syncWrite, syncRead | syncWrite | syncEnd} {
		if err := expectErrno(syncFlags(p.buf, flags), 0); err != nil {
			return fmt.Errorf("sync %#x: %w", flags, err)
		}
	}
	return nil
}

func (p *probe) syncRefused() error {
	for _, flags := range []uint64{0, syncEnd, syncRead | 8} {
		if err := expectErrno(syncFlags(p.buf, flags), syscall.EINVAL); err != nil {
			return fmt.Errorf("sync %#x: %w", flags, err)
		}
	}
	return nil
}

// name sets a name of nameBufLen-1 bytes with both name requests. The name and
// its zero byte fill the buffer exactly.
func (p *probe) name() error {
	name31 := strings.Repeat("n", nameBufLen-1)
	if err := expectErrno(setName(p.buf, bufSetName64, name31), 0); err != nil {
		return fmt.Errorf("64-bit name: %w", err)
	}
	if err := expectErrno(setName(p.buf, bufSetName32, name31), 0); err != nil {
		return fmt.Errorf("32-bit name: %w", err)
	}
	return nil
}

// nameRefused sets a name of nameBufLen bytes. With the zero byte, it does not
// fit in the buffer, so the request gives EINVAL.
func (p *probe) nameRefused() error {
	name32 := strings.Repeat("n", nameBufLen)
	return expectErrno(setName(p.buf, bufSetName64, name32), syscall.EINVAL)
}

func (p *probe) readWriteRefused() error {
	_, err := syscall.Read(p.buf, make([]byte, 8))
	if err := expectEINVAL("read", err); err != nil {
		return err
	}
	_, err = syscall.Write(p.buf, []byte("dmaheap!"))
	return expectEINVAL("write", err)
}

func (p *probe) allocFlagsRefused() error {
	_, errno := allocate(p.heap, allocation{length: bufLen, fdFlags: syscall.O_RDWR | syscall.O_NONBLOCK})
	return expectErrno(errno, syscall.EINVAL)
}

func (p *probe) allocHeapFlagsRefused() error {
	_, errno := allocate(p.heap, allocation{length: bufLen, fdFlags: syscall.O_RDWR, heapFlags: 1})
	return expectErrno(errno, syscall.EINVAL)
}

func (p *probe) allocZeroRefused() error {
	_, errno := allocate(p.heap, allocation{length: 0, fdFlags: syscall.O_RDWR})
	return expectErrno(errno, syscall.EINVAL)
}

func (p *probe) allocTooLargeRefused() error {
	_, errno := allocate(p.heap, allocation{length: 1 << 50, fdFlags: syscall.O_RDWR})
	return expectErrno(errno, syscall.ENOMEM)
}

func (p *probe) allocFault() error {
	return expectErrno(ioctl(p.heap, heapAlloc, nil), syscall.EFAULT)
}

func (p *probe) twoBuffers() error {
	a, errno := allocate(p.heap, allocation{length: uint64(p.pageSz), fdFlags: syscall.O_RDWR})
	if err := expectErrno(errno, 0); err != nil {
		return err
	}
	b, errno := allocate(p.heap, allocation{length: uint64(p.pageSz), fdFlags: syscall.O_RDWR})
	if err := expectErrno(errno, 0); err != nil {
		return err
	}
	ma, err := mapBuffer(int(a.fd), 0, p.pageSz)
	if err != nil {
		return err
	}
	mb, err := mapBuffer(int(b.fd), 0, p.pageSz)
	if err != nil {
		return err
	}
	copy(ma, "buffer A")
	copy(mb, "buffer B")
	if got := string(ma[:8]); got != "buffer A" {
		return fmt.Errorf("buffer A reads %q, want %q", got, "buffer A")
	}
	if got := string(mb[:8]); got != "buffer B" {
		return fmt.Errorf("buffer B reads %q, want %q", got, "buffer B")
	}
	return nil
}

// childReads sends the buffer to a child program over a Unix socket. The child
// maps the buffer and verifies the data that the parent wrote.
func (p *probe) childReads() error {
	copy(p.mapA, childData)
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	parentEnd := os.NewFile(uintptr(fds[0]), "parent-socket")
	childEnd := os.NewFile(uintptr(fds[1]), "child-socket")
	defer parentEnd.Close()

	cmd := exec.Command("/proc/self/exe", "-child")
	cmd.ExtraFiles = []*os.File{childEnd}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		childEnd.Close()
		return err
	}
	childEnd.Close()
	if err := syscall.Sendmsg(int(parentEnd.Fd()), []byte("buf"), syscall.UnixRights(p.buf), nil, 0); err != nil {
		return err
	}
	return cmd.Wait()
}

// runChild receives the buffer on descriptor 3 and verifies the data in it.
func runChild() error {
	sock := os.NewFile(3, "parent-socket")
	defer sock.Close()
	data := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := syscall.Recvmsg(int(sock.Fd()), data, oob, 0)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return err
	}
	if len(msgs) != 1 {
		return fmt.Errorf("%d control messages, want 1", len(msgs))
	}
	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil {
		return err
	}
	if len(fds) != 1 {
		return fmt.Errorf("%d descriptors, want 1", len(fds))
	}
	m, err := mapBuffer(fds[0], 0, bufLen)
	if err != nil {
		return err
	}
	if got := string(m[:len(childData)]); got != childData {
		return fmt.Errorf("child reads %q, want %q", got, childData)
	}
	return nil
}

// heapClosed closes the heap descriptor. The buffer stays usable after that.
func (p *probe) heapClosed() error {
	if err := syscall.Close(p.heap); err != nil {
		return err
	}
	p.heap = -1
	size, err := syscall.Seek(p.buf, 0, 2)
	if err != nil {
		return err
	}
	if size != bufLen {
		return fmt.Errorf("buffer size %d after the heap closed, want %d", size, bufLen)
	}
	copy(p.mapA, "closed")
	if got := string(p.mapB[:6]); got != "closed" {
		return fmt.Errorf("mapping reads %q after the heap closed, want %q", got, "closed")
	}
	return nil
}
