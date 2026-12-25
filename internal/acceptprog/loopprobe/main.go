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

// Command loopprobe runs the steps of a loop device in an Android guest. Each
// step prints one line: "<step> ok" when it passes, or "<step> FAILED: <error>"
// when it fails. The probe stops at the first failing step and exits with 1.
// It exits with 0 only when every step passes.
//
// Usage:
//
//	loopprobe [-case off]
//
// The default case runs the loop device steps. It needs the Android devices.
// The case off verifies a guest without the Android devices: the loop control is
// absent, and an ext4 mount of a regular file gives EINVAL.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

// imageGz is the ext4 image of the default test image of the ext4 package.
//
//go:embed default4k.img.gz
var imageGz []byte

const (
	// controlPath is the loop control device.
	controlPath = "/dev/loop-control"
	// devicePath is the first loop device.
	devicePath = "/dev/loop0"
	// addedDevice is the loop device that the event step adds.
	addedDevice = 8

	// Requests of the loop devices and of the loop control. See linux/loop.h.
	loopCtlAdd      = 0x4C80
	loopCtlGetFree  = 0x4C82
	loopConfigure   = 0x4C0A
	loopGetStatus64 = 0x4C05
	blkGetSize64    = 0x80081272

	// loFlagAutoclear is LO_FLAGS_AUTOCLEAR.
	loFlagAutoclear = 4
	// loopConfigLen is the size of loop_config. Its info field starts at cfgInfo.
	loopConfigLen = 304
	cfgBlockSize  = 4
	cfgInfo       = 8
	// loopInfoLen is the size of loop_info64. Its offset and flags fields are
	// at infoOffset and infoFlags.
	loopInfoLen = 232
	infoOffset  = 24
	infoFlags   = 52

	// imageOffset is the offset of the image in the backing file.
	imageOffset = 4096
	// sectorSize is the block size of the loop device.
	sectorSize = 512
	// mapLen is the length of the mapping of the file that the exec step maps.
	mapLen = 4096

	// netlinkKobjectUevent is NETLINK_KOBJECT_UEVENT.
	netlinkKobjectUevent = 15
	// allGroups is the group mask that the event step binds.
	allGroups = 0xffffffff
	// eventTimeoutSec bounds the wait for the event of the add.
	eventTimeoutSec = 5
	// firstSeqnum is the lowest sequence number of an event of a sandbox.
	firstSeqnum = 1001
	// stRDONLY is ST_RDONLY of statfs(2). The syscall package has no such constant.
	stRDONLY = 0x1
)

// The expected contents of the image. The SHA-256 values come from the listing
// of the default image.
const (
	helloText    = "hello ext4\n"
	helloSHA256  = "fdf7c291905cf475f22a434f1f1c188a13496eff7429e6b15dd2887845c3558f"
	longPrefix   = "line 00000 of the long file\n"
	longSize     = 19600
	longSHA256   = "c7e6b98cddae0339bfae8fc2ec9a1961e4e54a023f4437a1257eb885ca698bc8"
	addedHeader  = "add@/devices/virtual/block/loop8"
	readAheadKB  = "/sys/block/loop8/queue/read_ahead_kb"
	readAheadVal = "64\n"
)

// addedFields are the fields of the event of the add that the probe verifies.
var addedFields = []string{
	"ACTION=add",
	"DEVPATH=/devices/virtual/block/loop8",
	"SUBSYSTEM=block",
	"MAJOR=7",
	"MINOR=8",
	"DEVNAME=loop8",
}

// probe holds the state that the steps share.
type probe struct {
	// image is the decompressed ext4 image.
	image []byte
	// dir is the temporary directory of the probe.
	dir string
	// backing is the backing file of the loop device.
	backing string
	// mount is the mount point of the image. It is mounted with MS_RDONLY.
	mount string
	// mountRW is the second mount of the device. It is mounted without MS_RDONLY,
	// so the write steps test the file system and not the mount flag.
	mountRW string
	// control is the descriptor of /dev/loop-control.
	control int
	// dev is the descriptor of /dev/loop0. It holds the device from the
	// configure step to the autoclear step.
	dev int
}

// step is one part of the probe.
type step struct {
	name string
	run  func(*probe) error
}

// loopSteps are the steps of the default case.
var loopSteps = []step{
	{"control open", stepControlOpen},
	{"get free", stepGetFree},
	{"backing file", stepBackingFile},
	{"configure", stepConfigure},
	{"size", stepSize},
	{"mount ro", stepMountRO},
	{"compare files", stepCompareFiles},
	{"mmap prot exec", stepMmapProtExec},
	{"mount rw", stepMountRW},
	{"write refused", stepWriteRefused},
	{"unmount", stepUnmount},
	{"autoclear", stepAutoclear},
	{"add event", stepAddEvent},
	{"read ahead", stepReadAhead},
}

// offSteps are the steps of the case off.
var offSteps = []step{
	{"control absent", stepControlAbsent},
	{"ext4 file mount", stepExt4FileMount},
}

func main() {
	caseName := flag.String("case", "", `"" runs the loop device steps; "off" runs the checks without Android devices`)
	flag.Parse()
	var steps []step
	switch *caseName {
	case "":
		steps = loopSteps
	case "off":
		steps = offSteps
	default:
		fmt.Fprintf(os.Stderr, "loopprobe: unknown case %q\n", *caseName)
		os.Exit(2)
	}
	p := &probe{}
	for _, s := range steps {
		if err := s.run(p); err != nil {
			fmt.Printf("%s FAILED: %v\n", s.name, err)
			os.Exit(1)
		}
		fmt.Printf("%s ok\n", s.name)
	}
	os.Exit(0)
}

// ioctlInt runs the request req on fd with the integer argument arg. It returns
// the result of the call.
func ioctlInt(fd int, req, arg uintptr) (uintptr, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg)
	if errno != 0 {
		return 0, errno
	}
	return r, nil
}

// ioctlPtr runs the request req on fd with the pointer p.
func ioctlPtr(fd int, req uintptr, p unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(p))
	if errno != 0 {
		return errno
	}
	return nil
}

// sha256Hex returns the SHA-256 digest of b in hexadecimal.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// isErrno reports whether err is the error errno.
func isErrno(err error, errno syscall.Errno) bool {
	return errors.Is(err, errno)
}

// wrongErrno returns the error of the call what, which gave err and not the
// errno with the name want. A nil err means that the call succeeded.
func wrongErrno(what string, err error, want string) error {
	if err == nil {
		return fmt.Errorf("%s: <nil>, want %s", what, want)
	}
	return fmt.Errorf("%s: %w, want %s", what, err, want)
}

func stepControlOpen(p *probe) error {
	fd, err := syscall.Open(controlPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	p.control = fd
	return nil
}

func stepGetFree(p *probe) error {
	n, err := ioctlInt(p.control, loopCtlGetFree, 0)
	if err != nil {
		return err
	}
	if n != 0 {
		return fmt.Errorf("LOOP_CTL_GET_FREE returned %d, want 0", n)
	}
	return nil
}

func stepBackingFile(p *probe) error {
	zr, err := gzip.NewReader(bytes.NewReader(imageGz))
	if err != nil {
		return err
	}
	image, err := io.ReadAll(zr)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "loopprobe-")
	if err != nil {
		return err
	}
	p.image = image
	p.dir = dir
	p.backing = filepath.Join(dir, "image.img")
	data := make([]byte, imageOffset+len(image))
	copy(data[imageOffset:], image)
	return os.WriteFile(p.backing, data, 0o600)
}

func stepConfigure(p *probe) error {
	bf, err := os.OpenFile(p.backing, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer bf.Close()
	dev, err := syscall.Open(devicePath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	cfg := make([]byte, loopConfigLen)
	binary.LittleEndian.PutUint32(cfg[0:], uint32(bf.Fd()))
	binary.LittleEndian.PutUint32(cfg[cfgBlockSize:], sectorSize)
	binary.LittleEndian.PutUint64(cfg[cfgInfo+infoOffset:], imageOffset)
	binary.LittleEndian.PutUint32(cfg[cfgInfo+infoFlags:], loFlagAutoclear)
	if err := ioctlPtr(dev, loopConfigure, unsafe.Pointer(&cfg[0])); err != nil {
		syscall.Close(dev)
		return err
	}
	p.dev = dev
	return nil
}

func stepSize(p *probe) error {
	var size uint64
	if err := ioctlPtr(p.dev, blkGetSize64, unsafe.Pointer(&size)); err != nil {
		return err
	}
	if size != uint64(len(p.image)) {
		return fmt.Errorf("BLKGETSIZE64 is %d, want %d", size, len(p.image))
	}
	return nil
}

func stepMountRO(p *probe) error {
	p.mount = filepath.Join(p.dir, "mnt")
	if err := os.Mkdir(p.mount, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(devicePath, p.mount, "ext4", syscall.MS_RDONLY, ""); err != nil {
		return err
	}
	return checkStatfsRDONLY(p.mount, true)
}

// checkStatfsRDONLY verifies that statfs of path reports ST_RDONLY when readonly is true, and
// that it does not report ST_RDONLY when readonly is false.
func checkStatfsRDONLY(path string, readonly bool) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return err
	}
	if got := st.Flags&stRDONLY != 0; got != readonly {
		return fmt.Errorf("statfs %s has ST_RDONLY %v, want %v", path, got, readonly)
	}
	return nil
}

// stepMountRW mounts the device a second time, without MS_RDONLY. The write steps use this mount.
func stepMountRW(p *probe) error {
	p.mountRW = filepath.Join(p.dir, "rw")
	if err := os.Mkdir(p.mountRW, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(devicePath, p.mountRW, "ext4", 0, ""); err != nil {
		return err
	}
	return checkStatfsRDONLY(p.mountRW, false)
}

func stepCompareFiles(p *probe) error {
	hello, err := os.ReadFile(filepath.Join(p.mount, "hello.txt"))
	if err != nil {
		return err
	}
	if string(hello) != helloText {
		return fmt.Errorf("hello.txt has %q, want %q", hello, helloText)
	}
	if got := sha256Hex(hello); got != helloSHA256 {
		return fmt.Errorf("hello.txt has SHA-256 %s, want %s", got, helloSHA256)
	}
	long, err := os.ReadFile(filepath.Join(p.mount, "dir", "long.txt"))
	if err != nil {
		return err
	}
	if len(long) != longSize {
		return fmt.Errorf("dir/long.txt has %d bytes, want %d", len(long), longSize)
	}
	if !bytes.HasPrefix(long, []byte(longPrefix)) {
		return fmt.Errorf("dir/long.txt starts with %q, want %q", long[:len(longPrefix)], longPrefix)
	}
	if got := sha256Hex(long); got != longSHA256 {
		return fmt.Errorf("dir/long.txt has SHA-256 %s, want %s", got, longSHA256)
	}
	return nil
}

// stepMmapProtExec maps hello.txt with PROT_EXEC and verifies that the mapping has the bytes of the file.
func stepMmapProtExec(p *probe) error {
	path := filepath.Join(p.mount, "hello.txt")
	want, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(want) > mapLen {
		return fmt.Errorf("hello.txt has %d bytes, the mapping has %d", len(want), mapLen)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := syscall.Mmap(int(f.Fd()), 0, mapLen, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(m)
	if !bytes.Equal(m[:len(want)], want) {
		return fmt.Errorf("the mapping has %q, the file has %q", m[:len(want)], want)
	}
	return nil
}

// stepWriteRefused runs the write attempts on the mount without MS_RDONLY. The
// VFS refuses writes on a read-only mount before the file system sees them, so
// only this mount shows that the image itself refuses them.
func stepWriteRefused(p *probe) error {
	f, err := os.OpenFile(filepath.Join(p.mountRW, "hello.txt"), os.O_WRONLY, 0)
	if err == nil {
		f.Close()
	}
	if !isErrno(err, syscall.EROFS) {
		return wrongErrno("open hello.txt for writing", err, "EROFS")
	}
	f, err = os.OpenFile(filepath.Join(p.mountRW, "new.txt"), os.O_CREATE|os.O_WRONLY, 0o644)
	if err == nil {
		f.Close()
	}
	if !isErrno(err, syscall.EROFS) {
		return wrongErrno("create new.txt", err, "EROFS")
	}
	if err := os.Mkdir(filepath.Join(p.mountRW, "newdir"), 0o755); !isErrno(err, syscall.EROFS) {
		return wrongErrno("mkdir newdir", err, "EROFS")
	}
	return nil
}

// stepUnmount unmounts both mounts of the device, the one with MS_RDONLY last.
func stepUnmount(p *probe) error {
	if err := syscall.Unmount(p.mountRW, 0); err != nil {
		return err
	}
	return syscall.Unmount(p.mount, 0)
}

func stepAutoclear(p *probe) error {
	// The probe keeps its descriptor open during the unmount, so the autoclear
	// waits for this close.
	if err := syscall.Close(p.dev); err != nil {
		return err
	}
	fd, err := syscall.Open(devicePath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var info [loopInfoLen]byte
	err = ioctlPtr(fd, loopGetStatus64, unsafe.Pointer(&info[0]))
	if !isErrno(err, syscall.ENXIO) {
		return wrongErrno("LOOP_GET_STATUS64 after the autoclear", err, "ENXIO")
	}
	return nil
}

func stepAddEvent(p *probe) error {
	sock, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkKobjectUevent)
	if err != nil {
		return err
	}
	defer syscall.Close(sock)
	if err := syscall.Bind(sock, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: allGroups}); err != nil {
		return err
	}
	tv := syscall.Timeval{Sec: eventTimeoutSec}
	if err := syscall.SetsockoptTimeval(sock, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	n, err := ioctlInt(p.control, loopCtlAdd, addedDevice)
	if err != nil {
		return err
	}
	if n != addedDevice {
		return fmt.Errorf("LOOP_CTL_ADD %d returned %d", addedDevice, n)
	}
	buf := make([]byte, 4096)
	cnt, _, err := syscall.Recvfrom(sock, buf, 0)
	if err != nil {
		return fmt.Errorf("receive the event of the add: %w", err)
	}
	return verifyAddedEvent(buf[:cnt])
}

// verifyAddedEvent verifies the header and the fields of the event of loop8. Each
// field of the payload ends with a zero byte.
func verifyAddedEvent(payload []byte) error {
	have := make(map[string]bool)
	seqnum := ""
	for f := range bytes.SplitSeq(payload, []byte{0}) {
		have[string(f)] = true
		if v, ok := bytes.CutPrefix(f, []byte("SEQNUM=")); ok {
			seqnum = string(v)
		}
	}
	if !have[addedHeader] {
		return fmt.Errorf("the event lacks %q; it has %q", addedHeader, payload)
	}
	for _, want := range addedFields {
		if !have[want] {
			return fmt.Errorf("the event lacks %q; it has %q", want, payload)
		}
	}
	n, err := strconv.ParseUint(seqnum, 10, 64)
	if err != nil || n < firstSeqnum {
		return fmt.Errorf("SEQNUM is %q, want a decimal number of at least %d", seqnum, firstSeqnum)
	}
	return nil
}

func stepReadAhead(p *probe) error {
	f, err := os.OpenFile(readAheadKB, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(readAheadVal)); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	got, err := os.ReadFile(readAheadKB)
	if err != nil {
		return err
	}
	if string(got) != readAheadVal {
		return fmt.Errorf("read_ahead_kb reads %q, want %q", got, readAheadVal)
	}
	return nil
}

func stepControlAbsent(p *probe) error {
	fd, err := syscall.Open(controlPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err == nil {
		syscall.Close(fd)
		return fmt.Errorf("%s opened, want ENOENT", controlPath)
	}
	if !isErrno(err, syscall.ENOENT) {
		return wrongErrno("open "+controlPath, err, "ENOENT")
	}
	return nil
}

func stepExt4FileMount(p *probe) error {
	dir, err := os.MkdirTemp("", "loopprobe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "image.img")
	if err := os.WriteFile(src, []byte(helloText), 0o600); err != nil {
		return err
	}
	mnt := filepath.Join(dir, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		return err
	}
	err = syscall.Mount(src, mnt, "ext4", syscall.MS_RDONLY, "")
	if !isErrno(err, syscall.EINVAL) {
		return wrongErrno("mount ext4 of a regular file", err, "EINVAL")
	}
	return nil
}
