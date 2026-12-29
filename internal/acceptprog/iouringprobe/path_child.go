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

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

func testPathPersonality() error {
	dir, cleanup, err := pathBaseDir("iouring-path-pers-")
	if err != nil {
		return err
	}
	defer cleanup()

	cmd := exec.Command("/proc/self/exe", "path-personality-child", dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("path-personality-child failed: %w\n%s", err, string(out))
	}
	return nil
}

func runPathPersonalityChild(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing dir arg")
	}
	// Setresuid changes the credentials of one thread, so keep that thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	root, err := os.OpenRoot(args[0])
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Mkdir("secret", 0o700); err != nil {
		return err
	}
	if err := root.WriteFile("secret/f.txt", []byte("secret"), 0o600); err != nil {
		return err
	}
	secretFile := filepath.Join(root.Name(), "secret", "f.txt")

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Register root personality first, then drop privileges to nobody and register unpriv personality.
	persRoot, errno := r.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || persRoot < 1 {
		return fmt.Errorf("REGISTER_PERSONALITY(root) = (%d, %w)", persRoot, errno)
	}
	if err := unix.Setresgid(65534, 65534, 65534); err != nil {
		return err
	}
	if err := unix.Setresuid(65534, 65534, 65534); err != nil {
		return err
	}
	persUnpriv, errno := r.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || persUnpriv < 1 {
		return fmt.Errorf("REGISTER_PERSONALITY(unpriv) = (%d, %w)", persUnpriv, errno)
	}

	cpath := cstrBytes(secretFile)
	// Unprivileged personality is denied with EACCES.
	if err := expectRes(r, "OPENAT(unpriv pers)", ioUringSQE{
		Opcode:      ioRingOpOpenat,
		FD:          unix.AT_FDCWD,
		Addr:        uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:     unix.O_RDONLY,
		Personality: uint16(persUnpriv),
		UserData:    1,
	}, -int32(unix.EACCES)); err != nil {
		return err
	}

	// Root personality succeeds even after the child dropped privileges.
	fd, err := expectFD(r, "OPENAT(root pers)", ioUringSQE{
		Opcode:      ioRingOpOpenat,
		FD:          unix.AT_FDCWD,
		Addr:        uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:     unix.O_RDONLY,
		Personality: uint16(persRoot),
		UserData:    2,
	})
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	return nil
}

func testPathSharerCwdRoot() error {
	dir, cleanup, err := pathBaseDir("iouring-sharer-")
	if err != nil {
		return err
	}
	defer cleanup()

	dirA := filepath.Join(dir, "dirA")
	dirB := filepath.Join(dir, "dirB")
	if err := os.Mkdir(dirA, 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dirB, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dirA, "item.txt"), []byte("AAA"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dirB, "item.txt"), []byte("BBBBBBB"), 0o644); err != nil {
		return err
	}

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Change parent's cwd to dirA while child uses dirB on the same shared ring.
	origWD, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := unix.Chdir(dirA); err != nil {
		return err
	}
	defer func() { _ = unix.Chdir(origWD) }()

	dupFD, err := unix.Dup(r.fd)
	if err != nil {
		return err
	}
	ringFile := os.NewFile(uintptr(dupFD), "io_uring")
	defer ringFile.Close()

	paramBytes := unsafe.Slice((*byte)(unsafe.Pointer(&r.params)), unsafe.Sizeof(r.params))
	cmd := exec.Command("/proc/self/exe", "path-sharer-child", "3", dirB, dirA, hex.EncodeToString(paramBytes))
	cmd.ExtraFiles = []*os.File{ringFile}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("path-sharer-child failed: %w\n%s", err, string(out))
	}
	return nil
}

func runPathSharerChild(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("missing args")
	}
	ringFD, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	dirB := args[1]
	dirA := args[2]
	rawParams, err := hex.DecodeString(args[3])
	if err != nil {
		return err
	}
	var params ioUringParams
	if len(rawParams) != int(unsafe.Sizeof(params)) {
		return fmt.Errorf("params len = %d, want %d", len(rawParams), unsafe.Sizeof(params))
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&params)), unsafe.Sizeof(params)), rawParams)

	r, unmap, err := mapSharedRing(ringFD, params)
	if err != nil {
		return err
	}
	defer unmap()

	// Change child cwd to dirB and verify relative STATX sees dirB/item.txt (7 bytes), not dirA/item.txt (3 bytes).
	if err := unix.Chdir(dirB); err != nil {
		return fmt.Errorf("chdir(%s): %w", dirB, err)
	}
	rel := cstrBytes("item.txt")
	var st unix.Statx_t
	if err := expectRes(r, "child relative STATX", ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&rel[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st))),
		Len:      unix.STATX_BASIC_STATS,
		UserData: 1,
	}, 0); err != nil {
		return err
	}
	if st.Size != 7 {
		return fmt.Errorf("child relative STATX size = %d, want 7 (dirB)", st.Size)
	}

	// Chroot child to dirB and verify absolute "/item.txt" resolves under dirB while parent dirA path is invisible.
	if err := unix.Chroot(dirB); err != nil {
		return fmt.Errorf("chroot(%s): %w", dirB, err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir(/): %w", err)
	}
	absItem := cstrBytes("/item.txt")
	fd, err := expectFD(r, "child chroot OPENAT(/item.txt)", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&absItem[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 2,
	})
	if err != nil {
		return err
	}
	_ = unix.Close(fd)

	outside := cstrBytes(filepath.Join(dirA, "item.txt"))
	if err := expectRes(r, "child chroot STATX(outside)", ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&outside[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st))),
		Len:      unix.STATX_BASIC_STATS,
		UserData: 3,
	}, -int32(unix.ENOENT)); err != nil {
		return err
	}
	return nil
}

// mapSharedRing maps the ring ringFD that another process set up with params.
func mapSharedRing(ringFD int, params ioUringParams) (*probeRing, func(), error) {
	ringSize := max(ringRegionSizeSQ(&params), ringRegionSizeCQ(&params))
	ringMem, err := unix.Mmap(ringFD, ioRingOffSQRing, ringSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("child mmap ring: %w", err)
	}
	sqesSize := int(params.SQEntries) * int(unsafe.Sizeof(ioUringSQE{}))
	sqesMem, err := unix.Mmap(ringFD, ioRingOffSQEs, sqesSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Munmap(ringMem)
		return nil, nil, fmt.Errorf("child mmap sqes: %w", err)
	}
	r := &probeRing{fd: ringFD, params: params, sqMem: ringMem, cqMem: ringMem, sqesMem: sqesMem, singleMMap: true}
	return r, func() {
		_ = unix.Munmap(sqesMem)
		_ = unix.Munmap(ringMem)
	}, nil
}

func testPathCancelCloseSQPoll() error {
	dir, cleanup, err := pathBaseDir("iouring-sqpoll-path-")
	if err != nil {
		return err
	}
	defer cleanup()

	fifoPath := filepath.Join(dir, "block.fifo")
	if err := unix.Mkfifo(fifoPath, 0o666); err != nil {
		return fmt.Errorf("mkfifo: %w", err)
	}
	if err := cancelAndCloseBlockedOpen(fifoPath); err != nil {
		return err
	}

	// SQPOLL submit of linked OPENAT (direct), READ, and CLOSE.
	want := []byte("sqpoll-probe-path")
	filePath := filepath.Join(dir, "sqp.txt")
	if err := os.WriteFile(filePath, want, 0o644); err != nil {
		return err
	}
	sqp, err := openRing(16, ioRingSetupSQPoll|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer sqp.Close()
	if err := registerSparseFileTable(sqp, 2); err != nil {
		return err
	}
	return directOpenReadClose(sqp, filePath, want, func() error {
		// Wake once. directOpenReadClose already waits for all three CQEs
		// with a deadline and handles signal interruptions without resubmitting.
		if _, errno := sqp.enter(0, 0, ioRingEnterSQWakeup, nil, 0); errno != 0 {
			return fmt.Errorf("SQPOLL enter: %w", errno)
		}
		return nil
	})
}

// cancelAndCloseBlockedOpen cancels an OPENAT that blocks on the FIFO at path.
// It then submits another one and closes the ring while the worker runs.
func cancelAndCloseBlockedOpen(path string) error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	cfifo := cstrBytes(path)
	blockedOpen := ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cfifo[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 501,
	}
	r.pushSQE(blockedOpen)
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit blocking FIFO open = (%d, %w)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     501,
		UserData: 502,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel blocking FIFO open = (%d, %w)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	allowed := map[uint64][]int32{
		501: {-int32(unix.EINTR), -int32(unix.ECANCELED)},
		502: {0, -int32(unix.EALREADY)},
	}
	for _, cqe := range cqes {
		if want, ok := allowed[cqe.UserData]; !ok || !slices.Contains(want, cqe.Res) {
			return fmt.Errorf("cancel cqe = %+v, want a result in %v", cqe, allowed)
		}
	}

	// The cancelled open left no reader, so a nonblocking writer gets ENXIO.
	if fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK, 0); !errors.Is(err, unix.ENXIO) {
		if err == nil {
			unix.Close(fd)
		}
		return fmt.Errorf("open the FIFO for writing after the cancel = %w, want ENXIO", err)
	}

	blockedOpen.UserData = 503
	r.pushSQE(blockedOpen)
	n, errno := r.enter(1, 0, 0, nil, 0)
	runtime.KeepAlive(cfifo)
	if errno != 0 || n != 1 {
		return fmt.Errorf("submit second FIFO open = (%d, %w)", n, errno)
	}
	return nil
}
