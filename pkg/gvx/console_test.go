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

package gvx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/dev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func buildGuestConsoleProbeELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	const src = `package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	ioctlTCGETS     = 0x5401
	ioctlTIOCSCTTY  = 0x540e
	ioctlTIOCGPGRP  = 0x540f
	ioctlTIOCSPGRP  = 0x5410
	ioctlTIOCGWINSZ = 0x5413
	ioctlTIOCNOTTY  = 0x5422
	ioctlTIOCGSID   = 0x5429
	ioctlTIOCGPTN   = 0x80045430
	ioctlTIOCSPTLCK = 0x40045431
	pollIn          = 0x0001
	pollOut         = 0x0004
	tmpfsMagic      = 0x01021994
)

type pollFD struct {
	fd      int32
	events  int16
	revents int16
}

func ppollOne(fd int, events int16) (int16, error) {
	pfd := pollFD{fd: int32(fd), events: events}
	ts := syscall.Timespec{Sec: 1}
	n, _, errno := syscall.Syscall6(
		syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&pfd)),
		1,
		uintptr(unsafe.Pointer(&ts)),
		0,
		8,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	if n != 1 {
		return 0, fmt.Errorf("ppoll returned %d, want 1", n)
	}
	return pfd.revents, nil
}

func major(rdev uint64) uint64 { return (rdev >> 8) & 0xfff }
func minor(rdev uint64) uint64 { return (rdev & 0xff) | ((rdev >> 12) & 0xfff00) }
func makedev(maj, min uint32) int {
	return int(((uint64(maj) & 0xfff) << 8) | (uint64(min) & 0xff) | ((uint64(min) & 0xfff00) << 12))
}

func runUnprivilegedCheck() {
	if _, err := os.OpenFile("/dev/console", os.O_RDWR, 0); !os.IsPermission(err) {
		fmt.Fprintf(os.Stderr, "unprivileged open /dev/console = %v, want EACCES\n", err)
		os.Exit(30)
	}
	if err := syscall.Mknod("/tmp/console-bad", syscall.S_IFCHR|0o600, makedev(5, 1)); err != syscall.EPERM {
		fmt.Fprintf(os.Stderr, "unprivileged mknod 5:1 = %v, want EPERM\n", err)
		os.Exit(31)
	}
	if _, err := os.Stdout.Write([]byte("UNPRIV_OK\n")); err != nil {
		os.Exit(32)
	}
}

func verifyDevTTYForHeadlessConsole(consoleFD uintptr) {
	var pgid int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCGPGRP, uintptr(unsafe.Pointer(&pgid))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "unattached TIOCGPGRP = %v, want ENOTTY\n", errno)
		os.Exit(23)
	}
	var sid int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCGSID, uintptr(unsafe.Pointer(&sid))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "unattached TIOCGSID = %v, want ENOTTY\n", errno)
		os.Exit(24)
	}
	wantPGID := int32(os.Getpid())
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCSPGRP, uintptr(unsafe.Pointer(&wantPGID))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "unattached TIOCSPGRP = %v, want ENOTTY\n", errno)
		os.Exit(25)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCSCTTY, 0); errno != 0 {
		fmt.Fprintf(os.Stderr, "TIOCSCTTY /dev/console: %v\n", errno)
		os.Exit(26)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCGPGRP, uintptr(unsafe.Pointer(&pgid))); errno != 0 || pgid != wantPGID {
		fmt.Fprintf(os.Stderr, "attached TIOCGPGRP = (%d, %v), want (%d, 0)\n", pgid, errno, wantPGID)
		os.Exit(27)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCGSID, uintptr(unsafe.Pointer(&sid))); errno != 0 || sid != wantPGID {
		fmt.Fprintf(os.Stderr, "attached TIOCGSID = (%d, %v), want (%d, 0)\n", sid, errno, wantPGID)
		os.Exit(28)
	}

	var ttyPathSt syscall.Stat_t
	if err := syscall.Stat("/dev/tty", &ttyPathSt); err != nil {
		fmt.Fprintf(os.Stderr, "stat /dev/tty: %v\n", err)
		os.Exit(29)
	}
	ttyF, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open /dev/tty: %v\n", err)
		os.Exit(33)
	}
	var ttyFDSt syscall.Stat_t
	if err := syscall.Fstat(int(ttyF.Fd()), &ttyFDSt); err != nil {
		fmt.Fprintf(os.Stderr, "fstat /dev/tty: %v\n", err)
		os.Exit(34)
	}
	if ttyFDSt.Dev != ttyPathSt.Dev || ttyFDSt.Ino != ttyPathSt.Ino || ttyFDSt.Rdev != ttyPathSt.Rdev {
		fmt.Fprintf(os.Stderr, "fstat /dev/tty mismatch: path=(%d,%d,%d) fd=(%d,%d,%d)\n",
			ttyPathSt.Dev, ttyPathSt.Ino, ttyPathSt.Rdev, ttyFDSt.Dev, ttyFDSt.Ino, ttyFDSt.Rdev)
		os.Exit(35)
	}
	var ttyFS syscall.Statfs_t
	if err := syscall.Fstatfs(int(ttyF.Fd()), &ttyFS); err != nil || ttyFS.Type != tmpfsMagic {
		fmt.Fprintf(os.Stderr, "fstatfs /dev/tty = (%#x, %v), want tmpfsMagic\n", ttyFS.Type, err)
		os.Exit(36)
	}
	var pbuf [4]byte
	if _, err := syscall.Pread(int(ttyF.Fd()), pbuf[:], 0); err != syscall.ESPIPE {
		fmt.Fprintf(os.Stderr, "pread /dev/tty = %v, want ESPIPE\n", err)
		os.Exit(37)
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ttyF.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptn))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "TIOCGPTN /dev/tty = %v, want ENOTTY\n", errno)
		os.Exit(38)
	}
	ttyF.Close()

	// TIOCNOTTY from the session leader sends SIGHUP to the foreground group.
	signal.Ignore(syscall.SIGHUP)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCNOTTY, 0); errno != 0 {
		fmt.Fprintf(os.Stderr, "TIOCNOTTY /dev/console: %v\n", errno)
		os.Exit(39)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, consoleFD, ioctlTIOCGPGRP, uintptr(unsafe.Pointer(&pgid))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "detached TIOCGPGRP = %v, want ENOTTY\n", errno)
		os.Exit(40)
	}
}

func main() {
	mode := "headless"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if mode == "unpriv" {
		runUnprivilegedCheck()
		return
	}

	var pathSt syscall.Stat_t
	if err := syscall.Stat("/dev/console", &pathSt); err != nil {
		fmt.Fprintf(os.Stderr, "stat /dev/console: %v\n", err)
		os.Exit(2)
	}
	if pathSt.Mode&syscall.S_IFMT != syscall.S_IFCHR || pathSt.Mode&0o777 != 0o600 || major(uint64(pathSt.Rdev)) != 5 || minor(uint64(pathSt.Rdev)) != 1 {
		fmt.Fprintf(os.Stderr, "stat /dev/console mode=%#o rdev=%d:%d\n", pathSt.Mode, major(uint64(pathSt.Rdev)), minor(uint64(pathSt.Rdev)))
		os.Exit(3)
	}
	if target, err := os.Readlink("/dev/char/5:1"); err != nil || target != "../console" {
		fmt.Fprintf(os.Stderr, "readlink /dev/char/5:1 = (%q, %v), want ../console\n", target, err)
		os.Exit(41)
	}

	f, err := os.OpenFile("/dev/console", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open /dev/console: %v\n", err)
		os.Exit(4)
	}
	defer f.Close()

	var fdSt syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &fdSt); err != nil {
		fmt.Fprintf(os.Stderr, "fstat /dev/console: %v\n", err)
		os.Exit(5)
	}
	if fdSt.Mode != pathSt.Mode || fdSt.Dev != pathSt.Dev || fdSt.Ino != pathSt.Ino || fdSt.Rdev != pathSt.Rdev {
		fmt.Fprintf(os.Stderr, "fstat mismatch: path=(dev=%d ino=%d mode=%#o rdev=%d) fd=(dev=%d ino=%d mode=%#o rdev=%d)\n",
			pathSt.Dev, pathSt.Ino, pathSt.Mode, pathSt.Rdev, fdSt.Dev, fdSt.Ino, fdSt.Mode, fdSt.Rdev)
		os.Exit(6)
	}

	var fsSt syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fsSt); err != nil || fsSt.Type != tmpfsMagic {
		fmt.Fprintf(os.Stderr, "fstatfs /dev/console = (type=%#x, err=%v), want tmpfsMagic\n", fsSt.Type, err)
		os.Exit(12)
	}

	var pbuf [4]byte
	if _, err := syscall.Pread(int(f.Fd()), pbuf[:], 0); err != syscall.ESPIPE {
		fmt.Fprintf(os.Stderr, "pread /dev/console = %v, want ESPIPE\n", err)
		os.Exit(13)
	}
	if _, err := syscall.Pwrite(int(f.Fd()), []byte("x"), 0); err != syscall.ESPIPE {
		fmt.Fprintf(os.Stderr, "pwrite /dev/console = %v, want ESPIPE\n", err)
		os.Exit(14)
	}

	var termios [64]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ioctlTCGETS, uintptr(unsafe.Pointer(&termios[0]))); errno != 0 {
		fmt.Fprintf(os.Stderr, "TCGETS /dev/console: %v\n", errno)
		os.Exit(7)
	}
	var winsize [8]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ioctlTIOCGWINSZ, uintptr(unsafe.Pointer(&winsize[0]))); errno != 0 {
		fmt.Fprintf(os.Stderr, "TIOCGWINSZ /dev/console: %v\n", errno)
		os.Exit(8)
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptn))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "TIOCGPTN /dev/console = %v, want ENOTTY\n", errno)
		os.Exit(15)
	}
	var lock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&lock))); errno != syscall.ENOTTY {
		fmt.Fprintf(os.Stderr, "TIOCSPTLCK /dev/console = %v, want ENOTTY\n", errno)
		os.Exit(16)
	}

	// Headless O_RDWR console must not assert POLLHUP when polling for POLLOUT.
	if mode == "headless" {
		revents, err := ppollOne(int(f.Fd()), pollOut)
		if err != nil || revents != pollOut {
			fmt.Fprintf(os.Stderr, "headless ppoll(POLLOUT) = (%#x, %v), want %#x\n", revents, err, pollOut)
			os.Exit(17)
		}
		verifyDevTTYForHeadlessConsole(f.Fd())
	}

	// Write-only /dev/console must not leak POLLIN or POLLHUP.
	wOnly, err := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open O_WRONLY /dev/console: %v\n", err)
		os.Exit(18)
	}
	revents, err := ppollOne(int(wOnly.Fd()), pollIn|pollOut)
	wOnly.Close()
	if err != nil || revents != pollOut {
		fmt.Fprintf(os.Stderr, "O_WRONLY ppoll(POLLIN|POLLOUT) = (%#x, %v), want %#x (no POLLIN/POLLHUP)\n", revents, err, pollOut)
		os.Exit(19)
	}

	var (
		wg      sync.WaitGroup
		errMu   sync.Mutex
		wErrors []error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		wErrors = append(wErrors, err)
		errMu.Unlock()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 8 {
			_, err := f.Write([]byte("CONSOLE_LINE\n"))
			recordErr(err)
		}
	}()
	go func() {
		defer wg.Done()
		for range 8 {
			_, err := os.Stdout.Write([]byte("STDOUT_LINE\n"))
			recordErr(err)
		}
	}()
	wg.Wait()
	if len(wErrors) > 0 {
		fmt.Fprintf(os.Stderr, "concurrent writes failed: %v\n", wErrors[0])
		os.Exit(20)
	}

	if mode == "headless" {
		buf := make([]byte, 32)
		n, rErr := f.Read(buf)
		if n != 0 || rErr != io.EOF {
			fmt.Fprintf(os.Stderr, "headless read /dev/console = (%d, %v), want (0, EOF)\n", n, rErr)
			os.Exit(9)
		}
		inLine, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || strings.TrimSpace(inLine) != "stdin-secret" {
			fmt.Fprintf(os.Stderr, "headless stdin = (%q, %v), want stdin-secret\n", inLine, err)
			os.Exit(10)
		}
		if _, err := f.Write([]byte("HEADLESS_OK\n")); err != nil {
			fmt.Fprintf(os.Stderr, "write HEADLESS_OK: %v\n", err)
			os.Exit(21)
		}
		return
	}

	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "tty-secret" {
		fmt.Fprintf(os.Stderr, "tty read /dev/console = (%q, %v), want tty-secret\n", line, err)
		os.Exit(11)
	}
	if _, err := f.Write([]byte("TTY_OK\n")); err != nil {
		fmt.Fprintf(os.Stderr, "write TTY_OK: %v\n", err)
		os.Exit(22)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module consoleprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "consoleprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest consoleprobe: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read consoleprobe: %v", err)
	}
	return data
}

func TestGuestConsoleBootHeadlessAndTTY(t *testing.T) {
	requireCheckpointGuestBackend(t)

	probeELF := buildGuestConsoleProbeELF(t)
	layer, err := testimage.Tar(
		testimage.File{Name: "bin/consoleprobe", Data: probeELF, Mode: 0o755},
	)
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	regURL := testimage.NewRegistry(t, "consoleprobe", "latest", testimage.Image{
		Arch:       runtime.GOARCH,
		Layers:     [][]byte{layer},
		Entrypoint: []string{"/bin/consoleprobe"},
	})

	runCase := func(t *testing.T, tty bool, user, mode, stdinData, wantMarker string, wantLines int) {
		t.Helper()
		var outB, errB bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		sb, err := New(ctx, Config{
			Name:                   "console-" + mode,
			Platform:               PlatformAuto,
			AllowUnconfinedSystrap: runtime.GOOS == "windows",
			OCIImage:               "consoleprobe:latest",
			RegistryBaseURL:        regURL,
			OCICacheDir:            t.TempDir(),
			NetworkMode:            NetModeNone,
			DisableHostLockdown:    true,
			TTY:                    tty,
			User:                   user,
			Cmd:                    []string{mode},
			Envv:                   []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=2"},
			Stdin:                  strings.NewReader(stdinData),
			Stdout:                 &outB,
			Stderr:                 &errB,
		})
		if err != nil {
			t.Fatalf("New(%s): %v", mode, err)
		}
		defer func() {
			if cErr := sb.Close(); cErr != nil {
				t.Errorf("Close(%s): %v", mode, cErr)
			}
		}()
		code, err := sb.Run(ctx)
		if err != nil || code != 0 {
			t.Fatalf("Run(%s) = (%d, %v), stdout=%q stderr=%q", mode, code, err, outB.String(), errB.String())
		}
		got := outB.String()
		if wantLines > 0 {
			if n := strings.Count(got, "CONSOLE_LINE\n"); n != wantLines {
				t.Fatalf("Run(%s) CONSOLE_LINE count = %d, want %d; stdout=%q", mode, n, wantLines, got)
			}
			if n := strings.Count(got, "STDOUT_LINE\n"); n != wantLines {
				t.Fatalf("Run(%s) STDOUT_LINE count = %d, want %d; stdout=%q", mode, n, wantLines, got)
			}
		}
		if !strings.Contains(got, wantMarker+"\n") {
			t.Fatalf("Run(%s) stdout = %q, missing %q", mode, got, wantMarker)
		}
	}

	t.Run("Headless", func(t *testing.T) {
		runCase(t, false, "", "headless", "stdin-secret\n", "HEADLESS_OK", 8)
	})
	t.Run("TTY", func(t *testing.T) {
		runCase(t, true, "", "tty", "tty-secret\n", "TTY_OK", 8)
	})
	t.Run("UnprivilegedDenied", func(t *testing.T) {
		runCase(t, false, "65534:65534", "unpriv", "", "UNPRIV_OK", 0)
	})
}

type savedConsoleGraph struct {
	vfsObj      *vfs.VirtualFilesystem
	root        vfs.VirtualDentry
	stdioFDs    [3]*vfs.FileDescription
	extraStdFDs [3]*vfs.FileDescription
	consoleFD   *vfs.FileDescription
	wOnlyFD     *vfs.FileDescription
	cttyFD      *vfs.FileDescription
}

func (g *savedConsoleGraph) StateTypeName() string { return "pkg/gvx.savedConsoleGraph" }

func (g *savedConsoleGraph) StateFields() []string {
	return []string{"vfsObj", "root", "stdioFDs", "extraStdFDs", "consoleFD", "wOnlyFD", "cttyFD"}
}

func (g *savedConsoleGraph) StateSave(sink state.Sink) {
	sink.Save(0, &g.vfsObj)
	sink.Save(1, &g.root)
	sink.Save(2, &g.stdioFDs)
	sink.Save(3, &g.extraStdFDs)
	sink.Save(4, &g.consoleFD)
	sink.Save(5, &g.wOnlyFD)
	sink.Save(6, &g.cttyFD)
}

func (g *savedConsoleGraph) StateLoad(_ context.Context, src state.Source) {
	src.Load(0, &g.vfsObj)
	src.Load(1, &g.root)
	src.Load(2, &g.stdioFDs)
	src.Load(3, &g.extraStdFDs)
	src.Load(4, &g.consoleFD)
	src.Load(5, &g.wOnlyFD)
	src.Load(6, &g.cttyFD)
}

func init() {
	state.RegisterNoHooks((*savedConsoleGraph)(nil))
}

func TestGuestConsoleSaveRestoreAndDevtmpfs(t *testing.T) {
	ctx, creds, _ := newBridgeTestContext(t)

	for _, tc := range []struct {
		name string
		tty  bool
	}{
		{name: "HeadlessOutputOnly", tty: false},
		{name: "TTY", tty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("vfsObj.Init: %v", err)
			}
			defer vfsObj.Release(ctx)
			vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			vfsObj.MustRegisterFilesystemType("devtmpfs", dev.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserList: true})

			devFS, devRoot, err := dev.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{InternalMount: true})
			if err != nil {
				t.Fatalf("devtmpfs GetFilesystem: %v", err)
			}
			mnt := vfsObj.NewDisconnectedMount(devFS, devRoot, &vfs.MountOptions{})
			devFS.DecRef(ctx)
			root := vfs.MakeVirtualDentry(mnt, devRoot)
			defer root.DecRef(ctx)

			var oldOut, oldErr bytes.Buffer
			var tty *ttyState
			stdoutMu := new(sync.Mutex)
			if tc.tty {
				tty = newTTYState(strings.NewReader("old-in\n"), &oldOut, false, 24, 80)
				stdoutMu = tty.outMu
			}
			fds, _, err := openStdioFDsAtMinor(ctx, vfsObj, creds, 0, strings.NewReader("old-in\n"), &oldOut, &oldErr, tty, nil, stdoutMu)
			if err != nil {
				t.Fatalf("openStdioFDsAtMinor: %v", err)
			}
			defer func() {
				for _, fd := range fds {
					fd.DecRef(ctx)
				}
			}()

			// Register a second stdio set at minors 3..5 to verify multiple restored
			// stderr devices serialize on WithRestoreStdio's shared stderr mutex.
			extraFDs, _, err := openStdioFDsAtMinor(ctx, vfsObj, creds, 3, nil, &oldOut, &oldErr, nil, nil, nil)
			if err != nil {
				t.Fatalf("openStdioFDsAtMinor(extra): %v", err)
			}
			defer func() {
				for _, fd := range extraFDs {
					fd.DecRef(ctx)
				}
			}()

			if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				t.Fatalf("MkdirAt(/dev): %v", err)
			}

			sb := &Sandbox{cfg: Config{Stdin: strings.NewReader("old-in\n"), Stdout: &oldOut, Stderr: &oldErr, TTY: tc.tty}}
			if err := sb.addGuestConsole(ctx, vfsObj, creds, root, tty, stdoutMu); err != nil {
				t.Fatalf("addGuestConsole: %v", err)
			}

			// A fresh devtmpfs mount must automatically include /console via RegisterDevice.
			devFS2, devRoot2, err := dev.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{InternalMount: true})
			if err != nil {
				t.Fatalf("second devtmpfs GetFilesystem: %v", err)
			}
			mnt2 := vfsObj.NewDisconnectedMount(devFS2, devRoot2, &vfs.MountOptions{})
			devFS2.DecRef(ctx)
			root2 := vfs.MakeVirtualDentry(mnt2, devRoot2)
			defer root2.DecRef(ctx)
			if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: root2, Start: root2, Path: fspath.Parse("console")}, &vfs.StatOptions{}); err != nil {
				t.Fatalf("second devtmpfs missing /console: %v", err)
			}

			consolePop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/console")}
			consoleFD, err := vfsObj.OpenAt(ctx, creds, consolePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("OpenAt(/dev/console): %v", err)
			}
			defer consoleFD.DecRef(ctx)

			wOnlyFD, err := vfsObj.OpenAt(ctx, creds, consolePop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
			if err != nil {
				t.Fatalf("OpenAt(/dev/console O_WRONLY): %v", err)
			}
			defer wOnlyFD.DecRef(ctx)

			// Also open a /dev/tty-style FD backed by the console TTY to verify
			// output-only state is preserved on stdioStreamCTTY across restore.
			consoleImpl := consoleFD.Impl().(*stdioFD)
			cttyFD, err := consoleImpl.tty.OpenTTY(ctx, consoleFD.Mount(), consoleFD.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NOCTTY})
			if err != nil {
				t.Fatalf("OpenTTY: %v", err)
			}
			defer cttyFD.DecRef(ctx)

			if _, err := consoleFD.Write(ctx, usermem.BytesIOSequence([]byte("pre-save\n")), vfs.WriteOptions{}); err != nil {
				t.Fatalf("pre-save console write: %v", err)
			}
			if !strings.Contains(oldOut.String(), "pre-save\n") {
				t.Fatalf("oldOut = %q, want pre-save", oldOut.String())
			}

			var buf bytes.Buffer
			srcGraph := savedConsoleGraph{
				vfsObj:      vfsObj,
				root:        root,
				stdioFDs:    fds,
				extraStdFDs: extraFDs,
				consoleFD:   consoleFD,
				wOnlyFD:     wOnlyFD,
				cttyFD:      cttyFD,
			}
			if _, err := state.Save(ctx, &buf, &srcGraph); err != nil {
				t.Fatalf("state.Save: %v", err)
			}

			var newOut, newErr bytes.Buffer
			collector := &restoreStdioCollector{}
			loadCtx := withRestoreCollector(ctx, collector)
			restoreStdio := RestoreStdio{
				Stdin:  strings.NewReader("restored-in\n"),
				Stdout: &newOut,
				Stderr: &newErr,
			}
			if !tc.tty {
				// Pass RawHost: true to prove output-only restore forces rawHost=false.
				rawTrue := true
				restoreStdio.RawHost = &rawTrue
			}
			loadCtx = WithRestoreStdio(loadCtx, restoreStdio)

			var dstGraph savedConsoleGraph
			if _, err := state.Load(loadCtx, bytes.NewReader(buf.Bytes()), &dstGraph); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			defer dstGraph.vfsObj.Release(ctx)
			defer dstGraph.root.DecRef(ctx)
			defer dstGraph.consoleFD.DecRef(ctx)
			defer dstGraph.wOnlyFD.DecRef(ctx)
			defer dstGraph.cttyFD.DecRef(ctx)
			defer func() {
				for _, fd := range dstGraph.stdioFDs {
					fd.DecRef(ctx)
				}
				for _, fd := range dstGraph.extraStdFDs {
					fd.DecRef(ctx)
				}
			}()
			defer func() {
				for _, ts := range collector.ttys {
					ts.stop()
				}
			}()

			if !tc.tty && len(collector.ttys) != 0 {
				t.Fatalf("headless restore collected %d TTYs, want 0", len(collector.ttys))
			}
			if tc.tty && len(collector.ttys) != 1 {
				t.Fatalf("TTY restore collected %d TTYs, want 1", len(collector.ttys))
			}

			reopened, err := dstGraph.vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: dstGraph.root, Start: dstGraph.root, Path: fspath.Parse("/dev/console")}, &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("reopen /dev/console after restore: %v", err)
			}
			defer reopened.DecRef(ctx)

			pathSt, err := dstGraph.vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: dstGraph.root, Start: dstGraph.root, Path: fspath.Parse("/dev/console")}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Fatalf("restored StatAt: %v", err)
			}
			fdSt, err := reopened.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Fatalf("reopened Stat: %v", err)
			}
			if fdSt.Mode&linux.S_IFMT != linux.S_IFCHR || fdSt.RdevMajor != linux.TTYAUX_MAJOR || fdSt.RdevMinor != consoleDevMinor {
				t.Fatalf("reopened Stat = mode %#o rdev %d:%d, want chr 5:1", fdSt.Mode, fdSt.RdevMajor, fdSt.RdevMinor)
			}
			if fdSt.Ino != pathSt.Ino || fdSt.DevMajor != pathSt.DevMajor || fdSt.DevMinor != pathSt.DevMinor {
				t.Fatalf("reopened Stat identity (%d:%d/%d) != path Stat (%d:%d/%d)",
					fdSt.DevMajor, fdSt.DevMinor, fdSt.Ino, pathSt.DevMajor, pathSt.DevMinor, pathSt.Ino)
			}

			// Concurrent writes across stdout/console/ctty and across two distinct
			// stderr devices must serialize cleanly under -race.
			outWriters := []struct {
				fd   *vfs.FileDescription
				line string
			}{
				{dstGraph.consoleFD, "EXISTING\n"},
				{dstGraph.wOnlyFD, "WONLY\n"},
				{reopened, "REOPENED\n"},
				{dstGraph.cttyFD, "CTTY\n"},
				{dstGraph.stdioFDs[1], "FD1\n"},
				{dstGraph.extraStdFDs[1], "EXTRA_FD1\n"},
			}
			if mask := dstGraph.wOnlyFD.Readiness(waiter.ReadableEvents | waiter.EventHUp); mask != 0 {
				t.Fatalf("restored O_WRONLY console Readiness(Readable|HUp) = %#x, want 0", mask)
			}
			errWriters := []struct {
				fd   *vfs.FileDescription
				line string
			}{
				{dstGraph.stdioFDs[2], "FD2\n"},
				{dstGraph.extraStdFDs[2], "EXTRA_FD2\n"},
			}
			outErrs := make([]error, len(outWriters))
			errErrs := make([]error, len(errWriters))
			var wg sync.WaitGroup
			for i, w := range outWriters {
				wg.Add(1)
				go func(idx int, fd *vfs.FileDescription, line string) {
					defer wg.Done()
					_, outErrs[idx] = fd.Write(ctx, usermem.BytesIOSequence([]byte(line)), vfs.WriteOptions{})
				}(i, w.fd, w.line)
			}
			for i, w := range errWriters {
				wg.Add(1)
				go func(idx int, fd *vfs.FileDescription, line string) {
					defer wg.Done()
					_, errErrs[idx] = fd.Write(ctx, usermem.BytesIOSequence([]byte(line)), vfs.WriteOptions{})
				}(i, w.fd, w.line)
			}
			wg.Wait()
			for i, wErr := range outErrs {
				if wErr != nil {
					t.Fatalf("concurrent stdout write %q failed: %v", outWriters[i].line, wErr)
				}
			}
			for i, wErr := range errErrs {
				if wErr != nil {
					t.Fatalf("concurrent stderr write %q failed: %v", errWriters[i].line, wErr)
				}
			}

			gotOut := newOut.String()
			for _, w := range outWriters {
				if !strings.Contains(gotOut, w.line) {
					t.Fatalf("restored stdout = %q, missing %q", gotOut, w.line)
				}
			}
			gotErr := newErr.String()
			for _, w := range errWriters {
				if !strings.Contains(gotErr, w.line) {
					t.Fatalf("restored stderr = %q, missing %q", gotErr, w.line)
				}
			}

			if !tc.tty {
				if strings.Contains(gotOut, "\r\n") {
					t.Fatalf("headless restored stdout unexpectedly expanded ONLCR: %q", gotOut)
				}
				var rbuf [16]byte
				for _, pair := range []struct {
					label string
					fd    *vfs.FileDescription
				}{
					{"reopened", reopened},
					{"cttyFD", dstGraph.cttyFD},
				} {
					n, rErr := pair.fd.Read(ctx, usermem.BytesIOSequence(rbuf[:]), vfs.ReadOptions{})
					if n != 0 || !errors.Is(rErr, io.EOF) {
						t.Fatalf("restored headless %s Read = (%d, %v), want (0, EOF)", pair.label, n, rErr)
					}
					if mask := pair.fd.Readiness(waiter.EventHUp); mask != 0 {
						t.Fatalf("restored headless %s Readiness(EventHUp) = %#x, want 0", pair.label, mask)
					}
				}
				return
			}

			collector.ttys[0].ActivateRestoredTTY()
			if got := readBlockingFD(t, ctx, reopened, 32); got != "restored-in\n" {
				t.Fatalf("restored TTY console Read = %q, want %q", got, "restored-in\n")
			}
		})
	}
}

type funcWriter func([]byte) (int, error)

func (f funcWriter) Write(p []byte) (int, error) { return f(p) }

// wrappedWriter is a statically comparable struct whose embedded io.Writer
// field can hold an uncomparable dynamic value such as funcWriter.
type wrappedWriter struct {
	io.Writer
}

func TestGuestConsoleEdgeCases(t *testing.T) {
	ctx, creds, _ := newBridgeTestContext(t)

	newTmpRoot := func(t *testing.T, opts *vfs.MountOptions) (*vfs.VirtualFilesystem, vfs.VirtualDentry) {
		t.Helper()
		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(ctx); err != nil {
			t.Fatalf("vfsObj.Init: %v", err)
		}
		t.Cleanup(func() { vfsObj.Release(ctx) })
		vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		fs, rootDentry, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
		if err != nil {
			t.Fatalf("tmpfs GetFilesystem: %v", err)
		}
		if opts == nil {
			opts = &vfs.MountOptions{}
		}
		mnt := vfsObj.NewDisconnectedMount(fs, rootDentry, opts)
		fs.DecRef(ctx)
		root := vfs.MakeVirtualDentry(mnt, rootDentry)
		t.Cleanup(func() { root.DecRef(ctx) })
		return vfsObj, root
	}

	t.Run("ReadOnlyDevIgnored", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, nil)
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/dev): %v", err)
		}
		if err := vfsObj.SetMountReadOnly(root.Mount(), true); err != nil {
			t.Fatalf("SetMountReadOnly: %v", err)
		}
		var out bytes.Buffer
		sb := &Sandbox{cfg: Config{Stdout: &out}}
		if err := sb.addGuestConsole(ctx, vfsObj, creds, root, nil, new(sync.Mutex)); err != nil {
			t.Fatalf("addGuestConsole on read-only /dev failed: %v", err)
		}
		if !vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.TTYAUX_MAJOR, consoleDevMinor) {
			t.Fatal("device 5:1 was not registered on read-only /dev")
		}
	})

	t.Run("SymlinkDevNotFollowed", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, nil)
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/target): %v", err)
		}
		if err := vfsObj.SymlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, "target"); err != nil {
			t.Fatalf("SymlinkAt(/dev): %v", err)
		}
		var out bytes.Buffer
		sb := &Sandbox{cfg: Config{Stdout: &out}}
		if err := sb.addGuestConsole(ctx, vfsObj, creds, root, nil, new(sync.Mutex)); err != nil {
			t.Fatalf("addGuestConsole with symlink /dev: %v", err)
		}
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/target/console")}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("StatAt(/target/console) = %v, want ENOENT", err)
		}
	})

	t.Run("SymlinkDevCharNotFollowed", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, nil)
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/dev): %v", err)
		}
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/target): %v", err)
		}
		if err := vfsObj.SymlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/char")}, "../target"); err != nil {
			t.Fatalf("SymlinkAt(/dev/char): %v", err)
		}
		var out bytes.Buffer
		sb := &Sandbox{cfg: Config{Stdout: &out}}
		if err := sb.addGuestConsole(ctx, vfsObj, creds, root, nil, new(sync.Mutex)); err != nil {
			t.Fatalf("addGuestConsole with symlink /dev/char: %v", err)
		}
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/target/5:1")}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("StatAt(/target/5:1) = %v, want ENOENT", err)
		}
	})

	t.Run("PreExistingConsoleSymlinkSkipsCharLink", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, nil)
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/dev): %v", err)
		}
		if err := vfsObj.SymlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/console")}, "/etc/shadow"); err != nil {
			t.Fatalf("SymlinkAt(/dev/console): %v", err)
		}
		var out bytes.Buffer
		sb := &Sandbox{cfg: Config{Stdout: &out}}
		if err := sb.addGuestConsole(ctx, vfsObj, creds, root, nil, new(sync.Mutex)); err != nil {
			t.Fatalf("addGuestConsole with symlink /dev/console: %v", err)
		}
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/char/5:1")}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("StatAt(/dev/char/5:1) = %v, want ENOENT", err)
		}
	})

	t.Run("PreExistingValidConsoleCreatesCharLink", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, nil)
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/dev): %v", err)
		}
		if err := vfsObj.MknodAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/console")}, &vfs.MknodOptions{
			Mode:     linux.S_IFCHR | 0o600,
			DevMajor: linux.TTYAUX_MAJOR,
			DevMinor: consoleDevMinor,
		}); err != nil {
			t.Fatalf("MknodAt(/dev/console): %v", err)
		}
		var out bytes.Buffer
		sb := &Sandbox{cfg: Config{Stdout: &out}}
		if err := sb.addGuestConsole(ctx, vfsObj, creds, root, nil, new(sync.Mutex)); err != nil {
			t.Fatalf("addGuestConsole with existing 5:1: %v", err)
		}
		target, err := vfsObj.ReadlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/char/5:1")})
		if err != nil || target != "../console" {
			t.Fatalf("ReadlinkAt(/dev/char/5:1) = (%q, %v), want ../console", target, err)
		}
	})

	t.Run("NoDevMountRejectsConsoleTTYAndOverlay", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, &vfs.MountOptions{Flags: vfs.MountFlags{NoDev: true}})
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(/dev): %v", err)
		}
		var out bytes.Buffer
		sb := &Sandbox{cfg: Config{Stdout: &out}}
		if err := sb.addGuestConsole(ctx, vfsObj, creds, root, nil, new(sync.Mutex)); err != nil {
			t.Fatalf("addGuestConsole: %v", err)
		}
		fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/console")}, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err == nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("OpenAt(/dev/console) on MS_NODEV = %v, want EACCES", err)
		}

		tty := newOutputOnlyTTYState(&out, new(sync.Mutex))
		cttyFD, cttyErr := tty.OpenTTY(ctx, root.Mount(), root.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NOCTTY})
		if cttyErr == nil {
			cttyFD.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EACCES, cttyErr) {
			t.Fatalf("OpenTTY on MS_NODEV = %v, want EACCES", cttyErr)
		}

		// Overlay with MS_NODEV over a lower tmpfs (NoDev: false) containing char 5:1
		// must also reject opens with EACCES.
		lowerFS, lowerRoot, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
		if err != nil {
			t.Fatalf("lower tmpfs: %v", err)
		}
		lowerMnt := vfsObj.NewDisconnectedMount(lowerFS, lowerRoot, &vfs.MountOptions{})
		lowerFS.DecRef(ctx)
		lowerVD := vfs.MakeVirtualDentry(lowerMnt, lowerRoot)
		defer lowerVD.DecRef(ctx)
		if err := vfsObj.MknodAt(ctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: fspath.Parse("console")}, &vfs.MknodOptions{
			Mode:     linux.S_IFCHR | 0o600,
			DevMajor: linux.TTYAUX_MAJOR,
			DevMinor: consoleDevMinor,
		}); err != nil {
			t.Fatalf("lower MknodAt(console): %v", err)
		}
		upperFS, upperRoot, err := tmpfs.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
		if err != nil {
			t.Fatalf("upper tmpfs: %v", err)
		}
		upperMnt := vfsObj.NewDisconnectedMount(upperFS, upperRoot, &vfs.MountOptions{})
		upperFS.DecRef(ctx)
		upperVD := vfs.MakeVirtualDentry(upperMnt, upperRoot)
		defer upperVD.DecRef(ctx)

		ovFS, ovRoot, err := overlay.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{
			InternalData: overlay.FilesystemOptions{
				UpperRoot:  upperVD,
				LowerRoots: []vfs.VirtualDentry{lowerVD},
			},
		})
		if err != nil {
			t.Fatalf("overlay GetFilesystem: %v", err)
		}
		ovMnt := vfsObj.NewDisconnectedMount(ovFS, ovRoot, &vfs.MountOptions{Flags: vfs.MountFlags{NoDev: true}})
		ovFS.DecRef(ctx)
		ovVD := vfs.MakeVirtualDentry(ovMnt, ovRoot)
		defer ovVD.DecRef(ctx)

		ovFD, ovErr := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: ovVD, Start: ovVD, Path: fspath.Parse("console")}, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if ovErr == nil {
			ovFD.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EACCES, ovErr) {
			t.Fatalf("OpenAt(overlay console) on MS_NODEV = %v, want EACCES", ovErr)
		}
	})

	t.Run("UncomparableWriterSafeAndRaceFree", func(t *testing.T) {
		vfsObj, root := newTmpRoot(t, nil)
		var out bytes.Buffer
		var inFlight atomic.Int32
		var overlap atomic.Bool
		makeSink := func() wrappedWriter {
			return wrappedWriter{Writer: funcWriter(func(p []byte) (int, error) {
				if inFlight.Add(1) > 1 {
					overlap.Store(true)
				}
				runtime.Gosched()
				n, err := out.Write(p)
				inFlight.Add(-1)
				return n, err
			})}
		}
		fw := makeSink()
		fds, unregister, err := openStdioFDsAtMinor(ctx, vfsObj, creds, 0, nil, fw, fw, nil, nil, nil)
		if err != nil {
			t.Fatalf("openStdioFDsAtMinor with wrappedWriter: %v", err)
		}
		defer unregister()
		defer func() {
			for _, fd := range fds {
				fd.DecRef(ctx)
			}
		}()

		writePair := func(label string, fd1, fd2 *vfs.FileDescription) {
			t.Helper()
			var wg sync.WaitGroup
			wg.Add(2)
			var err1, err2 error
			go func() {
				defer wg.Done()
				for range 8 {
					if _, e := fd1.Write(ctx, usermem.BytesIOSequence([]byte("A\n")), vfs.WriteOptions{}); e != nil && err1 == nil {
						err1 = e
					}
				}
			}()
			go func() {
				defer wg.Done()
				for range 8 {
					if _, e := fd2.Write(ctx, usermem.BytesIOSequence([]byte("B\n")), vfs.WriteOptions{}); e != nil && err2 == nil {
						err2 = e
					}
				}
			}()
			wg.Wait()
			if err1 != nil || err2 != nil {
				t.Fatalf("%s concurrent wrappedWriter writes = (%v, %v)", label, err1, err2)
			}
			if overlap.Load() {
				t.Fatalf("%s concurrent wrappedWriter writes overlapped without mutual exclusion", label)
			}
		}
		writePair("boot", fds[1], fds[2])

		var saved bytes.Buffer
		srcGraph := savedConsoleGraph{vfsObj: vfsObj, root: root, stdioFDs: fds}
		if _, err := state.Save(ctx, &saved, &srcGraph); err != nil {
			t.Fatalf("state.Save: %v", err)
		}
		out.Reset()
		fwRestored := makeSink()
		loadCtx := WithRestoreStdio(ctx, RestoreStdio{Stdout: fwRestored, Stderr: fwRestored})
		var dstGraph savedConsoleGraph
		if _, err := state.Load(loadCtx, bytes.NewReader(saved.Bytes()), &dstGraph); err != nil {
			t.Fatalf("state.Load: %v", err)
		}
		defer dstGraph.vfsObj.Release(ctx)
		defer dstGraph.root.DecRef(ctx)
		defer func() {
			for _, fd := range dstGraph.stdioFDs {
				fd.DecRef(ctx)
			}
		}()
		writePair("restored", dstGraph.stdioFDs[1], dstGraph.stdioFDs[2])
		if got := out.String(); strings.Count(got, "A\n") != 8 || strings.Count(got, "B\n") != 8 {
			t.Fatalf("restored wrappedWriter output = %q, want 8 A and 8 B lines", got)
		}
	})

	t.Run("RollbackOnPostMknodFailure", func(t *testing.T) {
		for _, withMntNS := range []bool{true, false} {
			name := "WithMountNS"
			if !withMntNS {
				name = "WithoutMountNS"
			}
			t.Run(name, func(t *testing.T) {
				vfsObj := &vfs.VirtualFilesystem{}
				if err := vfsObj.Init(ctx); err != nil {
					t.Fatalf("vfsObj.Init: %v", err)
				}
				defer vfsObj.Release(ctx)
				vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

				// nr_inodes=4 gives room for /, /dev, /dev/console, and /dev/char,
				// forcing /dev/char/5:1 SymlinkAt to fail with ENOSPC.
				mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{
					GetFilesystemOptions: vfs.GetFilesystemOptions{Data: "nr_inodes=4"},
				}, nil)
				if err != nil {
					t.Fatalf("NewMountNamespace: %v", err)
				}
				defer mntns.DecRef(ctx)
				root := mntns.Root(ctx)
				defer root.DecRef(ctx)

				opCtx := vfs.WithRoot(ctx, root)
				if withMntNS {
					opCtx = withGuestVFS(ctx, root, mntns)
				}
				if err := vfsObj.MkdirAt(opCtx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dev")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
					t.Fatalf("MkdirAt(/dev): %v", err)
				}
				var out bytes.Buffer
				sb := &Sandbox{cfg: Config{Stdout: &out}}
				err = sb.addGuestConsole(opCtx, vfsObj, creds, root, nil, new(sync.Mutex))
				if !errors.Is(err, linuxerr.ENOSPC) {
					t.Fatalf("addGuestConsole under nr_inodes=4 = %v, want ENOSPC", err)
				}
				if vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.TTYAUX_MAJOR, consoleDevMinor) {
					t.Fatal("device 5:1 remained registered after createConsoleDeviceNode failure")
				}
				if withMntNS {
					if _, statErr := vfsObj.StatAt(opCtx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/console")}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, statErr) {
						t.Fatalf("StatAt(/dev/console) after rollback = %v, want ENOENT", statErr)
					}
					if _, statErr := vfsObj.StatAt(opCtx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/char")}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, statErr) {
						t.Fatalf("StatAt(/dev/char) after rollback = %v, want ENOENT", statErr)
					}
				}
			})
		}
	})

	t.Run("GuestUserMountDevtmpfsRejected", func(t *testing.T) {
		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(ctx); err != nil {
			t.Fatalf("vfsObj.Init: %v", err)
		}
		defer vfsObj.Release(ctx)
		if err := registerKernelVFS(vfsObj, nil, false); err != nil {
			t.Fatalf("registerKernelVFS: %v", err)
		}
		fs, rootDentry, err := vfsObj.NewFilesystem(ctx, creds, "", "devtmpfs", &vfs.MountOptions{})
		if err == nil {
			rootDentry.DecRef(ctx)
			fs.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.ENODEV, err) {
			t.Fatalf("guest user mount of devtmpfs = %v, want ENODEV", err)
		}
	})
}
