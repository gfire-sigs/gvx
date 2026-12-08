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

package hostlockdown

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/seccomp"
)

// childEnv marks the process that applies the lockdown. Landlock and seccomp
// are irreversible, so each case that calls Apply runs in its own child of the
// test binary.
const childEnv = "GVX_HOSTLOCKDOWN_CHILD"

// runChild runs the named test in a child process and returns its output.
func runChild(t *testing.T, name string, env ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.v")
	cmd.Env = append(os.Environ(), append([]string{childEnv + "=1"}, env...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func isAccessDenied(err error) bool {
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)
}

// installTestFilter returns a filter that allows every system call except the
// ones that Apply probes. Those return EPERM, as the filter of pkg/gvx does.
// With allowDirfdOpen, opens relative to a non-negative directory descriptor
// stay allowed in seccomp so the tests verify Landlock path containment.
func installTestFilter(allowDirfdOpen bool) func() error {
	return func() error {
		rejected := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_EXECVE:   seccomp.MatchAll{},
			unix.SYS_EXECVEAT: seccomp.MatchAll{},
			unix.SYS_CLONE:    seccomp.MatchAll{},
			unix.SYS_SOCKET:   seccomp.MatchAll{},
			unix.SYS_OPENAT:   seccomp.MatchAll{},
		})
		const runtimeThread = unix.CLONE_VM |
			unix.CLONE_FS |
			unix.CLONE_FILES |
			unix.CLONE_SIGHAND |
			unix.CLONE_SYSVSEM |
			unix.CLONE_THREAD
		const libcThread = runtimeThread |
			unix.CLONE_SETTLS |
			unix.CLONE_PARENT_SETTID |
			unix.CLONE_CHILD_CLEARTID
		sets := []seccomp.RuleSet{
			{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_CLONE: seccomp.Or{
						seccomp.PerArg{seccomp.EqualTo(runtimeThread)},
						seccomp.PerArg{seccomp.EqualTo(runtimeThread | unix.CLONE_SETTLS)},
						seccomp.PerArg{seccomp.EqualTo(libcThread)},
						seccomp.PerArg{seccomp.EqualTo(libcThread | unix.CLONE_DETACHED)},
					},
				}),
				Action: seccomp.Allow,
			},
		}
		if allowDirfdOpen {
			sets = append(sets, seccomp.RuleSet{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_OPENAT: seccomp.PerArg{seccomp.NonNegativeFD{}},
					unix.SYS_OPENAT2: seccomp.PerArg{
						seccomp.NonNegativeFD{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.EqualTo(unix.SizeofOpenHow),
					},
				}),
				Action: seccomp.Allow,
			})
		}
		sets = append(sets, seccomp.RuleSet{Rules: rejected, Action: seccomp.ReturnError.Code(uint16(unix.EPERM))})
		program := &seccomp.Program{
			RuleSets: sets,
			Options:  seccomp.ProgramOptions{DefaultAction: seccomp.Allow},
		}
		return program.Install(nil)
	}
}

func TestLandlockHandledAccessFSMasksByABI(t *testing.T) {
	if got := landlockHandledAccessFS(0); got != 0 {
		t.Fatalf("landlockHandledAccessFS(0) = %#x, want 0", got)
	}
	v1 := landlockHandledAccessFS(1)
	if v1 != 0x1fff {
		t.Fatalf("ABI v1 mask = %#x, want 0x1fff", v1)
	}
	v2 := landlockHandledAccessFS(2)
	if v2 != (v1 | unix.LANDLOCK_ACCESS_FS_REFER) {
		t.Fatalf("ABI v2 mask = %#x, want %#x", v2, v1|unix.LANDLOCK_ACCESS_FS_REFER)
	}
	v3 := landlockHandledAccessFS(3)
	if v3 != (v2 | unix.LANDLOCK_ACCESS_FS_TRUNCATE) {
		t.Fatalf("ABI v3 mask = %#x, want %#x", v3, v2|unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	}
	if v4 := landlockHandledAccessFS(4); v4 != v3 {
		t.Fatalf("ABI v4 FS mask = %#x, want %#x", v4, v3)
	}
	v5 := landlockHandledAccessFS(5)
	if v5 != (v3 | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV) {
		t.Fatalf("ABI v5 mask = %#x, want %#x", v5, v3|unix.LANDLOCK_ACCESS_FS_IOCTL_DEV)
	}
	if v6 := landlockHandledAccessFS(6); v6 != v5 {
		t.Fatalf("ABI v6 FS mask = %#x, want %#x", v6, v5)
	}
}

func TestLandlockMountAccessFSConfinesFileToFileBits(t *testing.T) {
	const dirOnlyBits = unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_REFER

	for _, abi := range []int{1, 2, 3, 4, 5, 6} {
		handled := landlockHandledAccessFS(abi)
		fileRO := landlockMountAccessFS(handled, true, true)
		if fileRO&dirOnlyBits != 0 || fileRO&^handled != 0 {
			t.Fatalf("ABI v%d read-only file mask = %#x, contains invalid bits", abi, fileRO)
		}
		if fileRO != (unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE) {
			t.Fatalf("ABI v%d read-only file mask = %#x, want EXECUTE|READ_FILE", abi, fileRO)
		}

		fileRW := landlockMountAccessFS(handled, false, true)
		if fileRW&dirOnlyBits != 0 || fileRW&^handled != 0 {
			t.Fatalf("ABI v%d writable file mask = %#x, contains directory or unhandled bits", abi, fileRW)
		}
		wantTrunc := uint64(0)
		if abi >= 3 {
			wantTrunc = unix.LANDLOCK_ACCESS_FS_TRUNCATE
		}
		wantFileRW := unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | wantTrunc
		if fileRW != wantFileRW {
			t.Fatalf("ABI v%d writable file mask = %#x, want %#x", abi, fileRW, wantFileRW)
		}

		dirRO := landlockMountAccessFS(handled, true, false)
		if dirRO != (unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR) {
			t.Fatalf("ABI v%d read-only dir mask = %#x, want EXECUTE|READ_FILE|READ_DIR", abi, dirRO)
		}
		dirRW := landlockMountAccessFS(handled, false, false)
		if dirRW&^handled != 0 || dirRW&unix.LANDLOCK_ACCESS_FS_WRITE_FILE == 0 || dirRW&unix.LANDLOCK_ACCESS_FS_MAKE_REG == 0 {
			t.Fatalf("ABI v%d writable dir mask = %#x, missing write bits or exceeds handled %#x", abi, dirRW, handled)
		}
	}
}

func TestLinuxApplyProbesAndEnforcesTheFilter(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(t, "TestLinuxApplyProbesAndEnforcesTheFilter")
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	st, err := Apply(Options{InstallSyscallFilter: installTestFilter(false)})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !st.Applied || !st.SubprocessBlocked || !st.UnboundFileOpenBlocked || !st.NetworkOutboundBlocked {
		t.Fatalf("Status = %+v, want applied with the subprocess, open, and network blocks", st)
	}
	if !IsLockedDown() {
		t.Error("IsLockedDown() = false after Apply")
	}
	if _, err := os.ReadFile("/etc/hostname"); !errors.Is(err, unix.EPERM) {
		t.Errorf("ReadFile after lockdown = %v, want EPERM", err)
	}
	if err := exec.Command("/bin/true").Run(); err == nil {
		t.Error("exec.Command(/bin/true) succeeded after lockdown")
	}
	if c, err := net.Dial("tcp", "127.0.0.1:1"); err == nil {
		_ = c.Close()
		t.Error("net.Dial succeeded after lockdown")
	}
}

func TestLinuxApplyWithWorkspaceConfinesDirectoryDescriptorOpens(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(
			t,
			"TestLinuxApplyWithWorkspaceConfinesDirectoryDescriptorOpens",
			"GVX_WORKSPACE="+t.TempDir(),
			"GVX_OUTSIDE="+t.TempDir(),
		)
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	workspace := os.Getenv("GVX_WORKSPACE")
	outside := os.Getenv("GVX_OUTSIDE")
	if err := os.WriteFile(filepath.Join(workspace, "inside.txt"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	realWS, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		t.Fatal(err)
	}
	realSecret, err := filepath.EvalSymlinks(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	relToSecret, err := filepath.Rel(realWS, realSecret)
	if err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	wsFD, err := unix.Open(realWS, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(wsFD)
	rootFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(rootFD)

	// Start ensureSigM before Apply, matching cmd/rungvx signal.NotifyContext.
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	_ = sigCtx

	// Park a dedicated OS thread across Apply so it never schedules new
	// goroutines during lockdown, mirroring runtime.sysmon or a C pthread.
	parkedReady := make(chan int, 1)
	parkedRelease := make(chan struct{})
	parkedDone := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tidBefore := unix.Gettid()
		parkedReady <- tidBefore
		<-parkedRelease
		if tidAfter := unix.Gettid(); tidAfter != tidBefore {
			parkedDone <- errors.New("parked goroutine changed OS thread")
			return
		}
		if runtime.GOOS == "android" {
			parkedDone <- nil
			return
		}
		fd, openErr := unix.Openat(wsFD, relToSecret, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr == nil {
			_ = unix.Close(fd)
			parkedDone <- errors.New("parked OS thread escaped workspace after lockdown")
			return
		}
		if !isAccessDenied(openErr) {
			parkedDone <- openErr
			return
		}
		parkedDone <- nil
	}()
	<-parkedReady

	st, err := Apply(Options{
		Mounts:               []HostMount{{Path: workspace}},
		AllowOutboundNet:     true,
		InstallSyscallFilter: installTestFilter(true),
	})
	close(parkedRelease)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if parkedErr := <-parkedDone; parkedErr != nil {
		t.Fatalf("parked OS thread check: %v", parkedErr)
	}
	if !st.Applied || !st.SubprocessBlocked {
		t.Errorf("Status = %+v, want Applied and SubprocessBlocked", st)
	}
	wantUnbound := runtime.GOOS != "android"
	if st.UnboundFileOpenBlocked != wantUnbound {
		t.Errorf("UnboundFileOpenBlocked = %v, want %v", st.UnboundFileOpenBlocked, wantUnbound)
	}
	if st.NetworkOutboundBlocked {
		t.Error("NetworkOutboundBlocked = true with AllowOutboundNet")
	}

	// Reading and writing inside the mounted workspace must succeed.
	if f, err := root.Open("inside.txt"); err != nil {
		t.Errorf("open inside.txt through workspace root after lockdown: %v", err)
	} else {
		_ = f.Close()
	}
	wfd, err := unix.Openat(wsFD, "created.txt", unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatalf("create file inside mounted workspace after lockdown: %v", err)
	}
	if _, err := unix.Write(wfd, []byte("written-in-ws")); err != nil {
		_ = unix.Close(wfd)
		t.Fatalf("write file inside mounted workspace: %v", err)
	}
	_ = unix.Close(wfd)

	rfd, err := unix.Openat(wsFD, "created.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("reopen created.txt inside mounted workspace: %v", err)
	}
	buf := make([]byte, 32)
	n, err := unix.Read(rfd, buf)
	_ = unix.Close(rfd)
	if err != nil || string(buf[:n]) != "written-in-ws" {
		t.Errorf("read created.txt = (%q, %v), want written-in-ws", string(buf[:n]), err)
	}

	if _, err := os.ReadFile("/etc/passwd"); !errors.Is(err, unix.EPERM) {
		t.Errorf("ReadFile(/etc/passwd) = %v, want EPERM from seccomp", err)
	}

	if runtime.GOOS == "android" {
		return
	}

	// Descriptor-relative escapes through "/" and through "../" from wsFD must
	// fail on every Go thread.
	for _, probe := range []struct {
		label string
		dirfd int
		path  string
	}{
		{"rootFD etc/passwd", rootFD, "etc/passwd"},
		{"rootFD outside secret", rootFD, strings.TrimPrefix(realSecret, "/")},
		{"wsFD parent traversal", wsFD, relToSecret},
	} {
		fd, openErr := unix.Openat(probe.dirfd, probe.path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr == nil {
			_ = unix.Close(fd)
			t.Errorf("%s succeeded after lockdown", probe.label)
			continue
		}
		if probe.path == "etc/passwd" && errors.Is(openErr, unix.ENOENT) {
			continue
		}
		if !isAccessDenied(openErr) {
			t.Errorf("%s = %v, want EACCES or EPERM", probe.label, openErr)
		}
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fd, openErr := unix.Openat(wsFD, relToSecret, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if openErr == nil {
				_ = unix.Close(fd)
				t.Errorf("worker goroutine escaped workspace via %q", relToSecret)
				return
			}
			if !isAccessDenied(openErr) {
				t.Errorf("worker goroutine escape error = %v, want EACCES or EPERM", openErr)
			}
		}()
	}
	wg.Wait()
}

func TestLinuxApplyWithSingleFileMountBlocksSiblingFiles(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(t, "TestLinuxApplyWithSingleFileMountBlocksSiblingFiles", "GVX_DIR="+t.TempDir())
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	dir := os.Getenv("GVX_DIR")
	targetPath := filepath.Join(dir, "target.txt")
	siblingPath := filepath.Join(dir, "sibling.txt")
	if err := os.WriteFile(targetPath, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siblingPath, []byte("secret-sibling"), 0o600); err != nil {
		t.Fatal(err)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	parentFD, err := unix.Open(realDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(parentFD)

	st, err := Apply(Options{
		Mounts:               []HostMount{{Path: targetPath, File: true}},
		AllowOutboundNet:     true,
		InstallSyscallFilter: installTestFilter(true),
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if st.UnboundFileOpenBlocked != (runtime.GOOS != "android") {
		t.Errorf("UnboundFileOpenBlocked = %v, want %v", st.UnboundFileOpenBlocked, runtime.GOOS != "android")
	}

	fd, err := unix.Openat(parentFD, "target.txt", unix.O_RDWR|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open mounted file through parentFD: %v", err)
	}
	if _, err := unix.Write(fd, []byte("after")); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("write mounted file: %v", err)
	}
	_ = unix.Close(fd)

	if runtime.GOOS == "android" {
		return
	}

	if sfd, sErr := unix.Openat(parentFD, "sibling.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); sErr == nil {
		_ = unix.Close(sfd)
		t.Error("open sibling.txt succeeded under single-file mount")
	} else if !isAccessDenied(sErr) {
		t.Errorf("open sibling.txt = %v, want EACCES or EPERM", sErr)
	}
	if nfd, nErr := unix.Openat(parentFD, "created.txt", unix.O_CREAT|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600); nErr == nil {
		_ = unix.Close(nfd)
		t.Error("create file in parent directory of single-file mount succeeded")
	} else if !isAccessDenied(nErr) {
		t.Errorf("create file in parent directory = %v, want EACCES or EPERM", nErr)
	}
}

func TestLinuxApplyWithReadOnlyWorkspaceBlocksWrites(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(t, "TestLinuxApplyWithReadOnlyWorkspaceBlocksWrites", "GVX_WORKSPACE="+t.TempDir())
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	workspace := os.Getenv("GVX_WORKSPACE")
	if err := os.WriteFile(filepath.Join(workspace, "inside.txt"), []byte("ro-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	realWS, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		t.Fatal(err)
	}
	wsFD, err := unix.Open(realWS, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(wsFD)

	st, err := Apply(Options{
		Mounts:               []HostMount{{Path: workspace, ReadOnly: true}},
		AllowOutboundNet:     true,
		InstallSyscallFilter: installTestFilter(true),
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if st.UnboundFileOpenBlocked != (runtime.GOOS != "android") {
		t.Errorf("UnboundFileOpenBlocked = %v, want %v", st.UnboundFileOpenBlocked, runtime.GOOS != "android")
	}

	rfd, err := unix.Openat(wsFD, "inside.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("read open inside read-only mount failed: %v", err)
	}
	_ = unix.Close(rfd)

	if runtime.GOOS == "android" {
		return
	}

	if wfd, wErr := unix.Openat(wsFD, "inside.txt", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); wErr == nil {
		_ = unix.Close(wfd)
		t.Error("write open inside read-only mount succeeded")
	} else if !isAccessDenied(wErr) {
		t.Errorf("write open inside read-only mount = %v, want EACCES or EPERM", wErr)
	}
	if cfd, cErr := unix.Openat(wsFD, "new.txt", unix.O_CREAT|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600); cErr == nil {
		_ = unix.Close(cfd)
		t.Error("create file inside read-only mount succeeded")
	} else if !isAccessDenied(cErr) {
		t.Errorf("create file inside read-only mount = %v, want EACCES or EPERM", cErr)
	}
}

func TestLinuxApplyRequiresAFilter(t *testing.T) {
	if _, err := Apply(Options{}); err == nil || !strings.Contains(err.Error(), "InstallSyscallFilter") {
		t.Fatalf("Apply without a filter = %v, want an error that names InstallSyscallFilter", err)
	}
	if IsLockedDown() {
		t.Error("IsLockedDown() = true after a failed Apply")
	}
}

func TestLinuxApplyRejectsAFilterThatLeavesExecOpen(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(t, "TestLinuxApplyRejectsAFilterThatLeavesExecOpen")
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	_, err := Apply(Options{InstallSyscallFilter: func() error { return nil }})
	if err == nil || !strings.Contains(err.Error(), "execve probe") {
		t.Fatalf("Apply with an empty filter = %v, want the execve probe to fail", err)
	}
	if IsLockedDown() {
		t.Error("IsLockedDown() = true after a failed Apply")
	}
}

func TestLinuxApplyWithAllowBindAttach(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(t, "TestLinuxApplyWithAllowBindAttach", "GVX_ATTACH="+t.TempDir())
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	attachDir := os.Getenv("GVX_ATTACH")
	if err := os.WriteFile(filepath.Join(attachDir, "ok.txt"), []byte("attached"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirFD, err := unix.Open(attachDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirFD)

	st, err := Apply(Options{
		AllowBindAttach:      true,
		InstallSyscallFilter: installTestFilter(true),
	})
	if err != nil {
		t.Fatalf("Apply(AllowBindAttach): %v", err)
	}
	if !st.Applied || !st.SubprocessBlocked || st.UnboundFileOpenBlocked {
		t.Fatalf("Status = %+v, want Applied=true SubprocessBlocked=true UnboundFileOpenBlocked=false", st)
	}
	// Seccomp still blocks AT_FDCWD opens and subprocess execution.
	if _, err := os.ReadFile("/etc/hostname"); !errors.Is(err, unix.EPERM) {
		t.Errorf("ReadFile(/etc/hostname) = %v, want EPERM", err)
	}
	if err := exec.Command("/bin/true").Run(); err == nil {
		t.Error("exec.Command(/bin/true) succeeded after AllowBindAttach lockdown")
	}
	// Descriptor-relative open on a delegated directory FD succeeds without Landlock.
	fd, err := unix.Openat(dirFD, "ok.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Openat(dirFD, ok.txt) = %v, want nil", err)
	}
	_ = unix.Close(fd)
}

func TestOpenLandlockMountPathEnforcesNoSymlinksAndFileType(t *testing.T) {
	realDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks(TempDir): %v", err)
	}
	subDir := filepath.Join(realDir, "sub")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	nestedDir := filepath.Join(subDir, "nested")
	if err := os.Mkdir(nestedDir, 0o700); err != nil {
		t.Fatalf("Mkdir(nested): %v", err)
	}
	targetFile := filepath.Join(subDir, "target.txt")
	if err := os.WriteFile(targetFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fifoPath := filepath.Join(realDir, "pipe")
	hasFIFO := true
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		if runtime.GOOS == "android" && isAccessDenied(err) {
			hasFIFO = false
		} else {
			t.Fatalf("Mkfifo: %v", err)
		}
	}
	sockDir, err := os.MkdirTemp("", "gvx-ll-*")
	if err != nil {
		t.Fatalf("MkdirTemp(sock): %v", err)
	}
	defer os.RemoveAll(sockDir)
	realSockDir, err := filepath.EvalSymlinks(sockDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(sockDir): %v", err)
	}
	sockPath := filepath.Join(realSockDir, "s")
	sockLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen(unix): %v", err)
	}
	defer sockLn.Close()

	fileLink := filepath.Join(realDir, "file-link")
	if err := os.Symlink(targetFile, fileLink); err != nil {
		t.Fatalf("Symlink(file): %v", err)
	}
	dirLink := filepath.Join(realDir, "dir-link")
	if err := os.Symlink(subDir, dirLink); err != nil {
		t.Fatalf("Symlink(dir): %v", err)
	}
	danglingLink := filepath.Join(realDir, "dangling-link")
	if err := os.Symlink(filepath.Join(realDir, "missing"), danglingLink); err != nil {
		t.Fatalf("Symlink(dangling): %v", err)
	}

	fd, err := openLandlockMountPath(targetFile, true)
	if err != nil {
		t.Fatalf("openLandlockMountPath(regular file, isFile=true) = %v, want nil", err)
	}
	_ = unix.Close(fd)

	fd, err = openLandlockMountPath(subDir, false)
	if err != nil {
		t.Fatalf("openLandlockMountPath(directory, isFile=false) = %v, want nil", err)
	}
	_ = unix.Close(fd)

	if fd, err := openLandlockMountPath(subDir, true); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openLandlockMountPath(directory, isFile=true) succeeded, want rejection")
	} else if !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("openLandlockMountPath(directory, isFile=true) = %v, want not a regular file", err)
	}

	if hasFIFO {
		if fd, err := openLandlockMountPath(fifoPath, true); err == nil {
			_ = unix.Close(fd)
			t.Fatal("openLandlockMountPath(fifo, isFile=true) succeeded, want rejection")
		} else if !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("openLandlockMountPath(fifo, isFile=true) = %v, want not a regular file", err)
		}
	}

	if fd, err := openLandlockMountPath(sockPath, true); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openLandlockMountPath(unix socket, isFile=true) succeeded, want rejection")
	} else if !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("openLandlockMountPath(unix socket, isFile=true) = %v, want not a regular file", err)
	}

	if fd, err := openLandlockMountPath(targetFile, false); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openLandlockMountPath(regular file, isFile=false) succeeded, want ENOTDIR")
	} else if !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("openLandlockMountPath(regular file, isFile=false) = %v, want ENOTDIR", err)
	}

	for _, tc := range []struct {
		label string
		path  string
	}{
		{"file symlink", fileLink},
		{"dir symlink", dirLink},
		{"dangling symlink", danglingLink},
	} {
		if fd, err := openLandlockMountPath(tc.path, true); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openLandlockMountPath(%s, isFile=true) succeeded, want ELOOP", tc.label)
		} else if !errors.Is(err, unix.ELOOP) {
			t.Errorf("openLandlockMountPath(%s, isFile=true) = %v, want ELOOP", tc.label, err)
		}
		if fd, err := openLandlockMountPath(tc.path, false); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openLandlockMountPath(%s, isFile=false) succeeded, want ELOOP or ENOTDIR", tc.label)
		} else if !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
			t.Errorf("openLandlockMountPath(%s, isFile=false) = %v, want ELOOP or ENOTDIR", tc.label, err)
		}
	}

	for _, badPath := range []string{
		"relative/path",
		"/",
		"//",
		"/tmp/..",
		dirLink + "/",
		subDir + "/.",
	} {
		if fd, err := openLandlockMountPath(badPath, false); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openLandlockMountPath(%q, isFile=false) succeeded, want rejection", badPath)
		}
		if fd, err := openLandlockMountPath(badPath, true); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openLandlockMountPath(%q, isFile=true) succeeded, want rejection", badPath)
		}
	}

	viaLink := filepath.Join(dirLink, "target.txt")
	if fd, err := openLandlockMountPath(viaLink, true); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openLandlockMountPath(intermediate symlink file) succeeded, want ELOOP")
	} else if !errors.Is(err, unix.ELOOP) {
		t.Errorf("openLandlockMountPath(intermediate symlink file) = %v, want ELOOP", err)
	}
	viaLinkDir := filepath.Join(dirLink, "nested")
	if fd, err := openLandlockMountPath(viaLinkDir, false); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openLandlockMountPath(intermediate symlink dir) succeeded, want ELOOP")
	} else if !errors.Is(err, unix.ELOOP) {
		t.Errorf("openLandlockMountPath(intermediate symlink dir) = %v, want ELOOP", err)
	}

	// Exercise the component-by-component openat fallback directly so both
	// openat2 and fallback paths verify intermediate symlink rejection.
	const fileFlags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	const dirFlags = fileFlags | unix.O_DIRECTORY
	if fd, err := openMountNoSymlinksWalk(targetFile, fileFlags); err != nil {
		t.Fatalf("openMountNoSymlinksWalk(targetFile) = %v, want nil", err)
	} else {
		_ = unix.Close(fd)
	}
	if fd, err := openMountNoSymlinksWalk(nestedDir, dirFlags); err != nil {
		t.Fatalf("openMountNoSymlinksWalk(nestedDir) = %v, want nil", err)
	} else {
		_ = unix.Close(fd)
	}
	if fd, err := openMountNoSymlinksWalk(viaLink, fileFlags); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openMountNoSymlinksWalk(intermediate symlink file) succeeded, want ELOOP")
	} else if !errors.Is(err, unix.ELOOP) {
		t.Errorf("openMountNoSymlinksWalk(intermediate symlink file) = %v, want ELOOP", err)
	}
	if fd, err := openMountNoSymlinksWalk(viaLinkDir, dirFlags); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openMountNoSymlinksWalk(intermediate symlink dir) succeeded, want ELOOP")
	} else if !errors.Is(err, unix.ELOOP) {
		t.Errorf("openMountNoSymlinksWalk(intermediate symlink dir) = %v, want ELOOP", err)
	}
	if fd, err := openMountNoSymlinksWalk(filepath.Join(targetFile, "child"), fileFlags); err == nil {
		_ = unix.Close(fd)
		t.Fatal("openMountNoSymlinksWalk(intermediate regular file) succeeded, want ENOTDIR")
	} else if !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("openMountNoSymlinksWalk(intermediate regular file) = %v, want ENOTDIR", err)
	}
	for _, badPath := range []string{"/", "/tmp/..", dirLink + "/", "relative/path"} {
		if fd, err := openMountNoSymlinksWalk(badPath, dirFlags); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openMountNoSymlinksWalk(%q) succeeded, want EINVAL", badPath)
		} else if !errors.Is(err, unix.EINVAL) {
			t.Errorf("openMountNoSymlinksWalk(%q) = %v, want EINVAL", badPath, err)
		}
	}
}

func TestAddLandlockMountRuleRejectsSymlinkAndMismatchedType(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("Android Zygote seccomp traps Landlock calls")
	}
	abi, err := ProbeLandlockABI()
	if errors.Is(err, ErrUnsupported) {
		t.Skipf("Landlock unavailable on this kernel: %v", err)
	}
	if err != nil {
		t.Fatalf("ProbeLandlockABI: %v", err)
	}
	handled := landlockHandledAccessFS(abi)
	attr := landlockRulesetAttrFS{handledAccessFS: handled}
	fdRaw, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	runtime.KeepAlive(&attr)
	if errno != 0 {
		t.Fatalf("create Landlock ruleset: %v", errno)
	}
	rulesetFD := int(fdRaw)
	defer unix.Close(rulesetFD)

	realDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks(TempDir): %v", err)
	}
	subDir := filepath.Join(realDir, "sub")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	targetFile := filepath.Join(subDir, "target.txt")
	if err := os.WriteFile(targetFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fifoPath := filepath.Join(realDir, "pipe")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	fileLink := filepath.Join(realDir, "file-link")
	if err := os.Symlink(targetFile, fileLink); err != nil {
		t.Fatalf("Symlink(file): %v", err)
	}
	dirLink := filepath.Join(realDir, "dir-link")
	if err := os.Symlink(subDir, dirLink); err != nil {
		t.Fatalf("Symlink(dir): %v", err)
	}

	if err := addLandlockMountRule(rulesetFD, subDir, handled, HostMount{File: true}); err == nil {
		t.Fatal("addLandlockMountRule accepted a directory for a file mount")
	}
	if err := addLandlockMountRule(rulesetFD, fifoPath, handled, HostMount{File: true}); err == nil {
		t.Fatal("addLandlockMountRule accepted a FIFO for a file mount")
	}
	if err := addLandlockMountRule(rulesetFD, targetFile, handled, HostMount{File: false}); err == nil {
		t.Fatal("addLandlockMountRule accepted a regular file for a directory mount")
	}
	if err := addLandlockMountRule(rulesetFD, fileLink, handled, HostMount{File: true}); err == nil || !errors.Is(err, unix.ELOOP) {
		t.Fatalf("addLandlockMountRule(file symlink, isFile=true) = %v, want ELOOP", err)
	}
	if err := addLandlockMountRule(rulesetFD, dirLink, handled, HostMount{File: true}); err == nil || !errors.Is(err, unix.ELOOP) {
		t.Fatalf("addLandlockMountRule(dir symlink, isFile=true) = %v, want ELOOP", err)
	}
	if err := addLandlockMountRule(rulesetFD, fileLink, handled, HostMount{File: false}); err == nil || (!errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR)) {
		t.Fatalf("addLandlockMountRule(file symlink, isFile=false) = %v, want ELOOP or ENOTDIR", err)
	}
	if err := addLandlockMountRule(rulesetFD, dirLink, handled, HostMount{File: false}); err == nil || (!errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR)) {
		t.Fatalf("addLandlockMountRule(dir symlink, isFile=false) = %v, want ELOOP or ENOTDIR", err)
	}
	if err := addLandlockMountRule(rulesetFD, filepath.Join(dirLink, "target.txt"), handled, HostMount{File: true}); err == nil || !errors.Is(err, unix.ELOOP) {
		t.Fatalf("addLandlockMountRule(intermediate symlink, isFile=true) = %v, want ELOOP", err)
	}
	if err := addLandlockMountRule(rulesetFD, targetFile, handled, HostMount{File: true}); err != nil {
		t.Fatalf("addLandlockMountRule(regular file) = %v, want nil", err)
	}
	if err := addLandlockMountRule(rulesetFD, subDir, handled, HostMount{File: false}); err != nil {
		t.Fatalf("addLandlockMountRule(directory) = %v, want nil", err)
	}
}

func TestLinuxApplyWithSymlinkToSingleFileMountBlocksSiblingFiles(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		out, err := runChild(
			t,
			"TestLinuxApplyWithSymlinkToSingleFileMountBlocksSiblingFiles",
			"GVX_TARGET_DIR="+t.TempDir(),
			"GVX_LINK_DIR="+t.TempDir(),
		)
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	targetDir := os.Getenv("GVX_TARGET_DIR")
	linkDir := os.Getenv("GVX_LINK_DIR")
	targetPath := filepath.Join(targetDir, "target.txt")
	targetSiblingPath := filepath.Join(targetDir, "sibling.txt")
	linkSiblingPath := filepath.Join(linkDir, "link-sibling.txt")
	linkPath := filepath.Join(linkDir, "link-to-target.txt")
	if err := os.WriteFile(targetPath, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetSiblingPath, []byte("secret-target-sibling"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(linkSiblingPath, []byte("secret-link-sibling"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatal(err)
	}
	realTargetDir, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	realLinkDir, err := filepath.EvalSymlinks(linkDir)
	if err != nil {
		t.Fatal(err)
	}
	targetParentFD, err := unix.Open(realTargetDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(targetParentFD)
	linkParentFD, err := unix.Open(realLinkDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(linkParentFD)

	st, err := Apply(Options{
		Mounts:               []HostMount{{Path: linkPath, File: true}},
		AllowOutboundNet:     true,
		InstallSyscallFilter: installTestFilter(true),
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if st.UnboundFileOpenBlocked != (runtime.GOOS != "android") {
		t.Errorf("UnboundFileOpenBlocked = %v, want %v", st.UnboundFileOpenBlocked, runtime.GOOS != "android")
	}

	fd, err := unix.Openat(targetParentFD, "target.txt", unix.O_RDWR|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open resolved target file through targetParentFD: %v", err)
	}
	if _, err := unix.Write(fd, []byte("after")); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("write target file: %v", err)
	}
	_ = unix.Close(fd)

	if runtime.GOOS == "android" {
		return
	}
	if sfd, sErr := unix.Openat(targetParentFD, "sibling.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); sErr == nil {
		_ = unix.Close(sfd)
		t.Error("open sibling.txt in target directory succeeded under symlink single-file mount")
	} else if !isAccessDenied(sErr) {
		t.Errorf("open sibling.txt = %v, want EACCES or EPERM", sErr)
	}
	if sfd, sErr := unix.Openat(linkParentFD, "link-sibling.txt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); sErr == nil {
		_ = unix.Close(sfd)
		t.Error("open link-sibling.txt in symlink directory succeeded under symlink single-file mount")
	} else if !isAccessDenied(sErr) {
		t.Errorf("open link-sibling.txt = %v, want EACCES or EPERM", sErr)
	}
	if nfd, nErr := unix.Openat(targetParentFD, "created.txt", unix.O_CREAT|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600); nErr == nil {
		_ = unix.Close(nfd)
		t.Error("create file in target parent directory succeeded under symlink single-file mount")
	} else if !isAccessDenied(nErr) {
		t.Errorf("create file in target parent directory = %v, want EACCES or EPERM", nErr)
	}
}

func TestInterpretLandlockProbe(t *testing.T) {
	abi, err := interpretLandlockProbe(6, 0)
	if err != nil || abi != 6 {
		t.Fatalf("interpretLandlockProbe(6, 0) = (%d, %v), want (6, nil)", abi, err)
	}
	if abi, err := interpretLandlockProbe(0, 0); err == nil || abi != 0 {
		t.Fatalf("interpretLandlockProbe(0, 0) = (%d, %v), want error", abi, err)
	}
	for _, errno := range []syscall.Errno{unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM} {
		abi, err := interpretLandlockProbe(0, errno)
		if abi != 0 || !errors.Is(err, ErrUnsupported) || !errors.Is(err, errno) {
			t.Fatalf("interpretLandlockProbe(0, %v) = (%d, %v), want ErrUnsupported+%v", errno, abi, err, errno)
		}
	}
	abi, err = interpretLandlockProbe(0, unix.EINVAL)
	if abi != 0 || errors.Is(err, ErrUnsupported) || !errors.Is(err, unix.EINVAL) {
		t.Fatalf("interpretLandlockProbe(0, EINVAL) = (%d, %v), want non-ErrUnsupported EINVAL", abi, err)
	}
}

func TestFormatLandlockMountError(t *testing.T) {
	for _, errno := range []syscall.Errno{unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM} {
		mountErr := formatLandlockMountError(errno)
		if !errors.Is(mountErr, ErrUnsupported) || !errors.Is(mountErr, errno) {
			t.Fatalf("formatLandlockMountError(%v) = %v, want ErrUnsupported+%v", errno, mountErr, errno)
		}
		msg := mountErr.Error()
		idxExt4 := strings.Index(msg, "ext4lite")
		idxBind := strings.Index(msg, "--allow-bind-attach")
		idxDisable := strings.Index(msg, "-lockdown=false")
		if idxExt4 < 0 || idxBind < 0 || idxDisable < 0 {
			t.Fatalf("formatLandlockMountError message %q missing expected options", msg)
		}
		if !(idxExt4 < idxBind && idxBind < idxDisable) {
			t.Fatalf("formatLandlockMountError option order wrong in %q: want ext4lite before --allow-bind-attach before -lockdown=false", msg)
		}
	}
}

// installTestFilterBlockingLandlock extends installTestFilter with a
// KillProcess rule on SYS_LANDLOCK_CREATE_RULESET so any uncached Landlock
// probe after lockdown terminates the child with SIGSYS.
func installTestFilterBlockingLandlock(allowDirfdOpen bool) func() error {
	return func() error {
		killLandlock := &seccomp.Program{
			RuleSets: []seccomp.RuleSet{
				{
					Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
						unix.SYS_LANDLOCK_CREATE_RULESET: seccomp.MatchAll{},
					}),
					Action: seccomp.KillProcess,
				},
			},
			Options: seccomp.ProgramOptions{DefaultAction: seccomp.Allow},
		}
		if err := killLandlock.Install(nil); err != nil {
			return err
		}
		return installTestFilter(allowDirfdOpen)()
	}
}

func TestProbeLandlockABIAfterLockdown(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		parentABI, parentErr := ProbeLandlockABI()
		if parentErr != nil && !errors.Is(parentErr, ErrUnsupported) {
			t.Fatalf("parent ProbeLandlockABI: %v", parentErr)
		}
		parentUnsupported := "0"
		if errors.Is(parentErr, ErrUnsupported) {
			parentUnsupported = "1"
		}
		mountDir := t.TempDir()
		for _, tc := range []struct {
			name            string
			allowBindAttach string
			failFilter      string
			mountDir        string
		}{
			{name: "Default", allowBindAttach: "0", failFilter: "0"},
			{name: "AllowBindAttach", allowBindAttach: "1", failFilter: "0", mountDir: mountDir},
			{name: "FailedPostSeccompApply", allowBindAttach: "1", failFilter: "1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out, err := runChild(
					t,
					"TestProbeLandlockABIAfterLockdown",
					"GVX_TEST_ALLOW_BIND_ATTACH="+tc.allowBindAttach,
					"GVX_TEST_FAIL_FILTER="+tc.failFilter,
					"GVX_TEST_MOUNT_DIR="+tc.mountDir,
					"GVX_TEST_PARENT_ABI="+strconv.Itoa(parentABI),
					"GVX_TEST_PARENT_UNSUP="+parentUnsupported,
				)
				if err != nil {
					t.Fatalf("child failed: %v\n%s", err, out)
				}
			})
		}
		return
	}

	allowBind := os.Getenv("GVX_TEST_ALLOW_BIND_ATTACH") == "1"
	failFilter := os.Getenv("GVX_TEST_FAIL_FILTER") == "1"
	mountDir := os.Getenv("GVX_TEST_MOUNT_DIR")
	wantABI, err := strconv.Atoi(os.Getenv("GVX_TEST_PARENT_ABI"))
	if err != nil {
		t.Fatalf("parse parent ABI: %v", err)
	}
	wantUnsup := os.Getenv("GVX_TEST_PARENT_UNSUP") == "1"

	verifyProbe := func(stage string, abi int, probeErr error) {
		t.Helper()
		if errors.Is(probeErr, errProbeAfterLockdown) {
			t.Fatalf("%s: ProbeLandlockABI returned uncached fallback %v", stage, probeErr)
		}
		if wantUnsup {
			if abi != 0 || !errors.Is(probeErr, ErrUnsupported) {
				t.Fatalf("%s: ProbeLandlockABI = (%d, %v), want (0, ErrUnsupported)", stage, abi, probeErr)
			}
			return
		}
		if probeErr != nil || abi != wantABI {
			t.Fatalf("%s: ProbeLandlockABI = (%d, %v), want (%d, nil)", stage, abi, probeErr, wantABI)
		}
	}

	if failFilter {
		// Simulate a partial Apply where seccomp installs (blocking Landlock
		// with KillProcess) and the filter callback fails afterward, plus a
		// forced uncached post-seccomp probe check.
		_, applyErr := Apply(Options{
			AllowBindAttach:  allowBind,
			AllowOutboundNet: true,
			InstallSyscallFilter: func() error {
				if err := installTestFilterBlockingLandlock(false)(); err != nil {
					return err
				}
				return errors.New("simulated post-install failure")
			},
		})
		if applyErr == nil {
			t.Fatal("Apply with failing filter succeeded, want error")
		}
		// Cached probe must succeed without triggering SIGSYS.
		abi, probeErr := ProbeLandlockABI()
		verifyProbe("after-failed-apply-cached", abi, probeErr)
		// Even if the cache were empty after Apply sets syscallFilterAttempted,
		// ProbeLandlockABI and probeLandlockABILocked must return
		// errProbeAfterLockdown without triggering SIGSYS.
		landlockProbeDone.Store(false)
		if abi, probeErr := ProbeLandlockABI(); abi != 0 || !errors.Is(probeErr, errProbeAfterLockdown) {
			t.Fatalf("uncached post-seccomp ProbeLandlockABI = (%d, %v), want (0, errProbeAfterLockdown)", abi, probeErr)
		}
		if runtime.GOOS != "android" {
			lockdownMu.Lock()
			abi, probeErr := probeLandlockABILocked()
			lockdownMu.Unlock()
			if abi != 0 || !errors.Is(probeErr, errProbeAfterLockdown) {
				t.Fatalf("uncached post-seccomp probeLandlockABILocked = (%d, %v), want (0, errProbeAfterLockdown)", abi, probeErr)
			}
		}
		return
	}

	var mounts []HostMount
	if mountDir != "" {
		mounts = []HostMount{{Path: mountDir}}
	}
	var onAppliedCalled bool
	if _, err := Apply(Options{
		Mounts:               mounts,
		AllowBindAttach:      allowBind,
		AllowOutboundNet:     true,
		InstallSyscallFilter: installTestFilterBlockingLandlock(false),
		OnApplied: func() {
			onAppliedCalled = true
			// Calling ProbeLandlockABI inside OnApplied (while lockdownMu is
			// held) must return the cached result without deadlocking or SIGSYS.
			abi, probeErr := ProbeLandlockABI()
			verifyProbe("on-applied", abi, probeErr)
		},
	}); err != nil {
		t.Fatalf("Apply(allowBind=%v): %v", allowBind, err)
	}
	if !onAppliedCalled {
		t.Fatal("OnApplied was not called")
	}

	// ProbeLandlockABI must return the pre-lockdown cached result without
	// invoking SYS_LANDLOCK_CREATE_RULESET under seccomp (which would trigger SIGSYS).
	abi, probeErr := ProbeLandlockABI()
	verifyProbe("post-apply", abi, probeErr)
}

func TestLandlockDeviceMountAccess(t *testing.T) {
	for _, abi := range []int{1, 4, 5, 6} {
		handled := landlockHandledAccessFS(abi)
		got := landlockRuleAccessFS(handled, HostMount{Path: "/dev/null", Device: true})
		want := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE)
		if abi >= 5 {
			want |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
		}
		if got != want {
			t.Fatalf("ABI v%d device mask = %#x, want %#x", abi, got, want)
		}
		file := landlockRuleAccessFS(handled, HostMount{Path: "/f", File: true})
		if file&unix.LANDLOCK_ACCESS_FS_IOCTL_DEV != 0 {
			t.Fatalf("ABI v%d file mask = %#x has IOCTL_DEV", abi, file)
		}
	}
}

func TestValidateMountsDevice(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err != nil {
		t.Skip("no /dev/null")
	}
	if err := validateMounts([]HostMount{{Path: "/dev/null", Device: true}}); err != nil {
		t.Fatalf("device mount of /dev/null: %v", err)
	}
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []HostMount{
		{Path: file, Device: true},
		{Path: "/dev/null", Device: true, ReadOnly: true},
		{Path: "/dev/null", Device: true, File: true},
		{Path: "/dev/null", File: true},
	} {
		if err := validateMounts([]HostMount{m}); err == nil {
			t.Errorf("validateMounts(%+v) accepted the mount", m)
		}
	}
}
