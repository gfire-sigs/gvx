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

//go:build darwin || windows || linux

package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
)

func buildE2EGuestNativePermsProbeELF(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for compiling guest native-perms probe")
	}
	srcDir := t.TempDir()
	src := `package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
		os.Exit(1)
	}
}

func main() {
	old := syscall.Umask(0o022)
	syscall.Umask(old)
	fmt.Printf("umask=%04o\n", old)

	root := "/shared"
	if len(os.Args) > 1 && os.Args[1] == "umask-only" {
		f, err := os.OpenFile(filepath.Join(root, "u.txt"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o666)
		must(err, "open u.txt")
		must(f.Close(), "close u.txt")
		return
	}

	// 1. Create group-writable file and directory respecting guest umask 0002.
	f, err := os.OpenFile(filepath.Join(root, "groupfile"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o666)
	must(err, "create groupfile")
	_, err = f.WriteString("team\n")
	must(err, "write groupfile")
	must(f.Close(), "close groupfile")

	must(syscall.Mkdir(filepath.Join(root, "groupdir"), 0o777), "mkdir groupdir")

	// 2. Verify sticky bit on directory, pre-existing setgid parent dir subdir
	// creation, and (on Linux) guest chmod 6775 stripping SUID while keeping SGID.
	must(syscall.Mkdir(filepath.Join(root, "stickydir"), 0o1777), "mkdir stickydir")
	must(syscall.Mkdir(filepath.Join(root, "pre_sgid/child"), 0o777), "mkdir pre_sgid/child")
	if len(os.Args) > 2 && os.Args[2] == "test-sgid-chmod" {
		must(syscall.Mkdir(filepath.Join(root, "sgiddir"), 0o777), "mkdir sgiddir")
		must(syscall.Chmod(filepath.Join(root, "sgiddir"), 0o6775), "chmod sgiddir 6775")
		must(syscall.Mkdir(filepath.Join(root, "sgiddir/child"), 0o777), "mkdir sgiddir/child")
	}

	// 3. Verify chmod reaches host while stripping SUID/SGID on regular files.
	must(os.WriteFile(filepath.Join(root, "suid_try"), []byte("x"), 0o666), "write suid_try")
	must(syscall.Chmod(filepath.Join(root, "suid_try"), 0o4755), "chmod 4755")

	must(os.WriteFile(filepath.Join(root, "sgid_try"), []byte("x"), 0o666), "write sgid_try")
	must(syscall.Chmod(filepath.Join(root, "sgid_try"), 0o2755), "chmod 2755")

	// 4. Verify 0000 -> 0640 chmod transition (exercises fchmodat2 under Linux seccomp).
	if len(os.Args) > 3 && os.Args[3] == "test-zero-chmod" {
		must(os.WriteFile(filepath.Join(root, "zerofile"), []byte("z"), 0o666), "write zerofile")
		must(syscall.Chmod(filepath.Join(root, "zerofile"), 0o000), "chmod 0000")
		must(syscall.Chmod(filepath.Join(root, "zerofile"), 0o640), "chmod 0640")
	}

	// 5. Verify chgrp to a permitted host group succeeds (exercises fchownat).
	if len(os.Args) > 1 && os.Args[1] != "" {
		gid, err := strconv.Atoi(os.Args[1])
		must(err, "parse target gid")
		must(syscall.Chown(filepath.Join(root, "groupfile"), -1, gid), "chgrp groupfile")
	}

	// 6. Verify contained symlink materializes while escaping symlink fails with EACCES.
	must(os.Symlink("groupfile", filepath.Join(root, "good_link")), "symlink good_link")
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "bad_link")); !errors.Is(err, syscall.EACCES) {
		fmt.Fprintf(os.Stderr, "expected EACCES for escaping symlink, got %v\n", err)
		os.Exit(1)
	}

	fmt.Println("probe=ok")
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module e2epermprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "permprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest native-perms probe: %v\n%s", err, out)
	}
	return outPath
}

// TestE2EHostfsNativePermsAndUmask verifies opt-in perms=host bind mounts and
// --umask end-to-end under full host lockdown (Linux Landlock+seccomp and macOS
// Seatbelt), and verifies Windows fails closed with ErrInvalidConfig.
func TestE2EHostfsNativePermsAndUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := gvx.New(ctx, gvx.Config{
			NetworkMode: gvx.NetModeNone,
			OCICacheDir: t.TempDir(),
			Mounts: []gvx.Mount{{
				Kind:      gvx.MountBind,
				HostPath:  t.TempDir(),
				GuestPath: "/shared",
				PermMode:  gvx.HostPermHost,
			}},
		})
		if !errors.Is(err, gvx.ErrInvalidConfig) {
			t.Fatalf("Windows gvx.New(HostPermHost) = %v, want ErrInvalidConfig", err)
		}
		return
	}

	requireAutoPlatform(t)

	rungvxBin := toolPath(t, rungvxPkg)
	probeBin := buildE2EGuestNativePermsProbeELF(t)

	sharedDir := t.TempDir()
	cacheDir := t.TempDir()
	// Pre-create a setgid host directory (2775) before lockdown so we verify
	// mkdir inside an existing shared-group setgid directory under both Linux
	// seccomp/Landlock and macOS Seatbelt.
	preSGID := filepath.Join(sharedDir, "pre_sgid")
	if err := os.Mkdir(preSGID, 0o775); err != nil {
		t.Fatalf("Mkdir(pre_sgid): %v", err)
	}
	if err := os.Chmod(preSGID, os.ModeSetgid|0o775); err != nil {
		t.Fatalf("Chmod(pre_sgid, 2775): %v", err)
	}

	// Pick a supplementary group when available, else the primary GID.
	targetGID := os.Getegid()
	if groups, err := os.Getgroups(); err == nil && len(groups) > 0 {
		for _, g := range groups {
			if g != targetGID {
				targetGID = g
				break
			}
		}
	}

	sgidArg := "skip-sgid-chmod"
	if runtime.GOOS != "darwin" {
		sgidArg = "test-sgid-chmod"
	}
	zeroArg := "skip-zero-chmod"
	testZeroChmod := e2eSupportsNoFollowChmodZero(t)
	if testZeroChmod {
		zeroArg = "test-zero-chmod"
	}
	args := []string{
		"run", "-net=none", "-cache-dir=" + cacheDir, "-bin=" + probeBin,
		"--umask=0002",
		"-mount=type=bind,src=" + sharedDir + ",dst=/shared,perms=host",
		"--", strconv.Itoa(targetGID), sgidArg, zeroArg,
	}
	stdout, stderr, code := runTool(t, rungvxBin, args...)
	if code != 0 {
		t.Fatalf("rungvx perms=host exit=%d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	requireContains(t, "permprobe output", stdout, "umask=0002\n", "probe=ok\n")

	wantModes := map[string]uint32{
		"groupfile": 0o664,
		"groupdir":  0o775,
		"stickydir": 0o1775,
		"suid_try":  0o755,
		"sgid_try":  0o755,
	}
	if testZeroChmod {
		wantModes["zerofile"] = 0o640
	}
	if runtime.GOOS == "darwin" {
		// macOS Seatbelt denies file-write-setugid, so child directory mode is
		// 0775 while BSD directory GID inheritance still propagates the group.
		wantModes["pre_sgid/child"] = 0o775
	} else {
		wantModes["pre_sgid/child"] = 0o2775
		wantModes["sgiddir"] = 0o2775
		wantModes["sgiddir/child"] = 0o2775
	}
	for rel, want := range wantModes {
		if got := e2eHostMode(t, filepath.Join(sharedDir, filepath.FromSlash(rel))); got != want {
			t.Errorf("host mode of %s = %#o, want %#o", rel, got, want)
		}
	}

	if gotGID, ok := e2eHostGID(t, filepath.Join(sharedDir, "groupfile")); ok && gotGID != targetGID {
		t.Errorf("host GID of groupfile = %d, want %d", gotGID, targetGID)
	}

	if target, err := os.Readlink(filepath.Join(sharedDir, "good_link")); err != nil || target != "groupfile" {
		t.Errorf("host Readlink(good_link) = (%q, %v), want (groupfile, nil)", target, err)
	}
	if _, err := os.Lstat(filepath.Join(sharedDir, "bad_link")); !os.IsNotExist(err) {
		t.Errorf("escaping symlink bad_link exists on host (err=%v)", err)
	}

	for _, meta := range []string{hostfs.MetaFileName, hostfs.MetaLockFileName} {
		if _, err := os.Lstat(filepath.Join(sharedDir, meta)); !os.IsNotExist(err) {
			t.Errorf("unexpected metadata file %s in perms=host directory (err=%v)", meta, err)
		}
	}
}

// TestE2EConcurrentSandboxesPerSandboxUmask verifies that Config.Umask is
// strictly per-sandbox by running two sandboxes concurrently in one process
// with different umasks (0002 vs 0077) and checking host file modes.
func TestE2EConcurrentSandboxesPerSandboxUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HostPermHost is unsupported on Windows")
	}
	probeBin := buildE2EGuestNativePermsProbeELF(t)

	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			type job struct {
				umask    uint32
				wantMode uint32
				wantOut  string
				dir      string
			}
			jobs := []job{
				{umask: 0o002, wantMode: 0o664, wantOut: "umask=0002", dir: t.TempDir()},
				{umask: 0o077, wantMode: 0o600, wantOut: "umask=0077", dir: t.TempDir()},
			}

			var wg sync.WaitGroup
			errs := make([]error, len(jobs))
			outs := make([]string, len(jobs))
			for i := range jobs {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					j := jobs[idx]
					u := j.umask
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					var stdout, stderr bytes.Buffer
					sb, err := gvx.New(ctx, gvx.Config{
						Platform:    b.plat,
						NetworkMode: gvx.NetModeNone,
						OCICacheDir: t.TempDir(),
						BinaryPath:  probeBin,
						Argv:        []string{"/bin/app", "umask-only"},
						Umask:       &u,
						Mounts: []gvx.Mount{{
							Kind:      gvx.MountBind,
							HostPath:  j.dir,
							GuestPath: "/shared",
							PermMode:  gvx.HostPermHost,
						}},
						Stdout:              &stdout,
						Stderr:              &stderr,
						DisableHostLockdown: true,
					})
					if err != nil {
						errs[idx] = err
						return
					}
					defer func() { _ = sb.Close() }()
					code, err := sb.Run(ctx)
					if err != nil {
						errs[idx] = err
						return
					}
					if code != 0 {
						errs[idx] = errors.New("exit " + strconv.Itoa(code) + ": " + stderr.String())
						return
					}
					outs[idx] = stdout.String()
				}(i)
			}
			wg.Wait()

			for i, j := range jobs {
				skipWhenFixedAddressRefused(t, "concurrent umask sandbox", errs[i])
				if !strings.Contains(outs[i], j.wantOut) {
					t.Errorf("sandbox %d stdout = %q, want %q", i, outs[i], j.wantOut)
				}
				if got := e2eHostMode(t, filepath.Join(j.dir, "u.txt")); got != j.wantMode {
					t.Errorf("sandbox %d host mode = %#o, want %#o", i, got, j.wantMode)
				}
			}
		})
	}
}

func buildE2EGuestIdentityProbeELF(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for compiling guest identity probe")
	}
	srcDir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func main() {
	groups, err := os.Getgroups()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getgroups: %v\n", err)
		os.Exit(1)
	}
	slices.Sort(groups)
	parts := make([]string, len(groups))
	for i, g := range groups {
		parts[i] = strconv.Itoa(g)
	}
	fmt.Printf("uid=%d gid=%d groups=%s\n", os.Geteuid(), os.Getegid(), strings.Join(parts, ","))

	if len(os.Args) > 1 && os.Args[1] == "touch" {
		p := filepath.Join("/shared", "secret.txt")
		data, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read secret.txt: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(p, append(data, []byte("-ok")...), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write secret.txt: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("touch=ok")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "wait" {
		fmt.Println("ready")
		time.Sleep(2 * time.Minute)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module e2eidentprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "identprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest identity probe: %v\n%s", err, out)
	}
	return outPath
}

func formatSortedUniqueGroups(groups []int) string {
	seen := make(map[int]bool, len(groups))
	uniq := make([]int, 0, len(groups))
	for _, g := range groups {
		if !seen[g] {
			seen[g] = true
			uniq = append(uniq, g)
		}
	}
	slices.Sort(uniq)
	parts := make([]string, len(uniq))
	for i, g := range uniq {
		parts[i] = strconv.Itoa(g)
	}
	return strings.Join(parts, ",")
}

// TestE2EHostIdentityUnderLockdown verifies --user=host / Config.HostIdentity
// under full host lockdown on Unix hosts (Linux and macOS), verifies exec user
// inheritance including whitespace-only user specs, verifies the perms=host
// UID mismatch warning, and verifies Windows rejects HostIdentity.
func TestE2EHostIdentityUnderLockdown(t *testing.T) {
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := gvx.New(ctx, gvx.Config{
			NetworkMode:  gvx.NetModeNone,
			OCICacheDir:  t.TempDir(),
			HostIdentity: true,
		})
		if !errors.Is(err, gvx.ErrInvalidConfig) {
			t.Fatalf("Windows gvx.New(HostIdentity) = %v, want ErrInvalidConfig", err)
		}
		return
	}

	requireAutoPlatform(t)

	rungvxBin := toolPath(t, rungvxPkg)
	probeBin := buildE2EGuestIdentityProbeELF(t)

	hostUID := os.Geteuid()
	hostGID := os.Getegid()
	hostGroups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("os.Getgroups: %v", err)
	}
	wantLine := fmt.Sprintf("uid=%d gid=%d groups=%s\n", hostUID, hostGID, formatSortedUniqueGroups(hostGroups))

	t.Run("run_and_perms_host", func(t *testing.T) {
		sharedDir := t.TempDir()
		secretPath := filepath.Join(sharedDir, "secret.txt")
		if err := os.WriteFile(secretPath, []byte("host"), 0o600); err != nil {
			t.Fatalf("write secret.txt: %v", err)
		}
		stdout, stderr, code := runTool(t, rungvxBin,
			"run", "-net=none", "-cache-dir="+t.TempDir(), "-bin="+probeBin,
			"--user=host",
			"-mount=type=bind,src="+sharedDir+",dst=/shared,perms=host",
			"--", "touch",
		)
		if code != 0 {
			t.Fatalf("rungvx --user=host exit=%d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		requireContains(t, "identprobe output", stdout, wantLine, "touch=ok\n")
		if strings.Contains(stderr, "perms=host") {
			t.Errorf("unexpected perms=host mismatch warning when --user=host matches host uid:\n%s", stderr)
		}
		gotData, err := os.ReadFile(secretPath)
		if err != nil || string(gotData) != "host-ok" {
			t.Fatalf("host secret.txt = (%q, %v), want host-ok", string(gotData), err)
		}
	})

	otherID := 65534
	if hostUID == otherID {
		otherID = 65533
	}
	otherSpec := fmt.Sprintf("%d:%d", otherID, otherID)
	wantOtherPrefix := fmt.Sprintf("uid=%d gid=%d ", otherID, otherID)

	t.Run("mismatch_warning", func(t *testing.T) {
		stdout, stderr, code := runTool(t, rungvxBin,
			"run", "-net=none", "-cache-dir="+t.TempDir(), "-bin="+probeBin,
			"--user="+otherSpec,
			"-mount=type=bind,src="+t.TempDir()+",dst=/shared,perms=host",
		)
		if code != 0 {
			t.Fatalf("rungvx --user=%s exit=%d\nstdout:\n%s\nstderr:\n%s", otherSpec, code, stdout, stderr)
		}
		requireContains(t, "identprobe stdout", stdout, wantOtherPrefix)
		requireContains(t, "perms=host warning", stderr, "mount /shared", "--user=host", "Config.HostIdentity")
	})

	t.Run("control_exec_under_lockdown", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		sockDir := shortCheckpointSocketDir(t)
		controlAddr := filepath.Join(sockDir, "c.sock")
		if !canBindUnixControlSocket(sockDir) {
			controlAddr = freeLoopbackControlSocketAddr(t)
		}
		cmd := exec.CommandContext(ctx, rungvxBin,
			"run", "-net=none", "-cache-dir="+t.TempDir(), "-bin="+probeBin,
			"--user=host",
			"-control-socket="+controlAddr,
			"--", "wait",
		)
		outBuf := newCheckpointNotifyBuffer()
		errBuf := newCheckpointNotifyBuffer()
		cmd.Stdout = outBuf
		cmd.Stderr = errBuf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start rungvx: %v", err)
		}
		waitDone := make(chan struct{})
		var waitErr error
		go func() {
			waitErr = cmd.Wait()
			close(waitDone)
		}()
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		})

		ready := false
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-waitDone:
				t.Fatalf("rungvx exited before control socket became ready (%v)\nstdout:\n%s\nstderr:\n%s", waitErr, outBuf.String(), errBuf.String())
			default:
			}
			if _, _, pCode := runTool(t, rungvxBin, "ping", "-S", controlAddr); pCode == 0 {
				ready = true
				break
			}
			select {
			case <-waitDone:
				t.Fatalf("rungvx exited before control socket became ready (%v)\nstdout:\n%s\nstderr:\n%s", waitErr, outBuf.String(), errBuf.String())
			case <-time.After(100 * time.Millisecond):
			}
		}
		if !ready {
			t.Fatalf("control socket did not become ready\nstdout:\n%s\nstderr:\n%s", outBuf.String(), errBuf.String())
		}

		execCases := []struct {
			name string
			args []string
		}{
			{name: "default", args: []string{"exec", "-S", controlAddr, "--", "/bin/app"}},
			{name: "whitespace", args: []string{"exec", "-S", controlAddr, "-u", "   ", "--", "/bin/app"}},
			{name: "host", args: []string{"exec", "-S", controlAddr, "-u", "host", "--", "/bin/app"}},
			{name: "padded_host", args: []string{"exec", "-S", controlAddr, "-u", " host ", "--", "/bin/app"}},
		}
		for _, ec := range execCases {
			execOut, execErr, execCode := runTool(t, rungvxBin, ec.args...)
			if execCode != 0 {
				t.Fatalf("rungvx %s exit=%d\nstdout:\n%s\nstderr:\n%s", ec.name, execCode, execOut, execErr)
			}
			requireContains(t, "exec "+ec.name, execOut, wantLine)
		}
	})
}

// TestE2EConcurrentSandboxesHostIdentity verifies Config.HostIdentity stays
// isolated per sandbox when running alongside another sandbox with an explicit
// Config.User in the same host process.
func TestE2EConcurrentSandboxesHostIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HostIdentity is unsupported on Windows")
	}
	probeBin := buildE2EGuestIdentityProbeELF(t)
	hostUID := os.Geteuid()
	hostGID := os.Getegid()
	hostGroups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("os.Getgroups: %v", err)
	}
	wantHostLine := fmt.Sprintf("uid=%d gid=%d groups=%s\n", hostUID, hostGID, formatSortedUniqueGroups(hostGroups))
	otherID := 65534
	if hostUID == otherID {
		otherID = 65533
	}
	otherSpec := fmt.Sprintf("%d:%d", otherID, otherID)
	wantOtherLine := fmt.Sprintf("uid=%d gid=%d groups=\n", otherID, otherID)

	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			type job struct {
				hostIdent bool
				user      string
				wantOut   string
			}
			jobs := []job{
				{hostIdent: true, wantOut: wantHostLine},
				{user: otherSpec, wantOut: wantOtherLine},
			}
			var wg sync.WaitGroup
			errs := make([]error, len(jobs))
			outs := make([]string, len(jobs))
			for i := range jobs {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					j := jobs[idx]
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					var stdout, stderr bytes.Buffer
					sb, err := gvx.New(ctx, gvx.Config{
						Platform:            b.plat,
						NetworkMode:         gvx.NetModeNone,
						OCICacheDir:         t.TempDir(),
						BinaryPath:          probeBin,
						Argv:                []string{"/bin/app"},
						HostIdentity:        j.hostIdent,
						User:                j.user,
						Stdout:              &stdout,
						Stderr:              &stderr,
						DisableHostLockdown: true,
					})
					if err != nil {
						errs[idx] = err
						return
					}
					defer func() { _ = sb.Close() }()
					code, err := sb.Run(ctx)
					if err != nil {
						errs[idx] = err
						return
					}
					if code != 0 {
						errs[idx] = errors.New("exit " + strconv.Itoa(code) + ": " + stderr.String())
						return
					}
					outs[idx] = stdout.String()
				}(i)
			}
			wg.Wait()

			for i, j := range jobs {
				skipWhenFixedAddressRefused(t, "concurrent host-identity sandbox", errs[i])
				if !strings.Contains(outs[i], j.wantOut) {
					t.Errorf("sandbox %d stdout = %q, want substring %q", i, outs[i], j.wantOut)
				}
			}
		})
	}
}
