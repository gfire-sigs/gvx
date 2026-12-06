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

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
)

func buildE2EGuestUnixClientELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
)

func main() {
	sockPath, msg := os.Args[1], os.Args[2]
	fi, err := os.Lstat(sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lstat: %v\n", err)
		os.Exit(3)
	}
	st := fi.Sys().(*syscall.Stat_t)
	fmt.Printf("STAT mode=%04o uid=%d gid=%d\n", fi.Mode().Perm(), st.Uid, st.Gid)
	c, err := net.Dial("unix", sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dial: %v\n", err)
		os.Exit(4)
	}
	defer c.Close()
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		os.Exit(5)
	}
	if uc, ok := c.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	reply, err := io.ReadAll(c)
	if err != nil {
		os.Exit(6)
	}
	fmt.Printf("REPLY %s\n", string(reply))
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module e2euclient\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "uclient")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest unix client: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read uclient: %v", err)
	}
	return data
}

func TestE2EReverseUnixForwardUnderLockdown(t *testing.T) {
	requireAutoPlatform(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for compiling guest unix client probe")
	}
	sockDir := shortCheckpointSocketDir(t)
	if !canBindUnixControlSocket(sockDir) {
		t.Skipf("host cannot bind Unix domain sockets in %q", sockDir)
	}
	rungvx := toolPath(t, rungvxPkg)

	// Start a host Unix echo server (simulating ssh-agent).
	hostSock := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", hostSock)
	if err != nil {
		t.Fatalf("listen host unix %q: %v", hostSock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return
				}
				req = strings.TrimSuffix(req, "\n")
				_, _ = io.WriteString(conn, "locked-agent:"+req)
			}(c)
		}
	}()

	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	uclientELF := buildE2EGuestUnixClientELF(t)
	layer, err := testimage.Tar(
		testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755},
		testimage.File{Name: "bin/uclient", Data: uclientELF, Mode: 0o755},
		testimage.File{Name: "etc/ready.txt", Data: []byte("uf-e2e-ready\n"), Mode: 0o644},
	)
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	regURL := testimage.NewRegistry(t, "e2euf", "latest", testimage.Image{
		Arch:       runtime.GOARCH,
		Layers:     [][]byte{layer},
		Entrypoint: []string{"/bin/cat"},
		Cmd:        []string{"/etc/ready.txt", "/proc/self/fd/0"},
	})

	ctrlSock := controlSocketSpecForE2E(t, "uf.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	sbStdout := newCheckpointNotifyBuffer()
	sbStderr := newCheckpointNotifyBuffer()
	sbCmd := exec.CommandContext(ctx, rungvx,
		"run",
		"-platform="+string(resolvedAutoPlatform()),
		"-net=none",
		"--unix-forward", "/run/host-services/ssh-auth.sock="+hostSock+",uid=1000,gid=1000,mode=0600",
		"-cache-dir="+t.TempDir(),
		"-registry-url="+regURL,
		"--name=e2e-uf",
		"-S", ctrlSock,
		"e2euf:latest",
	)
	sbStdin, err := sbCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	sbCmd.Stdout = sbStdout
	sbCmd.Stderr = sbStderr
	if err := sbCmd.Start(); err != nil {
		t.Fatalf("start rungvx: %v", err)
	}
	sbDone := make(chan error, 1)
	go func() { sbDone <- sbCmd.Wait() }()
	t.Cleanup(func() {
		_ = sbStdin.Close()
		cancel()
		select {
		case <-sbDone:
		case <-time.After(10 * time.Second):
			_ = sbCmd.Process.Kill()
		}
	})

	sbStdout.waitForSubstring(t, "uf-e2e-ready\n", 30*time.Second, sbStderr)

	// Confirm host lockdown is active.
	statusOut, errS, code := runTool(t, rungvx, "status", "-S", ctrlSock, "-f", "json")
	if code != 0 {
		t.Fatalf("status = (%d, %q, %q)", code, statusOut, errS)
	}
	var st struct {
		LockdownApplied bool `json:"lockdown_applied"`
	}
	if err := json.Unmarshal([]byte(statusOut), &st); err != nil || !st.LockdownApplied {
		t.Fatalf("lockdown_applied = %v (err=%v), want true", st.LockdownApplied, err)
	}

	// 1. Test boot-time --unix-forward under full host lockdown.
	outS, errS, code := runTool(t, rungvx, "exec", "-S", ctrlSock, "--", "/bin/uclient", "/run/host-services/ssh-auth.sock", "hello-boot")
	if code != 0 || !strings.Contains(outS, "STAT mode=0600 uid=1000 gid=1000") || !strings.Contains(outS, "REPLY locked-agent:hello-boot") {
		t.Fatalf("boot unix-forward exec = (%d, %q, %q)", code, outS, errS)
	}

	// 2. Test runtime `rungvx unix-forward` under full host lockdown.
	ufCtx, ufCancel := context.WithCancel(ctx)
	ufStdout := newCheckpointNotifyBuffer()
	ufStderr := newCheckpointNotifyBuffer()
	ufCmd := exec.CommandContext(ufCtx, rungvx, "unix-forward", "-S", ctrlSock, "/tmp/live-agent.sock="+hostSock+",mode=0660")
	ufCmd.Stdout = ufStdout
	ufCmd.Stderr = ufStderr
	if err := ufCmd.Start(); err != nil {
		t.Fatalf("start rungvx unix-forward: %v", err)
	}
	ufDone := make(chan error, 1)
	go func() { ufDone <- ufCmd.Wait() }()
	defer func() {
		ufCancel()
		select {
		case <-ufDone:
		case <-time.After(5 * time.Second):
			_ = ufCmd.Process.Kill()
		}
	}()

	ufStdout.waitForSubstring(t, "forwarding guest /tmp/live-agent.sock", 15*time.Second, ufStderr)

	outS, errS, code = runTool(t, rungvx, "exec", "-S", ctrlSock, "--", "/bin/uclient", "/tmp/live-agent.sock", "hello-live")
	if code != 0 || !strings.Contains(outS, "STAT mode=0660") || !strings.Contains(outS, "REPLY locked-agent:hello-live") {
		t.Fatalf("runtime unix-forward exec = (%d, %q, %q)", code, outS, errS)
	}

	ufCancel()
	<-ufDone

	if _, errS, code := runTool(t, rungvx, "stop", "-S", ctrlSock, "-t", "0"); code != 0 {
		t.Fatalf("stop -t 0 = (%d, %q)", code, errS)
	}
	assertStoppedSandboxExit(t, <-sbDone, sbStderr.String())
}

// assertStoppedSandboxExit verifies that a sandbox terminated via `rungvx stop -t 0`
// exited with the guest signal exit code (137 or 143) rather than dying from a
// host signal such as SIGSYS during post-lockdown teardown.
func assertStoppedSandboxExit(t *testing.T, err error, stderr string) {
	t.Helper()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("stopped sandbox wait err = %v, want *exec.ExitError (137 or 143)\nstderr:\n%s", err, stderr)
	}
	if exitErr.ProcessState == nil || !exitErr.ProcessState.Exited() {
		t.Fatalf("stopped sandbox terminated abnormally (host signal, e.g. SIGSYS): %v\nstderr:\n%s", err, stderr)
	}
	if code := exitErr.ExitCode(); code != 137 && code != 143 {
		t.Fatalf("stopped sandbox exit code = %d, want 137 or 143\nstderr:\n%s", code, stderr)
	}
}

func TestE2EUnixForwardPreservesExitCodeUnderLockdown(t *testing.T) {
	requireAutoPlatform(t)
	rungvx := toolPath(t, rungvxPkg)

	elfBytes, err := testelf.BuildGuestELF64(runtime.GOARCH, 3, "hi\n")
	if err != nil {
		t.Fatalf("BuildGuestELF64: %v", err)
	}
	binPath := filepath.Join(t.TempDir(), "exit3")
	if err := os.WriteFile(binPath, elfBytes, 0o755); err != nil {
		t.Fatalf("write exit3 elf: %v", err)
	}
	missingSock := filepath.Join(t.TempDir(), "nope.sock")

	stdout, stderr, code := runTool(t, rungvx,
		"run",
		"-platform="+string(resolvedAutoPlatform()),
		"-net=none",
		"--unix-forward", "/x.sock="+missingSock,
		"-bin="+binPath,
	)
	if code != 3 || stdout != "hi\n" {
		t.Fatalf("rungvx run --unix-forward exit3 = (code=%d, stdout=%q, stderr=%q), want (code=3, stdout=%q)", code, stdout, stderr, "hi\n")
	}
}

func buildE2EGuestUnixServerELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"fmt"
	"io"
	"net"
	"os"
)

func main() {
	if err := os.MkdirAll("/run", 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir /run: %v\n", err)
		os.Exit(2)
	}
	if err := os.MkdirAll("/var", 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir /var: %v\n", err)
		os.Exit(3)
	}
	_ = os.Remove("/var/run")
	if err := os.Symlink("/run", "/var/run"); err != nil {
		fmt.Fprintf(os.Stderr, "symlink /var/run: %v\n", err)
		os.Exit(4)
	}
	ln, err := net.Listen("unix", "/run/docker.sock")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(5)
	}
	defer ln.Close()
	if err := os.Chmod("/run/docker.sock", 0o660); err != nil {
		fmt.Fprintf(os.Stderr, "chmod: %v\n", err)
		os.Exit(6)
	}
	fmt.Println("GUEST-UNIX-READY")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			req, err := io.ReadAll(conn)
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "guest-unix:"+string(req))
		}(c)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module e2euserver\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "userver")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest unix server: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read userver: %v", err)
	}
	return data
}

func TestE2EHostToGuestUnixForwardUnderLockdown(t *testing.T) {
	requireAutoPlatform(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable for compiling guest unix server probe")
	}
	sockDir := shortCheckpointSocketDir(t)
	if !canBindUnixControlSocket(sockDir) {
		t.Skipf("host cannot bind Unix domain sockets in %q", sockDir)
	}
	rungvx := toolPath(t, rungvxPkg)

	// Pre-create a stale host Unix socket to verify PreBind replaces it.
	hostSock := filepath.Join(sockDir, "docker.sock")
	stale, err := net.Listen("unix", hostSock)
	if err != nil {
		t.Fatalf("listen stale host unix %q: %v", hostSock, err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	absHostSock, err := filepath.Abs(hostSock)
	if err != nil {
		t.Fatal(err)
	}

	userverELF := buildE2EGuestUnixServerELF(t)
	layer, err := testimage.Tar(
		testimage.File{Name: "bin/userver", Data: userverELF, Mode: 0o755},
	)
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	regURL := testimage.NewRegistry(t, "e2ehguf", "latest", testimage.Image{
		Arch:       runtime.GOARCH,
		Layers:     [][]byte{layer},
		Entrypoint: []string{"/bin/userver"},
		Env:        []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=2"},
	})

	ctrlSock := controlSocketSpecForE2E(t, "hguf.sock")
	cacheDir := t.TempDir()
	ckptDir := t.TempDir()
	badHostSock := filepath.Join(sockDir, "not-a-sock.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	sbStdout := newCheckpointNotifyBuffer()
	sbStderr := newCheckpointNotifyBuffer()
	sbCmd := exec.CommandContext(ctx, rungvx,
		"run",
		"-platform="+string(resolvedAutoPlatform()),
		"-net=none",
		"-p", "unix:"+hostSock+":unix:/var/run/docker.sock",
		"-p", "127.0.0.1:0:unix:/var/run/docker.sock",
		"-p", "unix:"+badHostSock+":unix:/bin/userver",
		"-tune", "net.forward.guest_dial_window=300ms",
		"-checkpoint-dir="+ckptDir,
		"-cache-dir="+cacheDir,
		"-registry-url="+regURL,
		"--name=e2e-hguf",
		"-S", ctrlSock,
		"e2ehguf:latest",
	)
	sbCmd.Stdout = sbStdout
	sbCmd.Stderr = sbStderr
	if err := sbCmd.Start(); err != nil {
		t.Fatalf("start rungvx: %v", err)
	}
	sbDone := make(chan error, 1)
	go func() { sbDone <- sbCmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-sbDone:
		case <-time.After(10 * time.Second):
			_ = sbCmd.Process.Kill()
		}
	})

	sbStdout.waitForSubstring(t, "GUEST-UNIX-READY\n", 30*time.Second, sbStderr)

	// Confirm host lockdown is active and host socket permissions are 0600.
	statusOut, errS, code := runTool(t, rungvx, "status", "-S", ctrlSock, "-f", "json")
	if code != 0 {
		t.Fatalf("status = (%d, %q, %q)", code, statusOut, errS)
	}
	var st struct {
		LockdownApplied bool `json:"lockdown_applied"`
	}
	if err := json.Unmarshal([]byte(statusOut), &st); err != nil || !st.LockdownApplied {
		t.Fatalf("lockdown_applied = %v (err=%v), want true", st.LockdownApplied, err)
	}
	if info, err := os.Stat(hostSock); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("host socket mode = (%v, %v), want 0600", info, err)
	}

	// Inspect published ports via control CLI.
	portOut, errS, code := runTool(t, rungvx, "port", "ls", "-S", ctrlSock, "-f", "json")
	if code != 0 {
		t.Fatalf("port ls = (%d, %q, %q)", code, portOut, errS)
	}
	type portEntry struct {
		Proto       string `json:"proto"`
		HostIP      string `json:"host_ip"`
		HostPort    uint16 `json:"host_port"`
		HostSocket  string `json:"host_socket"`
		GuestSocket string `json:"guest_socket"`
		Source      string `json:"source"`
	}
	var ports []portEntry
	dec := json.NewDecoder(strings.NewReader(portOut))
	for dec.More() {
		var p portEntry
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("decode port ls JSON %q: %v", portOut, err)
		}
		ports = append(ports, p)
	}
	if len(ports) != 3 {
		t.Fatalf("port ls JSON = %q, want 3 entries", portOut)
	}
	if ports[0].Proto != "unix" || ports[0].HostSocket != absHostSock || ports[0].GuestSocket != "/var/run/docker.sock" || ports[0].Source != "static" {
		t.Fatalf("ports[0] = %+v, want unix %s -> /var/run/docker.sock", ports[0], absHostSock)
	}
	if ports[1].Proto != "unix" || ports[1].HostIP != "127.0.0.1" || ports[1].HostPort == 0 || ports[1].GuestSocket != "/var/run/docker.sock" || ports[1].Source != "static" {
		t.Fatalf("ports[1] = %+v, want tcp 127.0.0.1:<port> -> /var/run/docker.sock", ports[1])
	}
	if ports[2].Proto != "unix" || ports[2].GuestSocket != "/bin/userver" || ports[2].Source != "static" {
		t.Fatalf("ports[2] = %+v, want unix -> /bin/userver", ports[2])
	}

	roundTrip := func(network, addr, msg string) string {
		t.Helper()
		c, err := net.DialTimeout(network, addr, 10*time.Second)
		if err != nil {
			t.Fatalf("dial %s %s: %v", network, addr, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatalf("write %s %s: %v", network, addr, err)
		}
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil {
				t.Fatalf("CloseWrite %s %s: %v", network, addr, err)
			}
		}
		reply, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read %s %s: %v", network, addr, err)
		}
		return string(reply)
	}

	// 1. Concurrent host Unix -> guest Unix requests through /var/run -> /run symlink.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := fmt.Sprintf("unix-req-%d", id)
			c, err := net.DialTimeout("unix", hostSock, 10*time.Second)
			if err != nil {
				errs <- fmt.Errorf("dial %d: %w", id, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.WriteString(c, msg); err != nil {
				errs <- fmt.Errorf("write %d: %w", id, err)
				return
			}
			if uc, ok := c.(*net.UnixConn); ok {
				if err := uc.CloseWrite(); err != nil {
					errs <- fmt.Errorf("closeWrite %d: %w", id, err)
					return
				}
			}
			reply, err := io.ReadAll(c)
			if err != nil {
				errs <- fmt.Errorf("read %d: %w", id, err)
				return
			}
			if want := "guest-unix:" + msg; string(reply) != want {
				errs <- fmt.Errorf("reply %d = %q, want %q", id, string(reply), want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// 2. Host TCP -> guest Unix request.
	tcpAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ports[1].HostPort)))
	if got := roundTrip("tcp", tcpAddr, "hello-tcp-to-unix"); got != "guest-unix:hello-tcp-to-unix" {
		t.Fatalf("tcp->unix reply = %q, want %q", got, "guest-unix:hello-tcp-to-unix")
	}

	// 3. Forwarding to a non-socket guest path fails cleanly with EOF without crashing.
	badConn, err := net.DialTimeout("unix", badHostSock, 10*time.Second)
	if err != nil {
		t.Fatalf("dial badHostSock: %v", err)
	}
	_ = badConn.SetDeadline(time.Now().Add(5 * time.Second))
	badReply, badReadErr := io.ReadAll(badConn)
	_ = badConn.Close()
	if badReadErr != nil || len(badReply) != 0 {
		t.Fatalf("non-socket guest forward = (%q, %v), want empty EOF", string(badReply), badReadErr)
	}

	// 4. Checkpoint with an open active host->guest Unix connection (plus the
	// recently closed ones above) must drain cleanly without waiter.ChannelNotifier
	// serialization errors, and both live-resumed and restored sandboxes must
	// continue accepting forwarded connections.
	idleConn, err := net.DialTimeout("unix", hostSock, 10*time.Second)
	if err != nil {
		t.Fatalf("dial idleConn: %v", err)
	}
	defer idleConn.Close()
	if _, err := io.WriteString(idleConn, "pending-before-ckpt"); err != nil {
		t.Fatalf("write idleConn: %v", err)
	}
	if outS, errS, code := runTool(t, rungvx, "checkpoint", "-S", ctrlSock, "-checkpoint-dir="+ckptDir, "-leave-running"); code != 0 {
		t.Fatalf("checkpoint with active guest unix conn = (%d, %q, %q)", code, outS, errS)
	}
	_ = idleConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(idleConn)
	if got := roundTrip("unix", hostSock, "after-leave-running-ckpt"); got != "guest-unix:after-leave-running-ckpt" {
		t.Fatalf("post-checkpoint reply = %q, want %q", got, "guest-unix:after-leave-running-ckpt")
	}

	if _, errS, code := runTool(t, rungvx, "stop", "-S", ctrlSock, "-t", "0"); code != 0 {
		t.Fatalf("stop -t 0 = (%d, %q)", code, errS)
	}
	assertStoppedSandboxExit(t, <-sbDone, sbStderr.String())

	// Leftover host socket must remain (SetUnlinkOnClose(false) under lockdown).
	if info, err := os.Lstat(hostSock); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("host socket after locked-down exit = (%v, %v), want leftover socket file", info, err)
	}

	// 5. Restore from the checkpoint bundle with a fresh host Unix socket and no
	// control socket (-net=none, no -S), exercising both restore reattachment
	// and Linux seccomp accept4 without a control listener.
	restoredSock := filepath.Join(sockDir, "restored.sock")
	rCtx, rCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer rCancel()
	rStderr := newCheckpointNotifyBuffer()
	rCmd := exec.CommandContext(rCtx, rungvx,
		"restore",
		"-platform="+string(resolvedAutoPlatform()),
		"-net=none",
		"-p", "unix:"+restoredSock+":unix:/var/run/docker.sock",
		"-checkpoint-dir="+ckptDir,
		"-cache-dir="+cacheDir,
	)
	rCmd.Stderr = rStderr
	if err := rCmd.Start(); err != nil {
		t.Fatalf("start rungvx restore: %v", err)
	}
	rDone := make(chan error, 1)
	go func() { rDone <- rCmd.Wait() }()
	t.Cleanup(func() {
		rCancel()
		select {
		case <-rDone:
		case <-time.After(10 * time.Second):
			_ = rCmd.Process.Kill()
		}
	})
	rStderr.waitForSubstring(t, "publishing unix:", 20*time.Second)
	if got := roundTrip("unix", restoredSock, "after-restore-no-ctrl"); got != "guest-unix:after-restore-no-ctrl" {
		t.Fatalf("restored reply = %q, want %q", got, "guest-unix:after-restore-no-ctrl")
	}
	rCancel()
	select {
	case <-rDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("restored sandbox did not exit on cancel:\n%s", rStderr.String())
	}
}
