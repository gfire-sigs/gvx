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
	"archive/tar"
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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const fdHoldGuestSource = `package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func main() {
	fmt.Println("READY")
	scanner := bufio.NewScanner(os.Stdin)
	var f *os.File
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "open "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "open "))
			var err error
			f, err = os.OpenFile(p, os.O_RDWR, 0)
			if err != nil {
				fmt.Printf("ERR:%v\n", err)
				continue
			}
			buf := make([]byte, 6)
			n, err := f.Read(buf)
			if err != nil {
				fmt.Printf("ERR:%v\n", err)
				continue
			}
			fmt.Printf("OPENED:%s\n", string(buf[:n]))
		case line == "read":
			if f == nil {
				fmt.Println("ERR:not-open")
				continue
			}
			buf := make([]byte, 4)
			n, err := f.Read(buf)
			if err != nil {
				fmt.Printf("ERR:%v\n", err)
				continue
			}
			fmt.Printf("READ:%s\n", string(buf[:n]))
		case strings.HasPrefix(line, "write "):
			if f == nil {
				fmt.Println("ERR:not-open")
				continue
			}
			payload := strings.TrimPrefix(line, "write ")
			if _, err := f.Write([]byte(payload)); err != nil {
				fmt.Printf("ERR:%v\n", err)
				continue
			}
			fmt.Println("WRITTEN")
		case line == "quit":
			if f != nil {
				_ = f.Close()
			}
			return
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "SCANNER_ERR:%v\n", err)
	}
}
`

func buildFDHoldGuestELF(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fdhold\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(fdHoldGuestSource), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "fdhold")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fdhold guest ELF: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func startTestRPCFSServer(t *testing.T, ctx context.Context, client *control.Client, hostPath, guestTarget string, readOnly, singleFile bool) (detachedCh <-chan bool, cancelFn func(), doneCh <-chan struct{}) {
	t.Helper()
	var (
		root     *os.Root
		leafName string
		err      error
	)
	if singleFile {
		resolved, rErr := filepath.EvalSymlinks(hostPath)
		if rErr != nil {
			t.Fatalf("EvalSymlinks(%q): %v", hostPath, rErr)
		}
		leafName = filepath.Base(resolved)
		root, err = os.OpenRoot(filepath.Dir(resolved))
	} else {
		root, err = os.OpenRoot(hostPath)
	}
	if err != nil {
		t.Fatalf("OpenRoot(%q): %v", hostPath, err)
	}

	serveCtx, serveCancel := context.WithCancel(ctx)
	st, err := client.OpenStream(serveCtx, control.MethodMountServe, control.MountServeRequest{
		Target:     guestTarget,
		ReadOnly:   readOnly,
		Label:      hostPath,
		SingleFile: singleFile,
	})
	if err != nil {
		serveCancel()
		_ = root.Close()
		t.Fatalf("OpenStream(mount.serve %s): %v", guestTarget, err)
	}
	var resp control.MountServeResponse
	if err := st.WaitResponse(serveCtx, &resp); err != nil {
		st.Close()
		serveCancel()
		_ = root.Close()
		t.Fatalf("WaitResponse(mount.serve %s): %v", guestTarget, err)
	}

	detCh := make(chan bool, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer root.Close()
		defer st.Close()
		gotDetached := false
		for {
			ev, err := st.RecvEvent(serveCtx)
			if err != nil {
				detCh <- gotDetached
				return
			}
			if ev.Type == "rpcfs.detached" {
				gotDetached = true
				detCh <- true
				return
			}
			if ev.Type != "rpcfs.req" {
				continue
			}
			var req control.RPCFSRequest
			if json.Unmarshal(ev.Data, &req) != nil {
				continue
			}
			if singleFile && (req.Path == "." || req.Path == "" || req.Path == "/") {
				req.Path = leafName
			}
			rpcResp := handleTestRPCFS(root, req)
			_ = st.SendEvent(serveCtx, "rpcfs.resp", rpcResp)
		}
	}()
	return detCh, func() {
		serveCancel()
		st.Cancel(nil)
	}, done
}

func startRestoredControlSandbox(t *testing.T, cfg Config, dir string) (*runningControlSandbox, func()) {
	t.Helper()
	sockPath := shortControlSocketPath(t, "r.sock")
	ep, err := control.Listen(sockPath, control.ListenOptions{})
	if err != nil {
		t.Fatalf("control.Listen(%q): %v", sockPath, err)
	}

	stdinR, stdinW := net.Pipe()
	stdout := newNotifyBuffer()
	stderr := newNotifyBuffer()

	if cfg.Platform == "" {
		cfg.Platform = PlatformAuto
		cfg.AllowUnconfinedSystrap = runtime.GOOS == "windows"
	}
	if cfg.NetworkMode == "" {
		cfg.NetworkMode = NetModeNone
	}
	cfg.DisableHostLockdown = true
	cfg.ControlListener = ep.Listener
	cfg.ControlToken = ep.Token
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = stderr

	ctx, cancel := context.WithCancel(context.Background())
	sb, err := Restore(ctx, cfg, RestoreOptions{Dir: dir})
	if err != nil {
		cancel()
		_ = ep.Listener.Close()
		ep.Cleanup()
		_ = stdinR.Close()
		_ = stdinW.Close()
		t.Fatalf("gvx.Restore: %v", err)
	}

	ctrlCtx, ctrlCancel := context.WithCancel(ctx)
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		_ = sb.ServeControl(ctrlCtx)
	}()

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		code, rErr := sb.Run(ctx)
		if code != 0 || rErr != nil {
			_, _ = fmt.Fprintf(stderr, "sb.Run=(%d,%v)\n", code, rErr)
		}
	}()

	client, err := control.Dial(ctx, control.DialOptions{
		Endpoint: sockPath,
		Token:    ep.Token,
	})
	if err != nil {
		_ = stdinW.Close()
		_ = stdinR.Close()
		cancel()
		ctrlCancel()
		_ = sb.Close()
		<-ctrlDone
		<-runDone
		ep.Cleanup()
		t.Fatalf("control.Dial: %v", err)
	}
	var closed bool
	closeFn := func() {
		if closed {
			return
		}
		closed = true
		_ = client.Close()
		_ = stdinW.Close()
		cancel()
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sb.ShutdownControl(drainCtx)
		drainCancel()
		ctrlCancel()
		<-ctrlDone
		select {
		case <-runDone:
		case <-time.After(10 * time.Second):
			t.Errorf("restored Sandbox.Run did not exit within 10s during test cleanup (stderr=%q)", stderr.String())
		}
		_ = sb.Close()
		_ = stdinR.Close()
		ep.Cleanup()
	}
	t.Cleanup(closeFn)

	// Wait until the restored kernel has finished k.Start() so stdin/stdout are active.
	pingDeadline := time.Now().Add(30 * time.Second)
	for {
		callCtx, callCancel := context.WithDeadline(ctx, pingDeadline)
		var ping control.PingResponse
		pErr := client.Call(callCtx, control.MethodPing, nil, &ping)
		callCancel()
		if pErr == nil && ping.State == "running" {
			break
		}
		select {
		case <-runDone:
			t.Fatalf("restored sandbox exited before reaching running state (stderr=%q)", stderr.String())
		default:
		}
		if time.Now().After(pingDeadline) {
			t.Fatalf("restored sandbox did not reach running state (last ping err=%v, stderr=%q)", pErr, stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return &runningControlSandbox{
		sb:      sb,
		ep:      ep,
		client:  client,
		stdout:  stdout,
		stderr:  stderr,
		stdinW:  stdinW,
		runDone: runDone,
		cancel:  cancel,
	}, closeFn
}

type stalledMountResponseListener struct {
	net.Listener
	entered chan struct{}
	fail    chan struct{}
}

func (l stalledMountResponseListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return stalledMountResponseConn{Conn: conn, listener: l}, nil
}

type stalledMountResponseConn struct {
	net.Conn
	listener stalledMountResponseListener
}

func (c stalledMountResponseConn) Write(p []byte) (int, error) {
	if len(p) == control.FrameHeaderSize && control.FrameType(p[0]) == control.FrameResponse {
		close(c.listener.entered)
		<-c.listener.fail
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func rejectCheckpointDuringRPCFSReconnect(t *testing.T, ctx context.Context, rs *runningControlSandbox) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stalled := stalledMountResponseListener{Listener: ln, entered: make(chan struct{}), fail: make(chan struct{})}
	failResponse := sync.OnceFunc(func() { close(stalled.fail) })
	srv := control.NewServer(stalled, control.ServerConfig{
		Token:        "test-reconnect",
		Capabilities: []string{control.CapMountServe},
		Handler:      rs.sb,
	})
	defer func() {
		failResponse()
		select {
		case <-srv.BeginClose():
		case <-time.After(5 * time.Second):
			t.Error("failed reconnect did not finish rolling back")
		}
	}()
	go func() { _ = srv.Serve(ctx) }()
	client, err := control.Dial(ctx, control.DialOptions{Endpoint: ln.Addr().String(), Token: "test-reconnect"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	st, err := client.OpenStream(ctx, control.MethodMountServe, control.MountServeRequest{
		Target:    "/mnt/proj",
		RootAttrs: &control.RPCFSRootAttrs{Mode: control.LinuxSIFDIR | 0o777},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reconnect did not reach its response")
	}

	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	checkErr := make(chan error, 1)
	go func() { checkErr <- rs.sb.Checkpoint(checkCtx, CheckpointOptions{LeaveRunning: true}) }()
	select {
	case err := <-checkErr:
		if !errors.Is(err, linuxerr.EBUSY) {
			t.Fatalf("checkpoint during a pending reconnect = %v, want EBUSY", err)
		}
	case <-checkCtx.Done():
		t.Fatal("checkpoint waited on the pending reconnect response")
	}
	if err := rs.client.Call(checkCtx, control.MethodCheckpointStream, control.CheckpointStreamRequest{
		LeaveRunning: true,
	}, nil); !control.IsCode(err, control.CodeBusy) {
		t.Fatalf("checkpoint.stream during a pending reconnect = %v, want BUSY", err)
	}

	failResponse()
	if err := st.WaitResponse(ctx, nil); err == nil {
		t.Fatal("reconnect succeeded despite the failed response")
	}
	// The server's deferred drain waits for the failed attachment to roll back.
}

func assertLegacyRPCFSRootCreateDenied(t *testing.T, ctx context.Context, s *Sandbox) {
	t.Helper()
	k, _, err := s.activeKernelChecked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sctx := k.SupervisorContext()
	root, mntns, err := s.guestRoot(sctx, k)
	if err != nil {
		t.Fatal(err)
	}
	defer root.DecRef(sctx)
	defer mntns.DecRef(sctx)
	creds := auth.NewUserCredentials(2000, 1023, nil, nil, k.RootUserNamespace())
	pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/mnt/proj/denied.txt")}
	fd, err := k.VFS().OpenAt(withGuestVFS(sctx, root, mntns), creds, &pop, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL,
		Mode:  0o600,
	})
	if fd != nil {
		fd.DecRef(sctx)
	}
	if !errors.Is(err, linuxerr.EACCES) {
		t.Fatalf("direct create after restore and legacy reconnect = %v, want EACCES", err)
	}
}

func TestCheckpointRestoreWithLiveRPCFSAndDynamicMounts(t *testing.T) {
	requireCheckpointGuestBackend(t)

	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	fdHoldELF := buildFDHoldGuestELF(t)
	layer, err := testimage.Tar(
		testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755},
		testimage.File{Name: "bin/fdhold", Data: fdHoldELF, Mode: 0o755},
		testimage.File{Name: "mnt/", Type: tar.TypeDir, Mode: 0o755},
	)
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}

	cacheDir := t.TempDir()
	ckptDir := t.TempDir()
	serveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(serveDir, "data.txt"), []byte("0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	singleDir := t.TempDir()
	singleFile := filepath.Join(singleDir, "single.txt")
	if err := os.WriteFile(singleFile, []byte("single-file-content\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rs := startControlTestSandbox(t, Config{
		OCILayerTars:  [][]byte{layer},
		OCICacheDir:   cacheDir,
		CheckpointDir: ckptDir,
		Argv:          []string{"/bin/fdhold"},
		Envv:          []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=2"},
	})
	rs.waitStdout(t, "READY\n", 30*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	var tmpInfo control.MountInfo
	if err := rs.client.Call(ctx, control.MethodMountAdd, control.MountAddRequest{
		Type:   "tmpfs",
		Target: "/mnt/dyn-tmp",
	}, &tmpInfo); err != nil {
		t.Fatalf("mount.add tmpfs: %v", err)
	}

	// Serve a directory and a read-only single file over rpcfs.
	detDirCh, cancelDir, doneDir := startTestRPCFSServer(t, ctx, rs.client, serveDir, "/mnt/proj", false, false)
	defer func() {
		cancelDir()
		<-doneDir
	}()
	detSingleCh, cancelSingle, doneSingle := startTestRPCFSServer(t, ctx, rs.client, singleFile, "/mnt/single.txt", true, true)
	defer func() {
		cancelSingle()
		<-doneSingle
	}()

	// Have guest open /mnt/proj/data.txt and advance its FD offset to 6.
	rs.writeStdin(t, "open /mnt/proj/data.txt\n", 30*time.Second)
	rs.waitStdout(t, "OPENED:012345\n", 30*time.Second)

	// 1. Checkpoint with LeaveRunning=true while rpcfs and dynamic tmpfs are active.
	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("Checkpoint(LeaveRunning=true): %v", err)
	}

	// Verify manifest.json records runtime mounts with labels and flags.
	manifest, err := readAndParseManifest(ckptDir)
	if err != nil {
		t.Fatalf("readAndParseManifest: %v", err)
	}
	byTarget := make(map[string]ManifestMount, len(manifest.Mounts))
	for _, mm := range manifest.Mounts {
		byTarget[mm.GuestPath] = mm
	}
	projMM, ok := byTarget["/mnt/proj"]
	if !ok || projMM.Type != MountRPCFS || !projMM.Dynamic || projMM.ReadOnly || projMM.SingleFile || projMM.Label != serveDir {
		t.Fatalf("manifest /mnt/proj = (%+v, ok=%v), want rpcfs dynamic rw label=%q", projMM, ok, serveDir)
	}
	singleMM, ok := byTarget["/mnt/single.txt"]
	if !ok || singleMM.Type != MountRPCFS || !singleMM.Dynamic || !singleMM.ReadOnly || !singleMM.SingleFile || singleMM.Label != singleFile {
		t.Fatalf("manifest /mnt/single.txt = (%+v, ok=%v), want rpcfs dynamic ro single_file label=%q", singleMM, ok, singleFile)
	}
	tmpMM, ok := byTarget["/mnt/dyn-tmp"]
	if !ok || tmpMM.Type != MountTmpfs || !tmpMM.Dynamic {
		t.Fatalf("manifest /mnt/dyn-tmp = (%+v, ok=%v), want dynamic tmpfs", tmpMM, ok)
	}

	// Original running guest must still read seamlessly from the open FD after LeaveRunning checkpoint.
	rs.writeStdin(t, "read\n", 30*time.Second)
	rs.waitStdout(t, "READ:6789\n", 30*time.Second)

	// 2. Stopping checkpoint (LeaveRunning=false) must notify serving clients with rpcfs.detached
	// and release the original VM before opening restored sandboxes (Windows WHPX partition limit).
	ckptStop := t.TempDir()
	// Copy ckptDir bundle to ckptDir (keep ckptDir at offset 6 for restore cases below),
	// and run stopping checkpoint into rs's pre-opened CheckpointDir ONLY AFTER copying ckptDir!
	ckptAt6 := t.TempDir()
	for _, name := range []string{checkpointManifestFileName, checkpointStateFileName, checkpointPagesMetaFileName, checkpointPagesFileName} {
		raw, err := os.ReadFile(filepath.Join(ckptDir, name))
		if err != nil {
			t.Fatalf("read bundle %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(ckptAt6, name), raw, 0o600); err != nil {
			t.Fatalf("copy bundle %s: %v", name, err)
		}
	}
	_ = ckptStop
	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint(LeaveRunning=false): %v", err)
	}
	for name, ch := range map[string]<-chan bool{"dir": detDirCh, "single": detSingleCh} {
		select {
		case detached := <-ch:
			if !detached {
				t.Fatalf("serving client %s exited without rpcfs.detached event", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("serving client %s did not receive rpcfs.detached within 5s", name)
		}
	}
	<-rs.runDone
	_ = rs.sb.Close()

	// 3. Restore Case A: Restore WITH --serve (Config.ServeMounts) and WITHOUT dynamic tmpfs flag.
	restoreDirA := t.TempDir()
	if err := os.WriteFile(filepath.Join(restoreDirA, "data.txt"), []byte("012345ABCDabcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	rsA, closeA := startRestoredControlSandbox(t, Config{
		OCICacheDir: cacheDir,
		ServeMounts: []ServeMount{
			{HostPath: restoreDirA, GuestPath: "/mnt/proj"},
			{HostPath: singleFile, GuestPath: "/mnt/single.txt", ReadOnly: true},
		},
	}, ckptAt6)

	rsA.writeStdin(t, "read\n", 30*time.Second)
	rsA.waitStdout(t, "READ:ABCD\n", 30*time.Second)
	rsA.writeStdin(t, "write XY\n", 30*time.Second)
	rsA.waitStdout(t, "WRITTEN\n", 30*time.Second)
	diskA, err := os.ReadFile(filepath.Join(restoreDirA, "data.txt"))
	if err != nil || string(diskA) != "012345ABCDXYcdef" {
		t.Fatalf("restored A host data.txt = (%q, %v), want 012345ABCDXYcdef", diskA, err)
	}

	// Verify restored single-file rpcfs mount reads cleanly via exec.
	catSt, err := rsA.client.OpenStream(ctx, control.MethodExecStart, control.ExecStartRequest{
		Argv: []string{"/bin/cat", "/mnt/single.txt"},
	})
	if err != nil {
		t.Fatalf("exec cat single.txt: %v", err)
	}
	if err := catSt.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("exec cat single.txt wait: %v", err)
	}
	gotSingle, readErr := io.ReadAll(catSt.ChannelReader(ctx, control.ChannelStdout))
	catSt.Close()
	if readErr != nil || string(gotSingle) != "single-file-content\n" {
		t.Fatalf("restored single.txt = (%q, %v), want single-file-content", gotSingle, readErr)
	}

	// Verify mount.list on restored A shows /mnt/proj, /mnt/single.txt, and omitted dynamic /mnt/dyn-tmp.
	var ml control.MountListResponse
	if err := rsA.client.Call(ctx, control.MethodMountList, nil, &ml); err != nil {
		t.Fatalf("mount.list on restored A: %v", err)
	}
	seenTargets := make(map[string]bool, len(ml.Mounts))
	for _, m := range ml.Mounts {
		seenTargets[m.Target] = true
	}
	for _, want := range []string{"/mnt/proj", "/mnt/single.txt", "/mnt/dyn-tmp"} {
		if !seenTargets[want] {
			t.Fatalf("mount.list missing %q: %+v", want, ml.Mounts)
		}
	}
	closeA()

	// 4. Restore Case B: Restore WITHOUT --serve -> EIO -> reconnect via mount.serve -> same open FD works!
	restoreDirB := t.TempDir()
	if err := os.WriteFile(filepath.Join(restoreDirB, "data.txt"), []byte("012345WXYZabcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	retryCheckpoint := t.TempDir()
	rsB, closeB := startRestoredControlSandbox(t, Config{
		OCICacheDir:   cacheDir,
		CheckpointDir: retryCheckpoint,
	}, ckptAt6)

	rsB.writeStdin(t, "read\n", 30*time.Second)
	rsB.waitStdout(t, "ERR:", 30*time.Second)
	rejectCheckpointDuringRPCFSReconnect(t, ctx, rsB)
	if err := rsB.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("checkpoint after failed reconnect: %v", err)
	}
	closeB()

	// Reconnect with a legacy client after restoring the checkpoint made after rollback.
	rsRetry, closeRetry := startRestoredControlSandbox(t, Config{OCICacheDir: cacheDir}, retryCheckpoint)
	_, cancelB, doneB := startTestRPCFSServer(t, ctx, rsRetry.client, restoreDirB, "/mnt/proj", false, false)
	defer func() {
		cancelB()
		<-doneB
	}()
	assertLegacyRPCFSRootCreateDenied(t, ctx, rsRetry.sb)
	rsRetry.writeStdin(t, "read\n", 30*time.Second)
	rsRetry.waitStdout(t, "READ:WXYZ\n", 30*time.Second)
	cancelB()
	<-doneB
	closeRetry()

	// 5. Negative manifest validation checks on Restore.
	for _, tc := range []struct {
		name   string
		serves []ServeMount
	}{
		{
			name:   "unknown-target",
			serves: []ServeMount{{HostPath: restoreDirA, GuestPath: "/mnt/unknown"}},
		},
		{
			name:   "ro-widened-to-rw",
			serves: []ServeMount{{HostPath: singleFile, GuestPath: "/mnt/single.txt", ReadOnly: false}},
		},
		{
			name:   "single-file-mismatch",
			serves: []ServeMount{{HostPath: restoreDirA, GuestPath: "/mnt/single.txt", ReadOnly: true}},
		},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			sb, rErr := Restore(ctx, Config{
				Platform:               PlatformAuto,
				AllowUnconfinedSystrap: runtime.GOOS == "windows",
				NetworkMode:            NetModeNone,
				OCICacheDir:            cacheDir,
				DisableHostLockdown:    true,
				ServeMounts:            tc.serves,
			}, RestoreOptions{Dir: ckptAt6})
			if sb != nil {
				_ = sb.Close()
			}
			if !errors.Is(rErr, ErrCheckpointManifest) {
				t.Fatalf("Restore(%s) err = %v, want ErrCheckpointManifest", tc.name, rErr)
			}
		})
	}
}

func TestParseServeMount(t *testing.T) {
	sm, err := ParseServeMount("/tmp/host:/mnt/proj")
	if err != nil || sm.HostPath != "/tmp/host" || sm.GuestPath != "/mnt/proj" || sm.ReadOnly {
		t.Fatalf("ParseServeMount rw = (%+v, %v)", sm, err)
	}
	sm, err = ParseServeMount("/tmp/host:/mnt/proj:ro")
	if err != nil || !sm.ReadOnly {
		t.Fatalf("ParseServeMount ro = (%+v, %v)", sm, err)
	}
	sm, err = ParseServeMount("a:/mnt/proj")
	if err != nil || sm.HostPath != "a" || sm.GuestPath != "/mnt/proj" || sm.ReadOnly {
		t.Fatalf("ParseServeMount single-letter rw = (%+v, %v)", sm, err)
	}
	sm, err = ParseServeMount("a:/mnt/proj:ro")
	if err != nil || sm.HostPath != "a" || sm.GuestPath != "/mnt/proj" || !sm.ReadOnly {
		t.Fatalf("ParseServeMount single-letter ro = (%+v, %v)", sm, err)
	}
	sm, err = ParseServeMount(`C:\work\proj:/mnt/proj:ro`)
	if err != nil || sm.HostPath != `C:\work\proj` || sm.GuestPath != "/mnt/proj" || !sm.ReadOnly {
		t.Fatalf("ParseServeMount windows = (%+v, %v)", sm, err)
	}
	for _, bad := range []string{"", "/only-one", "/a:/b:bad", ":/b", "/a:"} {
		if _, err := ParseServeMount(bad); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("ParseServeMount(%q) err = %v, want ErrInvalidConfig", bad, err)
		}
	}
	_ = fmt.Sprint(sm)
}

func TestValidateManifestMountsRejectsDuplicateAndInvalidPaths(t *testing.T) {
	cases := []struct {
		name   string
		mounts []ManifestMount
	}{
		{
			name:   "empty-path",
			mounts: []ManifestMount{{Type: MountTmpfs, GuestPath: "", Dynamic: true}},
		},
		{
			name:   "root-path",
			mounts: []ManifestMount{{Type: MountTmpfs, GuestPath: "/", Dynamic: true}},
		},
		{
			name:   "reserved-proc",
			mounts: []ManifestMount{{Type: MountTmpfs, GuestPath: "/proc", Dynamic: true}},
		},
		{
			name:   "unclean-dotdot",
			mounts: []ManifestMount{{Type: MountTmpfs, GuestPath: "/mnt/../etc", Dynamic: true}},
		},
		{
			name: "dup-rpcfs",
			mounts: []ManifestMount{
				{Type: MountRPCFS, GuestPath: "/mnt/proj", ReadOnly: true},
				{Type: MountRPCFS, GuestPath: "/mnt/proj", ReadOnly: false},
			},
		},
		{
			name: "dup-cross-type",
			mounts: []ManifestMount{
				{Type: MountRPCFS, GuestPath: "/mnt/x"},
				{Type: MountTmpfs, GuestPath: "/mnt/x", Dynamic: true},
			},
		},
		{
			name: "dup-dynamic-tmpfs",
			mounts: []ManifestMount{
				{Type: MountTmpfs, GuestPath: "/mnt/t", Dynamic: true},
				{Type: MountTmpfs, GuestPath: "/mnt/t", Dynamic: true},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sb := &Sandbox{}
			if err := sb.validateManifestMounts(tc.mounts); !errors.Is(err, ErrCheckpointManifest) {
				t.Fatalf("validateManifestMounts(%s) err = %v, want ErrCheckpointManifest", tc.name, err)
			}
		})
	}
}

func TestLocalRPCFSClientSafetyAndSingleFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("world"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Read-only client rejects mutations.
	roCli, _, isFile, err := openLocalRPCFSClient(dir, true)
	if err != nil || isFile {
		t.Fatalf("openLocalRPCFSClient(dir, ro) = (%v, %v)", isFile, err)
	}
	defer roCli.Close()
	if _, err := roCli.Write(ctx, "hello.txt", 0, []byte("x")); err == nil {
		t.Fatal("expected EROFS on read-only Write")
	}

	// Read-write client rejects escaping symlinks.
	rwCli, _, _, err := openLocalRPCFSClient(dir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient(dir, rw): %v", err)
	}
	defer rwCli.Close()
	if err := rwCli.Symlink(ctx, "../../etc/passwd", "escape"); err == nil {
		t.Fatal("expected error creating escaping symlink")
	}

	// Single-file client isolates the file and rejects subpaths / unlink.
	filePath := filepath.Join(t.TempDir(), "one.txt")
	if err := os.WriteFile(filePath, []byte("single-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	sfCli, _, sf, err := openLocalRPCFSClient(filePath, false)
	if err != nil || !sf {
		t.Fatalf("openLocalRPCFSClient(file) = (sf=%v, err=%v)", sf, err)
	}
	defer sfCli.Close()
	got, err := sfCli.Read(ctx, ".", 0, 64)
	if err != nil || string(got) != "single-ok" {
		t.Fatalf("single-file Read = (%q, %v)", got, err)
	}
	if _, err := sfCli.Stat(ctx, "sibling"); err == nil {
		t.Fatal("expected ENOTDIR for subpath on single-file client")
	}
	if err := sfCli.Unlink(ctx, "."); err == nil {
		t.Fatal("expected EBUSY for unlink on single-file client")
	}
}

func TestCheckpointRestoreChainedROPolicyRemountAndLazyUnmount(t *testing.T) {
	requireCheckpointGuestBackend(t)

	fdHoldELF := buildFDHoldGuestELF(t)
	layer, err := testimage.Tar(
		testimage.File{Name: "bin/fdhold", Data: fdHoldELF, Mode: 0o755},
		testimage.File{Name: "mnt/", Type: tar.TypeDir, Mode: 0o755},
	)
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}

	cacheDir := t.TempDir()
	ckpt1 := t.TempDir()
	ckpt2 := t.TempDir()
	ckptLazy := t.TempDir()
	serveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(serveDir, "data.txt"), []byte("0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}

	rs := startControlTestSandbox(t, Config{
		OCILayerTars:  [][]byte{layer},
		OCICacheDir:   cacheDir,
		CheckpointDir: ckpt1,
		Argv:          []string{"/bin/fdhold"},
		Envv:          []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=2"},
	})
	rs.waitStdout(t, "READY\n", 30*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Serve /mnt/proj rw, open a file, then checkpoint #1 (rw).
	detCh, cancelServe, doneServe := startTestRPCFSServer(t, ctx, rs.client, serveDir, "/mnt/proj", false, false)
	rs.writeStdin(t, "open /mnt/proj/data.txt\n", 30*time.Second)
	rs.waitStdout(t, "OPENED:012345\n", 30*time.Second)

	if err := rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("Checkpoint #1: %v", err)
	}

	// 1. Remount a second rw mount (/mnt/remount, no open writable FD) ro before checkpoint,
	// then save via CheckpointStream(LeaveRunning=true).
	remountDir := t.TempDir()
	_, cancelRemSrc, doneRemSrc := startTestRPCFSServer(t, ctx, rs.client, remountDir, "/mnt/remount", false, false)
	if err := rs.client.Call(ctx, control.MethodMountRemount, control.MountRemountRequest{
		Target: "/mnt/remount", ReadOnly: true,
	}, nil); err != nil {
		t.Fatalf("mount.remount ro: %v", err)
	}
	ckptRemount := t.TempDir()
	cs, err := rs.client.OpenStream(ctx, control.MethodCheckpointStream, control.CheckpointStreamRequest{LeaveRunning: true})
	if err != nil {
		t.Fatalf("CheckpointStream open: %v", err)
	}
	if err := cs.WaitResponse(ctx, nil); err != nil {
		cs.Close()
		t.Fatalf("CheckpointStream wait: %v", err)
	}
	if err := extractCheckpointTarToDir(cs.ChannelReader(ctx, control.ChannelGeneric), ckptRemount); err != nil {
		cs.Close()
		t.Fatalf("extractCheckpointTarToDir: %v", err)
	}
	cs.Close()

	// 2. Lazy-unmount /mnt/proj (MNT_DETACH) while guest holds open FD, mount a replacement
	// at /mnt/proj, and stop rs via CheckpointStream(LeaveRunning=false) so only one VM runs at a time.
	if err := rs.client.Call(ctx, control.MethodMountRemove, control.MountRemoveRequest{
		Target: "/mnt/proj", Detach: true,
	}, nil); err != nil {
		t.Fatalf("mount.remove --detach: %v", err)
	}
	cancelServe()
	<-doneServe
	_ = detCh

	replaceDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(replaceDir, "fresh.txt"), []byte("fresh"), 0o644); err != nil {
		t.Fatal(err)
	}
	detRepCh, cancelRep, doneRep := startTestRPCFSServer(t, ctx, rs.client, replaceDir, "/mnt/proj", false, false)

	csStop, err := rs.client.OpenStream(ctx, control.MethodCheckpointStream, control.CheckpointStreamRequest{LeaveRunning: false})
	if err != nil {
		t.Fatalf("CheckpointStream stop open: %v", err)
	}
	if err := csStop.WaitResponse(ctx, nil); err != nil {
		csStop.Close()
		t.Fatalf("CheckpointStream stop wait: %v", err)
	}
	if err := extractCheckpointTarToDir(csStop.ChannelReader(ctx, control.ChannelGeneric), ckptLazy); err != nil {
		csStop.Close()
		t.Fatalf("extractCheckpointTarToDir lazy: %v", err)
	}
	csStop.Close()

	select {
	case detached := <-detRepCh:
		if !detached {
			t.Fatal("replacement serve client exited without rpcfs.detached on CheckpointStream(LeaveRunning=false)")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement serve client did not receive rpcfs.detached")
	}
	cancelRep()
	<-doneRep
	cancelRemSrc()
	<-doneRemSrc
	<-rs.runDone
	_ = rs.sb.Close()

	// 3. Restore #1 with --serve ...:ro -> chained checkpoint #2 -> detached restore must refuse rw reconnect.
	rsRO, closeRO := startRestoredControlSandbox(t, Config{
		OCICacheDir:   cacheDir,
		CheckpointDir: ckpt2,
		ServeMounts: []ServeMount{
			{HostPath: serveDir, GuestPath: "/mnt/proj", ReadOnly: true},
		},
	}, ckpt1)
	if err := rsRO.client.Call(ctx, control.MethodMountRemount, control.MountRemountRequest{
		Target: "/mnt/proj", ReadOnly: false,
	}, nil); !control.IsCode(err, control.CodeLockdownDenied) {
		t.Fatalf("remount rw on --serve :ro err = %v, want LOCKDOWN_DENIED", err)
	}
	if err := rsRO.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Chained Checkpoint #2: %v", err)
	}
	closeRO()

	rsRO2, closeRO2 := startRestoredControlSandbox(t, Config{OCICacheDir: cacheDir}, ckpt2)
	stRW, err := rsRO2.client.OpenStream(ctx, control.MethodMountServe, control.MountServeRequest{
		Target: "/mnt/proj", ReadOnly: false, Label: serveDir,
	})
	if err != nil {
		t.Fatalf("OpenStream rw reconnect: %v", err)
	}
	if err := stRW.WaitResponse(ctx, nil); !control.IsCode(err, control.CodeLockdownDenied) {
		stRW.Close()
		t.Fatalf("rw reconnect after chained :ro checkpoint err = %v, want LOCKDOWN_DENIED", err)
	}
	stRW.Close()
	closeRO2()

	// 4. Restore remounted-ro checkpoint detached -> mount.list keeps ReadOnly=true;
	// reconnect with ro client -> mount.remount rw is refused.
	rsRem, closeRem := startRestoredControlSandbox(t, Config{OCICacheDir: cacheDir}, ckptRemount)
	var ml control.MountListResponse
	if err := rsRem.client.Call(ctx, control.MethodMountList, nil, &ml); err != nil {
		t.Fatalf("mount.list after remount restore: %v", err)
	}
	foundRO := false
	for _, m := range ml.Mounts {
		if m.Target == "/mnt/remount" {
			foundRO = m.ReadOnly
		}
	}
	if !foundRO {
		t.Fatalf("restored /mnt/remount expected ReadOnly=true in mount.list, got %+v", ml.Mounts)
	}
	_, cancelROCli, doneROCli := startTestRPCFSServer(t, ctx, rsRem.client, remountDir, "/mnt/remount", true, false)
	if err := rsRem.client.Call(ctx, control.MethodMountRemount, control.MountRemountRequest{
		Target: "/mnt/remount", ReadOnly: false,
	}, nil); !control.IsCode(err, control.CodeLockdownDenied) {
		t.Fatalf("mount.remount rw while ro client attached err = %v, want LOCKDOWN_DENIED", err)
	}
	cancelROCli()
	<-doneROCli
	closeRem()

	// 5. Restore checkpoint that has both lazy-unmounted fs1 (open FD) and live replacement fs2 at /mnt/proj.
	rsLazy, closeLazy := startRestoredControlSandbox(t, Config{
		OCICacheDir: cacheDir,
		ServeMounts: []ServeMount{
			{HostPath: replaceDir, GuestPath: "/mnt/proj"},
		},
	}, ckptLazy)
	defer closeLazy()
	// Old open FD from lazy-unmounted fs1 returns EIO, while live replacement mount at /mnt/proj stays healthy.
	rsLazy.writeStdin(t, "read\n", 30*time.Second)
	rsLazy.waitStdout(t, "ERR:", 30*time.Second)
	var mlLazy control.MountListResponse
	if err := rsLazy.client.Call(ctx, control.MethodMountList, nil, &mlLazy); err != nil {
		t.Fatalf("mount.list after lazy restore: %v", err)
	}
	count := 0
	for _, m := range mlLazy.Mounts {
		if m.Target == "/mnt/proj" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 /mnt/proj entry in mount.list, got %d (%+v)", count, mlLazy.Mounts)
	}
}

func extractCheckpointTarToDir(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(hdr.Name)), data, 0o600); err != nil {
			return err
		}
	}
}
