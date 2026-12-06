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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// stopGrace is the time that rungvx gets to exit after an interrupt, and
	// the time that the warm-up boot gets to exit after its checkpoint.
	stopGrace = 30 * time.Second

	// verifySettle is the time that a verification restore must stay alive
	// when every -ready check is a delay.
	verifySettle = time.Second
)

// builder runs the phases of one snapshot build.
type builder struct {
	opts options
	// log receives one line per finished phase.
	log io.Writer
	// guestOutput receives the output of rungvx and of the guest.
	guestOutput io.Writer
}

func (b *builder) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(b.log, "snapshotimage: "+format+"\n", args...)
}

// build warms the image, saves the checkpoint, verifies one restore, and
// writes the build context. It writes the Dockerfile last, so a failed build
// leaves no usable context.
func (b *builder) build(ctx context.Context) error {
	rungvx, err := exec.LookPath(b.opts.rungvx)
	if err != nil {
		return fmt.Errorf("find rungvx: %w", err)
	}
	if rungvx, err = filepath.Abs(rungvx); err != nil {
		return fmt.Errorf("resolve rungvx: %w", err)
	}
	if b.opts.dockerfile {
		if err := checkStaticELF(rungvx); err != nil {
			return err
		}
	}
	outDir, err := filepath.Abs(b.opts.outDir)
	if err != nil {
		return fmt.Errorf("resolve the output directory: %w", err)
	}
	if err := prepareOutDir(outDir); err != nil {
		return err
	}
	cacheDir := filepath.Join(outDir, contextCache)
	snapshotDir := filepath.Join(outDir, contextSnapshot)
	if err := os.Mkdir(cacheDir, 0o755); err != nil {
		return fmt.Errorf("create the layer cache: %w", err)
	}

	if err := b.warm(ctx, rungvx, cacheDir, snapshotDir); err != nil {
		return err
	}
	if b.opts.verify {
		if err := b.verifyRestore(ctx, rungvx, cacheDir, snapshotDir); err != nil {
			return fmt.Errorf("verify the snapshot: %w", err)
		}
	}
	if !b.opts.dockerfile {
		return nil
	}
	if err := copyExecutable(rungvx, filepath.Join(outDir, contextRungvx)); err != nil {
		return fmt.Errorf("copy rungvx into the build context: %w", err)
	}
	content, err := b.opts.renderDockerfile()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, contextDockerfile), content, 0o644); err != nil {
		return fmt.Errorf("write the Dockerfile: %w", err)
	}
	return nil
}

// warm boots the image, waits for the readiness checks, and saves the
// checkpoint into snapshotDir. rungvx compiles the image layers into cacheDir
// during the boot.
func (b *builder) warm(ctx context.Context, rungvx, cacheDir, snapshotDir string) (err error) {
	// A Unix socket path has a short length limit, so the socket lives in a
	// short temporary directory, which also keeps it out of the build context.
	sockDir, err := os.MkdirTemp("", "gvxsnap")
	if err != nil {
		return fmt.Errorf("create the control socket directory: %w", err)
	}
	defer func() {
		err = errors.Join(err, os.RemoveAll(sockDir))
	}()
	sock, err := controlEndpoint(sockDir)
	if err != nil {
		return err
	}

	hostAddr, publishFlags, err := b.publishOnLoopback()
	if err != nil {
		return err
	}
	args := []string{
		"run",
		"-cache-dir=" + cacheDir,
		"-keep-blobs=false",
		"-checkpoint-dir=" + snapshotDir,
		"-control-socket=" + sock,
		"--cpus=" + b.opts.cpus,
	}
	var tokenFile string
	if strings.HasPrefix(sock, "tcp://") {
		// Keep the generated TCP control token inside sockDir so defer os.RemoveAll cleans it up.
		tokenFile = filepath.Join(sockDir, "ctl.token")
		args = append(args, "-control-token-file="+tokenFile)
	}
	args = append(args, publishFlags...)
	args = append(args, b.opts.runArgs...)
	args = append(args, dialWindowFlag, "--", b.opts.image)
	args = append(args, b.opts.command...)

	bootCtx, stopBoot := context.WithCancel(ctx)
	defer stopBoot()
	start := time.Now()
	boot, err := b.start(bootCtx, rungvx, args)
	if err != nil {
		return err
	}
	defer func() {
		stopBoot()
		<-boot.exited
	}()
	if err := b.awaitReady(ctx, boot, b.opts.ready, hostAddr); err != nil {
		return fmt.Errorf("warm up %s: %w", b.opts.image, err)
	}
	b.logf("%s is ready after %s", b.opts.image, time.Since(start).Round(time.Millisecond))

	ckptArgs := []string{"checkpoint", "-control-socket=" + sock, "-checkpoint-dir=" + snapshotDir}
	if tokenFile != "" {
		ckptArgs = append(ckptArgs, "--token-file="+tokenFile)
	}
	checkpoint := exec.CommandContext(ctx, rungvx, ckptArgs...)
	if out, err := checkpoint.CombinedOutput(); err != nil {
		return fmt.Errorf("rungvx checkpoint: %w: %s", err, out)
	}
	// The checkpoint stops the guest, so rungvx run exits on its own.
	select {
	case <-boot.exited:
		if boot.err != nil {
			return fmt.Errorf("rungvx run after the checkpoint: %w", boot.err)
		}
	case <-time.After(stopGrace):
		return fmt.Errorf("rungvx run is still alive %s after the checkpoint", stopGrace)
	}
	if err := verifyBundle(snapshotDir); err != nil {
		return err
	}
	b.logf("checkpoint saved to %s", snapshotDir)
	return nil
}

// verifyRestore restores the saved bundle in a new rungvx process and repeats
// the readiness checks. A pass shows that the guest listeners survived the
// checkpoint and that the restore flags of the image are valid on this host.
func (b *builder) verifyRestore(ctx context.Context, rungvx, cacheDir, snapshotDir string) error {
	hostAddr, _, err := b.publishOnLoopback()
	if err != nil {
		return err
	}
	layout := restoreLayout{
		cacheDir:    cacheDir,
		snapshotDir: snapshotDir,
		bind:        func(p publishedPort) string { return hostAddr(p.guest) },
	}
	// The dial window is the only flag that the image entrypoint lacks. It
	// lets a tcp check tell a missing guest listener from a present one.
	args := append(b.opts.restoreFlags(layout), dialWindowFlag)

	// A delay proves nothing about a restore, so only the other checks repeat.
	var probes []probe
	for _, p := range b.opts.ready {
		if p.kind != probeDelay {
			probes = append(probes, p)
		}
	}
	if len(probes) == 0 {
		probes = []probe{{kind: probeDelay, spec: "delay:" + verifySettle.String(), delay: verifySettle}}
	}

	restoreCtx, stopRestore := context.WithCancel(ctx)
	defer stopRestore()
	start := time.Now()
	restored, err := b.start(restoreCtx, rungvx, args)
	if err != nil {
		return err
	}
	defer func() {
		stopRestore()
		<-restored.exited
	}()
	if err := b.awaitReady(ctx, restored, probes, hostAddr); err != nil {
		return err
	}
	b.logf("restore verified: ready %s after the start of rungvx restore", time.Since(start).Round(time.Millisecond))
	return nil
}

// controlEndpoint returns the control socket of the warm-up boot: a Unix
// socket in dir, or a loopback TCP address on a host that cannot bind a Unix
// socket there. rungvx guards the TCP form with a token file.
func controlEndpoint(dir string) (string, error) {
	path := filepath.Join(dir, "ctl.sock")
	ln, err := net.Listen("unix", path)
	if err == nil {
		// Closing a listener that net.Listen created removes the socket file.
		return path, ln.Close()
	}
	ports, err := freeLoopbackPorts(1)
	if err != nil {
		return "", fmt.Errorf("reserve a loopback port for the control socket: %w", err)
	}
	return "tcp://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[0])), nil
}

// dialWindowFlag shortens the time that a published port holds a host client
// while no guest listener exists. See warmDialWindow.
var dialWindowFlag = "--tune=net.forward.guest_dial_window=" + warmDialWindow.String()

// publishOnLoopback picks one free port of 127.0.0.1 per published guest port.
// It returns the map from a guest port to its host address and the -p flags
// that bind those addresses.
func (b *builder) publishOnLoopback() (hostAddr func(guestPort int) string, flags []string, err error) {
	ports, err := freeLoopbackPorts(len(b.opts.publish))
	if err != nil {
		return nil, nil, fmt.Errorf("reserve loopback ports: %w", err)
	}
	byGuest := make(map[int]string, len(ports))
	for i, p := range b.opts.publish {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[i]))
		byGuest[p.guest] = addr
		flags = append(flags, "-p="+addr+":"+strconv.Itoa(p.guest))
	}
	return func(guestPort int) string { return byGuest[guestPort] }, flags, nil
}

// freeLoopbackPorts returns n distinct TCP ports of 127.0.0.1 that were free
// during the call. Another process can take one before rungvx binds it; rungvx
// then exits with "address already in use" and the build fails.
func freeLoopbackPorts(n int) (ports []int, err error) {
	listeners := make([]net.Listener, 0, n)
	defer func() {
		for _, ln := range listeners {
			err = errors.Join(err, ln.Close())
		}
	}()
	for range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}

// guestProcess is a running rungvx run or rungvx restore.
type guestProcess struct {
	// exited closes when the process ends. err is valid after that.
	exited chan struct{}
	err    error
}

// start runs rungvx with args. Canceling ctx interrupts the process, and
// stopGrace later kills it.
func (b *builder) start(ctx context.Context, rungvx string, args []string) (*guestProcess, error) {
	cmd := exec.CommandContext(ctx, rungvx, args...)
	cmd.Stdout = b.guestOutput
	cmd.Stderr = b.guestOutput
	cmd.Cancel = func() error {
		// Windows has no interrupt signal for another process.
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = stopGrace
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start rungvx %s: %w", args[0], err)
	}
	p := &guestProcess{exited: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.exited)
	}()
	return p, nil
}

// awaitReady waits until probes pass against p, for at most the -ready-timeout.
func (b *builder) awaitReady(ctx context.Context, p *guestProcess, probes []probe, hostAddr func(int) string) error {
	readyCtx, cancel := context.WithTimeout(ctx, b.opts.readyTimeout)
	defer cancel()
	err := waitReady(readyCtx, probes, hostAddr, p.exited)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errGuestExited):
		return fmt.Errorf("%w: %v", err, p.err)
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		return fmt.Errorf("not ready after %s: %w", b.opts.readyTimeout, err)
	default:
		return err
	}
}
