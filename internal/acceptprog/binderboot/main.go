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

// Command binderboot starts Android servicemanager in a guest with binder.
// It replaces init for the servicemanager gate only. It runs as root in the
// guest.
//
// It prints the output of servicemanager and service, each line with a
// prefix. It prints BINDERBOOT-OK and exits with 0 when service lists the
// manager. Otherwise it exits with 1.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	linker      = "/system/bin/bootstrap/linker64"
	serviceMgr  = "/system/bin/servicemanager"
	serviceTool = "/system/bin/service"
	linkerEnv   = "LD_LIBRARY_PATH=/system/lib64/bootstrap:/system/lib64"

	binderMount = "/dev/binderfs"
	propsFile   = "/dev/__properties__"
	propName    = "servicemanager.ready"
	propValue   = "true"

	// bootWait bounds the wait for the manager. listLimit bounds one call of
	// service.
	bootWait  = 20 * time.Second
	listLimit = 10 * time.Second

	// linkerNoise is a linker warning about its configuration. The output
	// does not show these lines.
	linkerNoise = "failed to find generated linker configuration"
)

func main() {
	if err := boot(); err != nil {
		fmt.Fprintf(os.Stderr, "binderboot: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("BINDERBOOT-OK")
}

// boot sets up binder and the property file, then starts servicemanager. It
// waits for the manager and stops servicemanager when it returns.
func boot() error {
	if err := setupBinder(); err != nil {
		return err
	}
	if err := writeProps(); err != nil {
		return err
	}
	srv, err := startServer()
	if err != nil {
		return err
	}
	defer srv.stop()
	return waitForManager(time.Now().Add(bootWait))
}

// setupBinder mounts binder at /dev/binderfs and links its devices into /dev.
func setupBinder() error {
	if err := os.MkdirAll(binderMount, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", binderMount, err)
	}
	if err := syscall.Mount("binder", binderMount, "binder", 0, ""); err != nil {
		return fmt.Errorf("mount binder on %s: %w", binderMount, err)
	}
	for _, name := range []string{"binder", "hwbinder", "vndbinder"} {
		dev := binderMount + "/" + name
		if err := os.Symlink(dev, "/dev/"+name); err != nil {
			return fmt.Errorf("link /dev/%s: %w", name, err)
		}
		if err := os.Chmod(dev, 0o666); err != nil {
			return fmt.Errorf("chmod %s: %w", dev, err)
		}
	}
	return nil
}

// writeProps creates the property file with mode 0444 and owner root. It
// fails when the path already exists.
func writeProps() error {
	area := propertyArea(propName, propValue)
	if area == nil {
		return fmt.Errorf("property %s does not fit the property area", propName)
	}
	f, err := os.OpenFile(propsFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return fmt.Errorf("create %s: %w", propsFile, err)
	}
	_, werr := f.Write(area)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", propsFile, err)
	}
	if err := os.Chown(propsFile, 0, 0); err != nil {
		return fmt.Errorf("chown %s: %w", propsFile, err)
	}
	return nil
}

// syncBuffer is a buffer that stdout and stderr of one process may share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// server is a running servicemanager and the output that it wrote.
type server struct {
	cmd *exec.Cmd
	out *syncBuffer
}

// startServer starts servicemanager through linker64. It collects the output
// until stop.
func startServer() (*server, error) {
	out := &syncBuffer{}
	cmd := exec.Command(linker, serviceMgr)
	cmd.Env = append(os.Environ(), linkerEnv)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", serviceMgr, err)
	}
	return &server{cmd: cmd, out: out}, nil
}

// stop kills servicemanager, waits for it, and prints its output.
func (s *server) stop() {
	_ = s.cmd.Process.Kill()
	_ = s.cmd.Wait()
	printLines("servicemanager| ", s.out.String())
}

// runService runs service through linker64 with the arguments and the limit.
// It returns the combined output, and the error text when the run fails.
func runService(limit time.Duration, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, linker, append([]string{serviceTool}, args...)...)
	cmd.Env = append(os.Environ(), linkerEnv)
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		text += err.Error() + "\n"
	}
	return text
}

// waitForManager runs service list once per second until the list shows the
// manager or the deadline passes. Then it verifies the manager.
func waitForManager(deadline time.Time) error {
	for {
		list := runService(listLimit, "list")
		printLines("service| ", list)
		if strings.Contains(list, "manager:") {
			return checkManager()
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("service list does not show the manager within %s", bootWait)
		}
		time.Sleep(time.Second)
	}
}

// checkManager runs service check manager once. The text must report that the
// service manager is found.
func checkManager() error {
	check := runService(listLimit, "check", "manager")
	printLines("service| ", check)
	if !strings.Contains(check, "Service manager: found") {
		return errors.New("service check manager does not report Service manager: found")
	}
	return nil
}

// printLines prints each line of text with prefix. It drops the linker
// warning about the configuration.
func printLines(prefix, text string) {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return
	}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.Contains(line, linkerNoise) {
			continue
		}
		fmt.Println(prefix + line)
	}
}
