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

//go:build unix

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// The first Ctrl+C closes the window of a device, and the program then waits for the panel and for the
// sandbox. The second one ends the program at once.
func TestSecondInterrupt(t *testing.T) {
	if os.Getenv("GVX_TEST_INTERRUPT") != "" {
		ctx, cancel := untilInterrupt()
		defer cancel()
		fmt.Println("ready")
		<-ctx.Done()
		time.Sleep(time.Second) // for the end of the capture
		fmt.Println("first")
		time.Sleep(20 * time.Second)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecondInterrupt$")
	cmd.Env = append(os.Environ(), "GVX_TEST_INTERRUPT=1")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(pipe)
	for _, want := range []string{"ready\n", "first\n"} {
		if line, err := out.ReadString('\n'); line != want {
			t.Fatalf("the program writes %q, %v; want %q", line, err, want)
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = io.Copy(io.Discard, out)
	var end *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &end) || end.Sys().(syscall.WaitStatus).Signal() != syscall.SIGINT {
		t.Errorf("after the second Ctrl+C, the program ends with %v, want the signal", err)
	}
}

// The reader of the output can end first, for example with the terminal. The program still completes its work.
func TestClosedOutput(t *testing.T) {
	if os.Getenv("GVX_TEST_OUTPUT") != "" {
		_, _ = io.Copy(io.Discard, os.Stdin) // until the reader is gone
		os.Exit(40 + runDevice([]string{"list"}, os.Stdout, os.Stderr))
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestClosedOutput$")
	cmd.Env = append(os.Environ(), "GVX_TEST_OUTPUT=1", "GVX_DEVICE_DIR="+t.TempDir())
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out.Close()
	in.Close()
	if err := cmd.Wait(); cmd.ProcessState.ExitCode() != 41 {
		t.Errorf("the program ends with %v, want the exit status 41", err)
	}
}

// The end of the terminal also closes the window of a device. The signal can come two times, and the program
// still has the time to stop the sandbox.
func TestHangup(t *testing.T) {
	if os.Getenv("GVX_TEST_HANGUP") != "" {
		ctx, cancel := untilInterrupt()
		defer cancel()
		fmt.Println("ready")
		<-ctx.Done()
		time.Sleep(time.Second) // for the end of the capture of Ctrl+C
		fmt.Println("first")
		time.Sleep(time.Second)
		fmt.Println("stopped")
		return
	}
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("the test itself runs with nohup")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHangup$")
	cmd.Env = append(os.Environ(), "GVX_TEST_HANGUP=1")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(pipe)
	for _, want := range []string{"ready\n", "first\n", "stopped\n"} {
		if line, err := out.ReadString('\n'); line != want {
			t.Errorf("the program writes %q, %v; want %q", line, err, want)
			break
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Error(err)
		}
	}
	_, _ = io.Copy(io.Discard, out)
	_ = cmd.Wait() // the last signal can come before or after the end
}

// With the command nohup, the end of the terminal has no effect.
func TestNoHangup(t *testing.T) {
	if os.Getenv("GVX_TEST_NOHUP") != "" {
		ctx, cancel := untilInterrupt()
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
		code := 42
		select {
		case <-ctx.Done():
			code = 43
		case <-time.After(time.Second):
		}
		cancel()
		os.Exit(code)
	}
	cmd := exec.Command("sh", "-c", `trap "" HUP; exec "$0" "-test.run=^TestNoHangup$"`, os.Args[0])
	cmd.Env = append(os.Environ(), "GVX_TEST_NOHUP=1")
	if err := cmd.Run(); cmd.ProcessState.ExitCode() != 42 {
		t.Errorf("the program ends with %v, want the exit status 42", err)
	}
}
