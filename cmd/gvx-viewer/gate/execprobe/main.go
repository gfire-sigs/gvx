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

// Command execprobe runs each request of the package ctrl, except the touch
// input, against a real sandbox with a small Linux guest.
//
// Usage: execprobe -control PATH
//
// PATH is the control socket of the sandbox. The guest needs the programs sh, dd,
// ps, sha256sum, sleep, and true. The command prints one line for each step. It
// exits with 0 when each step gave the expected result, and with 1 after the
// first step that failed. Each request has its own connection, except that Pause
// and Unpause use the same one.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// stepLimit is the time limit of each step.
const stepLimit = time.Minute

const (
	outputSize = 3 << 20  // the bytes of the output and of the input of a command
	importSize = 64 << 20 // the bytes of the imported file
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run runs the steps on the sandbox that args names and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("execprobe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	control := flags.String("control", "", "the control `socket` of the sandbox")
	if err := flags.Parse(args); err != nil || *control == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: execprobe -control PATH")
		return 2
	}
	s := sandbox(*control)
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"output", s.output},
		{"input", s.input},
		{"import", s.importFile},
		{"exit code", s.exitCode},
		{"interrupt", s.interrupt},
		{"end of the context", s.endOfContext},
		{"pause", s.pause},
	} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), stepLimit)
		err := step.run(ctx)
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "execprobe: %s: %v\n", step.name, err)
			return 1
		}
		fmt.Fprintf(stdout, "execprobe: %s: ok after %v\n", step.name, time.Since(start).Round(time.Millisecond))
	}
	return 0
}

// sandbox is the control socket of the sandbox.
type sandbox string

// exec runs one command on a new connection.
func (s sandbox) exec(ctx context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	c, err := ctrl.Dial(string(s), ctrl.CapExec)
	if err != nil {
		return ctrl.ExecResult{}, err
	}
	defer c.Close()
	return c.Exec(ctx, req)
}

// text runs argv and returns its standard output. An exit code that is not 0
// gives an error.
func (s sandbox) text(ctx context.Context, stdin io.Reader, argv ...string) (string, error) {
	var out bytes.Buffer
	res, err := s.exec(ctx, ctrl.ExecRequest{Argv: argv, Stdin: stdin, Stdout: &out})
	if err != nil {
		return "", fmt.Errorf("%q: %w", argv, err)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("%q ended with the exit code %d: %s", argv, res.ExitCode, res.Stderr)
	}
	return out.String(), nil
}

// wantSum compares a line of sha256sum of the guest with the sum of the host.
func wantSum(guest string, host []byte) error {
	if sum, _, _ := strings.Cut(guest, " "); sum != hex.EncodeToString(host) {
		return fmt.Errorf("the sum of the guest is %q, and the sum of the host is %x", sum, host)
	}
	return nil
}

// output reads a file of outputSize bytes. The guest writes 256 KiB at a time,
// so one frame has more than 64 KiB, and the output needs more than one credit.
func (s sandbox) output(ctx context.Context) error {
	const file = "/tmp/execprobe-out"
	if _, err := s.text(ctx, nil, "dd", "if=/dev/urandom", "of="+file, "bs=256k", "count=12"); err != nil {
		return err
	}
	guest, err := s.text(ctx, nil, "sha256sum", file)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	res, err := s.exec(ctx, ctrl.ExecRequest{Argv: []string{"dd", "if=" + file, "bs=256k"}, Stdout: &out})
	if err != nil {
		return fmt.Errorf("after %d of %d bytes of the output: %w", out.Len(), outputSize, err)
	}
	if res.ExitCode != 0 || out.Len() != outputSize {
		return fmt.Errorf("the output has %d of %d bytes, and the exit code is %d", out.Len(), outputSize, res.ExitCode)
	}
	host := sha256.Sum256(out.Bytes())
	return wantSum(guest, host[:])
}

// input sends outputSize bytes to the standard input of a command.
func (s sandbox) input(ctx context.Context) error {
	host := sha256.New()
	guest, err := s.text(ctx, io.TeeReader(noise(outputSize), host), "sha256sum")
	if err != nil {
		return err
	}
	return wantSum(guest, host.Sum(nil))
}

// importFile imports a file of importSize bytes.
func (s sandbox) importFile(ctx context.Context) error {
	c, err := ctrl.Dial(string(s), ctrl.CapImport)
	if err != nil {
		return err
	}
	defer c.Close()
	host := sha256.New()
	if err := c.Import(ctx, "/tmp", "execprobe-in", importSize, io.TeeReader(noise(importSize), host)); err != nil {
		return err
	}
	guest, err := s.text(ctx, nil, "sha256sum", "/tmp/execprobe-in")
	if err != nil {
		return err
	}
	return wantSum(guest, host.Sum(nil))
}

// noise returns a reader of n bytes without a pattern.
func noise(n int64) io.Reader {
	return io.LimitReader(rand.NewChaCha8([32]byte{}), n)
}

// exitCode expects the exit code and the standard error of a command.
func (s sandbox) exitCode(ctx context.Context) error {
	res, err := s.exec(ctx, ctrl.ExecRequest{Argv: []string{"sh", "-c", "echo reason >&2; exit 7"}})
	if err != nil {
		return err
	}
	if res.ExitCode != 7 || string(res.Stderr) != "reason\n" {
		return fmt.Errorf("the exit code is %d with the text %q, want 7 with %q", res.ExitCode, res.Stderr, "reason\n")
	}
	return nil
}

// interrupt ends a command with SIGINT and expects the exit code 128 + 2.
func (s sandbox) interrupt(ctx context.Context) error {
	stop := make(chan struct{})
	done := s.sleep(ctx, "3601", stop)
	if err := s.waitRunning(ctx, "sleep 3601"); err != nil {
		return err
	}
	close(stop)
	r := <-done
	if r.err != nil {
		return fmt.Errorf("the command after SIGINT: %w", r.err)
	}
	if r.code != 130 {
		return fmt.Errorf("the command gave the exit code %d after SIGINT, want 130", r.code)
	}
	return nil
}

// endOfContext ends the context of a command and expects no process in the guest
// 3 seconds later.
func (s sandbox) endOfContext(ctx context.Context) error {
	sleepCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := s.sleep(sleepCtx, "3602", nil)
	if err := s.waitRunning(ctx, "sleep 3602"); err != nil {
		return err
	}
	cancel()
	end := time.Now()
	r := <-done
	if r.err == nil {
		return fmt.Errorf("the command gave the exit code %d, want the end of the context", r.code)
	}
	if !errors.Is(r.err, context.Canceled) {
		return fmt.Errorf("the command did not give the end of the context: %w", r.err)
	}
	time.Sleep(time.Until(end.Add(3 * time.Second)))
	list, err := s.text(ctx, nil, "ps", "-o", "args")
	if err != nil {
		return err
	}
	if strings.Contains(list, "sleep 3602") {
		return errors.New("the process still runs in the guest 3 seconds after the end of the context")
	}
	return nil
}

// ended is the end of a sleep command.
type ended struct {
	code int
	err  error
}

// sleep starts "sleep seconds" and returns the channel of its end.
func (s sandbox) sleep(ctx context.Context, seconds string, stop <-chan struct{}) <-chan ended {
	done := make(chan ended, 1)
	go func() {
		res, err := s.exec(ctx, ctrl.ExecRequest{Argv: []string{"sleep", seconds}, Interrupt: stop})
		done <- ended{res.ExitCode, err}
	}()
	return done
}

// waitRunning waits until the process list of the guest holds command.
func (s sandbox) waitRunning(ctx context.Context, command string) error {
	for {
		list, err := s.text(ctx, nil, "ps", "-o", "args")
		if err != nil {
			return err
		}
		if strings.Contains(list, command) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// pause pauses the sandbox, expects that it refuses a command, and continues it.
func (s sandbox) pause(ctx context.Context) error {
	c, err := ctrl.Dial(string(s), ctrl.CapPause)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Pause(ctx); err != nil {
		return err
	}
	_, refusal := s.text(ctx, nil, "true")
	if err := c.Unpause(ctx); err != nil {
		return err
	}
	if refusal == nil {
		return errors.New("a command of the paused sandbox ran, want ALREADY_PAUSED")
	}
	if e, ok := errors.AsType[*ctrl.Error](refusal); !ok || e.Code != "ALREADY_PAUSED" {
		return fmt.Errorf("a command of the paused sandbox did not give ALREADY_PAUSED: %w", refusal)
	}
	_, err = s.text(ctx, nil, "true")
	return err
}
