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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
)

// processScopeGuestSource is a guest with six processes. The first one
// starts the other five and waits for the syncer.
//
//   - The printer writes a line to the standard output every few
//     milliseconds. It reads nothing from another process.
//   - The syncer reads commands from the standard input. "sync" writes to a
//     file of the volume, calls fsync, and prints a line. "pipe" writes a
//     byte to a pipe. "flag" creates a file on the volume. "kill" sends a
//     signal to the waiter. "odd" makes a system call that the tracker has no
//     rule for. "pin" makes one that the tracker cannot follow, and prints a
//     line. "link" gives the guest program a name on the volume. "unlock"
//     closes the last descriptor of a file that the locker locked. "exec"
//     replaces the program of the syncer by one that only waits for a line,
//     which closes the pipe. "exit" ends the syncer, and the
//     first process then waits for a line before it ends the others. "quit"
//     ends the syncer and then the guest.
//   - The reader prints a line for each byte of that pipe, and one for its
//     end.
//   - The watcher looks for the file of "flag" every few milliseconds. It
//     prints a line for each look, and one when the file exists.
//   - The waiter prints a line when it gets the signal.
//   - The starter tries to run the program with the name of "link" every few
//     milliseconds. It prints a line when the program runs, and the
//     program prints one too.
//   - The locker locks a file with flock and ends. The contender waits for
//     the same lock through its own open file, and prints a line when it
//     has the lock.
const processScopeGuestSource = `package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "printer":
			fmt.Println("PRINTER")
			for i := 0; ; i++ {
				fmt.Printf("tick %d\n", i)
				time.Sleep(5 * time.Millisecond)
			}
		case "syncer":
			syncer()
		case "reader":
			pipe := os.NewFile(3, "pipe")
			fmt.Println("READER")
			var b [1]byte
			for {
				if _, err := pipe.Read(b[:]); err != nil {
					fmt.Println("EOF")
					return
				}
				fmt.Println("GOT")
			}
		case "watcher":
			fmt.Println("WATCHER")
			for i := 0; ; i++ {
				if _, err := os.Stat("/mnt/flag"); err == nil {
					fmt.Println("SAW")
					return
				}
				fmt.Printf("look %d\n", i)
				time.Sleep(5 * time.Millisecond)
			}
		case "waiter":
			got := make(chan os.Signal, 1)
			signal.Notify(got, syscall.SIGUSR1)
			fmt.Println("WAITER")
			<-got
			fmt.Println("SIGNAL")
			select {}
		case "idle":
			bufio.NewScanner(os.Stdin).Scan()
		case "starter":
			// The starter reads nothing of the volume itself: only the
			// execve call of its child follows the path.
			fmt.Println("STARTER")
			for {
				pid, err := syscall.ForkExec("/mnt/prog", []string{"/mnt/prog", "hello"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
				if err == nil {
					// ForkExec returns when the kernel is done with the
					// execve call of the child.
					fmt.Println("STARTED")
					var status syscall.WaitStatus
					_, _ = syscall.Wait4(pid, &status, 0, nil)
					time.Sleep(time.Hour)
				}
				time.Sleep(10 * time.Millisecond)
			}
		case "hello":
			fmt.Println("RAN")
		case "locker":
			// The lock belongs to the open file, so it stays after the end
			// of this process, as long as another process has the file.
			check(syscall.Flock(3, syscall.LOCK_EX))
		case "contender":
			f, err := os.OpenFile("/mnt/lock", os.O_RDWR, 0)
			check(err)
			fmt.Println("CONTENDER")
			check(syscall.Flock(int(f.Fd()), syscall.LOCK_EX))
			fmt.Println("LOCKED")
			time.Sleep(time.Hour)
		}
		return
	}

	r, w, err := os.Pipe()
	check(err)
	start := func(files []*os.File, args ...string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.ExtraFiles = files
		if args[0] == "syncer" {
			cmd.Stdin = os.Stdin
		}
		check(cmd.Start())
		return cmd
	}
	lock, err := os.OpenFile("/mnt/lock", os.O_CREATE|os.O_RDWR, 0o644)
	check(err)
	check(start([]*os.File{lock}, "locker").Wait())
	printer := start(nil, "printer")
	watcher := start(nil, "watcher")
	waiter := start(nil, "waiter")
	starter := start(nil, "starter")
	contender := start(nil, "contender")
	reader := start([]*os.File{r}, "reader")
	// The syncer gets the last descriptor of the locked file.
	syncer := start([]*os.File{w, lock}, "syncer", strconv.Itoa(waiter.Process.Pid))
	check(r.Close())
	check(w.Close())
	check(lock.Close())
	err = syncer.Wait()
	var ended *exec.ExitError
	wait := errors.As(err, &ended) && ended.ExitCode() == 3
	if !wait {
		check(err)
	}
	check(reader.Wait())
	if wait {
		bufio.NewScanner(os.Stdin).Scan()
	}
	for _, cmd := range []*exec.Cmd{printer, watcher, waiter, starter, contender} {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

func syncer() {
	pipe := os.NewFile(3, "pipe")
	// An execve call of the syncer closes its end of the pipe.
	syscall.CloseOnExec(3)
	waiter, err := strconv.Atoi(os.Args[2])
	check(err)
	// The file is open before the first sync call, so a later command reads
	// no path.
	f, err := os.OpenFile("/mnt/data", os.O_CREATE|os.O_RDWR, 0o644)
	check(err)
	// A later command names its file from here. A path from the root would
	// give the promises of the syncer to a reader of the root for the time
	// that the path spends there.
	check(os.Chdir("/mnt"))
	fmt.Println("SYNCER")
	in := bufio.NewScanner(os.Stdin)
	for n := int64(0); in.Scan(); n++ {
		switch in.Text() {
		case "sync":
			_, err := f.WriteAt([]byte("data"), n)
			check(err)
			check(f.Sync())
			fmt.Println("SYNCED")
		case "pipe":
			_, err := pipe.Write([]byte("x"))
			check(err)
		case "flag":
			check(os.WriteFile("flag", []byte("x"), 0o644))
		case "kill":
			check(syscall.Kill(waiter, syscall.SIGUSR1))
		case "odd":
			check(syscall.Setpriority(syscall.PRIO_PROCESS, 0, 0))
		case "pin":
			check(syscall.Unshare(0))
			fmt.Println("PINNED")
		case "link":
			check(os.Symlink("/bin/procs", "prog"))
		case "unlock":
			check(syscall.Close(4))
		case "exec":
			check(syscall.Exec(os.Args[0], []string{os.Args[0], "idle"}, os.Environ()))
		case "exit":
			os.Exit(3)
		case "quit":
			return
		}
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "guest:", err)
		os.Exit(1)
	}
}
`

var (
	processScopeGuestOnce  sync.Once
	processScopeGuestLayer []byte
	processScopeGuestErr   error
)

// buildProcessScopeGuestLayer returns an image layer with the guest at
// /bin/procs.
func buildProcessScopeGuestLayer(t *testing.T) []byte {
	t.Helper()
	processScopeGuestOnce.Do(func() {
		processScopeGuestErr = func() error {
			dir, err := os.MkdirTemp("", "gvx-procs-build-*")
			if err != nil {
				return err
			}
			defer os.RemoveAll(dir)
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module procs\n\ngo 1.24\n"), 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(processScopeGuestSource), 0o600); err != nil {
				return err
			}
			out := filepath.Join(dir, "procs")
			cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", out, ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
			if msg, err := cmd.CombinedOutput(); err != nil {
				return errors.New(err.Error() + "\n" + string(msg))
			}
			elf, err := os.ReadFile(out)
			if err != nil {
				return err
			}
			processScopeGuestLayer, err = testimage.Tar(
				testimage.File{Name: "bin/procs", Data: elf, Mode: 0o755},
				testimage.File{Name: "mnt/", Type: tar.TypeDir, Mode: 0o755},
			)
			return err
		}()
	})
	if processScopeGuestErr != nil {
		t.Fatalf("build the guest: %v", processScopeGuestErr)
	}
	return processScopeGuestLayer
}

// startProcessScopeGuest starts the guest of processScopeGuestSource on a
// volume with ExternalSync, and it waits until each process is ready.
func startProcessScopeGuest(t *testing.T, scope ExternalSyncScope) *externalSyncRun {
	t.Helper()
	layer := buildProcessScopeGuestLayer(t)
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.OCILayerTars = [][]byte{layer}
		cfg.Argv = []string{"/bin/procs"}
		cfg.ExternalSyncScope = scope
		cfg.Stderr = os.Stderr
	})
	for _, ready := range []string{"PRINTER\n", "WATCHER\n", "WAITER\n", "STARTER\n", "CONTENDER\n", "READER\n", "SYNCER\n"} {
		r.stdout.waitForSubstring(t, ready, 60*time.Second)
	}
	return r
}

// lines returns the number of lines in the standard output that start with
// prefix: "tick " for the printer and "look " for the watcher.
func (r *externalSyncRun) lines(prefix string) int {
	return strings.Count(r.stdout.String(), prefix)
}

// waitLines waits until the standard output has n more lines with prefix.
func (r *externalSyncRun) waitLines(t *testing.T, prefix string, n int) {
	t.Helper()
	want := r.lines(prefix) + n
	deadline := time.Now().Add(30 * time.Second)
	for r.lines(prefix) < want {
		if time.Now().After(deadline) {
			t.Fatalf("the standard output has %d lines with %q, want %d", r.lines(prefix), prefix, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// linesWithin reports whether the standard output gets n more lines with
// prefix in the time d.
func (r *externalSyncRun) linesWithin(prefix string, n int, d time.Duration) bool {
	want := r.lines(prefix) + n
	deadline := time.Now().Add(d)
	for r.lines(prefix) < want {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

// stopsLines makes sure that no line with prefix leaves the sandbox any
// more. A line that the process wrote before the cause can still leave, so
// the first part of the wait is not in the count.
func (r *externalSyncRun) stopsLines(t *testing.T, prefix, cause string) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	before := r.lines(prefix)
	time.Sleep(250 * time.Millisecond)
	if after := r.lines(prefix); after != before {
		t.Fatalf("%d lines with %q left the sandbox after %s", after-before, prefix, cause)
	}
}

// holds makes sure that the gate holds an output for each of the lines, and
// that the standard output has none of them. The count shows that the
// processes wrote the lines: a line that no process wrote yet proves nothing.
func (r *externalSyncRun) holds(t *testing.T, lines ...string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for r.held() < len(lines) {
		if time.Now().After(deadline) {
			t.Fatalf("the gate holds %d outputs, want %d for %q (stdout %q)", r.held(), len(lines), lines, r.stdout.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := r.stdout.String()
	for _, line := range lines {
		if strings.Contains(got, line) {
			t.Fatalf("the line %q left the sandbox while its promise waits", line)
		}
	}
}

// promiseAndSync makes a promise that stays until the test makes it durable,
// and it makes the syncer depend on it. No other process depends on it then.
func (r *externalSyncRun) promiseAndSync(t *testing.T) (durable func()) {
	t.Helper()
	r.waitLines(t, "tick ", 3)
	delayed := r.sb.extSync.gate.NewSource("delayed")
	var epoch uint64
	// A test that fails leaves the promise. The sandbox then waits for it
	// at its end, so the cleanup makes it durable.
	t.Cleanup(func() { delayed.Durable(epoch) })
	// No process called fsync since the promise, so no process depends on
	// it. One case is different. A call with a path that began before the
	// promise and ends after it takes every promise, because the tracker
	// recorded no path for it. The stat call of the watcher can be that
	// call. The lines of the watcher then stop, and the test makes that
	// promise durable and makes a new one.
	for try := 0; ; try++ {
		epoch++
		delayed.Promised(epoch)
		if r.linesWithin("tick ", 3, 2*time.Second) && r.linesWithin("look ", 3, 2*time.Second) {
			break
		}
		if try == 10 {
			t.Fatalf("a process that made no sync call depends on each of %d promises", try+1)
		}
		delayed.Durable(epoch)
	}
	r.send(t, "sync")
	r.waitHeld(t)
	// The watcher looks at the volume after the sync call. The sync call
	// changed nothing there, so the watcher took nothing.
	r.waitLines(t, "tick ", 10)
	r.waitLines(t, "look ", 10)
	r.holds(t, "SYNCED")
	if r.sb.extSync.tracker.Pinned() {
		t.Fatalf("the guest made a call that the tracker cannot follow")
	}
	return func() { delayed.Durable(epoch) }
}

// held returns the number of outputs that the gate holds.
func (r *externalSyncRun) held() int {
	r.sb.extSync.mu.Lock()
	defer r.sb.extSync.mu.Unlock()
	held := 0
	for _, g := range r.sb.extSync.writers {
		held += g.q.Len()
	}
	return held
}

func (r *externalSyncRun) quit(t *testing.T) {
	t.Helper()
	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncProcessScopeHoldsOnlyTheDependentOutput runs the guest
// while a promise waits. The output of the process that called fsync stays
// in the sandbox. So does the output of each process that its data reached:
// through a pipe, through a file, and through a signal. The output of the
// process that took nothing leaves.
func TestExternalSyncProcessScopeHoldsOnlyTheDependentOutput(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := r.promiseAndSync(t)

	// The byte of the syncer takes the promise to the reader.
	r.send(t, "pipe")
	// The signal takes it to the waiter.
	r.send(t, "kill")
	// The new file takes it to the watcher.
	r.send(t, "flag")
	r.waitLines(t, "tick ", 10)
	r.holds(t, "SYNCED", "GOT", "SIGNAL", "SAW")

	durable()
	for _, line := range []string{"SYNCED\n", "GOT\n", "SIGNAL\n", "SAW\n"} {
		r.stdout.waitForSubstring(t, line, 30*time.Second)
	}
	r.quit(t)
}

// TestExternalSyncProcessScopeFollowsTheEndOfAProcess ends the syncer while
// its promise waits. The reader then sees the end of the pipe, which tells it
// what the syncer did after its sync call. The reader got no byte and no
// signal from the syncer, so only the rule for the end of a process holds
// its line. The printer took nothing, so its lines still leave: the end of
// the syncer is not a reason to hold every output.
func TestExternalSyncProcessScopeFollowsTheEndOfAProcess(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := r.promiseAndSync(t)

	r.send(t, "exit")
	r.holds(t, "SYNCED", "EOF")
	r.waitLines(t, "tick ", 10)
	r.holds(t, "SYNCED", "EOF")

	durable()
	r.stdout.waitForSubstring(t, "EOF\n", 30*time.Second)
	// The first process waits for this line, and then it ends the guest.
	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncProcessScopeFollowsTheDescriptorsThatExecveCloses makes
// the syncer replace its program while its promise waits. The call closes
// the end of the pipe, which has the close-on-exec flag, and the reader sees
// the end of the data. No close call ran, so only the rule of execve holds
// the line of the reader.
func TestExternalSyncProcessScopeFollowsTheDescriptorsThatExecveCloses(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := r.promiseAndSync(t)

	r.send(t, "exec")
	r.holds(t, "SYNCED", "EOF")
	r.waitLines(t, "tick ", 10)
	r.holds(t, "SYNCED", "EOF")

	durable()
	r.stdout.waitForSubstring(t, "EOF\n", 30*time.Second)
	r.quit(t)
}

// TestExternalSyncProcessScopeFollowsTheFilesOfANewProgram gives the guest
// program a name on the volume while the promise of the syncer waits. The
// starter then runs the program by that name. The kernel follows the name
// after the handler of execve returned, so only an execve call that stays
// open until then takes the promise. The starter shares its memory with
// its child until that call, and it read nothing of the volume itself: its
// line shows that the call gave the promise to the old memory. The new
// program takes every promise when it starts, because the Go runtime reads
// the state of the kernel, so its line shows less.
func TestExternalSyncProcessScopeFollowsTheFilesOfANewProgram(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := r.promiseAndSync(t)

	r.send(t, "link")
	r.holds(t, "SYNCED", "STARTED", "RAN")
	r.waitLines(t, "tick ", 20)
	r.holds(t, "SYNCED", "STARTED", "RAN")

	durable()
	for _, line := range []string{"STARTED\n", "RAN\n"} {
		r.stdout.waitForSubstring(t, line, 30*time.Second)
	}
	r.quit(t)
}

// TestExternalSyncProcessScopeFollowsALockThatEndsWithItsOpenFile makes the
// syncer close the last descriptor of a file that another process locked
// with flock. The lock ends there, and the contender gets it. The syncer
// took no lock itself, so only the mark of the open file makes its close
// call count.
func TestExternalSyncProcessScopeFollowsALockThatEndsWithItsOpenFile(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := r.promiseAndSync(t)

	r.send(t, "unlock")
	r.holds(t, "SYNCED", "LOCKED")
	r.waitLines(t, "tick ", 10)
	r.holds(t, "SYNCED", "LOCKED")

	durable()
	r.stdout.waitForSubstring(t, "LOCKED\n", 30*time.Second)
	r.quit(t)
}

// TestExternalSyncProcessScopeEndsAfterACallThatTheTrackerCannotFollow
// makes the syncer call unshare, which is not in the table of rules. The
// sandbox then works as in the sandbox scope: the printer waits for a
// promise that no process took with a sync call.
func TestExternalSyncProcessScopeEndsAfterACallThatTheTrackerCannotFollow(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	r.send(t, "pin")
	r.stdout.waitForSubstring(t, "PINNED\n", 30*time.Second)
	if !r.sb.extSync.tracker.Pinned() {
		t.Fatalf("the tracker follows the guest after a call without a rule")
	}
	r.waitLines(t, "tick ", 3)
	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	t.Cleanup(func() { delayed.Durable(1) })
	r.waitHeld(t)
	r.stopsLines(t, "tick ", "a promise")
	delayed.Durable(1)
	r.waitLines(t, "tick ", 3)
	r.quit(t)
}

// TestExternalSyncProcessScopeHoldsEveryOutputAfterACallWithoutARule makes
// the syncer call setpriority, which the tracker has no rule for. The call
// can move the promise to any process, so every output waits from there.
func TestExternalSyncProcessScopeHoldsEveryOutputAfterACallWithoutARule(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := r.promiseAndSync(t)

	r.send(t, "odd")
	r.stopsLines(t, "tick ", "a call without a rule")
	r.holds(t, "SYNCED")

	durable()
	r.stdout.waitForSubstring(t, "SYNCED\n", 30*time.Second)
	r.waitLines(t, "tick ", 3)
	r.quit(t)
}

// TestExternalSyncProcessScopeKeepsTwoSandboxesApart runs two guests in one
// process. The path observer and the sink for the end of a task are state
// of the process, so each event must reach the tracker of its own sandbox.
// The second guest ends its process scope while the first one holds a
// promise. The first one still follows its processes.
func TestExternalSyncProcessScopeKeepsTwoSandboxesApart(t *testing.T) {
	a := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	b := startProcessScopeGuest(t, ExternalSyncScopeProcess)
	durable := a.promiseAndSync(t)

	b.send(t, "sync")
	b.stdout.waitForSubstring(t, "SYNCED\n", 30*time.Second)
	b.send(t, "pin")
	b.stdout.waitForSubstring(t, "PINNED\n", 30*time.Second)
	if !b.sb.extSync.tracker.Pinned() {
		t.Fatalf("the tracker of the second sandbox follows the guest after a call without a rule")
	}
	if a.sb.extSync.tracker.Pinned() {
		t.Fatalf("a call in the second sandbox ended the process scope of the first one")
	}
	a.send(t, "pipe")
	a.holds(t, "SYNCED", "GOT")
	a.waitLines(t, "tick ", 10)
	a.holds(t, "SYNCED", "GOT")

	durable()
	a.stdout.waitForSubstring(t, "GOT\n", 30*time.Second)
	a.quit(t)
	b.quit(t)
}

// TestExternalSyncSandboxScopeHoldsEveryOutput is the same guest in the
// sandbox scope: the printer also waits for the promise.
func TestExternalSyncSandboxScopeHoldsEveryOutput(t *testing.T) {
	r := startProcessScopeGuest(t, ExternalSyncScopeSandbox)
	r.waitLines(t, "tick ", 3)
	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	t.Cleanup(func() { delayed.Durable(1) })
	r.waitHeld(t)
	r.stopsLines(t, "tick ", "a promise")
	delayed.Durable(1)
	r.waitLines(t, "tick ", 3)
	r.quit(t)
}
