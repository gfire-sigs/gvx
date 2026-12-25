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

package hostlockdown

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestApplyAttachesTokenToThreadsThatStartDuringApply starts a thread each millisecond
// while Apply runs. Each of these threads must get the restricted token.
func TestApplyAttachesTokenToThreadsThatStartDuringApply(t *testing.T) {
	runLateThreadChild(t, "late-threads")
}

// runLateThreadChild runs a child mode of TestMain in a new process.
func runLateThreadChild(t *testing.T, mode string) {
	t.Helper()
	result := filepath.Join(t.TempDir(), "result.txt")
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childModeEnv+"="+mode, childResultEnv+"="+result)
	if out, err := cmd.CombinedOutput(); err != nil {
		reported, _ := os.ReadFile(result)
		t.Fatalf("lockdown child failed: %v\n%s\nreported: %s", err, out, reported)
	}
}

// TestBindPeerThreadsNeedsOwnThread gives a thread ID that no thread has. Windows hides
// the threads in the same way from a thread with too few rights.
func TestBindPeerThreadsNeedsOwnThread(t *testing.T) {
	const noThread = 1 // each thread ID is a multiple of 4
	if err := bindPeerThreadsOnce(noThread, noThread, 0); err == nil {
		t.Error("bindPeerThreadsOnce without its own thread in the snapshot succeeded")
	}
}

// TestWithPrimaryTokenCopyDropsToken ends the function in each possible way. The thread
// has the copy of the token during the function and no token after it.
func TestWithPrimaryTokenCopyDropsToken(t *testing.T) {
	primary := unprivilegedPrimaryToken(t)
	errFunc := errors.New("the function fails")
	for _, tt := range []struct {
		name string
		end  func() error
	}{
		{"success", func() error { return nil }},
		{"error", func() error { return errFunc }},
		{"panic", func() error { panic(errFunc) }},
		{"Goexit", func() error { runtime.Goexit(); return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var during, after, got error
			done := make(chan struct{})
			go func() {
				defer close(done)
				runtime.LockOSThread() // the thread ends with the goroutine
				defer func() {
					if r := recover(); r != nil {
						got = r.(error)
					}
					after = queryThreadToken()
				}()
				got = withPrimaryTokenCopy(primary, func() error {
					during = queryThreadToken()
					return tt.end()
				})
			}()
			<-done
			if during != nil {
				t.Errorf("the thread token during the function: %v", during)
			}
			if !errors.Is(after, windows.ERROR_NO_TOKEN) {
				t.Errorf("the thread token after the function: %v, want %v", after, windows.ERROR_NO_TOKEN)
			}
			if fails := tt.name == "error" || tt.name == "panic"; errors.Is(got, errFunc) != fails {
				t.Errorf("the result is %v", got)
			}
		})
	}
}

// unprivilegedPrimaryToken returns a copy of the primary token without privileges. The
// token of the test process does not change.
func unprivilegedPrimaryToken(t *testing.T) windows.Token {
	t.Helper()
	primary, err := openPrimaryToken()
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	var dup windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dup.Close() })
	if err := removeAllTokenPrivileges(dup); err != nil {
		t.Fatal(err)
	}
	return dup
}

// queryThreadToken returns ERROR_NO_TOKEN when the calling thread has no token.
func queryThreadToken() error {
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return err
	}
	return tok.Close()
}

// TestBindProcessThreadsErrorDropsToken lets the lowering of the primary token fail. The
// calling thread must not keep the copy of that token.
func TestBindProcessThreadsErrorDropsToken(t *testing.T) {
	runLateThreadChild(t, "lowering-fails")
}

func runLoweringFailsChild() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	primary, err := openPrimaryToken()
	if err != nil {
		return err
	}
	defer primary.Close()
	if err := removeAllTokenPrivileges(primary); err != nil {
		return err
	}
	id, err := readTokenIdentity(primary)
	if err != nil {
		return err
	}
	restricted, err := createRestrictedImpersonationToken(primary, id)
	if err != nil {
		return err
	}
	defer restricted.Close()
	var fixed windows.Token // it does not permit a new integrity level
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &fixed); err != nil {
		return err
	}
	defer fixed.Close()

	err = bindProcessThreads(fixed, restricted)
	if err == nil {
		return errors.New("bindProcessThreads lowered a token without the right for it")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	err = queryThreadToken()
	if err == nil {
		return errors.New("the calling thread kept a token after the error")
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		return fmt.Errorf("OpenThreadToken: %w", err)
	}
	return nil
}

// startSuspendedThreads starts a suspended thread each millisecond until stop is closed.
func startSuspendedThreads(stop <-chan struct{}) ([]windows.Handle, error) {
	const createSuspended = 0x4
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	createThread := windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateThread")
	entry := windows.NewCallback(func(uintptr) uintptr { return 0 })
	var threads []windows.Handle
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return threads, nil
		case <-tick.C:
		}
		h, _, err := createThread.Call(0, 0, entry, 0, createSuspended, 0)
		if h == 0 {
			return threads, fmt.Errorf("CreateThread: %w", err)
		}
		threads = append(threads, windows.Handle(h))
	}
}

func runLateThreadsChild() error {
	stop := make(chan struct{})
	done := make(chan error, 1)
	var threads []windows.Handle
	go func() {
		var err error
		threads, err = startSuspendedThreads(stop)
		done <- err
	}()
	_, applyErr := Apply(Options{})
	close(stop)
	if err := errors.Join(applyErr, <-done); err != nil {
		return err
	}
	if len(threads) == 0 {
		return errors.New("no thread started while Apply ran")
	}

	// The background sweeper attaches the token to a thread that started last.
	deadline := time.Now().Add(2 * time.Second)
	for {
		missing := 0
		for _, h := range threads {
			var tok windows.Token
			err := windows.OpenThreadToken(h, windows.TOKEN_QUERY, true, &tok)
			switch {
			case err == nil:
				_ = tok.Close()
			case errors.Is(err, windows.ERROR_NO_TOKEN):
				missing++
			default:
				return fmt.Errorf("OpenThreadToken: %w", err)
			}
		}
		if missing == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d of %d threads that started while Apply ran have no token", missing, len(threads))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
