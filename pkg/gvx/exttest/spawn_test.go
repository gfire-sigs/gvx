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

package exttest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

// helperRoleEnv selects the role of the test binary when a test starts it as a helper process.
const helperRoleEnv = "GVX_EXTTEST_HELPER_ROLE"

func TestMain(m *testing.M) {
	switch os.Getenv(helperRoleEnv) {
	case "sleep":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "exit3":
		os.Exit(3)
	}
	os.Exit(m.Run())
}

// helperSpec returns the spec of a helper that runs the test binary in a role.
func helperSpec(t *testing.T, role string) gvx.HelperSpec {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return gvx.HelperSpec{
		Name: "exttest-" + role,
		Path: exe,
		Env:  []string{"SystemRoot=" + os.Getenv("SystemRoot"), helperRoleEnv + "=" + role},
	}
}

func TestSpawnHelperClosesTheHelperWhenTheTestEnds(t *testing.T) {
	var hp *gvx.HelperProcess
	t.Run("owner", func(t *testing.T) {
		hp = SpawnHelper(t, context.Background(), helperSpec(t, "sleep"))
		if hp == nil || hp.PID() <= 0 || hp.Name() != "exttest-sleep" {
			t.Fatalf("SpawnHelper = %+v, want a running helper named exttest-sleep", hp)
		}
		select {
		case <-hp.Done():
			t.Fatal("the helper exited before the test ended")
		default:
		}
	})
	// The cleanup of the subtest closed the helper.
	select {
	case <-hp.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("the helper still runs after the test ended")
	}
}

func TestSpawnHelperReportsTheExitOfTheHelper(t *testing.T) {
	hp := SpawnHelper(t, context.Background(), helperSpec(t, "exit3"))
	done := make(chan error, 1)
	go func() { done <- hp.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Wait returned nil for a helper that exited with code 3")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the helper did not exit")
	}
}

// fakeTB records the calls that SpawnHelper makes on a test. Fatalf ends the goroutine, as testing does.
type fakeTB struct {
	testing.TB
	mu         sync.Mutex
	failed     bool
	skipped    bool
	skipReason string
	cleanups   []func()
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Fatal(...any) {
	f.fail()
}

func (f *fakeTB) Fatalf(string, ...any) {
	f.fail()
}

func (f *fakeTB) Skip(args ...any) {
	f.skip(fmt.Sprint(args...))
}

func (f *fakeTB) Skipf(format string, args ...any) {
	f.skip(fmt.Sprintf(format, args...))
}

func (f *fakeTB) fail() {
	f.mu.Lock()
	f.failed = true
	f.mu.Unlock()
	runtime.Goexit()
}

func (f *fakeTB) skip(reason string) {
	f.mu.Lock()
	f.skipped = true
	f.skipReason = reason
	f.mu.Unlock()
	runtime.Goexit()
}

func (f *fakeTB) Cleanup(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanups = append(f.cleanups, fn)
}

func TestSpawnHelperFailsTheTestWhenTheSpawnFails(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeTB{}
	var hp *gvx.HelperProcess
	done := make(chan struct{})
	go func() {
		defer close(done)
		hp = SpawnHelper(fake, context.Background(), gvx.HelperSpec{Name: "missing", Path: filepath.Join(filepath.Dir(exe), "no-such-helper")})
	}()
	<-done
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.skipped {
		t.Skipf("SpawnHelper skipped: %s", fake.skipReason)
	}
	if !fake.failed || hp != nil || len(fake.cleanups) != 0 {
		t.Fatalf("failed = %t, helper = %v, cleanups = %d, want a failed test with no helper and no cleanup", fake.failed, hp, len(fake.cleanups))
	}
}
