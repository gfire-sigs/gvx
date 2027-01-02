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

package linux

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// harnessLeakFrames name goroutines that a released harness must not leave
// behind: netstack TCP processors and hostfs workspace loops.
var harnessLeakFrames = []string{
	"tcp.(*processor).start",
	"hostfs.(*Workspace).flushLoop",
	"hostfs.(*Workspace).orphanLoop",
}

// harnessLeaks returns the leak frames that appear in the current goroutine
// stacks.
func harnessLeaks() []string {
	buf := make([]byte, 1<<22)
	stacks := string(buf[:runtime.Stack(buf, true)])
	var found []string
	for _, frame := range harnessLeakFrames {
		if strings.Contains(stacks, frame) {
			found = append(found, frame)
		}
	}
	return found
}

// awaitNoHarnessLeaks waits up to 5 seconds until no leak frame remains, and
// returns the frames that do. Destroyed stacks and closed workspaces stop their
// goroutines asynchronously.
func awaitNoHarnessLeaks() []string {
	deadline := time.Now().Add(5 * time.Second)
	for {
		leaks := harnessLeaks()
		if len(leaks) == 0 || !time.Now().Before(deadline) {
			return leaks
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestIOUringHarnessReleasesHostResources verifies that the cleanup of a
// harness with a netstack and the off-task host mounts stops the netstack
// goroutines and the hostfs workspace loops, and removes the host
// directories. Before the fix, the harness kept the root network namespace
// and the borrowed workspace alive and removed the directories while the
// mounts still held them.
func TestIOUringHarnessReleasesHostResources(t *testing.T) {
	if leaks := awaitNoHarnessLeaks(); len(leaks) != 0 {
		t.Skipf("an earlier test left %q running", leaks)
	}
	var dirs []string
	t.Run("harness", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-harness-release", withIOUringTestNetwork(t))
		h.run(t, func(task *kernel.Task) error {
			if err := setupOffTaskFilesystems(h, task); err != nil {
				return err
			}
			dirs = h.hostDirs
			return nil
		})
		if len(harnessLeaks()) != len(harnessLeakFrames) {
			t.Fatalf("the harness runs only %q of %q", harnessLeaks(), harnessLeakFrames)
		}
	})
	if len(dirs) == 0 {
		t.Fatal("the harness created no host directories")
	}
	if leaks := awaitNoHarnessLeaks(); len(leaks) != 0 {
		t.Errorf("goroutines still run after the harness cleanup: %q", leaks)
	}
	for _, dir := range dirs {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("host directory %s remains after the harness cleanup: %v", dir, err)
		}
	}
}
