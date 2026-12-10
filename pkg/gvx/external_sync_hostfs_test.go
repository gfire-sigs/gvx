// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gvx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hostFileIs reports whether the host file holds a content that starts with
// want.
func hostFileIs(path, want string) bool {
	data, err := os.ReadFile(path)
	return err == nil && strings.HasPrefix(string(data), want)
}

// expectHostFile waits until the host file starts with want.
func expectHostFile(t *testing.T, when, path, want string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !hostFileIs(path, want) {
		if time.Now().After(deadline) {
			data, err := os.ReadFile(path)
			t.Fatalf("%s the host file %s holds (%q, %v), want %q", when, path, data, err, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// hostDirectoryGuest starts a guest with an ExternalSync volume and the
// three kinds of a writable host directory. It returns the run and the host
// directory of each guest path.
func hostDirectoryGuest(t *testing.T) (*externalSyncRun, map[string]string) {
	t.Helper()
	cacheDir := t.TempDir()
	workspace, bind := t.TempDir(), t.TempDir()
	if _, err := CreateVolume(cacheDir, "host", DriverHostfs); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	r := startExternalSyncGuestWith(t, cacheDir, func(cfg *Config) {
		cfg.WorkspacePath = workspace
		cfg.Mounts = append(cfg.Mounts,
			Mount{Kind: MountBind, HostPath: bind, GuestPath: "/bind"},
			Mount{Kind: MountVolume, VolumeName: "host", GuestPath: "/hvol", Driver: DriverHostfs},
		)
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	return r, map[string]string{
		"/workspace": workspace,
		"/bind":      bind,
		"/hvol":      filepath.Join(cacheDir, "volumes", "host"),
	}
}

// TestExternalSyncHostDirectoryChangesWaitForTheFlush runs a real guest with
// a writable workspace, a writable bind mount, and a volume with the hostfs
// driver. A host process can read these directories at once. While a promise
// waits, a change of the guest there must not reach the host directory, and
// the guest waits in its call. The change arrives after the durable event.
func TestExternalSyncHostDirectoryChangesWaitForTheFlush(t *testing.T) {
	r, dirs := hostDirectoryGuest(t)
	delayed := r.sb.extSync.gate.NewSource("delayed")
	seq := uint64(0)
	// held runs a command of the guest while a promise waits. It makes
	// sure that still holds during that time, and that the guest then
	// prints done.
	held := func(command, done string, still func() bool, what string) {
		t.Helper()
		seq++
		delayed.Promised(seq)
		before := strings.Count(r.stdout.String(), done)
		r.send(t, command)
		deadline := time.Now().Add(externalSyncHold)
		for time.Now().Before(deadline) {
			if !still() {
				t.Fatalf("while a promise waits, %s (command %q)", what, command)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := strings.Count(r.stdout.String(), done); got != before {
			t.Fatalf("the guest printed %q while a promise waits (command %q)", done, command)
		}
		delayed.Durable(seq)
		deadline = time.Now().Add(30 * time.Second)
		for strings.Count(r.stdout.String(), done) == before {
			if time.Now().After(deadline) {
				t.Fatalf("after the durable event the guest did not print %q (stdout %q)", done, r.stdout.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	for guest, host := range dirs {
		// Without a promise the change is on the host at once.
		r.send(t, "put "+guest+"/a one")
		expectHostFile(t, "without a promise", filepath.Join(host, "a"), "one")

		file := filepath.Join(host, "b")
		held("put "+guest+"/b two", "PUT\n", func() bool {
			_, err := os.Lstat(file)
			return os.IsNotExist(err)
		}, "the host directory of "+guest+" has the new file")
		expectHostFile(t, "after the durable event", file, "two")

		// The guest opens the file with O_TRUNC and writes. Neither reaches
		// the host.
		held("put "+guest+"/b three", "PUT\n", func() bool { return hostFileIs(file, "two") },
			"the host file of "+guest+" changed")
		expectHostFile(t, "after the durable event", file, "three")

		held("unlink "+guest+"/a", "UNLINKED\n", func() bool { return hostFileIs(filepath.Join(host, "a"), "one") },
			"the host directory of "+guest+" lost the file")
		if _, err := os.Lstat(filepath.Join(host, "a")); !os.IsNotExist(err) {
			t.Fatalf("after the durable event the host file of %s still exists (%v)", guest, err)
		}
	}

	// A store into a mapped page has no system call. It becomes an output
	// when the pages reach the host file.
	mapped := filepath.Join(dirs["/bind"], "m")
	r.send(t, "put /bind/m 0123456789abcdef")
	expectHostFile(t, "without a promise", mapped, "0123456789abcdef")
	r.send(t, "mstore /bind/m MAPPED")
	r.stdout.waitForSubstring(t, "MSTORED\n", 30*time.Second)
	held("msync", "MSYNCED\n", func() bool { return hostFileIs(mapped, "0123456789abcdef") },
		"the host file has the bytes of the mapped page")
	expectHostFile(t, "after the durable event", mapped, "MAPPED6789abcdef")

	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncGuestThatEndsKeepsItsMappedPages ends a guest that stored
// into a mapped page of a host file, while a promise waits. The page reaches
// the host file after the durable event and not before, and the sandbox does
// not lose it.
func TestExternalSyncGuestThatEndsKeepsItsMappedPages(t *testing.T) {
	r, dirs := hostDirectoryGuest(t)
	mapped := filepath.Join(dirs["/workspace"], "m")
	r.send(t, "put /workspace/m 0123456789abcdef")
	expectHostFile(t, "without a promise", mapped, "0123456789abcdef")
	r.send(t, "mstore /workspace/m LASTPAGE")
	r.stdout.waitForSubstring(t, "MSTORED\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "quit")
	deadline := time.Now().Add(externalSyncHold)
	for time.Now().Before(deadline) {
		if !hostFileIs(mapped, "0123456789abcdef") {
			t.Fatalf("while a promise waits, the host file has the bytes of the mapped page")
		}
		select {
		case <-r.done:
			t.Fatalf("Run returned (%d, %v) while a promise waits", r.code, r.err)
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	delayed.Durable(1)
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
	if err := r.sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !hostFileIs(mapped, "LASTPAGE89abcdef") {
		data, err := os.ReadFile(mapped)
		t.Fatalf("after the sandbox closed the host file holds (%q, %v), want the bytes of the mapped page", data, err)
	}
}

// TestExternalSyncCanceledRunKeepsItsMappedPages cancels a run while a
// promise waits and a mapped page of a host file has a store of the guest.
// The cancel closes the output gate. A held message is dropped then, but the
// page is data of the guest: it waits for the host flush of the volume, and
// it reaches the host file after that.
func TestExternalSyncCanceledRunKeepsItsMappedPages(t *testing.T) {
	r, dirs := hostDirectoryGuest(t)
	mapped := filepath.Join(dirs["/bind"], "m")
	r.send(t, "put /bind/m 0123456789abcdef")
	expectHostFile(t, "without a promise", mapped, "0123456789abcdef")
	r.send(t, "mstore /bind/m LASTPAGE")
	r.stdout.waitForSubstring(t, "MSTORED\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.cancel()
	deadline := time.Now().Add(externalSyncHold)
	for time.Now().Before(deadline) {
		if !hostFileIs(mapped, "0123456789abcdef") {
			t.Fatalf("while a promise waits, the host file has the bytes of the mapped page")
		}
		time.Sleep(5 * time.Millisecond)
	}
	delayed.Durable(1)
	r.waitRun(t)
	if err := r.sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !hostFileIs(mapped, "LASTPAGE89abcdef") {
		data, err := os.ReadFile(mapped)
		t.Fatalf("after the sandbox closed the host file holds (%q, %v), want the bytes of the mapped page", data, err)
	}
}
