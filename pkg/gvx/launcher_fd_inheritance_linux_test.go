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

//go:build linux && !android

package gvx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/memutil"
)

const (
	launcherFDSpawnEnv       = "GVX_TEST_LAUNCHER_FD_SPAWN"
	launcherFDParentEnv      = "GVX_TEST_LAUNCHER_FD_PARENT"
	launcherFDMarker    byte = 'K'
)

type launcherMemFD struct {
	fd   int
	link string
	id   string
}

// scanLauncherMemFDs describes every memfd open in /proc/self/fd. The inode
// identity distinguishes an inherited descriptor from a memfd that this
// process creates during its own initialization.
func scanLauncherMemFDs() ([]launcherMemFD, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	var records []launcherMemFD
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		link, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if !strings.Contains(link, "memfd:") {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			if errors.Is(err, unix.EBADF) {
				continue
			}
			return nil, err
		}
		records = append(records, launcherMemFD{
			fd:   fd,
			link: link,
			id:   fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino)),
		})
	}
	return records, nil
}

type launcherFDInheritanceExtension struct {
	conformanceExtension
	exe       string
	baseEnv   []string
	parentIDs []string
	peer      *os.File
	helper    *HelperProcess
	output    bytes.Buffer
}

func (e *launcherFDInheritanceExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	records, err := scanLauncherMemFDs()
	if err != nil {
		return nil, fmt.Errorf("scan launcher memfds: %w", err)
	}
	for _, record := range records {
		e.parentIDs = append(e.parentIDs, record.id)
	}
	if len(e.parentIDs) == 0 {
		return nil, errors.New("launcher holds no memfd before helper spawn")
	}

	peer, child, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create helper pipe: %w", err)
	}
	e.peer = peer
	hp, err := env.SpawnHelper(ctx, HelperSpec{
		Name:       "launcher-fd-inheritance-helper",
		Path:       e.exe,
		Args:       []string{"-test.run=^TestLauncherFDInheritanceChild$"},
		Env:        mergeTestHelperEnv(e.baseEnv, false, launcherFDParentEnv+"="+strings.Join(e.parentIDs, ",")),
		ExtraFiles: []*os.File{child},
		Stdout:     &e.output,
		Stderr:     &e.output,
	})
	_ = child.Close()
	if err != nil {
		return nil, fmt.Errorf("spawn helper: %w", err)
	}
	e.helper = hp
	return e.conformanceExtension.OpenPreLockdown(ctx, env)
}

// TestLauncherFDInheritanceChild reports inherited launcher memfds and writes
// one byte on the intended descriptor 3.
func TestLauncherFDInheritanceChild(t *testing.T) {
	if os.Getenv(launcherFDSpawnEnv) == "" {
		t.Skip("helper child mode only")
	}
	rawParentIDs := os.Getenv(launcherFDParentEnv)
	if rawParentIDs == "" {
		t.Fatalf("%s is empty", launcherFDParentEnv)
	}
	records, err := scanLauncherMemFDs()
	if err != nil {
		t.Fatalf("scan helper memfds: %v", err)
	}
	parentIDs := strings.Split(rawParentIDs, ",")
	for _, record := range records {
		if slices.Contains(parentIDs, record.id) {
			t.Errorf("helper inherited launcher memfd at fd %d (%s)", record.fd, record.link)
		}
	}
	for {
		n, err := unix.Write(3, []byte{launcherFDMarker})
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Errorf("write on intended descriptor 3: %v", err)
		} else if n != 1 {
			t.Errorf("write on intended descriptor 3 wrote %d bytes, want 1", n)
		}
		break
	}
}

func TestLauncherHelperInheritsOnlyIntendedDescriptors(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skipf("host has no /proc/self/fd: %v", err)
	}
	systraptest.Require(t)

	// Open a test-owned memfd so parent-side survival does not depend on
	// unrelated memfds owned by concurrent tests or finalizers.
	probeFD, err := memutil.CreateMemFD("launcher-fd-inheritance-probe", 0)
	if err != nil {
		t.Fatalf("CreateMemFD probe: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(probeFD) })
	var probeStat unix.Stat_t
	if err := unix.Fstat(probeFD, &probeStat); err != nil {
		t.Fatalf("Fstat probe fd %d: %v", probeFD, err)
	}
	probeID := fmt.Sprintf("%d:%d", uint64(probeStat.Dev), uint64(probeStat.Ino))

	exe, baseEnv := testHelperBinary(t, launcherFDSpawnEnv+"=1")
	ext := &launcherFDInheritanceExtension{
		conformanceExtension: conformanceExtension{name: "launcher-fd-inheritance"},
		exe:                  exe,
		baseEnv:              baseEnv,
	}
	t.Cleanup(func() {
		if ext.peer != nil {
			_ = ext.peer.Close()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sb, err := New(ctx, Config{
		NetworkMode:         NetModeNone,
		DisableHostLockdown: true,
		Platform:            PlatformAuto,
		Extensions:          []Extension{ext},
	})
	if err != nil {
		if errors.Is(err, ErrPlatformUnavailable) {
			t.Skipf("platform unavailable: %v", err)
		}
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = sb.Close() })
	if ext.helper == nil {
		t.Fatal("extension did not spawn a helper")
	}
	if !slices.Contains(ext.parentIDs, probeID) {
		t.Fatalf("launcher memfd scan missed probe %s (got %v)", probeID, ext.parentIDs)
	}

	select {
	case <-ext.helper.Done():
		if err := ext.helper.Wait(); err != nil {
			t.Fatalf("helper failed: %v\n%s", err, &ext.output)
		}
	case <-ctx.Done():
		_ = ext.helper.Close()
		t.Fatalf("waiting for helper: %v\n%s", ctx.Err(), &ext.output)
	}

	var marker [1]byte
	if _, err := io.ReadFull(ext.peer, marker[:]); err != nil {
		t.Fatalf("read intended descriptor: %v", err)
	}
	if marker[0] != launcherFDMarker {
		t.Fatalf("intended descriptor received %q, want %q", marker[0], launcherFDMarker)
	}

	var afterStat unix.Stat_t
	if err := unix.Fstat(probeFD, &afterStat); err != nil {
		t.Fatalf("probe memfd %d closed during helper spawn: %v", probeFD, err)
	}
	if gotID := fmt.Sprintf("%d:%d", uint64(afterStat.Dev), uint64(afterStat.Ino)); gotID != probeID {
		t.Fatalf("probe memfd identity changed from %s to %s", probeID, gotID)
	}
}
