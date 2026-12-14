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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

func buildImportTar(t *testing.T, name string, mode int64, modTime time.Time, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{
		Name:    name,
		Mode:    mode,
		Uid:     0,
		Gid:     0,
		ModTime: modTime,
		Size:    int64(len(body)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar WriteHeader: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("tar Write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	return buf.Bytes()
}

// TestControlRPCsConcurrentWithCheckpoint exercises control handlers that read
// or mutate kernel and VFS state concurrently with live and stopping
// checkpoints under the race detector.
func TestControlRPCsConcurrentWithCheckpoint(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	ckptDir := t.TempDir()

	rs := startControlTestSandbox(t, Config{
		Name:            "ctrl-ckpt-race",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		CheckpointDir:   ckptDir,
	})
	rs.waitStdout(t, "ready-marker", 20*time.Second)

	tarPayload := buildImportTar(t, "race.txt", 0o644, time.Time{}, []byte("checkpoint-race-data\n"))

	workCtx, stopWork := context.WithCancel(t.Context())
	defer stopWork()
	heldCtx, heldCancel := context.WithCancel(t.Context())
	defer heldCancel()
	followCtx, followCancel := context.WithCancel(t.Context())
	defer followCancel()
	var (
		stopped        atomic.Bool
		stoppingPhase  atomic.Bool
		opsSuccesses   atomic.Int64
		fsSuccesses    atomic.Int64
		mountSuccesses atomic.Int64
		followMarkerCh = make(chan struct{}, 1)
		firstLiveErr   atomic.Value
		readyWG        sync.WaitGroup
		wg             sync.WaitGroup
		heldStream     *control.Stream
		followStream   *control.Stream
	)
	recordLiveErr := func(op string, err error) {
		if err == nil || stoppingPhase.Load() || stopped.Load() {
			return
		}
		firstLiveErr.CompareAndSwap(nil, fmt.Errorf("%s: %w", op, err))
	}
	stopWorkers := sync.OnceFunc(func() {
		stopped.Store(true)
		stopWork()
		heldCancel()
		if heldStream != nil {
			heldStream.Close()
		}
		followCancel()
		if followStream != nil {
			followStream.Close()
		}
		wg.Wait()
	})
	defer stopWorkers()

	readyWG.Add(3)

	// Worker 1: inspect, stats, proc.list, proc.signal, kernel.log, resource.update.
	wg.Add(1)
	go func() {
		defer wg.Done()
		markReady := sync.OnceFunc(readyWG.Done)
		defer markReady()
		var pidsLimit int64 = 128
		for !stopped.Load() {
			callCtx, cancel := context.WithTimeout(workCtx, 2*time.Minute)
			var insp control.InspectResponse
			err1 := rs.client.Call(callCtx, control.MethodInspect, nil, &insp)
			recordLiveErr("inspect", err1)
			var stats control.StatsSample
			err2 := rs.client.Call(callCtx, control.MethodStats, control.StatsRequest{}, &stats)
			recordLiveErr("stats", err2)
			var procs control.ProcListResponse
			err3 := rs.client.Call(callCtx, control.MethodProcList, nil, &procs)
			recordLiveErr("proc.list", err3)
			err4 := rs.client.Call(callCtx, control.MethodProcSignal, control.ProcSignalRequest{
				PID:    1,
				Signal: "SIGCONT",
			}, nil)
			recordLiveErr("proc.signal", err4)
			var klog control.KernelLogResponse
			err5 := rs.client.Call(callCtx, control.MethodKernelLog, control.KernelLogRequest{Tail: 4}, &klog)
			recordLiveErr("kernel.log", err5)
			if pidsLimit == 128 {
				pidsLimit = 256
			} else {
				pidsLimit = 128
			}
			lim := pidsLimit
			var resSnap control.ResourceSnapshot
			err6 := rs.client.Call(callCtx, control.MethodResourceUpdate, control.ResourceUpdateRequest{
				PidsLimit: &lim,
			}, &resSnap)
			recordLiveErr("resource.update", err6)
			cancel()
			if err1 == nil && err2 == nil && err3 == nil && err4 == nil && err5 == nil && err6 == nil {
				opsSuccesses.Add(1)
				markReady()
			}
		}
	}()

	// Worker 2: fs.stat, fs.export, fs.import.
	wg.Add(1)
	go func() {
		defer wg.Done()
		markReady := sync.OnceFunc(readyWG.Done)
		defer markReady()
		for !stopped.Load() {
			callCtx, cancel := context.WithTimeout(workCtx, 2*time.Minute)
			var st control.FSStatResponse
			err1 := rs.client.Call(callCtx, control.MethodFSStat, control.FSStatRequest{Path: "/etc/seed.txt"}, &st)
			recordLiveErr("fs.stat", err1)

			var err2 error
			if expSt, err := rs.client.OpenStream(callCtx, control.MethodFSExport, control.FSExportRequest{
				Path: "/etc/seed.txt",
			}); err != nil {
				err2 = err
			} else {
				var expResp control.FSExportResponse
				if err2 = expSt.WaitResponse(callCtx, &expResp); err2 == nil {
					_, err2 = io.Copy(io.Discard, expSt.ChannelReader(callCtx, control.ChannelGeneric))
				}
				expSt.Close()
			}
			recordLiveErr("fs.export", err2)

			var err3 error
			if impSt, err := rs.client.OpenStream(callCtx, control.MethodFSImport, control.FSImportRequest{
				DestPath: "/tmp",
			}); err != nil {
				err3 = err
			} else {
				cw := impSt.ChannelWriter(callCtx, control.ChannelGeneric, false)
				if _, err3 = cw.Write(tarPayload); err3 == nil {
					err3 = cw.Close()
				}
				if err3 == nil {
					var impResp control.FSImportResponse
					err3 = impSt.WaitResponse(callCtx, &impResp)
				}
				impSt.Close()
			}
			recordLiveErr("fs.import", err3)
			cancel()
			if err1 == nil && err2 == nil && err3 == nil {
				fsSuccesses.Add(1)
				markReady()
			}
		}
	}()

	// Worker 3: mount.serve connect and disconnect churn.
	wg.Add(1)
	go func() {
		defer wg.Done()
		markReady := sync.OnceFunc(readyWG.Done)
		defer markReady()
		for !stopped.Load() {
			mCtx, mCancel := context.WithTimeout(workCtx, 2*time.Minute)
			st, err := rs.client.OpenStream(mCtx, control.MethodMountServe, control.MountServeRequest{
				Target: "/mnt/race-churn",
				Label:  "race-churn",
			})
			if err == nil {
				var resp control.MountServeResponse
				err = st.WaitResponse(mCtx, &resp)
				st.Close()
			}
			mCancel()
			if err == nil {
				mountSuccesses.Add(1)
				markReady()
			}
		}
	}()

	// Keep one mount.serve stream open across checkpoints so
	// detachRPCMountsForStop cancels handleMountServe during Checkpoint.
	var err error
	heldStream, err = rs.client.OpenStream(heldCtx, control.MethodMountServe, control.MountServeRequest{
		Target: "/mnt/race-held",
		Label:  "race-held",
	})
	if err != nil {
		t.Fatalf("OpenStream(mount.serve): %v", err)
	}
	var heldResp control.MountServeResponse
	if err := heldStream.WaitResponse(heldCtx, &heldResp); err != nil {
		t.Fatalf("WaitResponse(mount.serve): %v", err)
	}

	// Keep one kernel.log follow stream open across checkpoints so host
	// followers stay out of saved state.
	followStream, err = rs.client.OpenStream(followCtx, control.MethodKernelLog, control.KernelLogRequest{
		Follow: true,
		Tail:   4,
	})
	if err != nil {
		t.Fatalf("OpenStream(kernel.log follow): %v", err)
	}
	var initLog control.KernelLogResponse
	if err := followStream.WaitResponse(followCtx, &initLog); err != nil {
		t.Fatalf("WaitResponse(kernel.log follow): %v", err)
	}
	const followMarker = "follow-after-live-checkpoint"
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			ev, err := followStream.RecvEvent(followCtx)
			if err != nil {
				return
			}
			if ev.Type != "log" {
				continue
			}
			var rec control.KernelLogRecord
			if json.Unmarshal(ev.Data, &rec) == nil && rec.Text == followMarker {
				select {
				case followMarkerCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	readyDone := make(chan struct{})
	go func() {
		readyWG.Wait()
		close(readyDone)
	}()
	select {
	case <-readyDone:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for control workers to complete initial iteration")
	}

	for i := range 3 {
		ckptCtx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		err := rs.sb.Checkpoint(ckptCtx, CheckpointOptions{LeaveRunning: true})
		cancel()
		if err != nil {
			t.Fatalf("live Checkpoint #%d: %v", i+1, err)
		}
	}

	if v := firstLiveErr.Load(); v != nil {
		t.Fatalf("control worker failed during live checkpoints: %v", v.(error))
	}
	if opsSuccesses.Load() == 0 || fsSuccesses.Load() == 0 || mountSuccesses.Load() == 0 {
		t.Fatalf("worker success counts = (ops=%d, fs=%d, mount=%d), want all > 0",
			opsSuccesses.Load(), fsSuccesses.Load(), mountSuccesses.Load())
	}

	// Emit a live kernel log line after live checkpoints to confirm the
	// unsaved host follower still receives events.
	rs.sb.opMu.RLock()
	liveK, _, kErr := rs.sb.activeKernelNow()
	if kErr == nil {
		liveK.KernelLog().Printk(6, followMarker)
	}
	rs.sb.opMu.RUnlock()
	if kErr != nil {
		t.Fatalf("activeKernelNow: %v", kErr)
	}
	select {
	case <-followMarkerCh:
	case <-time.After(5 * time.Second):
		t.Fatal("kernel.log follow stream did not receive post-checkpoint marker")
	}

	// Stopping checkpoint triggers detachRPCMountsForStop while workers race.
	stoppingPhase.Store(true)
	stopCkptCtx, stopCkptCancel := context.WithTimeout(t.Context(), 30*time.Second)
	stopErr := rs.sb.Checkpoint(stopCkptCtx, CheckpointOptions{LeaveRunning: false})
	stopCkptCancel()

	stopWorkers()
	if stopErr != nil {
		t.Fatalf("stopping Checkpoint: %v", stopErr)
	}
}

// TestStopConcurrentWithCheckpoint verifies that MethodStop and Checkpoint
// serialize without data races.
func TestStopConcurrentWithCheckpoint(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	ckptDir := t.TempDir()

	rs := startControlTestSandbox(t, Config{
		Name:            "stop-ckpt-race",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		CheckpointDir:   ckptDir,
	})
	rs.waitStdout(t, "ready-marker", 20*time.Second)

	start := make(chan struct{})
	var (
		wg      sync.WaitGroup
		ckptErr error
		stopErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		ckptErr = rs.sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: true})
	}()
	go func() {
		defer wg.Done()
		<-start
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		zero := int64(0)
		var resp control.StopResponse
		stopErr = rs.client.Call(ctx, control.MethodStop, control.StopRequest{
			Signal:    "SIGKILL",
			TimeoutMS: &zero,
		}, &resp)
	}()
	close(start)
	wg.Wait()

	if stopErr != nil {
		t.Fatalf("MethodStop failed during concurrent live Checkpoint: %v", stopErr)
	}
	if ckptErr != nil && !errors.Is(ckptErr, ErrSandboxClosing) &&
		!strings.Contains(ckptErr.Error(), "not running") &&
		!strings.Contains(ckptErr.Error(), "exited before Checkpoint started") {
		t.Fatalf("unexpected Checkpoint error during concurrent stop: %v", ckptErr)
	}

	select {
	case <-rs.runDone:
	case <-time.After(15 * time.Second):
		t.Fatal("sandbox did not exit after concurrent stop and checkpoint")
	}
}

// TestKernelLogFollowMultiClientDisconnect verifies that disconnecting one
// kernel.log follower does not corrupt hostQueue for remaining or new
// followers and stays compatible with live checkpoints.
func TestKernelLogFollowMultiClientDisconnect(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	ckptDir := t.TempDir()

	rs := startControlTestSandbox(t, Config{
		Name:            "klog-multi-follow",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		CheckpointDir:   ckptDir,
	})
	rs.waitStdout(t, "ready-marker", 20*time.Second)

	openFollower := func(name string) (<-chan string, func()) {
		t.Helper()
		fCtx, fCancel := context.WithCancel(t.Context())
		st, err := rs.client.OpenStream(fCtx, control.MethodKernelLog, control.KernelLogRequest{
			Follow: true,
			Tail:   1,
		})
		if err != nil {
			fCancel()
			t.Fatalf("OpenStream(%s): %v", name, err)
		}
		var initResp control.KernelLogResponse
		if err := st.WaitResponse(fCtx, &initResp); err != nil {
			fCancel()
			st.Close()
			t.Fatalf("WaitResponse(%s): %v", name, err)
		}
		lines := make(chan string, 16)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				ev, err := st.RecvEvent(fCtx)
				if err != nil {
					return
				}
				if ev.Type != "log" {
					continue
				}
				var rec control.KernelLogRecord
				if json.Unmarshal(ev.Data, &rec) == nil {
					select {
					case lines <- rec.Text:
					default:
					}
				}
			}
		}()
		cleanup := func() {
			fCancel()
			st.Close()
			<-done
		}
		return lines, cleanup
	}

	waitForLine := func(name string, ch <-chan string, want string) {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case got := <-ch:
				if got == want {
					return
				}
			case <-timer.C:
				t.Fatalf("follower %s timed out waiting for %q", name, want)
			}
		}
	}

	emitLine := func(text string) {
		t.Helper()
		rs.sb.opMu.RLock()
		defer rs.sb.opMu.RUnlock()
		liveK, _, err := rs.sb.activeKernelNow()
		if err != nil {
			t.Fatalf("activeKernelNow: %v", err)
		}
		liveK.KernelLog().Printk(6, text)
	}

	linesA, closeA := openFollower("A")
	defer closeA()
	linesB, closeB := openFollower("B")
	defer closeB()

	emitLine("multi-follow-init")
	waitForLine("A", linesA, "multi-follow-init")
	waitForLine("B", linesB, "multi-follow-init")

	// Disconnect follower B, emit a wake line, then add follower C.
	closeB()
	emitLine("multi-follow-after-b-close")
	waitForLine("A", linesA, "multi-follow-after-b-close")

	linesC, closeC := openFollower("C")
	defer closeC()

	ckptCtx, ckptCancel := context.WithTimeout(t.Context(), 30*time.Second)
	err := rs.sb.Checkpoint(ckptCtx, CheckpointOptions{LeaveRunning: true})
	ckptCancel()
	if err != nil {
		t.Fatalf("live Checkpoint with active followers: %v", err)
	}

	emitLine("multi-follow-final")
	waitForLine("A", linesA, "multi-follow-final")
	waitForLine("C", linesC, "multi-follow-final")
}

// TestFSImportReadOnlyMultiChunk verifies that fs.import writes and overwrites
// multi-chunk read-only regular files on hostfs and restores mode 0444.
func TestFSImportReadOnlyMultiChunk(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	hostDir := t.TempDir()
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(hostDir, "readonly.bin"), 0o644)
	})

	mount := Mount{
		Kind:      MountBind,
		HostPath:  hostDir,
		GuestPath: "/mnt/host",
	}
	if runtime.GOOS != "windows" {
		mount.PermMode = HostPermHost
	}

	rs := startControlTestSandbox(t, Config{
		Name:            "fs-import-ro-chunk",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		Mounts:          []Mount{mount},
	})
	rs.waitStdout(t, "ready-marker", 20*time.Second)

	importAndVerify := func(tag byte, wantModTime time.Time) {
		t.Helper()
		payload := bytes.Repeat([]byte{tag}, 128<<10)
		tarData := buildImportTar(t, "readonly.bin", 0o444, wantModTime, payload)

		callCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		impSt, err := rs.client.OpenStream(callCtx, control.MethodFSImport, control.FSImportRequest{
			DestPath: "/mnt/host",
			Archive:  true,
		})
		if err != nil {
			t.Fatalf("OpenStream(fs.import): %v", err)
		}
		cw := impSt.ChannelWriter(callCtx, control.ChannelGeneric, false)
		if _, err := cw.Write(tarData); err != nil {
			impSt.Close()
			t.Fatalf("fs.import Write: %v", err)
		}
		if err := cw.Close(); err != nil {
			impSt.Close()
			t.Fatalf("fs.import Close writer: %v", err)
		}
		var impResp control.FSImportResponse
		if err := impSt.WaitResponse(callCtx, &impResp); err != nil {
			impSt.Close()
			t.Fatalf("fs.import WaitResponse: %v", err)
		}
		impSt.Close()
		if impResp.FilesWritten != 1 || impResp.BytesWritten != int64(len(payload)) {
			t.Fatalf("fs.import response = %+v, want files=1 bytes=%d", impResp, len(payload))
		}

		var st control.FSStatResponse
		if err := rs.client.Call(callCtx, control.MethodFSStat, control.FSStatRequest{
			Path: "/mnt/host/readonly.bin",
		}, &st); err != nil {
			t.Fatalf("fs.stat: %v", err)
		}
		if !st.Exists || st.Size != int64(len(payload)) || st.Mode&0o7777 != 0o444 {
			t.Fatalf("fs.stat = %+v, want exists size=%d mode=0444", st, len(payload))
		}
		if st.MtimeNanos != wantModTime.UnixNano() {
			t.Fatalf("fs.stat mtime = %d, want %d", st.MtimeNanos, wantModTime.UnixNano())
		}

		expSt, err := rs.client.OpenStream(callCtx, control.MethodFSExport, control.FSExportRequest{
			Path: "/mnt/host/readonly.bin",
		})
		if err != nil {
			t.Fatalf("OpenStream(fs.export): %v", err)
		}
		defer expSt.Close()
		var expResp control.FSExportResponse
		if err := expSt.WaitResponse(callCtx, &expResp); err != nil {
			t.Fatalf("fs.export WaitResponse: %v", err)
		}
		tr := tar.NewReader(expSt.ChannelReader(callCtx, control.ChannelGeneric))
		hdr, err := tr.Next()
		if err != nil {
			t.Fatalf("export tar Next: %v", err)
		}
		got, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("export tar ReadAll: %v", err)
		}
		if hdr.Name != "readonly.bin" || !bytes.Equal(got, payload) {
			t.Fatalf("exported entry name=%q len=%d does not match imported payload", hdr.Name, len(got))
		}
	}

	importAndVerify('A', time.Unix(1700000100, 0))
	importAndVerify('B', time.Unix(1700000200, 0))
}
