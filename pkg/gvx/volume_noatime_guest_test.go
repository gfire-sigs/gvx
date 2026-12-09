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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

const noAtimeGuestSource = `package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	atFDCWD           = -100
	atSymlinkNoFollow = 0x100
	pastSec           = 1_000_000
	explicitSec       = 2_000_000
)

func setTimes(p string, atimeSec, mtimeSec int64) error {
	bp, err := syscall.BytePtrFromString(p)
	if err != nil {
		return err
	}
	ts := [2]syscall.Timespec{
		{Sec: atimeSec, Nsec: 0},
		{Sec: mtimeSec, Nsec: 0},
	}
	dirfd := atFDCWD
	_, _, errno := syscall.Syscall6(
		syscall.SYS_UTIMENSAT,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(bp)),
		uintptr(unsafe.Pointer(&ts[0])),
		uintptr(atSymlinkNoFollow),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func lstatTimes(p string) (atime, mtime, ctime int64, err error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return 0, 0, 0, err
	}
	return st.Atim.Sec, st.Mtim.Sec, st.Ctim.Sec, nil
}

func seedTree(dir string) error {
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("hello"), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "d"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "d", "child"), []byte("x"), 0o644); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, "s"))
	if err := os.Symlink("f", filepath.Join(dir, "s")); err != nil {
		return err
	}
	for _, name := range []string{"f", "d", "s"} {
		if err := setTimes(filepath.Join(dir, name), pastSec, pastSec); err != nil {
			return err
		}
	}
	return nil
}

func readTree(dir string) (string, error) {
	if data, err := os.ReadFile(filepath.Join(dir, "f")); err != nil || string(data) != "hello" {
		return "", fmt.Errorf("read %s/f = (%q, %v)", dir, string(data), err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "d"))
	if err != nil || len(entries) != 1 || entries[0].Name() != "child" {
		return "", fmt.Errorf("readdir %s/d = (%v, %v)", dir, entries, err)
	}
	link, err := os.Readlink(filepath.Join(dir, "s"))
	if err != nil || link != "f" {
		return "", fmt.Errorf("readlink %s/s = (%q, %v)", dir, link, err)
	}
	fa, _, _, err := lstatTimes(filepath.Join(dir, "f"))
	if err != nil {
		return "", err
	}
	da, _, _, err := lstatTimes(filepath.Join(dir, "d"))
	if err != nil {
		return "", err
	}
	sa, _, _, err := lstatTimes(filepath.Join(dir, "s"))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("f=%d d=%d s=%d", fa, da, sa), nil
}

func printMountLine(target string) error {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[1] == target {
			fmt.Printf("MOUNT %s %s\n", target, fields[3])
			return nil
		}
	}
	return fmt.Errorf("mount %s not found", target)
}

func runOneShot() error {
	for _, target := range []string{"/plain", "/quiet", "/ro-plain", "/ro-quiet"} {
		if err := printMountLine(target); err != nil {
			return err
		}
	}
	if err := seedTree("/plain"); err != nil {
		return fmt.Errorf("seed /plain: %w", err)
	}
	if err := seedTree("/quiet"); err != nil {
		return fmt.Errorf("seed /quiet: %w", err)
	}
	plainRes, err := readTree("/plain")
	if err != nil {
		return err
	}
	quietRes, err := readTree("/quiet")
	if err != nil {
		return err
	}
	fmt.Printf("PLAIN %s\n", plainRes)
	fmt.Printf("QUIET %s\n", quietRes)

	// Verify writes update mtime and ctime while leaving atime untouched.
	f, err := os.OpenFile("/quiet/f", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt([]byte("H"), 0); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Close()
	fa, fm, fc, err := lstatTimes("/quiet/f")
	if err != nil {
		return err
	}
	fmt.Printf("WRITE a=%d m=%d c=%d\n", fa, fm, fc)

	// Verify explicit utimensat still updates atime under noatime.
	if err := setTimes("/quiet/f", explicitSec, pastSec); err != nil {
		return err
	}
	fa, _, _, err = lstatTimes("/quiet/f")
	if err != nil {
		return err
	}
	fmt.Printf("EXPLICIT a=%d\n", fa)

	// Verify MS_REMOUNT toggles noatime off and back on.
	if err := os.WriteFile("/quiet/f", []byte("hello"), 0o644); err != nil {
		return err
	}
	for _, name := range []string{"f", "d", "s"} {
		if err := setTimes(filepath.Join("/quiet", name), pastSec, pastSec); err != nil {
			return err
		}
	}
	if err := syscall.Mount("", "/quiet", "", syscall.MS_REMOUNT, ""); err != nil {
		return fmt.Errorf("remount atime: %w", err)
	}
	remountOffRes, err := readTree("/quiet")
	if err != nil {
		return err
	}
	fmt.Printf("REMOUNT_ATIME %s\n", remountOffRes)

	for _, name := range []string{"f", "d", "s"} {
		if err := setTimes(filepath.Join("/quiet", name), pastSec, pastSec); err != nil {
			return err
		}
	}
	if err := syscall.Mount("", "/quiet", "", syscall.MS_REMOUNT|syscall.MS_NOATIME, ""); err != nil {
		return fmt.Errorf("remount noatime: %w", err)
	}
	remountOnRes, err := readTree("/quiet")
	if err != nil {
		return err
	}
	fmt.Printf("REMOUNT_NOATIME %s\n", remountOnRes)
	return nil
}

func runServer() error {
	fmt.Println("READY")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		var err error
		switch fields[0] {
		case "seed":
			err = seedTree(fields[1])
			if err == nil {
				fmt.Printf("SEEDED %s\n", fields[1])
			}
		case "read":
			var res string
			res, err = readTree(fields[1])
			if err == nil {
				fmt.Printf("READ %s %s\n", fields[1], res)
			}
		case "mount":
			err = printMountLine(fields[1])
		case "remount-atime":
			err = syscall.Mount("", fields[1], "", syscall.MS_REMOUNT, "")
			if err == nil {
				fmt.Printf("REMOUNTED %s\n", fields[1])
			}
		case "quit":
			return nil
		default:
			err = fmt.Errorf("unknown command %q", fields[0])
		}
		if err != nil {
			fmt.Printf("ERR %v\n", err)
		}
	}
	return sc.Err()
}

func main() {
	var err error
	if os.Getenv("NOATIME_MODE") == "server" {
		err = runServer()
	} else {
		err = runOneShot()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "guest error: %v\n", err)
		os.Exit(1)
	}
}
`

var (
	noAtimeGuestOnce sync.Once
	noAtimeGuestELF  []byte
	noAtimeGuestErr  error
)

func buildNoAtimeGuestELF(t *testing.T) []byte {
	t.Helper()
	noAtimeGuestOnce.Do(func() {
		dir, err := os.MkdirTemp("", "gvx-noatime-guest-*")
		if err != nil {
			noAtimeGuestErr = err
			return
		}
		defer os.RemoveAll(dir)
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module noatimeguest\n\ngo 1.24\n"), 0o600); err != nil {
			noAtimeGuestErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(noAtimeGuestSource), 0o600); err != nil {
			noAtimeGuestErr = err
			return
		}
		outPath := filepath.Join(dir, "guest")
		goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
		if runtime.GOOS == "windows" {
			goBin += ".exe"
		}
		if _, err := os.Stat(goBin); err != nil {
			goBin = "go"
		}
		cmd := exec.Command(goBin, "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := cmd.CombinedOutput(); err != nil {
			noAtimeGuestErr = errors.New(string(out) + ": " + err.Error())
			return
		}
		noAtimeGuestELF, noAtimeGuestErr = os.ReadFile(outPath)
	})
	if noAtimeGuestErr != nil {
		t.Fatalf("build noatime guest ELF: %v", noAtimeGuestErr)
	}
	return noAtimeGuestELF
}

func parseGuestMountLine(t *testing.T, stdout, target string) []string {
	t.Helper()
	prefix := "MOUNT " + target + " "
	sc := bufio.NewScanner(strings.NewReader(stdout))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, prefix) {
			return strings.Split(strings.TrimPrefix(line, prefix), ",")
		}
	}
	t.Fatalf("missing %q line in stdout:\n%s", prefix, stdout)
	return nil
}

func parseGuestTreeAtimes(t *testing.T, stdout, prefix string) (fAtime, dAtime, sAtime int64) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(stdout))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, prefix+" ") {
			continue
		}
		var fa, da, sa int64
		rest := strings.TrimPrefix(line, prefix+" ")
		if _, err := parseThreeInt64s(rest, &fa, &da, &sa); err != nil {
			t.Fatalf("parse %q line %q: %v", prefix, line, err)
		}
		return fa, da, sa
	}
	t.Fatalf("missing %q line in stdout:\n%s", prefix, stdout)
	return 0, 0, 0
}

func parseThreeInt64s(s string, a, b, c *int64) (int, error) {
	var ka, kb, kc string
	fields := strings.Fields(s)
	if len(fields) != 3 {
		return 0, errors.New("want 3 key=value fields")
	}
	for i, dst := range []*int64{a, b, c} {
		k, v, ok := strings.Cut(fields[i], "=")
		if !ok {
			return i, errors.New("missing =")
		}
		switch i {
		case 0:
			ka = k
		case 1:
			kb = k
		case 2:
			kc = k
		}
		if err := json.Unmarshal([]byte(v), dst); err != nil {
			return i, err
		}
	}
	if ka == "" || kb == "" || kc == "" {
		return 0, errors.New("empty key")
	}
	return 3, nil
}

// TestSandboxVolumeNoAtimeInGuest verifies real atime behavior, shared RO
// mounts with mixed NoAtime flags, writes, explicit utimensat, and MS_REMOUNT
// inside a cross-platform guest sandbox.
func TestSandboxVolumeNoAtimeInGuest(t *testing.T) {
	cacheDir := t.TempDir()
	images := t.TempDir()
	guestELF := buildNoAtimeGuestELF(t)

	sharedImg := filepath.Join(images, "shared.ext4")
	seedExt4VolumeFile(t, cacheDir, sharedImg, "/shared/seed.txt", "ok\n")

	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.ELFBytes = guestELF
	cfg.Mounts = []Mount{
		{Kind: MountVolume, ImagePath: filepath.Join(images, "plain.ext4"), GuestPath: "/plain"},
		{Kind: MountVolume, ImagePath: filepath.Join(images, "quiet.ext4"), GuestPath: "/quiet", NoAtime: true},
		{Kind: MountVolume, ImagePath: sharedImg, GuestPath: "/ro-plain", ReadOnly: true, NoAtime: false},
		{Kind: MountVolume, ImagePath: sharedImg, GuestPath: "/ro-quiet", ReadOnly: true, NoAtime: true},
	}
	var stdout, stderr bytes.Buffer
	cfg.Stdout = &stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	code, runErr := sb.Run(context.Background())
	closeErr := sb.Close()
	if runErr != nil || closeErr != nil || code != 0 {
		t.Fatalf("Run=(%d, %v) Close=%v stdout=%q stderr=%q", code, runErr, closeErr, stdout.String(), stderr.String())
	}

	out := stdout.String()
	for target, wantNoAtime := range map[string]bool{
		"/plain":    false,
		"/quiet":    true,
		"/ro-plain": false,
		"/ro-quiet": true,
	} {
		opts := parseGuestMountLine(t, out, target)
		if got := slices.Contains(opts, "noatime"); got != wantNoAtime {
			t.Errorf("mount %s noatime = %v, want %v (opts=%v)", target, got, wantNoAtime, opts)
		}
		if strings.HasPrefix(target, "/ro-") && !slices.Contains(opts, "ro") {
			t.Errorf("mount %s missing ro option (opts=%v)", target, opts)
		}
	}

	const past = 1_000_000
	const explicit = 2_000_000

	pf, pd, ps := parseGuestTreeAtimes(t, out, "PLAIN")
	if pf <= past || pd <= past || ps <= past {
		t.Errorf("/plain atimes after reads = (%d, %d, %d), want all > %d", pf, pd, ps, past)
	}
	qf, qd, qs := parseGuestTreeAtimes(t, out, "QUIET")
	if qf != past || qd != past || qs != past {
		t.Errorf("/quiet atimes after reads = (%d, %d, %d), want all == %d", qf, qd, qs, past)
	}

	wa, wm, wc := parseGuestTreeAtimes(t, out, "WRITE")
	if wa != past || wm <= past || wc <= past {
		t.Errorf("/quiet write times = (a=%d, m=%d, c=%d), want a==%d and m,c>%d", wa, wm, wc, past, past)
	}
	if want := fmt.Sprintf("EXPLICIT a=%d", explicit); !strings.Contains(out, want) {
		t.Errorf("explicit utimensat under noatime failed; want %q in stdout:\n%s", want, out)
	}

	rf, rd, rs := parseGuestTreeAtimes(t, out, "REMOUNT_ATIME")
	if rf <= past || rd <= past || rs <= past {
		t.Errorf("after MS_REMOUNT without noatime: atimes = (%d, %d, %d), want all > %d", rf, rd, rs, past)
	}
	af, ad, as := parseGuestTreeAtimes(t, out, "REMOUNT_NOATIME")
	if af != past || ad != past || as != past {
		t.Errorf("after MS_REMOUNT|MS_NOATIME: atimes = (%d, %d, %d), want all == %d", af, ad, as, past)
	}
}

// TestCheckpointRestoreAndControlVolumeNoAtime verifies checkpoint/restore
// manifest enforcement, live MS_REMOUNT synchronization before checkpoint, and
// control RPC mount.list and mount.add parity for NoAtime.
func TestCheckpointRestoreAndControlVolumeNoAtime(t *testing.T) {
	cacheDir := t.TempDir()
	images := t.TempDir()
	ckptDir := filepath.Join(t.TempDir(), "ckpt")
	guestELF := buildNoAtimeGuestELF(t)

	plainImg := filepath.Join(images, "plain.ext4")
	quietImg := filepath.Join(images, "quiet.ext4")
	baseCfg := Config{
		OCICacheDir:   cacheDir,
		ELFBytes:      guestELF,
		Envv:          []string{"NOATIME_MODE=server"},
		CheckpointDir: ckptDir,
		Mounts: []Mount{
			{Kind: MountVolume, ImagePath: plainImg, GuestPath: "/plain", NoAtime: false},
			{Kind: MountVolume, ImagePath: quietImg, GuestPath: "/quiet", NoAtime: true},
		},
	}

	rs := startControlTestSandbox(t, baseCfg)
	rs.waitStdout(t, "READY", 30*time.Second)

	callRPC := func(client *control.Client, method string, params, resp any, fds ...int) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return client.Call(ctx, method, params, resp, fds...)
	}
	runCheckpoint := func(sb *Sandbox) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false})
	}

	// Verify mount.list and sandbox.inspect report NoAtime accurately.
	var listResp control.MountListResponse
	if err := callRPC(rs.client, control.MethodMountList, nil, &listResp); err != nil {
		t.Fatalf("mount.list: %v", err)
	}
	found := make(map[string]bool)
	for _, m := range listResp.Mounts {
		if m.Target == "/plain" || m.Target == "/quiet" {
			found[m.Target] = m.NoAtime
		}
	}
	if len(found) != 2 || found["/plain"] || !found["/quiet"] {
		t.Fatalf("mount.list NoAtime map = %v, want /plain=false /quiet=true", found)
	}
	var inspectResp control.InspectResponse
	if err := callRPC(rs.client, control.MethodInspect, nil, &inspectResp); err != nil {
		t.Fatalf("sandbox.inspect: %v", err)
	}
	inspectFound := make(map[string]bool)
	for _, m := range inspectResp.Mounts {
		if m.Target == "/plain" || m.Target == "/quiet" {
			inspectFound[m.Target] = m.NoAtime
		}
	}
	if len(inspectFound) != 2 || inspectFound["/plain"] || !inspectFound["/quiet"] {
		t.Fatalf("sandbox.inspect NoAtime map = %v, want /plain=false /quiet=true", inspectFound)
	}

	// Verify mount.add rejects NoAtime on non-volume types.
	var dummy control.MountInfo
	if err := callRPC(rs.client, control.MethodMountAdd, control.MountAddRequest{
		Type:    "tmpfs",
		Target:  "/bad-tmpfs",
		NoAtime: true,
	}, &dummy); err == nil || !strings.Contains(err.Error(), "noatime") {
		t.Fatalf("mount.add(tmpfs, noatime) = %v, want error naming noatime", err)
	}

	// On POSIX, verify live volume attach via SCM_RIGHTS honors NoAtime and
	// can then be unmounted cleanly before checkpoint.
	if runtime.GOOS != "windows" {
		dynImg := filepath.Join(images, "dyn.ext4")
		seedExt4VolumeFile(t, cacheDir, dynImg, "/dyn/init.txt", "x\n")
		df, err := os.OpenFile(dynImg, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open dyn.ext4: %v", err)
		}
		var addInfo control.MountInfo
		addErr := callRPC(rs.client, control.MethodMountAdd, control.MountAddRequest{
			Type:    "volume",
			Source:  dynImg,
			Target:  "/dyn",
			NoAtime: true,
		}, &addInfo, int(df.Fd()))
		_ = df.Close()
		if addErr != nil {
			t.Fatalf("mount.add(volume, noatime): %v", addErr)
		}
		if !addInfo.NoAtime || addInfo.Type != "ext4lite" {
			t.Fatalf("mount.add reply = %+v, want ext4lite with NoAtime=true", addInfo)
		}
		rs.writeStdin(t, "mount /dyn\n", 10*time.Second)
		rs.waitStdout(t, "MOUNT /dyn ", 30*time.Second)
		if opts := parseGuestMountLine(t, rs.stdout.String(), "/dyn"); !slices.Contains(opts, "noatime") {
			t.Fatalf("dynamically attached /dyn opts = %v, want noatime", opts)
		}
		if err := callRPC(rs.client, control.MethodMountRemove, control.MountRemoveRequest{Target: "/dyn"}, nil); err != nil {
			t.Fatalf("mount.remove(/dyn): %v", err)
		}
	}

	// Seed /quiet with past atime, then checkpoint and stop.
	rs.writeStdin(t, "seed /quiet\n", 10*time.Second)
	rs.waitStdout(t, "SEEDED /quiet", 30*time.Second)
	if err := runCheckpoint(rs.sb); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	<-rs.runDone
	_ = rs.client.Close()
	_ = rs.stdinW.Close()
	rs.cancel()
	// Close the checkpointed sandbox completely before Restore so
	// single-partition hypervisors (WHPX) release their partition first.
	if err := rs.sb.Close(); err != nil {
		t.Fatalf("close first sandbox before restore: %v", err)
	}

	manifest, err := readAndParseManifest(ckptDir)
	if err != nil {
		t.Fatalf("readAndParseManifest: %v", err)
	}
	manifestNoAtime := make(map[string]bool)
	for _, mm := range manifest.Mounts {
		manifestNoAtime[mm.GuestPath] = mm.NoAtime
	}
	if manifestNoAtime["/plain"] || !manifestNoAtime["/quiet"] {
		t.Fatalf("manifest NoAtime = %v, want /plain=false /quiet=true", manifestNoAtime)
	}

	// Restore with mismatched NoAtime in either direction fails with ErrCheckpointManifest.
	for _, tc := range []struct {
		name         string
		plainNoAtime bool
		quietNoAtime bool
	}{
		{"drop noatime on /quiet", false, false},
		{"add noatime on /plain", true, true},
	} {
		t.Run("mismatch/"+tc.name, func(t *testing.T) {
			badCfg := newCheckpointTestConfig(t, cacheDir)
			badCfg.ELFBytes = guestELF
			badCfg.Envv = []string{"NOATIME_MODE=server"}
			badCfg.Mounts = []Mount{
				{Kind: MountVolume, ImagePath: plainImg, GuestPath: "/plain", NoAtime: tc.plainNoAtime},
				{Kind: MountVolume, ImagePath: quietImg, GuestPath: "/quiet", NoAtime: tc.quietNoAtime},
			}
			sb, err := Restore(context.Background(), badCfg, RestoreOptions{Dir: ckptDir})
			if sb != nil {
				_ = sb.Close()
			}
			if !errors.Is(err, ErrCheckpointManifest) {
				t.Fatalf("Restore(%s) = %v, want ErrCheckpointManifest", tc.name, err)
			}
		})
	}

	// Restore with matching NoAtime preserves /proc/mounts and real atime behavior.
	ckptDir2 := filepath.Join(t.TempDir(), "ckpt-remount")
	restoredCfg := Config{
		OCICacheDir:   cacheDir,
		ELFBytes:      guestELF,
		Envv:          []string{"NOATIME_MODE=server"},
		CheckpointDir: ckptDir2,
		Mounts: []Mount{
			{Kind: MountVolume, ImagePath: plainImg, GuestPath: "/plain", NoAtime: false},
			{Kind: MountVolume, ImagePath: quietImg, GuestPath: "/quiet", NoAtime: true},
		},
	}
	rs2, rawCleanup2 := startRestoredControlSandbox(t, restoredCfg, ckptDir)
	cleanup2 := sync.OnceFunc(rawCleanup2)
	defer cleanup2()

	rs2.writeStdin(t, "mount /quiet\n", 10*time.Second)
	rs2.waitStdout(t, "MOUNT /quiet ", 30*time.Second)
	if opts := parseGuestMountLine(t, rs2.stdout.String(), "/quiet"); !slices.Contains(opts, "noatime") {
		t.Fatalf("restored /quiet opts = %v, want noatime", opts)
	}
	rs2.writeStdin(t, "read /quiet\n", 10*time.Second)
	rs2.waitStdout(t, "READ /quiet ", 30*time.Second)
	qf, qd, qs := parseGuestTreeAtimes(t, rs2.stdout.String(), "READ /quiet")
	if qf != 1_000_000 || qd != 1_000_000 || qs != 1_000_000 {
		t.Fatalf("restored /quiet atimes after reads = (%d, %d, %d), want all 1000000", qf, qd, qs)
	}

	// Clear MS_NOATIME via in-guest MS_REMOUNT, then verify live mount.list
	// and a subsequent checkpoint manifest reflect noatime=false.
	rs2.writeStdin(t, "remount-atime /quiet\n", 10*time.Second)
	rs2.waitStdout(t, "REMOUNTED /quiet", 30*time.Second)

	var listAfter control.MountListResponse
	if err := callRPC(rs2.client, control.MethodMountList, nil, &listAfter); err != nil {
		t.Fatalf("mount.list after remount: %v", err)
	}
	sawQuietAfter := false
	for _, m := range listAfter.Mounts {
		if m.Target == "/quiet" {
			sawQuietAfter = true
			if m.NoAtime {
				t.Fatalf("mount.list after in-guest MS_REMOUNT still reports NoAtime=true")
			}
		}
	}
	if !sawQuietAfter {
		t.Fatalf("mount.list after remount missing /quiet: %+v", listAfter.Mounts)
	}

	if err := runCheckpoint(rs2.sb); err != nil {
		t.Fatalf("second Checkpoint after remount: %v", err)
	}
	<-rs2.runDone
	cleanup2()

	manifest2, err := readAndParseManifest(ckptDir2)
	if err != nil {
		t.Fatalf("readAndParseManifest(ckptDir2): %v", err)
	}
	sawManifestQuiet := false
	for _, mm := range manifest2.Mounts {
		if mm.GuestPath == "/quiet" {
			sawManifestQuiet = true
			if mm.NoAtime {
				t.Fatalf("manifest after in-guest remount-atime recorded NoAtime=true, want false")
			}
		}
	}
	if !sawManifestQuiet {
		t.Fatalf("manifest after remount missing /quiet: %+v", manifest2.Mounts)
	}

	// Restoring ckptDir2 with NoAtime=true must fail, while NoAtime=false succeeds.
	badCfg2 := newCheckpointTestConfig(t, cacheDir)
	badCfg2.ELFBytes = guestELF
	badCfg2.Envv = []string{"NOATIME_MODE=server"}
	badCfg2.Mounts = []Mount{
		{Kind: MountVolume, ImagePath: plainImg, GuestPath: "/plain", NoAtime: false},
		{Kind: MountVolume, ImagePath: quietImg, GuestPath: "/quiet", NoAtime: true},
	}
	sbBad, err := Restore(context.Background(), badCfg2, RestoreOptions{Dir: ckptDir2})
	if sbBad != nil {
		_ = sbBad.Close()
	}
	if !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("Restore(ckptDir2, NoAtime=true) = %v, want ErrCheckpointManifest", err)
	}

	goodCfg2 := Config{
		OCICacheDir: cacheDir,
		ELFBytes:    guestELF,
		Envv:        []string{"NOATIME_MODE=server"},
		Mounts: []Mount{
			{Kind: MountVolume, ImagePath: plainImg, GuestPath: "/plain", NoAtime: false},
			{Kind: MountVolume, ImagePath: quietImg, GuestPath: "/quiet", NoAtime: false},
		},
	}
	rs3, cleanup3 := startRestoredControlSandbox(t, goodCfg2, ckptDir2)
	defer cleanup3()
	rs3.writeStdin(t, "read /quiet\n", 10*time.Second)
	rs3.waitStdout(t, "READ /quiet ", 30*time.Second)
	rf, rd, rlink := parseGuestTreeAtimes(t, rs3.stdout.String(), "READ /quiet")
	if rf <= 1_000_000 || rd <= 1_000_000 || rlink <= 1_000_000 {
		t.Fatalf("restored post-remount /quiet atimes = (%d, %d, %d), want all > 1000000", rf, rd, rlink)
	}
	rs3.writeStdin(t, "quit\n", 10*time.Second)
}
