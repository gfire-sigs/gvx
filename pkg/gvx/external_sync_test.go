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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/outputgate"
)

func TestParseMountSyncOption(t *testing.T) {
	for _, c := range []struct {
		spec    string
		want    bool
		wantErr string
	}{
		{spec: "type=volume,src=data,dst=/data,sync=external", want: true},
		{spec: "type=volume,src=data,dst=/data,sync=EXTERNAL", want: true},
		{spec: "type=volume,src=data,dst=/data,sync=host"},
		{spec: "type=volume,src=data,dst=/data"},
		{spec: "type=volume,src=data,dst=/data,sync=fast", wantErr: "bad value for sync"},
		{spec: "type=volume,src=data,dst=/data,sync", wantErr: "bad value for sync"},
		{spec: "type=volume,src=data,dst=/data,sync=external,sync=host", wantErr: "duplicate sync option"},
	} {
		m, err := ParseMount(c.spec)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("ParseMount(%q) error = %v, want %q", c.spec, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseMount(%q): %v", c.spec, err)
			continue
		}
		if m.ExternalSync != c.want {
			t.Errorf("ParseMount(%q).ExternalSync = %v, want %v", c.spec, m.ExternalSync, c.want)
		}
	}
}

func TestMountValidateExternalSync(t *testing.T) {
	ok := Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/data", ExternalSync: true}
	if err := ok.validate(); err != nil {
		t.Fatalf("validate of a volume with ExternalSync: %v", err)
	}
	for name, m := range map[string]Mount{
		"bind":      {Kind: MountBind, HostPath: t.TempDir(), GuestPath: "/data", ExternalSync: true},
		"tmpfs":     {Kind: MountTmpfs, GuestPath: "/data", ExternalSync: true},
		"hostfs":    {Kind: MountVolume, VolumeName: "data", GuestPath: "/data", Driver: DriverHostfs, ExternalSync: true},
		"read-only": {Kind: MountVolume, VolumeName: "data", GuestPath: "/data", ReadOnly: true, ExternalSync: true},
		"ephemeral": {Kind: MountVolume, GuestPath: "/data", Ephemeral: true, ExternalSync: true},
	} {
		if err := m.validate(); err == nil || !strings.Contains(err.Error(), "ExternalSync") {
			t.Errorf("validate of a %s mount with ExternalSync = %v, want an ExternalSync error", name, err)
		}
	}
}

// TestValidateExternalSyncRejectsOutputWithoutAGate checks each way out of
// the sandbox that has no output gate. A configuration that combines one with
// an ExternalSync volume must not start.
func TestValidateExternalSyncRejectsOutputWithoutAGate(t *testing.T) {
	base := func() Config {
		return Config{
			NetworkMode: NetModeNone,
			Mounts:      []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/data", ExternalSync: true}},
		}
	}
	if err := func() error { c := base(); return c.validateExternalSync() }(); err != nil {
		t.Fatalf("the base configuration: %v", err)
	}
	// The link of every network mode has a gate.
	for _, mode := range []NetworkMode{NetModeNAT, NetModeWireGuard, NetModeLink} {
		c := base()
		c.NetworkMode = mode
		if err := c.validateExternalSync(); err != nil {
			t.Errorf("network mode %q with ExternalSync: %v", mode, err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// The frames of a control connection wait at the gate.
	withControl := base()
	withControl.ControlListener = listener
	withControl.CheckpointListener = listener
	if err := withControl.validateExternalSync(); err != nil {
		t.Errorf("a control and checkpoint listener with ExternalSync: %v", err)
	}
	// Each request of a served mount waits at the gate.
	withServe := base()
	withServe.ServeMounts = []ServeMount{{}}
	if err := withServe.validateExternalSync(); err != nil {
		t.Errorf("a served mount with ExternalSync: %v", err)
	}
	// The port forwarder and a unix forward hold what the guest sends.
	for name, change := range map[string]func(*Config){
		"published port":     func(c *Config) { c.PortForwards = []PortForward{{}} },
		"dynamic ports":      func(c *Config) { c.DynamicPorts = true },
		"dynamic port addrs": func(c *Config) { c.DynamicPortAddrs = []string{"127.0.0.1"} },
		"publish all":        func(c *Config) { c.PublishAll = true },
		"auto publish":       func(c *Config) { c.AutoPublishPorts = true },
		"unix forward":       func(c *Config) { c.UnixForwards = []UnixForward{{}} },
	} {
		c := base()
		change(&c)
		if err := c.validateExternalSync(); err != nil {
			t.Errorf("%s with ExternalSync = %v, want nil", name, err)
		}
	}
	for name, change := range map[string]func(*Config){
		"extension":         func(c *Config) { c.Extensions = []Extension{nil} },
		"volume attachment": func(c *Config) { c.AllowVolumeAttach = true },
		"bind attachment":   func(c *Config) { c.AllowBindAttach = true },
	} {
		c := base()
		change(&c)
		if err := c.validateExternalSync(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s with ExternalSync = %v, want ErrInvalidConfig", name, err)
		}
		// The same configuration without the option is not the business of
		// this check.
		c.Mounts[0].ExternalSync = false
		if err := c.validateExternalSync(); err != nil {
			t.Errorf("%s without ExternalSync = %v, want nil", name, err)
		}
	}
	for name, change := range map[string]func(*Config){
		// The changes of the guest to a host directory wait at the gate.
		"writable workspace": func(c *Config) { c.WorkspacePath = "/tmp/ws" },
		"writable bind mount": func(c *Config) {
			c.Mounts = append(c.Mounts, Mount{Kind: MountBind, HostPath: "/tmp/b", GuestPath: "/b"})
		},
		"writable hostfs volume": func(c *Config) {
			c.Mounts = append(c.Mounts, Mount{Kind: MountVolume, VolumeName: "h", GuestPath: "/h", Driver: DriverHostfs})
		},
		"read-only workspace": func(c *Config) { c.WorkspacePath, c.WorkspaceReadOnly = "/tmp/ws", true },
		"read-only bind mount": func(c *Config) {
			c.Mounts = append(c.Mounts, Mount{Kind: MountBind, HostPath: "/tmp/b", GuestPath: "/b", ReadOnly: true})
		},
		"second volume": func(c *Config) {
			c.Mounts = append(c.Mounts, Mount{Kind: MountVolume, VolumeName: "other", GuestPath: "/other"})
		},
		"tmpfs": func(c *Config) { c.Mounts = append(c.Mounts, Mount{Kind: MountTmpfs, GuestPath: "/t"}) },
	} {
		c := base()
		change(&c)
		if err := c.validateExternalSync(); err != nil {
			t.Errorf("%s with ExternalSync = %v, want nil", name, err)
		}
	}
}

func TestExternalSyncDeviceRule(t *testing.T) {
	for _, c := range []struct {
		name    string
		images  []syncImage
		wantErr bool
	}{
		{name: "one volume", images: []syncImage{{label: "a", dev: 1, hasDev: true, writable: true, external: true}}},
		{name: "two volumes on one device", images: []syncImage{
			{label: "a", dev: 1, hasDev: true, writable: true, external: true},
			{label: "b", dev: 1, hasDev: true, writable: true},
		}},
		{name: "a plain volume on another device", wantErr: true, images: []syncImage{
			{label: "a", dev: 1, hasDev: true, writable: true},
			{label: "b", dev: 2, hasDev: true, writable: true, external: true},
		}},
		{name: "two external volumes on two devices", wantErr: true, images: []syncImage{
			{label: "a", dev: 1, hasDev: true, writable: true, external: true},
			{label: "b", dev: 2, hasDev: true, writable: true, external: true},
		}},
		{name: "a read-only volume on another device", images: []syncImage{
			{label: "a", dev: 1, hasDev: true, writable: true, external: true},
			{label: "b", dev: 2, hasDev: true},
		}},
		{name: "a host without device numbers", images: []syncImage{
			{label: "a", writable: true, external: true},
			{label: "b", writable: true},
		}},
		{name: "no external volume", images: []syncImage{
			{label: "a", dev: 1, hasDev: true, writable: true},
			{label: "b", dev: 2, hasDev: true, writable: true},
		}},
	} {
		x := &externalSync{images: c.images}
		err := x.checkDevices()
		if c.wantErr && !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: checkDevices = %v, want ErrInvalidConfig", c.name, err)
		}
		if !c.wantErr && err != nil {
			t.Errorf("%s: checkDevices = %v, want nil", c.name, err)
		}
	}
}

// lockedBuffer is a host stream for the tests.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForString(t *testing.T, b *lockedBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for b.String() != want {
		if time.Now().After(deadline) {
			t.Fatalf("the host stream holds %q, want %q", b.String(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGatedWriterHoldsOutputUntilThePromiseIsDurable(t *testing.T) {
	x := &externalSync{}
	src := x.gate.NewSource("data")
	var host lockedBuffer
	w := x.writer(&host)
	if again := x.writer(&host); again != w {
		t.Fatalf("two writers for one host stream")
	}
	write := func(s string) {
		t.Helper()
		if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write(%q) = (%d, %v)", s, n, err)
		}
	}
	write("a")
	if got := host.String(); got != "a" {
		t.Fatalf("without a promise the host stream holds %q, want a", got)
	}
	src.Promised(1)
	// The gate takes a copy, so the guest can use its buffer again.
	p := []byte("b")
	if _, err := w.Write(p); err != nil {
		t.Fatal(err)
	}
	p[0] = 'X'
	write("c")
	if got := host.String(); got != "a" {
		t.Fatalf("while a promise waits the host stream holds %q, want a", got)
	}
	settled := make(chan error, 1)
	go func() { settled <- x.settle(context.Background()) }()
	select {
	case err := <-settled:
		t.Fatalf("settle returned %v while a promise waits", err)
	case <-time.After(50 * time.Millisecond):
	}
	src.Durable(1)
	if err := <-settled; err != nil {
		t.Fatalf("settle: %v", err)
	}
	if got := host.String(); got != "abc" {
		t.Fatalf("after the flush the host stream holds %q, want abc", got)
	}
	write("d")
	waitForString(t, &host, "abcd")
}

// noDeviceInfo is the file information of a host that gives no device number.
type noDeviceInfo struct{ os.FileInfo }

func (noDeviceInfo) Sys() any { return nil }

func TestExternalSyncNeedsTheDeviceOfEachImage(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	x := &externalSync{}
	if err := x.addImage("known", info, true, true); err != nil {
		t.Fatalf("addImage with a device number: %v", err)
	}
	err = x.addImage("unknown", noDeviceInfo{info}, true, true)
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Fatalf("addImage without a device number on Windows: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("addImage accepted an image without a device number, so the device rule skips it")
	}
}

// uncomparableWriter is a stream whose type has no equality.
type uncomparableWriter struct {
	lines []string
	out   *lockedBuffer
}

func (w uncomparableWriter) Write(p []byte) (int, error) { return w.out.Write(p) }

func TestGatedWriterTakesAStreamWithoutEquality(t *testing.T) {
	x := &externalSync{}
	var host lockedBuffer
	a := x.writer(uncomparableWriter{out: &host})
	b := x.writer(uncomparableWriter{out: &host})
	if a == b {
		t.Fatalf("two streams without equality share one writer")
	}
	if first, again := x.writer(&host), x.writer(&host); first != again {
		t.Fatalf("one stream got two writers, so stdout and stderr lose their order")
	}
}

// TestGatedWriterWaitEndsWhenTheRunStops fills the queue and blocks a write.
// The stop of a canceled run must end that write, because the write runs in
// host code where a signal does not reach the guest.
func TestGatedWriterWaitEndsWhenTheRunStops(t *testing.T) {
	x := &externalSync{}
	src := x.gate.NewSource("data")
	var host lockedBuffer
	w := x.writer(&host)
	src.Promised(1)
	if _, err := w.Write(bytes.Repeat([]byte("x"), stdioGateLimit)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.Write([]byte("y"))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a write to a full queue returned %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	x.stop()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("the write after the stop = %v, want io.ErrClosedPipe", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the write still waits after the stop")
	}
	if _, err := w.Write([]byte("z")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("a write after the stop = %v, want io.ErrClosedPipe", err)
	}
	src.Durable(1)
	if got := host.String(); got != "" {
		t.Fatalf("the host stream holds %d bytes after the stop, want nothing", len(got))
	}
}

func TestGatedWriterWaitsWhenTheQueueIsFull(t *testing.T) {
	x := &externalSync{}
	src := x.gate.NewSource("data")
	var host lockedBuffer
	w := x.writer(&host)
	src.Promised(1)
	big := bytes.Repeat([]byte("x"), stdioGateLimit)
	if _, err := w.Write(big); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.Write([]byte("y"))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a write to a full queue returned %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	src.Durable(1)
	if err := <-done; err != nil {
		t.Fatalf("the write after the flush: %v", err)
	}
	if err := x.settle(context.Background()); err != nil {
		t.Fatalf("settle: %v", err)
	}
	if got := host.String(); len(got) != stdioGateLimit+1 || got[len(got)-1] != 'y' {
		t.Fatalf("the host stream holds %d bytes, want %d with y at the end", len(got), stdioGateLimit+1)
	}
}

func TestGatedWriterDropsOutputAfterALostChange(t *testing.T) {
	x := &externalSync{}
	lostCh := make(chan struct{})
	x.gate.OnFailure(func(err error) {
		x.lost.Store(&err)
		close(lostCh)
	})
	src := x.gate.NewSource("data")
	var host lockedBuffer
	w := x.writer(&host)
	src.Promised(1)
	if _, err := w.Write([]byte("held")); err != nil {
		t.Fatal(err)
	}
	flushErr := errors.New("flush failed")
	src.Failed(flushErr)
	<-lostCh
	err := x.settle(context.Background())
	if !errors.Is(err, ErrDurabilityLost) || !errors.Is(err, flushErr) {
		t.Fatalf("settle after a lost change = %v, want ErrDurabilityLost with the flush error", err)
	}
	if _, err := w.Write([]byte("later")); !errors.Is(err, ErrDurabilityLost) {
		t.Fatalf("a write after a lost change = %v, want ErrDurabilityLost", err)
	}
	if got := host.String(); got != "" {
		t.Fatalf("the host stream holds %q after a lost change, want nothing", got)
	}
}

func TestSettleEndsWithTheContext(t *testing.T) {
	x := &externalSync{}
	src := x.gate.NewSource("data")
	var host lockedBuffer
	w := x.writer(&host)
	src.Promised(1)
	if _, err := w.Write([]byte("held")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A canceled run is not a lost change. The caller reports the cancel.
	if err := x.settle(ctx); err != nil {
		t.Fatalf("settle with a canceled context = %v, want nil", err)
	}
	// The held output must not leave after the run returned.
	src.Durable(1)
	if err := x.gate.Err(); !errors.Is(err, outputgate.ErrClosed) {
		t.Fatalf("the gate after a canceled settle = %v, want ErrClosed", err)
	}
	if got := host.String(); got != "" {
		t.Fatalf("the host stream holds %q after a canceled run, want nothing", got)
	}
}

// TestSettleFlushesTheLinkGate makes sure that the exit status waits for the
// packets that the gate of eth0 holds.
func TestSettleFlushesTheLinkGate(t *testing.T) {
	x := &externalSync{}
	src := x.gate.NewSource("data")
	calls := 0
	idleAtFlush := false
	x.flushLinks = func(context.Context) error {
		calls++
		idleAtFlush = x.gate.Idle()
		return nil
	}
	// The flush of the link gate comes after the wait for the promises. A
	// flush before it leaves the packets that arrive during the wait.
	src.Promised(1)
	go func() {
		time.Sleep(20 * time.Millisecond)
		src.Durable(1)
	}()
	if err := x.settle(context.Background()); err != nil || calls != 1 {
		t.Fatalf("settle = %v with %d flushes of the link gate, want nil and 1", err, calls)
	}
	if !idleAtFlush {
		t.Fatalf("settle flushed the link gate while a promise waited")
	}
	flushErr := errors.New("injected flush failure")
	src.Promised(2)
	src.Failed(flushErr)
	x.flushLinks = func(context.Context) error { return x.gate.Err() }
	if err := x.settle(context.Background()); !errors.Is(err, ErrDurabilityLost) || !errors.Is(err, flushErr) {
		t.Fatalf("settle after a failed flush of the link gate = %v, want ErrDurabilityLost with the flush error", err)
	}
}

// TestSettleOfAClosedSandboxKeepsTheExitStatus closes the gate while a promise
// waits, as Close does. That is not a lost change, and the exit status of the
// guest must not leave.
func TestSettleOfAClosedSandboxKeepsTheExitStatus(t *testing.T) {
	x := &externalSync{}
	src := x.gate.NewSource("data")
	src.Promised(1)
	x.gate.Close()
	err := x.settle(context.Background())
	if !errors.Is(err, errClosedBeforeDurable) || errors.Is(err, ErrDurabilityLost) {
		t.Fatalf("settle of a closed gate = %v, want errClosedBeforeDurable", err)
	}
}

// externalSyncGuest starts the volume test program in a sandbox with an
// ExternalSync volume at /mnt. It returns the sandbox, the pipe to the
// standard input of the guest, the standard output, and the channel with the
// result of Run.
type externalSyncRun struct {
	sb     *Sandbox
	cancel context.CancelFunc
	stdin  *io.PipeWriter
	stdout *notifyBuffer
	done   chan struct{}
	code   int
	err    error
}

func startExternalSyncGuest(t *testing.T) *externalSyncRun {
	t.Helper()
	return startExternalSyncGuestWith(t, t.TempDir(), nil)
}

func startExternalSyncGuestWith(t *testing.T, cacheDir string, change func(*Config)) *externalSyncRun {
	t.Helper()
	cfg := newCheckpointTestConfig(t, cacheDir)
	if _, err := CreateVolume(cacheDir, "data", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	_, layer := buildVolumeCapGuestLayer(t)
	stdinR, stdinW := io.Pipe()
	r := &externalSyncRun{stdin: stdinW, stdout: newNotifyBuffer(), done: make(chan struct{})}
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/mnt", ExternalSync: true}}
	cfg.Argv = []string{"/bin/volcap"}
	cfg.Envv = []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=2"}
	cfg.Stdin = stdinR
	cfg.Stdout = r.stdout
	cfg.Stderr = io.Discard
	if change != nil {
		change(&cfg)
	}
	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.sb = sb
	if sb.extSync == nil {
		t.Fatalf("the sandbox has no output gate")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		defer close(r.done)
		r.code, r.err = sb.Run(ctx)
	}()
	t.Cleanup(func() {
		defer cancel()
		_ = stdinW.Close()
		select {
		case <-r.done:
		case <-time.After(30 * time.Second):
			t.Errorf("the sandbox did not stop")
		}
		if err := sb.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return r
}

func (r *externalSyncRun) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(r.stdin, line+"\n"); err != nil {
		t.Fatalf("write to the guest: %v", err)
	}
}

// waitGuestExit waits until the guest is gone. Every output of the guest
// then exists.
// waitRun waits until Run returned.
func (r *externalSyncRun) waitRun(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatalf("Run did not return (stdout %q)", r.stdout.String())
	}
}

func (r *externalSyncRun) waitGuestExit(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		r.sb.mu.Lock()
		exited := r.sb.kernelExited
		r.sb.mu.Unlock()
		if exited {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the guest did not exit (stdout %q)", r.stdout.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitHeld waits until the gate holds output of the guest.
func (r *externalSyncRun) waitHeld(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		r.sb.extSync.mu.Lock()
		held := 0
		for _, g := range r.sb.extSync.writers {
			held += g.q.Len()
		}
		r.sb.extSync.mu.Unlock()
		if held > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gate holds no output of the guest")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestExternalSyncHoldsGuestOutputUntilTheFlush runs a guest on a volume with
// ExternalSync. A second source of the gate stands for a volume whose host
// flush the test delays. While its promise waits, the standard output of the
// guest and the end of Run stay inside the sandbox, although the guest
// exited. Both leave after the durable event.
func TestExternalSyncHoldsGuestOutputUntilTheFlush(t *testing.T) {
	r := startExternalSyncGuest(t)
	// Without a promise the output leaves at once.
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	// The sync call of this file makes a real promise on the volume, and the
	// flusher of the volume makes it durable.
	r.send(t, "create /mnt/first one")
	r.stdout.waitForSubstring(t, "READY\nCREATED\n", 30*time.Second)
	r.sb.extSync.mu.Lock()
	sources := append([]*outputgate.Source(nil), r.sb.extSync.sources...)
	r.sb.extSync.mu.Unlock()
	if len(sources) != 1 {
		t.Fatalf("the gate has %d volume sources, want 1", len(sources))
	}
	promised, durable := sources[0].Epochs()
	if runtime.GOOS == "darwin" {
		// Only macOS has a barrier call, so only there the volume defers the
		// flush. The output above left the sandbox, so the promise of the
		// sync call was durable before.
		if promised == 0 || durable != promised {
			t.Errorf("the volume has promise %d and durable %d, want a promise that is durable", promised, durable)
		}
	} else if promised != 0 {
		t.Errorf("the volume made %d promises on a host without a barrier call", promised)
	}

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "create /mnt/second two")
	r.send(t, "quit")
	r.waitGuestExit(t)
	select {
	case <-r.done:
		t.Fatalf("Run returned (%d, %v) while a promise waits", r.code, r.err)
	case <-time.After(200 * time.Millisecond):
	}
	if got := r.stdout.String(); got != "READY\nCREATED\n" {
		t.Fatalf("while a promise waits the standard output holds %q, want only the output before the promise", got)
	}

	delayed.Durable(1)
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatalf("Run did not return after the durable event")
	}
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
	if got := r.stdout.String(); got != "READY\nCREATED\nCREATED\n" {
		t.Fatalf("after the flush the standard output holds %q", got)
	}
}

// TestExternalSyncLostChangeStopsTheSandbox fails the flush of a source while
// output of the guest waits. The sandbox must release none of that output,
// stop the guest, and end with ErrDurabilityLost.
func TestExternalSyncLostChangeStopsTheSandbox(t *testing.T) {
	r := startExternalSyncGuest(t)
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "create /mnt/held data")
	// The guest keeps running and waits for its next command.
	r.waitHeld(t)
	flushErr := errors.New("injected flush failure")
	delayed.Failed(flushErr)
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatalf("Run did not return after the lost change")
	}
	if r.code != ExitDurabilityLost || !errors.Is(r.err, ErrDurabilityLost) || !errors.Is(r.err, flushErr) {
		t.Fatalf("Run = (%d, %v), want (%d, ErrDurabilityLost with the flush error)", r.code, r.err, ExitDurabilityLost)
	}
	if got := r.stdout.String(); got != "READY\n" {
		t.Fatalf("the standard output holds %q after a lost change, want only READY", got)
	}
}

// TestExternalSyncCanceledRunReleasesNoHeldOutput cancels the context of Run
// while output of the guest waits for a promise. Run must return the cancel,
// and the held output must not leave, also when the promise is durable later.
func TestExternalSyncCanceledRunReleasesNoHeldOutput(t *testing.T) {
	r := startExternalSyncGuest(t)
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "create /mnt/held data")
	r.waitHeld(t)
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatalf("Run did not return after the cancel")
	}
	if r.code != 1 || !errors.Is(r.err, context.Canceled) {
		t.Fatalf("Run = (%d, %v), want (1, context.Canceled)", r.code, r.err)
	}
	delayed.Durable(1)
	time.Sleep(100 * time.Millisecond)
	if got := r.stdout.String(); got != "READY\n" {
		t.Fatalf("the standard output holds %q after a canceled run, want only READY", got)
	}
}

// startExternalSyncControl serves the control listener of r and connects a
// client to it.
func startExternalSyncControl(t *testing.T, r *externalSyncRun, ep *control.Endpoint) *control.Client {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = r.sb.ServeControl(ctx)
	}()
	dialCtx, dialCancel := context.WithTimeout(ctx, 20*time.Second)
	defer dialCancel()
	client, err := control.Dial(dialCtx, control.DialOptions{Endpoint: ep.Address, Token: ep.Token})
	t.Cleanup(func() {
		if client != nil {
			_ = client.Close()
		}
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = r.sb.ShutdownControl(drainCtx)
		drainCancel()
		cancel()
		<-served
	})
	if err != nil {
		t.Fatalf("control.Dial: %v", err)
	}
	return client
}

func externalSyncControlEndpoint(t *testing.T) *control.Endpoint {
	t.Helper()
	ep, err := control.Listen(shortControlSocketPath(t, "x.sock"), control.ListenOptions{})
	if err != nil {
		t.Fatalf("control.Listen: %v", err)
	}
	t.Cleanup(ep.Cleanup)
	return ep
}

// TestExternalSyncControlFramesWaitForTheFlush runs a real guest with a
// control listener. While a promise waits, a response and the output of a
// process that the client started stay inside the sandbox.
func TestExternalSyncControlFramesWaitForTheFlush(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.ControlListener = ep.Listener
		cfg.ControlToken = ep.Token
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	client := startExternalSyncControl(t, r, ep)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Without a promise the server answers at once.
	var ping control.PingResponse
	if err := client.Call(ctx, control.MethodPing, nil, &ping); err != nil {
		t.Fatalf("ping without a promise: %v", err)
	}
	// The sandbox does not offer the methods that have no gate.
	for _, capName := range []string{control.CapMountTmpfs, control.CapMountVolumeAttach, control.CapMountRemount, control.CapMountRemove} {
		if client.HasCapability(capName) {
			t.Errorf("the sandbox offers the capability %s, whose methods have no gate", capName)
		}
	}
	for _, capName := range []string{control.CapExec, control.CapUnixForward} {
		if !client.HasCapability(capName) {
			t.Fatalf("the sandbox does not offer %s", capName)
		}
	}

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	var inspect json.RawMessage
	var inspectErr error
	inspected := make(chan struct{})
	go func() {
		defer close(inspected)
		inspectErr = client.Call(ctx, control.MethodInspect, nil, &inspect)
	}()
	st, err := client.OpenStream(ctx, control.MethodExecStart, control.ExecStartRequest{Argv: []string{"/bin/volcap"}, Stdin: true})
	if err != nil {
		t.Fatalf("exec open: %v", err)
	}
	defer st.Close()
	var execErr error
	var execOut []byte
	started := make(chan struct{})
	go func() {
		defer close(started)
		if execErr = st.WaitResponse(ctx, nil); execErr != nil {
			return
		}
		buf := make([]byte, len("READY\n"))
		_, execErr = io.ReadFull(st.ChannelReader(ctx, control.ChannelStdout), buf)
		execOut = buf
	}()
	select {
	case <-inspected:
		t.Fatalf("while a promise waits the server sent the response %q (%v)", inspect, inspectErr)
	case <-started:
		t.Fatalf("while a promise waits the server sent the output %q of a process (%v)", execOut, execErr)
	case <-time.After(500 * time.Millisecond):
	}
	delayed.Durable(1)
	for name, done := range map[string]chan struct{}{"the response": inspected, "the output of the process": started} {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s did not arrive after the flush", name)
		}
	}
	if inspectErr != nil || len(inspect) == 0 {
		t.Fatalf("inspect after the flush = (%q, %v)", inspect, inspectErr)
	}
	if execErr != nil || string(execOut) != "READY\n" {
		t.Fatalf("output of the process after the flush = (%q, %v), want READY", execOut, execErr)
	}
	st.Close()
	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncControlConnectionEndsAfterALostChange fails a flush while a
// response waits. The response never leaves, and the client sees the end of
// the connection.
func TestExternalSyncControlConnectionEndsAfterALostChange(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.ControlListener = ep.Listener
		cfg.ControlToken = ep.Token
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	client := startExternalSyncControl(t, r, ep)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	var inspect json.RawMessage
	var inspectErr error
	inspected := make(chan struct{})
	go func() {
		defer close(inspected)
		inspectErr = client.Call(ctx, control.MethodInspect, nil, &inspect)
	}()
	select {
	case <-inspected:
		t.Fatalf("while a promise waits the server sent the response %q (%v)", inspect, inspectErr)
	case <-time.After(300 * time.Millisecond):
	}
	delayed.Failed(errors.New("injected flush failure"))
	select {
	case <-inspected:
	case <-time.After(30 * time.Second):
		t.Fatalf("the call still waits after a lost change")
	}
	if inspectErr == nil || len(inspect) != 0 {
		t.Fatalf("inspect after a lost change = (%q, %v), want an error and no response", inspect, inspectErr)
	}
	select {
	case <-client.Done():
	case <-time.After(30 * time.Second):
		t.Fatalf("the control connection stays open after a lost change")
	}
	r.waitRun(t)
	if r.code != ExitDurabilityLost || !errors.Is(r.err, ErrDurabilityLost) {
		t.Fatalf("Run = (%d, %v), want (%d, ErrDurabilityLost)", r.code, r.err, ExitDurabilityLost)
	}
}

// TestExternalSyncCloseDoesNotWaitForAControlFrame closes a sandbox while a
// response waits for a flush that never ends. Close must not wait for it, and
// the response must not leave. The sandbox never runs its guest, so the test
// has no race between Close and a running kernel.
func TestExternalSyncCloseDoesNotWaitForAControlFrame(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	cacheDir := t.TempDir()
	cfg := newCheckpointTestConfig(t, cacheDir)
	if _, err := CreateVolume(cacheDir, "data", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	_, layer := buildVolumeCapGuestLayer(t)
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/mnt", ExternalSync: true}}
	cfg.Argv = []string{"/bin/volcap"}
	cfg.ControlListener = ep.Listener
	cfg.ControlToken = ep.Token
	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	closeOnce := sync.OnceValue(sb.Close)
	t.Cleanup(func() { _ = closeOnce() })
	client := startExternalSyncControl(t, &externalSyncRun{sb: sb}, ep)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var ping control.PingResponse
	if err := client.Call(ctx, control.MethodPing, nil, &ping); err != nil {
		t.Fatalf("ping without a promise: %v", err)
	}

	sb.extSync.gate.NewSource("stalled").Promised(1)
	var pingErr error
	pinged := make(chan struct{})
	go func() {
		defer close(pinged)
		ping = control.PingResponse{}
		pingErr = client.Call(ctx, control.MethodPing, nil, &ping)
	}()
	select {
	case <-pinged:
		t.Fatalf("while a promise waits the server sent the response %+v (%v)", ping, pingErr)
	case <-time.After(300 * time.Millisecond):
	}
	closed := make(chan error, 1)
	start := time.Now()
	go func() { closed <- closeOnce() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("Close waits for a control frame at the gate")
	}
	// The shutdown of the control server has a limit of two seconds. Close
	// must not use it up for a frame that waits at the gate.
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Close took %v with a control frame at the gate", took)
	}
	select {
	case <-pinged:
	case <-time.After(10 * time.Second):
		t.Fatalf("the call still waits after Close")
	}
	if pingErr == nil || ping.SandboxID != "" {
		t.Fatalf("ping of a closed sandbox = (%+v, %v), want an error and no response", ping, pingErr)
	}
}

// expectNoFile makes sure that path does not appear for a moment.
func expectNoFile(t *testing.T, path, when string) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s the file %s exists outside the sandbox", when, path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// expectFile waits until path holds want.
func expectFile(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		got, err := os.ReadFile(path)
		if err == nil && string(got) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the file %s = (%q, %v), want %q", path, got, err, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestExternalSyncServedMountWaitsForTheFlush runs a real guest with an rpcfs
// mount that a control client serves from a host directory. While a promise
// waits, a file that the guest creates on the mount does not reach the host
// directory.
func TestExternalSyncServedMountWaitsForTheFlush(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) {
		cfg.ControlListener = ep.Listener
		cfg.ControlToken = ep.Token
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	client := startExternalSyncControl(t, r, ep)
	if !client.HasCapability(control.CapMountServe) {
		t.Fatalf("the sandbox does not offer %s", control.CapMountServe)
	}
	hostDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, stopServe, served := startTestRPCFSServer(t, ctx, client, hostDir, "/srv", false, false)
	defer func() {
		stopServe()
		<-served
	}()

	// Without a promise a file reaches the host directory at once.
	r.send(t, "put /srv/first one")
	r.stdout.waitForSubstring(t, "READY\nPUT\n", 30*time.Second)
	expectFile(t, filepath.Join(hostDir, "first"), "one")

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "put /srv/second two")
	expectNoFile(t, filepath.Join(hostDir, "second"), "while a promise waits")
	delayed.Durable(1)
	expectFile(t, filepath.Join(hostDir, "second"), "two")
	r.stdout.waitForSubstring(t, "READY\nPUT\nPUT\n", 30*time.Second)
	r.send(t, "quit")
	r.waitRun(t)
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}

// TestExternalSyncRestoredServedMountWaitsForTheFlush restores a guest whose
// rpcfs mount gets a host directory from Config.ServeMounts. The sandbox
// serves that directory itself, without a control frame, so the request must
// wait at the gate of the client.
func TestExternalSyncRestoredServedMountWaitsForTheFlush(t *testing.T) {
	ep := externalSyncControlEndpoint(t)
	cacheDir := t.TempDir()
	ckptDir := t.TempDir()
	r := startExternalSyncGuestWith(t, cacheDir, func(cfg *Config) {
		cfg.CheckpointDir = ckptDir
		cfg.ControlListener = ep.Listener
		cfg.ControlToken = ep.Token
	})
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	client := startExternalSyncControl(t, r, ep)
	firstDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	detached, stopServe, served := startTestRPCFSServer(t, ctx, client, firstDir, "/srv", false, false)
	r.send(t, "put /srv/before one")
	r.stdout.waitForSubstring(t, "READY\nPUT\n", 30*time.Second)
	expectFile(t, filepath.Join(firstDir, "before"), "one")
	if err := r.sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	select {
	case <-detached:
	case <-time.After(10 * time.Second):
		t.Fatalf("the serving client got no end of its mount")
	}
	stopServe()
	<-served
	r.waitRun(t)
	if err := r.sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	secondDir := t.TempDir()
	cfg := newCheckpointTestConfig(t, cacheDir)
	_, layer := buildVolumeCapGuestLayer(t)
	stdinR, stdinW := io.Pipe()
	stdout := newNotifyBuffer()
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/mnt", ExternalSync: true}}
	cfg.ServeMounts = []ServeMount{{HostPath: secondDir, GuestPath: "/srv"}}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = io.Discard
	sb, err := Restore(context.Background(), cfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	restored := &externalSyncRun{sb: sb, stdin: stdinW, stdout: stdout, done: make(chan struct{}), cancel: func() {}}
	go func() {
		defer close(restored.done)
		restored.code, restored.err = sb.Run(context.Background())
	}()
	t.Cleanup(func() {
		_ = stdinW.Close()
		select {
		case <-restored.done:
		case <-time.After(30 * time.Second):
			t.Errorf("the restored sandbox did not stop")
		}
		_ = sb.Close()
	})

	delayed := sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	restored.send(t, "put /srv/after two")
	expectNoFile(t, filepath.Join(secondDir, "after"), "while a promise waits")
	delayed.Durable(1)
	expectFile(t, filepath.Join(secondDir, "after"), "two")
	stdout.waitForSubstring(t, "PUT\n", 30*time.Second)
	restored.send(t, "quit")
	restored.waitRun(t)
	if restored.code != 0 || restored.err != nil {
		t.Fatalf("Run of the restored sandbox = (%d, %v), want (0, nil)", restored.code, restored.err)
	}
}

// TestExternalSyncRefusesTheControlMethodsWithoutAGate calls the control
// entry of a sandbox with the option. A method that connects the guest to a
// host socket or to a store outside the sandbox, or that changes the mounts,
// must refuse.
func TestExternalSyncRefusesTheControlMethodsWithoutAGate(t *testing.T) {
	r := startExternalSyncGuest(t)
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	for _, method := range []string{
		control.MethodMountAdd, control.MethodMountRemount, control.MethodMountRemove,
	} {
		err := r.sb.HandleStream(context.Background(), nil, control.RequestEnvelope{Method: method}, nil)
		var protoErr *control.ProtoError
		if !errors.As(err, &protoErr) || protoErr.Code != control.CodeUnsupported {
			t.Errorf("HandleStream(%s) = %v, want the code %s", method, err, control.CodeUnsupported)
		}
	}
	for _, capName := range r.sb.ControlCapabilities() {
		if ungatedControlCapability(capName) {
			t.Errorf("the sandbox offers the capability %s, whose methods have no gate", capName)
		}
	}
	r.send(t, "quit")
	<-r.done
	if err := r.sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := r.sb.extSync.gate.Err(); !errors.Is(err, outputgate.ErrClosed) {
		t.Fatalf("the gate of a closed sandbox = %v, want ErrClosed", err)
	}
}

// TestExternalSyncRejectsAVolumeThatIsAHostDirectory names a volume whose
// store is a host directory. Its driver is known only when the sandbox opens
// the mount, and a host directory has no gate.
func TestExternalSyncRejectsAVolumeThatIsAHostDirectory(t *testing.T) {
	cacheDir := t.TempDir()
	cfg := newCheckpointTestConfig(t, cacheDir)
	if err := os.MkdirAll(filepath.Join(cacheDir, "volumes", "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, layer := buildVolumeCapGuestLayer(t)
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/mnt", ExternalSync: true}}
	cfg.Argv = []string{"/bin/volcap"}
	sb, err := New(context.Background(), cfg)
	if err == nil {
		_ = sb.Close()
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("New with ExternalSync on a host directory volume = %v, want ErrInvalidConfig", err)
	}
}

// TestExternalSyncNewAppliesTheStartupRules makes sure that New reaches the
// check of the configuration.
func TestExternalSyncNewAppliesTheStartupRules(t *testing.T) {
	cacheDir := t.TempDir()
	cfg := newCheckpointTestConfig(t, cacheDir)
	if _, err := CreateVolume(cacheDir, "data", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	_, layer := buildVolumeCapGuestLayer(t)
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/mnt", ExternalSync: true}}
	cfg.Argv = []string{"/bin/volcap"}
	cfg.AllowVolumeAttach = true
	sb, err := New(context.Background(), cfg)
	if err == nil {
		_ = sb.Close()
	}
	if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(fmt.Sprint(err), "ExternalSync") {
		t.Fatalf("New with ExternalSync and volume attachment = %v, want ErrInvalidConfig that names ExternalSync", err)
	}
}

// TestExternalSyncSurvivesARestore makes a checkpoint of a sandbox with the
// option and restores it. The restored sandbox must hold the output of the
// guest behind the gate again.
func TestExternalSyncSurvivesARestore(t *testing.T) {
	cacheDir := t.TempDir()
	ckptDir := t.TempDir()
	host, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	target := fmt.Sprintf("10.0.2.2:%d", host.LocalAddr().(*net.UDPAddr).Port)
	r := startExternalSyncGuestWith(t, cacheDir, func(cfg *Config) {
		cfg.CheckpointDir = ckptDir
		cfg.NetworkMode = NetModeNAT
	})
	if r.sb.Stack() != nil {
		t.Fatalf("Stack() of a sandbox with ExternalSync returned the guest stack, which has no output gate")
	}
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	r.send(t, "create /mnt/before one")
	r.stdout.waitForSubstring(t, "READY\nCREATED\n", 30*time.Second)
	if err := r.sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	<-r.done
	if err := r.sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := newCheckpointTestConfig(t, cacheDir)
	_, layer := buildVolumeCapGuestLayer(t)
	stdinR, stdinW := io.Pipe()
	stdout := newNotifyBuffer()
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Mounts = []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/mnt", ExternalSync: true}}
	cfg.NetworkMode = NetModeNAT
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = io.Discard
	sb, err := Restore(context.Background(), cfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if sb.extSync == nil {
		t.Fatalf("the restored sandbox has no output gate")
	}
	restored := &externalSyncRun{sb: sb, stdin: stdinW, stdout: stdout, done: make(chan struct{}), cancel: func() {}}
	go func() {
		defer close(restored.done)
		restored.code, restored.err = sb.Run(context.Background())
	}()
	t.Cleanup(func() {
		_ = stdinW.Close()
		select {
		case <-restored.done:
		case <-time.After(30 * time.Second):
			t.Errorf("the restored sandbox did not stop")
		}
		_ = sb.Close()
	})

	delayed := sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	restored.send(t, "create /mnt/after two")
	restored.waitHeld(t)
	// The eth0 link of the restored stack is behind the gate again. The
	// program prints SENT after its datagram entered the stack, and that
	// line waits in the gate too, so the test waits a moment for the packet.
	restored.send(t, "send "+target+" datagram")
	if err := host.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if n, err := host.Read(buf[:]); err == nil {
		t.Fatalf("while a promise waits the restored sandbox sent the datagram %q", buf[:n])
	}
	if got := stdout.String(); got != "" {
		t.Fatalf("while a promise waits the restored sandbox released %q", got)
	}
	delayed.Durable(1)
	stdout.waitForSubstring(t, "CREATED\nSENT\n", 30*time.Second)
	if err := host.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := host.Read(buf[:]); err != nil || string(buf[:n]) != "datagram" {
		t.Fatalf("after the flush the host read (%q, %v), want the datagram", buf[:n], err)
	}
	restored.send(t, "quit")
	select {
	case <-restored.done:
	case <-time.After(30 * time.Second):
		t.Fatalf("the restored sandbox did not stop")
	}
	if restored.code != 0 || restored.err != nil {
		t.Fatalf("Run of the restored sandbox = (%d, %v), want (0, nil)", restored.code, restored.err)
	}
}

// TestExternalSyncHoldsGuestPacketsUntilTheFlush runs a guest with a NAT
// network on a volume with ExternalSync. The guest creates a file with a sync
// call and then sends a datagram to a host socket. While a promise waits, the
// datagram stays in the gate of eth0. It reaches the host after the durable
// event.
func TestExternalSyncHoldsGuestPacketsUntilTheFlush(t *testing.T) {
	host, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	// The NAT forwarder maps the gateway address to the loopback of the host.
	target := fmt.Sprintf("10.0.2.2:%d", host.LocalAddr().(*net.UDPAddr).Port)
	read := func(wait time.Duration) (string, error) {
		if err := host.SetReadDeadline(time.Now().Add(wait)); err != nil {
			t.Fatal(err)
		}
		var buf [256]byte
		n, err := host.Read(buf[:])
		return string(buf[:n]), err
	}

	r := startExternalSyncGuestWith(t, t.TempDir(), func(cfg *Config) { cfg.NetworkMode = NetModeNAT })
	r.stdout.waitForSubstring(t, "READY\n", 30*time.Second)
	// Without a promise the datagram leaves at once.
	r.send(t, "send "+target+" first")
	if got, err := read(30 * time.Second); err != nil || got != "first" {
		t.Fatalf("the host read (%q, %v), want the first datagram", got, err)
	}
	r.stdout.waitForSubstring(t, "SENT\n", 30*time.Second)

	delayed := r.sb.extSync.gate.NewSource("delayed")
	delayed.Promised(1)
	r.send(t, "create /mnt/file data")
	r.send(t, "send "+target+" second")
	r.send(t, "quit")
	// The guest exits after the send, so the datagram is in the gate now.
	r.waitGuestExit(t)
	if got, err := read(200 * time.Millisecond); err == nil {
		t.Fatalf("while a promise waits the host read the datagram %q", got)
	}
	delayed.Durable(1)
	if got, err := read(30 * time.Second); err != nil || got != "second" {
		t.Fatalf("after the flush the host read (%q, %v), want the second datagram", got, err)
	}
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatalf("Run did not return after the durable event")
	}
	if r.code != 0 || r.err != nil {
		t.Fatalf("Run = (%d, %v), want (0, nil)", r.code, r.err)
	}
}
