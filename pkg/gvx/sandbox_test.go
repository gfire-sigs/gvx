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
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/whpx"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
)

// otherArch returns the Linux architecture that differs from the host.
func otherArch() string {
	if runtime.GOARCH == "arm64" {
		return "amd64"
	}
	return "arm64"
}

func TestParsePortForward(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want PortForward
	}{
		{"8080:80", PortForward{HostPort: 8080, GuestPort: 80, Protocol: "tcp", BindAddress: "127.0.0.1"}},
		{"0:5353/udp", PortForward{HostPort: 0, GuestPort: 5353, Protocol: "udp", BindAddress: "127.0.0.1"}},
		{" 9000:9001/TCP ", PortForward{HostPort: 9000, GuestPort: 9001, Protocol: "tcp", BindAddress: "127.0.0.1"}},
	} {
		got, err := ParsePortForward(tc.spec)
		if err != nil {
			t.Fatalf("ParsePortForward(%q) failed: %v", tc.spec, err)
		}
		if got != tc.want {
			t.Fatalf("ParsePortForward(%q) = %+v, want %+v", tc.spec, got, tc.want)
		}
	}

	for _, spec := range []string{"", "1:2:3", "70000:80", "80:0", "80:80/sctp", "x:80"} {
		if _, err := ParsePortForward(spec); err == nil {
			t.Fatalf("ParsePortForward(%q) succeeded, want error", spec)
		}
	}
}

func TestConfigNormalizeDefaults(t *testing.T) {
	cfg := Config{WorkspacePath: "/some/dir"}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize() failed: %v", err)
	}
	if cfg.Platform != PlatformAuto || cfg.NetworkMode != NetModeNAT || cfg.Architecture != runtime.GOARCH {
		t.Fatalf("defaults = (%q, %q, %q), want (auto, nat, %s)", cfg.Platform, cfg.NetworkMode, cfg.Architecture, runtime.GOARCH)
	}
	if cfg.WorkDir != "/workspace" {
		t.Fatalf("WorkDir = %q, want /workspace when WorkspacePath is set", cfg.WorkDir)
	}
	if cfg.DisableHostLockdown {
		t.Fatalf("DisableHostLockdown defaults to true, want false (lockdown on)")
	}
}

func TestConfigNormalizeRejectsInvalid(t *testing.T) {
	pf := []PortForward{{HostPort: 8080, GuestPort: 80, Protocol: "tcp"}}
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"unknown platform", Config{Platform: "bogus"}},
		{"unknown network mode", Config{NetworkMode: "bridge"}},
		{"unknown architecture", Config{Architecture: "riscv64"}},
		{"foreign architecture on hardware backend", Config{Platform: PlatformAuto, Architecture: otherArch()}},
		{"port forward with none", Config{NetworkMode: NetModeNone, PortForwards: pf}},
		{"port forward with wireguard", Config{NetworkMode: NetModeWireGuard, WireGuardConfigPath: "wg.conf", PortForwards: pf}},
		{"wireguard without config", Config{NetworkMode: NetModeWireGuard}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() error = %v, want ErrInvalidConfig", err)
			}
		})
	}

	// Only the host architecture runs on Linux, where the systrap platform is
	// the upstream one. The other hosts accept a foreign architecture for systrap.
	cfg := Config{Platform: PlatformSystrap, Architecture: otherArch()}
	err := cfg.normalize()
	if runtime.GOOS == "linux" {
		if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "only the host architecture") {
			t.Fatalf("normalize(systrap, %s) on Linux = %v, want ErrInvalidConfig that names the host architecture", otherArch(), err)
		}
	} else if err != nil {
		t.Fatalf("normalize(systrap, %s) failed: %v", otherArch(), err)
	}
}

func TestNewReportsSystrapPrerequisiteError(t *testing.T) {
	systraptest.RequireUnavailable(t)
	_, err := New(context.Background(), Config{
		Platform:            PlatformSystrap,
		NetworkMode:         NetModeNone,
		OCICacheDir:         t.TempDir(),
		DisableHostLockdown: true,
	})
	if err == nil {
		t.Fatalf("New(systrap) succeeded although the engine is unavailable")
	}
	if !errors.Is(err, ErrPlatformUnavailable) {
		t.Fatalf("New(systrap) error = %v, want ErrPlatformUnavailable", err)
	}
}

// TestRestorePlatform proves that a checkpoint bundle cannot select Windows
// systrap without the permission of the caller.
func TestRestorePlatform(t *testing.T) {
	for _, tc := range []struct {
		name            string
		goos            string
		requested       PlatformType
		manifest        string
		allowUnconfined bool
		want            PlatformType
		wantErr         bool
	}{
		{name: "bundle names whpx on windows", goos: "windows", requested: PlatformAuto, manifest: "whpx", want: PlatformWHPX},
		{name: "bundle names systrap on windows", goos: "windows", requested: PlatformAuto, manifest: "systrap", wantErr: true},
		{name: "bundle names systrap on windows, empty request", goos: "windows", manifest: "systrap", wantErr: true},
		{name: "bundle names systrap on windows, caller permits", goos: "windows", requested: PlatformAuto, manifest: "systrap", allowUnconfined: true, want: PlatformSystrap},
		{name: "caller requests systrap on windows", goos: "windows", requested: PlatformSystrap, manifest: "systrap", want: PlatformSystrap},
		{name: "caller request wins", goos: "windows", requested: PlatformWHPX, manifest: "systrap", want: PlatformWHPX},
		{name: "bundle names systrap on linux", goos: "linux", requested: PlatformAuto, manifest: "systrap", want: PlatformSystrap},
		{name: "bundle names kvm on linux", goos: "linux", requested: PlatformAuto, manifest: "kvm", want: PlatformKVM},
		{name: "bundle names hvf on darwin", goos: "darwin", requested: PlatformAuto, manifest: "hvf", want: PlatformHVF},
		{name: "bundle names no platform", goos: "windows", requested: PlatformAuto, want: PlatformAuto},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := restorePlatform(tc.goos, tc.requested, tc.manifest, tc.allowUnconfined)
			if tc.wantErr {
				if !errors.Is(err, ErrPlatformUnavailable) {
					t.Fatalf("restorePlatform = (%q, %v), want ErrPlatformUnavailable", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("restorePlatform = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

func TestOpenAuto(t *testing.T) {
	hwErr := errors.New("hypervisor entitlement missing")
	fbErr := errors.New("stub spawn failed")
	failHW := func() (platform.Platform, string, error) { return nil, "", hwErr }
	failFB := func() (platform.Platform, string, error) { return nil, "", fbErr }
	named := func(name string, calls *int) opener {
		return func() (platform.Platform, string, error) {
			*calls++
			return nil, name, nil
		}
	}

	t.Run("hardware wins", func(t *testing.T) {
		var hwCalls, fbCalls int
		got, err := openAuto(named("hvf", &hwCalls), named("systrap", &fbCalls))
		if err != nil || got.name != "hvf" || got.fallbackFrom != nil || fbCalls != 0 {
			t.Fatalf("openAuto = (%q, fallback %v, %v) with %d fallback calls, want (hvf, none, nil) and none", got.name, got.fallbackFrom, err, fbCalls)
		}
	})
	t.Run("fallback after hardware failure", func(t *testing.T) {
		var fbCalls int
		got, err := openAuto(failHW, named("systrap", &fbCalls))
		if err != nil || got.name != "systrap" || fbCalls != 1 {
			t.Fatalf("openAuto = (%q, %v) with %d fallback calls, want (systrap, nil) and one", got.name, err, fbCalls)
		}
		if !errors.Is(got.fallbackFrom, hwErr) {
			t.Errorf("fallbackFrom = %v, want the error of the hardware backend", got.fallbackFrom)
		}
		s := &Sandbox{fallbackFrom: got.fallbackFrom}
		if reason := s.FallbackReason(); !strings.Contains(reason, hwErr.Error()) {
			t.Errorf("FallbackReason = %q, want it to contain %q", reason, hwErr)
		}
	})
	t.Run("both failures are reported", func(t *testing.T) {
		_, err := openAuto(failHW, failFB)
		if !errors.Is(err, hwErr) || !errors.Is(err, fbErr) {
			t.Fatalf("openAuto error = %v, want it to wrap both backend errors", err)
		}
	})
	t.Run("windows fails closed without opt-in", func(t *testing.T) {
		var fbCalls int
		whpxErr := fmt.Errorf("gvx: open whpx backend: %w", whpx.ErrUnsupported)
		failWHPX := func() (platform.Platform, string, error) { return nil, "", whpxErr }
		_, err := openAutoForOS("windows", failWHPX, named("systrap", &fbCalls), false)
		if err == nil {
			t.Fatal("openAutoForOS(windows, allowUnconfined=false) succeeded without whpx")
		}
		if fbCalls != 0 {
			t.Fatalf("fallback calls = %d, want 0 when allowUnconfinedSystrap is false", fbCalls)
		}
		if !errors.Is(err, ErrPlatformUnavailable) || !errors.Is(err, whpx.ErrUnsupported) {
			t.Fatalf("error = %v, want ErrPlatformUnavailable and whpx.ErrUnsupported", err)
		}
		if !strings.Contains(err.Error(), "AllowUnconfinedSystrap") || !strings.Contains(err.Error(), "-allow-unconfined-systrap") {
			t.Fatalf("error = %q, want AllowUnconfinedSystrap and -allow-unconfined-systrap guidance", err)
		}
	})
	t.Run("windows falls back with explicit opt-in", func(t *testing.T) {
		var fbCalls int
		got, err := openAutoForOS("windows", failHW, named("systrap", &fbCalls), true)
		if err != nil || got.name != "systrap" || fbCalls != 1 || !errors.Is(got.fallbackFrom, hwErr) {
			t.Fatalf("openAutoForOS(windows, allowUnconfined=true) = (%q, fallback=%v, err=%v) calls=%d", got.name, got.fallbackFrom, err, fbCalls)
		}
	})
}

func TestSecurityPostureClassifiesBackends(t *testing.T) {
	lockdown := hostlockdown.Status{Applied: true}
	for _, tc := range []struct {
		name     string
		goos     string
		plat     string
		wantMode SyscallIsolationMode
		wantHard bool
	}{
		{"windows whpx", "windows", "whpx", SyscallIsolationHardware, true},
		{"darwin hvf", "darwin", "hvf", SyscallIsolationHardware, true},
		{"linux kvm", "linux", "kvm", SyscallIsolationHardware, true},
		{"linux systrap", "linux", "systrap", SyscallIsolationKernel, true},
		{"windows systrap unconfined", "windows", "systrap", SyscallIsolationUserModePatch, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := &Sandbox{platName: tc.plat, lockdown: lockdown}
			got := securityPostureFor(tc.goos, sb.platName, sb.lockdown)
			if got.Platform != tc.plat || got.SyscallIsolation != tc.wantMode || got.HardwareOrKernelSyscallIsolation != tc.wantHard || !got.Lockdown.Applied {
				t.Fatalf("securityPostureFor(%s, %s) = %+v, want (%s, %v, Applied=true)", tc.goos, tc.plat, got, tc.wantMode, tc.wantHard)
			}
		})
	}
}

func TestNewRejectsInvalidConfigBeforeOpeningHandles(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "never-created")
	_, err := New(context.Background(), Config{
		NetworkMode:  NetModeNone,
		PortForwards: []PortForward{{HostPort: 8080, GuestPort: 80, Protocol: "tcp"}},
		OCICacheDir:  cacheDir,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("New(-p with none) error = %v, want ErrInvalidConfig", err)
	}
	if _, statErr := os.Stat(cacheDir); !os.IsNotExist(statErr) {
		t.Fatalf("New created cache dir before rejecting the config: stat error = %v", statErr)
	}
}

func TestLockdownOptionsByNetworkMode(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mode         NetworkMode
		peerPort     uint16
		wantOutbound bool
		wantUDPPorts []uint16
	}{
		{"nat", NetModeNAT, 0, true, nil},
		{"none", NetModeNone, 0, false, nil},
		{"wireguard pins the peer port", NetModeWireGuard, 51820, false, []uint16{51820}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := &Sandbox{
				cfg: Config{NetworkMode: tc.mode},
				mounts: []sandboxMount{
					{Mount: Mount{Kind: MountBind, GuestPath: "/workspace", ReadOnly: true}, hostPath: "/ws"},
					{Mount: Mount{Kind: MountTmpfs, GuestPath: "/scratch"}},
					{Mount: Mount{Kind: MountVolume, GuestPath: "/vol"}, hostPath: "/vols/data"},
				},
				wgPeerPort: tc.peerPort,
			}
			opts := sb.lockdownOptions()
			wantMounts := []hostlockdown.HostMount{{Path: "/ws", ReadOnly: true}, {Path: "/vols/data"}}
			if opts.AllowOutboundNet != tc.wantOutbound || opts.PreboundListeners != 0 || !slices.Equal(opts.Mounts, wantMounts) || !slices.Equal(opts.OutboundUDPPorts, tc.wantUDPPorts) {
				t.Fatalf("lockdownOptions() = %+v, want AllowOutboundNet=%v PreboundListeners=0 Mounts=%v OutboundUDPPorts=%v", opts, tc.wantOutbound, wantMounts, tc.wantUDPPorts)
			}
		})
	}
	t.Run("nat counts prebound tcp listeners", func(t *testing.T) {
		var cfg Config
		pf := netbackend.NewPortForwarder(cfg.Tuning)
		defer pf.Close()
		if err := pf.PreBind([]netbackend.PortForwardRule{
			{Proto: "tcp", HostIP: "127.0.0.1", HostPort: 0, GuestPort: 80},
			{Proto: "tcp", HostIP: "127.0.0.1", HostPort: 0, GuestPort: 443},
			{Proto: "udp", HostIP: "127.0.0.1", HostPort: 0, GuestPort: 53},
		}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		sb := &Sandbox{
			cfg:           Config{NetworkMode: NetModeNAT},
			portForwarder: pf,
		}
		if got := sb.lockdownOptions().PreboundListeners; got != 2 {
			t.Fatalf("PreboundListeners = %d, want 2", got)
		}
	})
	t.Run("guest unix forwards count as prebound listeners", func(t *testing.T) {
		var cfg Config
		pf := netbackend.NewPortForwarder(cfg.Tuning)
		defer pf.Close()
		sockDir, err := os.MkdirTemp("", "gvx-ld")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		if err := pf.PreBind([]netbackend.PortForwardRule{
			{Proto: "unix", HostSocket: filepath.Join(sockDir, "d.sock"), GuestSocket: "/var/run/docker.sock"},
			{Proto: "unix", HostIP: "127.0.0.1", HostPort: 0, GuestSocket: "/var/run/docker.sock"},
		}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		sb := &Sandbox{
			cfg:           Config{NetworkMode: NetModeNone},
			portForwarder: pf,
		}
		if got := sb.lockdownOptions().PreboundListeners; got != 2 {
			t.Fatalf("PreboundListeners = %d, want 2", got)
		}
	})
}

func TestWireGuardPeerPort(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		want     uint16
		wantErr  bool
	}{
		{"", 0, false},
		{"203.0.113.7:51820", 51820, false},
		{"vpn.example.com:443", 443, false},
		{"[2001:db8::1]:51820", 51820, false},
		{"no-port", 0, true},
		{"host:0", 0, true},
		{"host:http", 0, true},
		{"host:70000", 0, true},
	} {
		got, err := wireGuardPeerPort(tc.endpoint)
		if tc.wantErr {
			if !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("wireGuardPeerPort(%q) error = %v, want ErrInvalidConfig", tc.endpoint, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("wireGuardPeerPort(%q) = (%d, %v), want (%d, nil)", tc.endpoint, got, err, tc.want)
		}
	}
}

func TestValidateELF64Arch(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		elfData, err := testelf.BuildGuestELF64(arch, 0, "x")
		if err != nil {
			t.Fatalf("BuildGuestELF64(%s) failed: %v", arch, err)
		}
		if err := validateELF64Arch(elfData, arch); err != nil {
			t.Fatalf("validateELF64Arch(%s ELF, %s) failed: %v", arch, arch, err)
		}
		other := "amd64"
		if arch == "amd64" {
			other = "arm64"
		}
		if err := validateELF64Arch(elfData, other); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("validateELF64Arch(%s ELF, %s) error = %v, want mismatch", arch, other, err)
		}
	}
	if err := validateELF64Arch([]byte("not an elf"), runtime.GOARCH); err == nil {
		t.Fatalf("validateELF64Arch(garbage) succeeded, want parse error")
	}
	if err := validateELF64Arch(nil, "riscv64"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateELF64Arch(riscv64) error = %v, want ErrInvalidConfig", err)
	}
}

// failingWriter models a closed host pipe.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestStdioWriteReturnsEIOWhenHostWriteFails(t *testing.T) {
	ctx := gvcontext.Background()
	data := []byte("guest output")

	failing := &stdioFD{writer: failingWriter{err: io.ErrClosedPipe}, mu: new(sync.Mutex)}
	n, err := failing.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	if !linuxerr.Equals(linuxerr.EIO, err) || n != 0 {
		t.Fatalf("Write to failing host writer = (%d, %v), want (0, EIO)", n, err)
	}

	var sink strings.Builder
	ok := &stdioFD{writer: &sink, mu: new(sync.Mutex)}
	n, err = ok.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	if err != nil || n != int64(len(data)) || sink.String() != string(data) {
		t.Fatalf("Write to host writer = (%d, %v) sink=%q, want (%d, nil) %q", n, err, sink.String(), len(data), data)
	}
}

func TestResolveImageSelectsRequestedArchitecture(t *testing.T) {
	layerFor := func(arch string) []byte {
		layer, err := testimage.Tar(testimage.File{Name: "arch.txt", Data: []byte(arch + "\n")})
		if err != nil {
			t.Fatalf("testimage.Tar failed: %v", err)
		}
		return layer
	}
	baseURL := testimage.NewRegistry(t, "gvx/archtest", "v1",
		testimage.Image{Arch: "amd64", Layers: [][]byte{layerFor("amd64")}, Cmd: []string{"/amd64"}},
		testimage.Image{Arch: "arm64", Layers: [][]byte{layerFor("arm64")}, Cmd: []string{"/arm64"}},
	)

	digests := make(map[string]string)
	for _, arch := range []string{"amd64", "arm64"} {
		cache, err := NewLayerCache(t.TempDir())
		if err != nil {
			t.Fatalf("NewLayerCache failed: %v", err)
		}
		img, err := ResolveImage(context.Background(), cache, baseURL, "gvx/archtest:v1", arch)
		if err != nil {
			t.Fatalf("ResolveImage(%s) failed: %v", arch, err)
		}
		if len(img.LayerDigests) != 1 || len(img.Config.Cmd) != 1 || img.Config.Cmd[0] != "/"+arch {
			t.Fatalf("ResolveImage(%s) = digests %v cmd %v, want one layer and Cmd [/%s]", arch, img.LayerDigests, img.Config.Cmd, arch)
		}
		digests[arch] = img.LayerDigests[0]
		if err := img.Close(); err != nil {
			t.Fatalf("Close(%s) failed: %v", arch, err)
		}
	}
	if digests["amd64"] == digests["arm64"] {
		t.Fatalf("amd64 and arm64 resolved to the same layer digest %s", digests["amd64"])
	}

	cache, err := NewLayerCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewLayerCache failed: %v", err)
	}
	if _, err := ResolveImage(context.Background(), cache, baseURL, "gvx/archtest:v1", "s390x"); err == nil {
		t.Fatalf("ResolveImage(s390x) succeeded, want missing manifest error")
	}
}

func TestResolveImageFallsBackToCacheWhenRegistryIsDown(t *testing.T) {
	layer, err := testimage.Tar(testimage.File{Name: "marker", Data: []byte("cached\n")})
	if err != nil {
		t.Fatalf("testimage.Tar failed: %v", err)
	}
	registry := testimage.NewRegistryServer(t, "gvx/offline", "v1",
		testimage.Image{Arch: runtime.GOARCH, Layers: [][]byte{layer}, Cmd: []string{"/marker"}})
	cache, err := NewLayerCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewLayerCache failed: %v", err)
	}

	online, err := ResolveImage(context.Background(), cache, registry.URL, "gvx/offline:v1", runtime.GOARCH)
	if err != nil {
		t.Fatalf("online ResolveImage failed: %v", err)
	}
	digests := slices.Clone(online.LayerDigests)
	if err := online.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	registry.Close()
	offline, err := ResolveImage(context.Background(), cache, registry.URL, "gvx/offline:v1", runtime.GOARCH)
	if err != nil {
		t.Fatalf("offline ResolveImage with a cached image failed: %v", err)
	}
	defer func() {
		if err := offline.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	}()
	if !slices.Equal(offline.LayerDigests, digests) || len(offline.Config.Cmd) != 1 || offline.Config.Cmd[0] != "/marker" {
		t.Fatalf("offline image = digests %v cmd %v, want digests %v and Cmd [/marker]", offline.LayerDigests, offline.Config.Cmd, digests)
	}

	emptyCache, err := NewLayerCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewLayerCache failed: %v", err)
	}
	if _, err := ResolveImage(context.Background(), emptyCache, registry.URL, "gvx/offline:v1", runtime.GOARCH); err == nil {
		t.Fatalf("offline ResolveImage with an empty cache succeeded, want the network error")
	}
}

func TestPlatformFailureHintNamesTheFix(t *testing.T) {
	for _, tc := range []struct {
		name string
		goos string
		err  error
		want string
	}{
		{"whpx is off", "windows", fmt.Errorf("gvx: open whpx backend: %w", whpx.ErrUnsupported), "Windows Hypervisor Platform"},
		{"hvf without the entitlement", "darwin", errors.New("hvf: hv_vm_create failed: HV_DENIED (0xfae94007)"), "codesign"},
		{"hvf reports the general error", "darwin", errors.New("hvf: hv_vm_create failed: HV_ERROR (0xfae94001)"), "entitlements.plist"},
		{"hvf in a virtual machine", "darwin", errors.New("hvf: hv_vm_create failed: HV_UNSUPPORTED (0xfae9400f)"), "nested virtualization"},
		{"a cause that gvx cannot name", "darwin", errors.New("hvf: out of memory"), ""},
		{"linux has no hardware backend", "linux", errors.New("anything"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := platformFailureHint(tc.goos, tc.err)
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("hint = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

func TestLinuxSystrapFailureHint(t *testing.T) {
	status139 := errors.New("gvx: systrap backend: initialize systrap: wait failed: ptrace status unexpected: got 139, wanted stopped (subprocess died)")
	eperm := errors.New("gvx: systrap backend: operation not permitted")

	for _, tc := range []struct {
		name        string
		err         error
		apparmor    string
		ptraceScope int
		wantAll     []string
		wantAbsent  []string
	}{
		{
			name:        "stacked containerd AppArmor profile",
			err:         status139,
			apparmor:    "cri-containerd.apparmor.d//&unconfined (enforce)\n",
			ptraceScope: 1,
			wantAll:     []string{"stacked AppArmor profile", "cri-containerd.apparmor.d//&unconfined", "PR #14487", "unconfined"},
			wantAbsent:  []string{"ptrace_scope"},
		},
		{
			name:        "stacked docker AppArmor profile with trailing NUL",
			err:         eperm,
			apparmor:    "docker-default//&unconfined (enforce)\x00",
			ptraceScope: 0,
			wantAll:     []string{"stacked AppArmor profile", "docker-default//&unconfined", "Docker Engine"},
		},
		{
			name:        "non-stacked enforcing AppArmor profile",
			err:         status139,
			apparmor:    "custom-profile (enforce)",
			ptraceScope: 1,
			wantAll:     []string{"AppArmor profile", "custom-profile", "unconfined"},
			wantAbsent:  []string{"stacked", "PR #14487"},
		},
		{
			name:        "complain mode AppArmor is not blamed",
			err:         status139,
			apparmor:    "cri-containerd.apparmor.d//&unconfined (complain)",
			ptraceScope: 1,
		},
		{
			name:        "AppArmor 4.0 unconfined mode profile is not blamed",
			err:         status139,
			apparmor:    "runc (unconfined)\n",
			ptraceScope: 1,
		},
		{
			name:        "SELinux context without mode suffix is ignored",
			err:         status139,
			apparmor:    "system_u:system_r:container_t:s0:c123,c456\n",
			ptraceScope: 1,
		},
		{
			name:        "custom non-unconfined stack omits containerd upgrade advice",
			err:         status139,
			apparmor:    "parent//&child (enforce)",
			ptraceScope: 1,
			wantAll:     []string{"stacked AppArmor profile", "parent//&child", "unconfined"},
			wantAbsent:  []string{"PR #14487", "Docker Engine"},
		},
		{
			name:        "mixed-mode stack with enforcing component still emits hint",
			err:         status139,
			apparmor:    "foo (enforce)//&bar (complain)",
			ptraceScope: 1,
			wantAll:     []string{"stacked AppArmor profile", "foo//&bar", "unconfined"},
			wantAbsent:  []string{"PR #14487"},
		},
		{
			name:        "mixed-mode stack with only complain and unconfined is not blamed",
			err:         status139,
			apparmor:    "foo (complain)//&unconfined",
			ptraceScope: 1,
		},
		{
			name:        "unconfined with yama ptrace_scope=1 returns empty",
			err:         status139,
			apparmor:    "unconfined\n",
			ptraceScope: 1,
		},
		{
			name:        "unconfined with yama ptrace_scope=2",
			err:         status139,
			apparmor:    "unconfined",
			ptraceScope: 2,
			wantAll:     []string{"kernel.yama.ptrace_scope=2", "0 or 1"},
			wantAbsent:  []string{"AppArmor"},
		},
		{
			name:        "both stacked AppArmor and yama ptrace_scope=3",
			err:         status139,
			apparmor:    "cri-containerd.apparmor.d//&unconfined (enforce)",
			ptraceScope: 3,
			wantAll:     []string{"stacked AppArmor profile", "kernel.yama.ptrace_scope=3"},
		},
		{
			name:        "kvm device permission error does not emit systrap hint",
			err:         fmt.Errorf("gvx: kvm backend: %w: open /dev/kvm: %w", ErrPlatformUnavailable, os.ErrPermission),
			apparmor:    "cri-containerd.apparmor.d//&unconfined (enforce)",
			ptraceScope: 3,
		},
		{
			name:        "unrelated error ignores AppArmor and ptrace_scope",
			err:         errors.New("out of memory"),
			apparmor:    "cri-containerd.apparmor.d//&unconfined (enforce)",
			ptraceScope: 3,
		},
		{
			name:        "nil error returns empty",
			err:         nil,
			apparmor:    "cri-containerd.apparmor.d//&unconfined (enforce)",
			ptraceScope: 3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := linuxSystrapFailureHint(tc.err, tc.apparmor, tc.ptraceScope)
			if len(tc.wantAll) == 0 {
				if got != "" {
					t.Fatalf("linuxSystrapFailureHint = %q, want empty", got)
				}
				return
			}
			for _, want := range tc.wantAll {
				if !strings.Contains(got, want) {
					t.Errorf("hint = %q, want substring %q", got, want)
				}
			}
			for _, bad := range tc.wantAbsent {
				if strings.Contains(got, bad) {
					t.Errorf("hint = %q, must not contain %q", got, bad)
				}
			}
		})
	}

	t.Run("openAutoForOS attaches Linux fallback hint once and preserves errors.Is", func(t *testing.T) {
		hwErr := fmt.Errorf("%w: no hypervisor backend for linux", ErrPlatformUnavailable)
		fbErr := fmt.Errorf("gvx: systrap backend: %w", status139)
		hintFn := func(goos string, err error) string {
			if goos != "linux" {
				return ""
			}
			return linuxSystrapFailureHint(err, "cri-containerd.apparmor.d//&unconfined (enforce)", 1)
		}
		_, err := openAutoForOSWithHint(
			"linux",
			func() (platform.Platform, string, error) { return nil, "", hwErr },
			func() (platform.Platform, string, error) { return nil, "", fbErr },
			true,
			hintFn,
		)
		if err == nil {
			t.Fatal("openAutoForOSWithHint succeeded, want error")
		}
		if !errors.Is(err, ErrPlatformUnavailable) || !errors.Is(err, status139) {
			t.Fatalf("error = %v, want wrapped ErrPlatformUnavailable and status139", err)
		}
		if count := strings.Count(err.Error(), "stacked AppArmor profile"); count != 1 {
			t.Errorf("stacked AppArmor hint count = %d in %q, want 1", count, err.Error())
		}
	})
}

func TestOpenPlatformAutoLinuxKVM(t *testing.T) {
	if runtime.GOOS != "linux" {
		if _, _, err := openKVM(); !errors.Is(err, ErrPlatformUnavailable) {
			t.Fatalf("openKVM() off Linux = %v, want ErrPlatformUnavailable", err)
		}
		if _, _, err := openKVMAuto(); !errors.Is(err, errKVMSkipped) {
			t.Fatalf("openKVMAuto() off Linux = %v, want errKVMSkipped", err)
		}
	}
	fb := func() (platform.Platform, string, error) { return nil, "systrap", nil }
	tests := []struct {
		name         string
		hwErr        error
		wantName     string
		wantFallback bool
	}{
		{"kvm usable", nil, "kvm", false},
		{"kvm skipped", fmt.Errorf("%w: host is a virtual machine", errKVMSkipped), "systrap", false},
		{"kvm failed", fmt.Errorf("%w: open /dev/kvm: busy", ErrPlatformUnavailable), "systrap", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hw := func() (platform.Platform, string, error) {
				if tc.hwErr != nil {
					return nil, "", tc.hwErr
				}
				return nil, "kvm", nil
			}
			got, err := openPlatformAuto("linux", hw, fb, false)
			if err != nil || got.name != tc.wantName || (got.fallbackFrom != nil) != tc.wantFallback {
				t.Fatalf("openPlatformAuto(linux) = (%q, fallback=%v, err=%v), want (%q, fallback set=%v)", got.name, got.fallbackFrom, err, tc.wantName, tc.wantFallback)
			}
		})
	}
}

func TestOpenPlatformAutoAndroidSkipsHardwareWarning(t *testing.T) {
	for _, goos := range []string{"android"} {
		t.Run(goos, func(t *testing.T) {
			var hwCalls, fbCalls int
			hw := func() (platform.Platform, string, error) {
				hwCalls++
				return nil, "", fmt.Errorf("%w: no hypervisor backend for %s", ErrPlatformUnavailable, goos)
			}
			fb := func() (platform.Platform, string, error) {
				fbCalls++
				return nil, "systrap", nil
			}
			got, err := openPlatformAuto(goos, hw, fb, false)
			if err != nil || got.name != "systrap" || got.fallbackFrom != nil || hwCalls != 0 || fbCalls != 1 {
				t.Fatalf("openPlatformAuto(%s) = (%q, fallback=%v, err=%v, hw=%d, fb=%d), want (systrap, nil, nil, 0, 1)", goos, got.name, got.fallbackFrom, err, hwCalls, fbCalls)
			}
		})
	}

	t.Run("windows opt-in fallback keeps warning reason", func(t *testing.T) {
		var hwCalls, fbCalls int
		hw := func() (platform.Platform, string, error) {
			hwCalls++
			return nil, "", fmt.Errorf("%w: whpx missing", ErrPlatformUnavailable)
		}
		fb := func() (platform.Platform, string, error) {
			fbCalls++
			return nil, "systrap", nil
		}
		got, err := openPlatformAuto("windows", hw, fb, true)
		if err != nil || got.name != "systrap" || got.fallbackFrom == nil || hwCalls != 1 || fbCalls != 1 {
			t.Fatalf("openPlatformAuto(windows) = (%q, fallback=%v, err=%v, hw=%d, fb=%d), want fallbackFrom set", got.name, got.fallbackFrom, err, hwCalls, fbCalls)
		}
	})
}
