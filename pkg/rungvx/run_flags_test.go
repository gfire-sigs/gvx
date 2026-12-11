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

package rungvx

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

func TestRunFlagsEnvironmentOrder(t *testing.T) {
	t.Setenv("FROM_HOST", "host-value")
	envFile := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(envFile, []byte("A=file\nB=file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, _, done, stderr := parse(t, "--env-file", envFile, "-e", "B=flag", "--env", "FROM_HOST", "-e", "NOT_SET_ANYWHERE_XYZ", "-image=x")
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	want := []string{"A=file", "B=file", "B=flag", "FROM_HOST=host-value"}
	if !reflect.DeepEqual(rc.cfg.Envv, want) {
		t.Errorf("Envv = %q, want %q (file lines first, then -e in order, an unset host variable dropped)", rc.cfg.Envv, want)
	}
}

func TestRunFlagsEntrypointAndCommand(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		wantEntrypoint []string
		wantSet        bool
		wantCmd        []string
	}{
		{"no override", []string{"-image=x", "--", "echo", "hi"}, nil, false, []string{"echo", "hi"}},
		{"override", []string{"--entrypoint", "/bin/sh", "-image=x", "--", "-c", "id"}, []string{"/bin/sh"}, true, []string{"-c", "id"}},
		{"empty override clears", []string{"--entrypoint=", "-image=x"}, nil, true, nil},
		{"image then arguments without a separator", []string{"alpine", "echo", "hi"}, nil, false, []string{"echo", "hi"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			cfg := rc.cfg
			if cfg.EntrypointSet != tc.wantSet || !reflect.DeepEqual(cfg.Entrypoint, tc.wantEntrypoint) || !reflect.DeepEqual(cfg.Cmd, tc.wantCmd) {
				t.Errorf("(Entrypoint, EntrypointSet, Cmd) = (%q, %v, %q), want (%q, %v, %q)",
					cfg.Entrypoint, cfg.EntrypointSet, cfg.Cmd, tc.wantEntrypoint, tc.wantSet, tc.wantCmd)
			}
		})
	}
}

func TestRunFlagsForAnELFBinaryUseArgv(t *testing.T) {
	rc, _, done, stderr := parse(t, "-bin=/tmp/app", "--", "-x", "1")
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	if !reflect.DeepEqual(rc.cfg.Argv, []string{"-x", "1"}) || len(rc.cfg.Cmd) != 0 {
		t.Errorf("(Argv, Cmd) = (%q, %q), want the arguments in Argv only", rc.cfg.Argv, rc.cfg.Cmd)
	}
}

func TestRunFlagsDockerShortAndLongNames(t *testing.T) {
	rc, _, done, stderr := parse(t,
		"-u", "bob:staff", "-h", "box", "--name", "web-1", "-w", "/srv", "-m", "256m", "--cpus", "1",
		"-cache-dir", "/tmp/cache", "-volume-dir", "/tmp/vols",
		"--network", "bridge", "--publish", "8080:80", "-P", "--rm", "-image=x")
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	cfg := rc.cfg
	if cfg.User != "bob:staff" || cfg.Hostname != "box" || cfg.Name != "web-1" || cfg.WorkDir != "/srv" {
		t.Errorf("identity settings = user %q hostname %q name %q workdir %q", cfg.User, cfg.Hostname, cfg.Name, cfg.WorkDir)
	}
	if cfg.OCICacheDir != "/tmp/cache" || cfg.VolumeDir != "/tmp/vols" {
		t.Errorf("storage dirs = cache %q volume %q, want /tmp/cache and /tmp/vols", cfg.OCICacheDir, cfg.VolumeDir)
	}
	if cfg.Resources != (gvx.Resources{MemoryBytes: 256 << 20, CPUMillis: 1000}) {
		t.Errorf("Resources = %+v, want 256 MiB and 1000 milli-CPUs", cfg.Resources)
	}
	if cfg.NetworkMode != gvx.NetModeNAT || !cfg.PublishAll || len(cfg.PortForwards) != 1 || cfg.PortForwards[0].HostPort != 8080 {
		t.Errorf("network settings = %q publishAll %v forwards %+v", cfg.NetworkMode, cfg.PublishAll, cfg.PortForwards)
	}
}

func TestRunFlagsClusterOfShortFlags(t *testing.T) {
	rc, _, done, stderr := parse(t, "-it", "-image=x")
	if done || !rc.cfg.TTY {
		t.Fatalf("-it: done=%v TTY=%v stderr=%s, want a TTY", done, rc.cfg.TTY, stderr)
	}
	rc, _, done, stderr = parse(t, "-ti", "-image=x")
	if done || !rc.cfg.TTY {
		t.Fatalf("-ti: done=%v TTY=%v stderr=%s, want a TTY", done, rc.cfg.TTY, stderr)
	}
	rc, _, done, stderr = parse(t, "-i", "-image=x")
	if done || rc.cfg.TTY {
		t.Fatalf("-i alone: done=%v TTY=%v stderr=%s, want no TTY", done, rc.cfg.TTY, stderr)
	}
}

func TestExpandShortClustersLeavesTheGuestArgumentsAlone(t *testing.T) {
	got := expandShortClusters([]string{"-itP", "-ro", "-p", "80", "alpine", "-it", "ls"})
	want := []string{"-i", "-t", "-P", "-ro", "-p", "80", "alpine", "-it", "ls"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("expandShortClusters = %q, want %q: -ro is a flag name, and the arguments after the image belong to the guest", got, want)
	}
	got = expandShortClusters([]string{"-image=x", "--", "-it"})
	if want = []string{"-image=x", "--", "-it"}; !reflect.DeepEqual(got, want) {
		t.Errorf("expandShortClusters = %q, want %q", got, want)
	}
}

func TestRunFlagsDockerPlatform(t *testing.T) {
	rc, _, done, stderr := parse(t, "--platform", "linux/arm64", "-image=x")
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	if rc.cfg.Architecture != "arm64" || rc.cfg.Platform != gvx.PlatformAuto || !rc.autoPlatform {
		t.Errorf("Architecture %q Platform %q autoPlatform %v, want arm64 on the automatic backend", rc.cfg.Architecture, rc.cfg.Platform, rc.autoPlatform)
	}
	rc, _, done, stderr = parse(t, "--platform=systrap", "-image=x")
	if done || rc.cfg.Platform != gvx.PlatformSystrap || rc.autoPlatform {
		t.Errorf("--platform=systrap: done=%v Platform=%q autoPlatform=%v stderr=%s", done, rc.cfg.Platform, rc.autoPlatform, stderr)
	}
}

func TestRunFlagsCPUProfile(t *testing.T) {
	rc, _, done, stderr := parse(t, "-image=x")
	if done || rc.cfg.CPUProfile != gvx.CPUProfileHost {
		t.Fatalf("no --cpu-profile: done=%v CPUProfile=%q stderr=%s, want the host profile", done, rc.cfg.CPUProfile, stderr)
	}
	rc, _, done, stderr = parse(t, "--cpu-profile", "Portable", "-image=x")
	if done || rc.cfg.CPUProfile != gvx.CPUProfilePortable {
		t.Fatalf("--cpu-profile Portable: done=%v CPUProfile=%q stderr=%s, want the portable profile", done, rc.cfg.CPUProfile, stderr)
	}
}

func TestRunFlagsRejectUnsupportedAndInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"detach", []string{"-d", "-image=x"}, "-d is not supported"},
		{"windows image platform", []string{"--platform", "windows/amd64", "-image=x"}, "image platform"},
		{"host network", []string{"--network", "host", "-image=x"}, "--auto-publish"},
		{"container network", []string{"--network", "container:db", "-image=x"}, "own network stack"},
		{"unknown network", []string{"--network", "mynet", "-image=x"}, "nat (or bridge), wg, or none"},
		{"small memory", []string{"-m", "1m", "-image=x"}, "-m"},
		{"bad cpus", []string{"--cpus", "abc", "-image=x"}, "--cpus"},
		{"unknown CPU profile", []string{"--cpu-profile", "pentium", "-image=x"}, "--cpu-profile"},
		{"negative bandwidth", []string{"--net-tx-bps=-1", "-image=x"}, "net-tx-bps:"},
		{"non-NAT bandwidth", []string{"--net=none", "--net-rx-bps=0", "-image=x"}, "require -net=nat"},
		{"bad env name", []string{"-e", "A B=1", "-image=x"}, "-e"},
		{"unknown pull policy", []string{"--pull", "sometimes", "-image=x"}, "--pull"},
		{"missing env file", []string{"--env-file", filepath.Join(t.TempDir(), "absent.env"), "-image=x"}, "--env-file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, code, done, stderr := parse(t, tc.args...)
			if !done || code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("parseRunArgs(%v) = (code %d, done %v, stderr %q), want usage error 2 that mentions %q", tc.args, code, done, stderr, tc.want)
			}
		})
	}
}

func TestNetworkForAcceptsOnlyCLIModes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want gvx.NetworkMode
	}{
		{"nat", gvx.NetModeNAT},
		{"bridge", gvx.NetModeNAT},
		{" Default ", gvx.NetModeNAT},
		{"", gvx.NetModeNAT},
		{"wg", gvx.NetModeWireGuard},
		{"NONE", gvx.NetModeNone},
	} {
		got, err := networkFor(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("networkFor(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		in       string
		want     []string
		mustOmit string
	}{
		{"host", []string{"own network stack", "--auto-publish", "or -p", "host.docker.internal"}, ""},
		{"container", []string{"own network stack"}, "host.docker.internal"},
		{"container:db", []string{"own network stack"}, "host.docker.internal"},
		{"mynet", []string{"nat (or bridge), wg, or none"}, ""},
		{"link", []string{"nat (or bridge), wg, or none"}, ""},
	} {
		got, err := networkFor(tc.in)
		if err == nil {
			t.Errorf("networkFor(%q) = %q, want an error", tc.in, got)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("networkFor(%q) error %q does not mention %q", tc.in, err, w)
			}
		}
		if tc.mustOmit != "" && strings.Contains(err.Error(), tc.mustOmit) {
			t.Errorf("networkFor(%q) error %q mentions %q", tc.in, err, tc.mustOmit)
		}
	}
}

func TestRunFlagsLinkSocket(t *testing.T) {
	sock := filepath.Join(shortSocketDir(t), "link.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen(%q): %v", sock, err)
	}
	defer ln.Close()

	rc, code, done, stderr := parse(t, "--link-socket", sock, "-image=x")
	if done || code != 0 {
		t.Fatalf("parse --link-socket: code=%d, done=%t, stderr=%q", code, done, stderr)
	}
	if rc.cfg.LinkConn == nil {
		t.Fatal("LinkConn = nil, want a connection to the link socket")
	}
	defer rc.cfg.LinkConn.Close()
	if rc.cfg.NetworkMode != gvx.NetModeLink {
		t.Errorf("NetworkMode = %q, want %q", rc.cfg.NetworkMode, gvx.NetModeLink)
	}

	for _, args := range [][]string{
		{"--link-socket", sock, "--network=none", "-image=x"},
		{"--link-socket", sock, "--net-tx-bps=100", "-image=x"},
		{"--link-socket", filepath.Join(filepath.Dir(sock), "missing.sock"), "-image=x"},
	} {
		if _, code, done, _ := parse(t, args...); !done || code != 2 {
			t.Errorf("parse %q: code=%d, done=%t, want usage error", args, code, done)
		}
	}
}

func TestRunFlagsPullPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want gvx.PullPolicy
	}{
		{"default", []string{"-image=x"}, gvx.PullMissing},
		{"always", []string{"--pull=always", "-image=x"}, gvx.PullAlways},
		{"missing", []string{"--pull", "missing", "-image=x"}, gvx.PullMissing},
		{"never with one dash", []string{"-pull=never", "-image=x"}, gvx.PullNever},
		{"case and spaces", []string{"--pull", " Never ", "-image=x"}, gvx.PullNever},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.PullPolicy != tc.want {
				t.Errorf("PullPolicy = %q, want %q", rc.cfg.PullPolicy, tc.want)
			}
		})
	}
}

func TestRunFlagsHostCACertsIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", []string{"-image=x"}, false},
		{"single dash", []string{"-host-ca-certs", "-image=x"}, true},
		{"double dash", []string{"--host-ca-certs", "-image=x"}, true},
		{"explicit false", []string{"--host-ca-certs=false", "-image=x"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.HostCACerts != tc.want {
				t.Errorf("HostCACerts = %v, want %v", rc.cfg.HostCACerts, tc.want)
			}
		})
	}
}

func TestRunFlagsAllowUnconfinedSystrapIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", []string{"-image=x"}, false},
		{"single dash", []string{"-allow-unconfined-systrap", "-image=x"}, true},
		{"double dash", []string{"--allow-unconfined-systrap", "-image=x"}, true},
		{"explicit false", []string{"--allow-unconfined-systrap=false", "-image=x"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.AllowUnconfinedSystrap != tc.want {
				t.Errorf("AllowUnconfinedSystrap = %v, want %v", rc.cfg.AllowUnconfinedSystrap, tc.want)
			}
		})
	}
}

func TestRunFlagsOverlayMount(t *testing.T) {
	rc, _, done, stderr := parse(t,
		"--mount", "type=overlay,src=base-vol,upper=branch-a,dst=/mnt/persist",
		"--mount", "type=overlay,src=base-vol,dst=/mnt/scratch,tmpfs-size=16m",
		"-image=x",
	)
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	want := []gvx.Mount{
		{Kind: gvx.MountOverlay, VolumeName: "base-vol", UpperVolumeName: "branch-a", GuestPath: "/mnt/persist"},
		{Kind: gvx.MountOverlay, VolumeName: "base-vol", GuestPath: "/mnt/scratch", TmpfsSizeBytes: 16 << 20},
	}
	if !reflect.DeepEqual(rc.cfg.Mounts, want) {
		t.Fatalf("Mounts = %+v, want %+v", rc.cfg.Mounts, want)
	}

	_, code, badDone, badStderr := parse(t, "--mount", "type=overlay,src=same,upper=same,dst=/mnt/bad", "-image=x")
	if !badDone || code != 2 || !strings.Contains(badStderr, "--mount") {
		t.Fatalf("self-overlay = (code=%d, done=%v, stderr=%q), want usage error 2", code, badDone, badStderr)
	}
}

func TestRunFlagsAutoPublishIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", []string{"-image=x"}, false},
		{"single dash", []string{"-auto-publish", "-image=x"}, true},
		{"double dash", []string{"--auto-publish", "-image=x"}, true},
		{"explicit false", []string{"--auto-publish=false", "-image=x"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.AutoPublishPorts != tc.want {
				t.Errorf("AutoPublishPorts = %v, want %v", rc.cfg.AutoPublishPorts, tc.want)
			}
		})
	}
}

func TestRunFlagsSetNATBandwidth(t *testing.T) {
	rc, code, done, stderr := parse(t, "--network=bridge", "--net-tx-bps", "1000000000000", "--net-rx-bps=100", "-image=x")
	if done || code != 0 {
		t.Fatalf("parse NAT bandwidth flags: code=%d, done=%t, stderr=%q", code, done, stderr)
	}
	rates := rc.cfg.NetworkBandwidth
	if rates.TXBPS != 1_000_000_000_000 || rates.RXBPS != 100 {
		t.Fatalf("configured bandwidth = %+v, want TX 1000000000000 and RX 100 bps", rates)
	}
	if _, code, done, _ := parse(t, "--net-tx-bps=1000000000001", "-image=x"); !done || code != 2 {
		t.Fatalf("parse rate above NAT bandwidth maximum: code=%d, done=%t, want usage error", code, done)
	}
}

func TestRunFlagsMountVolumeSizeAndEphemeral(t *testing.T) {
	rc, _, done, stderr := parse(t,
		"--mount", "type=volume,src=data,dst=/data,size=64m",
		"--mount", "type=volume,dst=/scratch,ephemeral,size=32m",
		"-image=x",
	)
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	want := []gvx.Mount{
		{Kind: gvx.MountVolume, VolumeName: "data", GuestPath: "/data", SizeBytes: 64 << 20},
		{Kind: gvx.MountVolume, GuestPath: "/scratch", Ephemeral: true, SizeBytes: 32 << 20},
	}
	if !reflect.DeepEqual(rc.cfg.Mounts, want) {
		t.Fatalf("Mounts = %+v, want %+v", rc.cfg.Mounts, want)
	}

	for _, bad := range []string{
		"type=volume,src=data,dst=/data,size=20m",
		"type=volume,src=data,dst=/scratch,ephemeral",
		"type=volume,dst=/scratch,ephemeral,readonly",
	} {
		_, code, badDone, badStderr := parse(t, "--mount", bad, "-image=x")
		if !badDone || code != 2 || !strings.Contains(badStderr, "--mount") {
			t.Fatalf("--mount %q = (code=%d, done=%v, stderr=%q), want usage error 2", bad, code, badDone, badStderr)
		}
	}
}

func TestRunFlagsUmaskAndHostfsMountOptions(t *testing.T) {
	rcDefault, _, done, stderr := parse(t, "-image=x")
	if done {
		t.Fatalf("parse default ended: %s", stderr)
	}
	if rcDefault.cfg.Umask != nil {
		t.Fatalf("default Umask = %v, want nil", *rcDefault.cfg.Umask)
	}

	rc, _, done, stderr := parse(t,
		"--umask=0002",
		"--mount", "type=bind,src=/tmp/shared,dst=/shared,perms=host",
		"--mount", "type=bind,src=/tmp/virt,dst=/virt,meta-dir=/tmp/meta",
		"-image=x",
	)
	if done {
		t.Fatalf("parse --umask=0002 ended: %s", stderr)
	}
	if rc.cfg.Umask == nil || *rc.cfg.Umask != 0o002 {
		t.Fatalf("Umask = %v, want 0002", rc.cfg.Umask)
	}
	wantMounts := []gvx.Mount{
		{Kind: gvx.MountBind, HostPath: "/tmp/shared", GuestPath: "/shared", PermMode: gvx.HostPermHost},
		{Kind: gvx.MountBind, HostPath: "/tmp/virt", GuestPath: "/virt", MetaDir: "/tmp/meta"},
	}
	if !reflect.DeepEqual(rc.cfg.Mounts, wantMounts) {
		t.Fatalf("Mounts = %+v, want %+v", rc.cfg.Mounts, wantMounts)
	}

	rcHost, _, done, stderr := parse(t, "--umask=host", "-image=x")
	if done {
		t.Fatalf("parse --umask=host ended: %s", stderr)
	}
	if rcHost.cfg.Umask == nil || *rcHost.cfg.Umask != hostProcessUmask() {
		t.Fatalf("Umask(host) = %v, want %#o", rcHost.cfg.Umask, hostProcessUmask())
	}

	for _, args := range [][]string{
		{"--umask=", "-image=x"},
		{"--umask=0888", "-image=x"},
		{"--umask=1000", "-image=x"},
		{"--mount", "type=bind,src=/a,dst=/a,perms=host,meta-dir=/m", "-image=x"},
	} {
		_, code, badDone, _ := parse(t, args...)
		if !badDone || code != 2 {
			t.Fatalf("parse(%v) = (code=%d, done=%v), want usage error 2", args, code, badDone)
		}
	}
}

func TestRunFlagsHostUser(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		wantUser string
		wantHost bool
	}{
		{"keyword", []string{"--user=host", "-image=x"}, "", true},
		{"keyword with space", []string{"-u", " host ", "-image=x"}, "", true},
		{"uppercase not keyword", []string{"--user=HOST", "-image=x"}, "HOST", false},
		{"host group", []string{"--user=host:host", "-image=x"}, "host:host", false},
		{"number", []string{"--user=1000", "-image=x"}, "1000", false},
		{"unset", []string{"-image=x"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.User != tc.wantUser || rc.cfg.HostIdentity != tc.wantHost {
				t.Fatalf("User = %q, HostIdentity = %v, want %q, %v", rc.cfg.User, rc.cfg.HostIdentity, tc.wantUser, tc.wantHost)
			}
		})
	}
}

func TestRunFlagsMountSymlinksHost(t *testing.T) {
	wsDir := t.TempDir()
	spec := "type=bind,src=" + wsDir + ",dst=/work,readonly,symlinks=host"
	rc, code, done, stderr := parse(t, "--mount", spec, "-image=x")
	if runtime.GOOS != "linux" {
		if !done || code != 2 {
			t.Fatalf("parse(%q) off Linux = (code=%d, done=%v, stderr=%q), want usage error 2", spec, code, done, stderr)
		}
		return
	}
	if done {
		t.Fatalf("parse(%q) ended on Linux: %s", spec, stderr)
	}
	want := []gvx.Mount{{
		Kind:        gvx.MountBind,
		HostPath:    wsDir,
		GuestPath:   "/work",
		ReadOnly:    true,
		SymlinkMode: gvx.SymlinkHost,
	}}
	if !reflect.DeepEqual(rc.cfg.Mounts, want) {
		t.Fatalf("Mounts = %+v, want %+v", rc.cfg.Mounts, want)
	}
}

func TestRunFlagsMountNoAtime(t *testing.T) {
	rc, _, done, stderr := parse(t, "--mount", "type=volume,src=data,dst=/v,noatime", "-image=x")
	if done {
		t.Fatalf("parseRunArgs failed: %s", stderr)
	}
	want := []gvx.Mount{{
		Kind:       gvx.MountVolume,
		VolumeName: "data",
		GuestPath:  "/v",
		NoAtime:    true,
	}}
	if !reflect.DeepEqual(rc.cfg.Mounts, want) {
		t.Fatalf("Mounts = %+v, want %+v", rc.cfg.Mounts, want)
	}

	for _, tc := range []struct {
		name    string
		spec    string
		wantErr string
	}{
		{"bind", "type=bind,src=/tmp,dst=/g,noatime", "noatime needs type=volume"},
		{"tmpfs", "type=tmpfs,dst=/t,noatime", "noatime needs type=volume"},
		{"overlay", "type=overlay,src=base,dst=/o,noatime", "noatime needs type=volume"},
		{"value", "type=volume,src=data,dst=/v,noatime=true", "noatime takes no value"},
		{"hostfs", "type=volume,src=data,dst=/v,driver=hostfs,noatime", "noatime requires driver=ext4lite"},
		{"perms conflict", "type=volume,src=data,dst=/v,noatime,perms=host", "hostfs volumes only"},
	} {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			_, code, done, stderr := parse(t, "--mount", tc.spec, "-image=x")
			if !done || code != 2 || !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("parse(--mount %q) = (code=%d, done=%v, stderr=%q), want code 2 containing %q", tc.spec, code, done, stderr, tc.wantErr)
			}
		})
	}
}
