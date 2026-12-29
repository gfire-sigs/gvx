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
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/hvtest"
	"z.gfire.dev/gvx/internal/testelf"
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
		{"unknown network", []string{"--network", "mynet", "-image=x"}, "nat (or bridge), wg, none, or link,layer=l3,socket=PATH"},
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
		got, err := parseNetworkSpec(tc.in)
		if err != nil || got.mode != tc.want {
			t.Errorf("parseNetworkSpec(%q) = (%+v, %v), want mode %q", tc.in, got, err, tc.want)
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
		{"mynet", []string{"nat (or bridge), wg, none, or link,layer=l3,socket=PATH"}, ""},
		{"link", []string{"requires options", "link,layer=l3,socket=PATH"}, ""},
		{"nat,layer=l3", []string{`unknown nat network option "layer"`}, ""},
		{"none,isolate-lan", []string{`network "none" does not accept options`}, ""},
	} {
		got, err := parseNetworkSpec(tc.in)
		if err == nil {
			t.Errorf("parseNetworkSpec(%q) = %+v, want an error", tc.in, got)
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

func TestParseLinkNetworkSpec(t *testing.T) {
	for _, tc := range []struct {
		in       string
		wantSock string
	}{
		{"link,layer=l3,socket=/tmp/link.sock", "/tmp/link.sock"},
		{"LINK, socket=/tmp/a.sock , LAYER=L3", "/tmp/a.sock"},
		{`link,layer=l3,socket="/tmp/a,b/link.sock"`, "/tmp/a,b/link.sock"},
		{`link,layer=l3,socket='/tmp/a, b/link.sock'`, "/tmp/a, b/link.sock"},
		{`link,layer=l3,"socket=/tmp/c,d/link.sock"`, "/tmp/c,d/link.sock"},
		{`link,layer=l3,socket=C:\dir\link.sock`, `C:\dir\link.sock`},
	} {
		spec, err := parseNetworkSpec(tc.in)
		if err != nil {
			t.Fatalf("parseNetworkSpec(%q) error: %v", tc.in, err)
		}
		if spec.mode != gvx.NetModeLink || spec.linkSocket != tc.wantSock {
			t.Errorf("parseNetworkSpec(%q) = %+v, want mode=%q socket=%q", tc.in, spec, gvx.NetModeLink, tc.wantSock)
		}
	}

	for _, tc := range []struct {
		in   string
		want string
	}{
		{"link", "requires options"},
		{"link,", "empty field"},
		{"link,layer=l2,socket=/tmp/a.sock", `layer "l2" is not yet supported`},
		{"link,layer=l4,socket=/tmp/a.sock", `unsupported link network layer "l4"`},
		{"link,layer=,socket=/tmp/a.sock", `option "layer" must not be empty`},
		{"link,socket=/tmp/a.sock", "requires layer=l3"},
		{"link,layer=l3", "requires socket=PATH"},
		{"link,layer=l3,socket=", `option "socket" must not be empty`},
		{"link,layer=l3,socket=   ", `option "socket" must not be empty`},
		{"link,layer=l3,socket=/tmp/a.sock,layer=l3", `duplicate link network option "layer"`},
		{"link,layer=l3,socket=/tmp/a.sock,socket=/tmp/b.sock", `duplicate link network option "socket"`},
		{"link,layer=l3,socket=/tmp/a.sock,mtu=1420", `unknown link network option "mtu"`},
		{"link,l3,socket=/tmp/a.sock", "must use key=value syntax"},
		{"link,layer=l3,,socket=/tmp/a.sock", "empty field"},
		{`link,layer=l3,socket="/tmp/unterminated`, "unterminated"},
	} {
		spec, err := parseNetworkSpec(tc.in)
		if err == nil {
			t.Errorf("parseNetworkSpec(%q) = %+v, want error mentioning %q", tc.in, spec, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseNetworkSpec(%q) error = %q, want %q", tc.in, err, tc.want)
		}
	}
}

func TestParseNATAndWireGuardNetworkSpecs(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want networkSpec
	}{
		{
			in: "nat,isolate-lan",
			want: networkSpec{
				mode:          gvx.NetModeNAT,
				isolateLAN:    true,
				isolateLANSet: true,
			},
		},
		{
			in: "nat,isolate-lan=false",
			want: networkSpec{
				mode:          gvx.NetModeNAT,
				isolateLAN:    false,
				isolateLANSet: true,
			},
		},
		{
			in: `bridge,isolate-lan=true,policy="/tmp/a,b/policy.yaml",tx-bps=2000000,rx-bps=8000000`,
			want: networkSpec{
				mode:          gvx.NetModeNAT,
				isolateLAN:    true,
				isolateLANSet: true,
				natPolicyFile: "/tmp/a,b/policy.yaml",
				txBPS:         2000000,
				txBPSSet:      true,
				rxBPS:         8000000,
				rxBPSSet:      true,
			},
		},
		{
			in: `default,policy=C:\dir\policy.json,tx-bps=0`,
			want: networkSpec{
				mode:          gvx.NetModeNAT,
				natPolicyFile: `C:\dir\policy.json`,
				txBPS:         0,
				txBPSSet:      true,
			},
		},
		{
			in: "wg,conf=/etc/gvx/wg0.conf",
			want: networkSpec{
				mode:   gvx.NetModeWireGuard,
				wgConf: "/etc/gvx/wg0.conf",
			},
		},
		{
			in: `wg,conf="/tmp/a, b/wg0.conf"`,
			want: networkSpec{
				mode:   gvx.NetModeWireGuard,
				wgConf: "/tmp/a, b/wg0.conf",
			},
		},
	} {
		got, err := parseNetworkSpec(tc.in)
		if err != nil {
			t.Fatalf("parseNetworkSpec(%q) error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("parseNetworkSpec(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		want string
	}{
		{"nat,isolate-lan=", `option "isolate-lan" must not be empty`},
		{"nat,isolate-lan=maybe", `invalid nat network option isolate-lan="maybe"`},
		{"nat,isolate-lan,isolate-lan=false", `duplicate nat network option "isolate-lan"`},
		{"nat,policy", `option "policy" must use key=value syntax`},
		{"nat,policy=", `option "policy" must not be empty`},
		{"nat,policy=/a.json,policy=/b.json", `duplicate nat network option "policy"`},
		{"nat,tx-bps", `option "tx-bps" must use key=value syntax`},
		{"nat,tx-bps=", `option "tx-bps" must not be empty`},
		{"nat,tx-bps=-1", `invalid nat network option tx-bps="-1"`},
		{"nat,rx-bps=abc", `invalid nat network option rx-bps="abc"`},
		{"nat,tx-bps=1,tx-bps=2", `duplicate nat network option "tx-bps"`},
		{"nat,rx-bps=1,rx-bps=2", `duplicate nat network option "rx-bps"`},
		{"nat,eth0-delay", `option "eth0-delay" must use key=value syntax`},
		{"nat,eth0-delay=", `option "eth0-delay" must not be empty`},
		{"nat,eth0-delay=100", `invalid nat network option eth0-delay="100": want a duration`},
		{"nat,eth0-delay=1s,eth0-delay=2s", `duplicate nat network option "eth0-delay"`},
		{"nat,eth0-tx-bps=-1", `invalid nat network option eth0-tx-bps="-1": want a non-negative integer`},
		{"nat,eth0-rx-bps=1k", `invalid nat network option eth0-rx-bps="1k": want a non-negative integer`},
		{"nat,eth0-tx-bps=1,eth0-tx-bps=1", `duplicate nat network option "eth0-tx-bps"`},
		{"nat,capture", `option "capture" must use key=value syntax`},
		{"nat,capture=", `option "capture" must not be empty`},
		{"nat,capture=a,capture=b", `duplicate nat network option "capture"`},
		{"nat,unknown=1", `unknown nat network option "unknown"`},
		{"wg,conf", `option "conf" must use key=value syntax`},
		{"wg,conf=", `option "conf" must not be empty`},
		{"wg,conf=/a.conf,conf=/b.conf", `duplicate wg network option "conf"`},
		{"wg,mtu=1420", `unknown wg network option "mtu"`},
	} {
		got, err := parseNetworkSpec(tc.in)
		if err == nil {
			t.Errorf("parseNetworkSpec(%q) = %+v, want error mentioning %q", tc.in, got, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseNetworkSpec(%q) error = %q, want %q", tc.in, err, tc.want)
		}
	}
}

// The options for eth0 set its link and its capture on run and restore. A capture replaces the file at its first
// write, so a command that fails before the start of the sandbox keeps the file.
func TestEth0Options(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a,b.pcap")
	const old = "the old capture"
	if err := os.WriteFile(file, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	arg := `-net=nat,eth0-tx-bps=1,eth0-rx-bps=2,eth0-delay=150ms,capture="` + file + `"`
	verify := func(cfg gvx.Config, code int, done bool, stderr string) {
		t.Helper()
		if done || code != 0 || stderr != "" || cfg.Eth0Link != (gvx.Eth0Link{TXBPS: 1, RXBPS: 2, Delay: 150 * time.Millisecond}) || cfg.Eth0Capture == nil {
			t.Fatalf("%s gives the code %d, done %t, the link %+v, and the capture %v; errors %q", arg, code, done, cfg.Eth0Link, cfg.Eth0Capture, stderr)
		}
		if got, err := os.ReadFile(file); string(got) != old {
			t.Errorf("before the start, the capture file has %q, %v", got, err)
		}
		for _, text := range []string{"new ", "data"} {
			if _, err := io.WriteString(cfg.Eth0Capture, text); err != nil {
				t.Fatal(err)
			}
		}
		if err := cfg.Eth0Capture.(*captureFile).file.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(file); string(got) != "new data" {
			t.Errorf("the capture file has %q, %v", got, err)
		}
		if err := os.WriteFile(file, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run, code, done, errs := parse(t, arg, "-image=x")
	verify(run.cfg, code, done, errs)
	var stderr bytes.Buffer
	restore, code, done := parseRestoreArgs([]string{"-checkpoint-dir", t.TempDir(), arg}, nil, io.Discard, &stderr)
	verify(restore.cfg, code, done, stderr.String())

	for _, tc := range [][2]string{
		{"-net=nat,eth0-delay=11s", "the delay of eth0 11s is not between 0 and 10s"},
		{"-net=nat,eth0-tx-bps=1000000000001", "the TX speed of eth0 1000000000001 exceeds"},
	} {
		if _, code, done, stderr := parse(t, tc[0], "-image=x"); !done || code == 0 || !strings.Contains(stderr, tc[1]) {
			t.Errorf("%s gives the code %d, done %t, and the errors %q; want %q", tc[0], code, done, stderr, tc[1])
		}
	}
}

func TestRunAndRestoreStructuredNetworkOptionsAndDeprecations(t *testing.T) {
	policyFile := filepath.Join(t.TempDir(), "p,1.json")
	if err := os.WriteFile(policyFile, []byte(testNATPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	// Structured -net=nat,... sets all NAT options without emitting deprecation warnings.
	natArg := `nat,isolate-lan,policy="` + policyFile + `",tx-bps=2000000,rx-bps=8000000`
	rc, code, done, stderr := parse(t, "-net="+natArg, "-image=x")
	if done || code != 0 {
		t.Fatalf("parse -net=%s: code=%d, done=%t, stderr=%q", natArg, code, done, stderr)
	}
	if stderr != "" {
		t.Errorf("structured -net=nat emitted unexpected stderr: %q", stderr)
	}
	if rc.cfg.NetworkMode != gvx.NetModeNAT || !rc.cfg.IsolateLAN || rc.cfg.NetworkPolicy == nil ||
		rc.cfg.NetworkBandwidth.TXBPS != 2000000 || rc.cfg.NetworkBandwidth.RXBPS != 8000000 {
		t.Errorf("unexpected NAT config: mode=%q isolateLAN=%v policy=%v bw=%+v",
			rc.cfg.NetworkMode, rc.cfg.IsolateLAN, rc.cfg.NetworkPolicy != nil, rc.cfg.NetworkBandwidth)
	}

	// Structured -net=wg,conf=... works on restore without emitting deprecation warnings.
	var restoreErr bytes.Buffer
	rrc, code, done := parseRestoreArgs([]string{"-checkpoint-dir", t.TempDir(), `-net=wg,conf="/tmp/a,b/wg0.conf"`}, nil, io.Discard, &restoreErr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs -net=wg,conf: code=%d, done=%t, stderr=%q", code, done, restoreErr.String())
	}
	if restoreErr.String() != "" {
		t.Errorf("structured -net=wg,conf emitted unexpected stderr: %q", restoreErr.String())
	}
	if rrc.cfg.NetworkMode != gvx.NetModeWireGuard || rrc.cfg.WireGuardConfigPath != "/tmp/a,b/wg0.conf" {
		t.Errorf("restore wg config = (mode=%q, path=%q)", rrc.cfg.NetworkMode, rrc.cfg.WireGuardConfigPath)
	}

	// Combining structured -net options with legacy flags is rejected.
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"policy conflict", []string{`-net=nat,policy="` + policyFile + `"`, "--nat-policy-file", policyFile, "-image=x"}, "cannot be combined"},
		{"tx-bps conflict", []string{"-net=nat,tx-bps=100", "--net-tx-bps=200", "-image=x"}, "cannot be combined"},
		{"rx-bps conflict", []string{"-net=nat,rx-bps=100", "--net-rx-bps=200", "-image=x"}, "cannot be combined"},
		{"isolate-lan conflict", []string{"-net=nat,isolate-lan", "-isolate-lan", "-image=x"}, "cannot be combined"},
		{"wg-conf conflict", []string{"-net=wg,conf=/a.conf", "-wg-conf=/b.conf", "-image=x"}, "cannot be combined"},
		{"wg-config conflict", []string{"-net=wg,conf=/a.conf", "-wg-config=/b.conf", "-image=x"}, "cannot be combined"},
		{"wg-conf and wg-config conflict", []string{"-net=wg", "-wg-conf=/a.conf", "-wg-config=/b.conf", "-image=x"}, "cannot be combined"},
	} {
		if _, code, done, errStr := parse(t, tc.args...); !done || code != 2 || !strings.Contains(errStr, tc.want) {
			t.Errorf("%s: code=%d, done=%t, stderr=%q, want code 2 mentioning %q", tc.name, code, done, errStr, tc.want)
		}
	}

	// Legacy flags emit deprecation warnings on stderr for both run and restore.
	for _, tc := range []struct {
		name            string
		flagArgs        []string
		wantFlag        string
		wantReplacement string
	}{
		{"wg-conf", []string{"-net=wg", "-wg-conf=/tmp/wg.conf"}, "-wg-conf", "-net=wg,conf=FILE"},
		{"wg-config", []string{"-net=wg", "-wg-config=/tmp/wg.conf"}, "-wg-config", "-net=wg,conf=FILE"},
		{"isolate-lan", []string{"-isolate-lan"}, "-isolate-lan", "-net=nat,isolate-lan"},
		{"nat-policy-file", []string{"--nat-policy-file", policyFile}, "--nat-policy-file", "-net=nat,policy=FILE"},
		{"net-tx-bps", []string{"--net-tx-bps=1000"}, "--net-tx-bps", "-net=nat,tx-bps=N"},
		{"net-rx-bps", []string{"--net-rx-bps=2000"}, "--net-rx-bps", "-net=nat,rx-bps=N"},
	} {
		t.Run("run/"+tc.name, func(t *testing.T) {
			args := append(append([]string(nil), tc.flagArgs...), "-image=x")
			_, code, done, errStr := parse(t, args...)
			if done || code != 0 {
				t.Fatalf("parse %v failed: code=%d, done=%t, stderr=%q", args, code, done, errStr)
			}
			if !strings.Contains(errStr, tc.wantFlag) || !strings.Contains(errStr, "deprecated and may be removed in a future release") || !strings.Contains(errStr, tc.wantReplacement) {
				t.Errorf("stderr = %q, want deprecation warning for %s pointing to %s", errStr, tc.wantFlag, tc.wantReplacement)
			}
		})
		t.Run("restore/"+tc.name, func(t *testing.T) {
			args := append([]string{"-checkpoint-dir", t.TempDir()}, tc.flagArgs...)
			var errBuf bytes.Buffer
			_, code, done := parseRestoreArgs(args, nil, io.Discard, &errBuf)
			if done || code != 0 {
				t.Fatalf("parseRestoreArgs %v failed: code=%d, done=%t, stderr=%q", args, code, done, errBuf.String())
			}
			errStr := errBuf.String()
			if !strings.Contains(errStr, tc.wantFlag) || !strings.Contains(errStr, "deprecated and may be removed in a future release") || !strings.Contains(errStr, tc.wantReplacement) {
				t.Errorf("stderr = %q, want deprecation warning for %s pointing to %s", errStr, tc.wantFlag, tc.wantReplacement)
			}
		})
	}
	// Post-buildBaseConfig usage errors must not emit deprecation warnings.
	if _, code, done, errStr := parse(t, "-isolate-lan", "--control", "-image=x"); !done || code != 2 || strings.Contains(errStr, "deprecated") {
		t.Errorf("post-error parse = (code=%d, done=%t, stderr=%q), want code 2 without deprecation warning", code, done, errStr)
	}

	// rungvx update keeps --isolate-lan, --net-tx-bps, and --net-rx-bps non-deprecated.
	res := runCLIArgs(t, nil, "update", "--help")
	if res.code != 0 || strings.Contains(strings.ToLower(res.stderr), "deprecated") {
		t.Errorf("rungvx update --help = (code=%d, stderr=%q), want non-deprecated help", res.code, res.stderr)
	}
}

func TestRunAndRestoreFlagsLinkNetwork(t *testing.T) {
	sock := filepath.Join(shortSocketDir(t), "link.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen(%q): %v", sock, err)
	}
	accepted := make(chan net.Conn, 4)
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	defer func() {
		_ = ln.Close()
		acceptWG.Wait()
		for {
			select {
			case c := <-accepted:
				_ = c.Close()
			default:
				return
			}
		}
	}()
	netArg := "link,layer=l3,socket=" + sock
	rc, code, done, stderr := parse(t, "--network", netArg, "-image=x")
	if done || code != 0 {
		t.Fatalf("parse --network=%s: code=%d, done=%t, stderr=%q", netArg, code, done, stderr)
	}
	if rc.cfg.NetworkMode != gvx.NetModeLink {
		t.Errorf("NetworkMode = %q, want %q", rc.cfg.NetworkMode, gvx.NetModeLink)
	}
	if rc.linkSocket != sock {
		t.Errorf("linkSocket = %q, want %q", rc.linkSocket, sock)
	}
	if rc.cfg.LinkConn != nil {
		_ = rc.cfg.LinkConn.Close()
		t.Fatal("parseRunArgs dialed LinkConn during flag parsing; want nil until sandbox startup")
	}

	// Restore shares the flag parser and rejects NAT-only options with link mode.
	ckptDir := t.TempDir()
	var restoreErr bytes.Buffer
	rrc, code, done := parseRestoreArgs([]string{"-checkpoint-dir", ckptDir, "-net=" + netArg}, nil, io.Discard, &restoreErr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs -net=%s: code=%d, done=%t, stderr=%q", netArg, code, done, restoreErr.String())
	}
	if rrc.cfg.NetworkMode != gvx.NetModeLink || rrc.linkSocket != sock || rrc.cfg.LinkConn != nil {
		t.Errorf("restore parsed = (mode=%q, linkSocket=%q, LinkConn=%v), want (%q, %q, nil)",
			rrc.cfg.NetworkMode, rrc.linkSocket, rrc.cfg.LinkConn, gvx.NetModeLink, sock)
	}

	policyFile := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyFile, []byte(`{"default_action":"allow"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"run with bandwidth", []string{"-net=" + netArg, "--net-tx-bps=100", "-image=x"}, "require -net=nat"},
		{"run with nat policy", []string{"-net=" + netArg, "--nat-policy-file", policyFile, "-image=x"}, "requires -net=nat"},
		{"run with isolate-lan", []string{"-net=" + netArg, "-isolate-lan", "-image=x"}, "cannot be used with -net=link"},
		{"run with wg-conf", []string{"-net=" + netArg, "-wg-conf=/tmp/wg.conf", "-image=x"}, "cannot be used with -net=link"},
		{"run with control without name", []string{"-net=" + netArg, "--control", "-image=x"}, "--control requires --name"},
	} {
		if _, code, done, errStr := parse(t, tc.args...); !done || code != 2 || !strings.Contains(errStr, tc.want) {
			t.Errorf("%s: code=%d, done=%t, stderr=%q, want code 2 mentioning %q", tc.name, code, done, errStr, tc.want)
		}
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"restore with nat policy", []string{"-checkpoint-dir", ckptDir, "-net=" + netArg, "--nat-policy-file", policyFile}, "requires -net=nat"},
		{"restore with bandwidth", []string{"-checkpoint-dir", ckptDir, "-net=" + netArg, "--net-tx-bps=100"}, "require -net=nat"},
		{"restore with isolate-lan", []string{"-checkpoint-dir", ckptDir, "-net=" + netArg, "-isolate-lan"}, "cannot be used with -net=link"},
		{"restore with wg-conf", []string{"-checkpoint-dir", ckptDir, "-net=" + netArg, "-wg-conf=/tmp/wg.conf"}, "cannot be used with -net=link"},
	} {
		var errBuf bytes.Buffer
		if _, code, done := parseRestoreArgs(tc.args, nil, io.Discard, &errBuf); !done || code != 2 || !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("%s: code=%d, done=%t, stderr=%q, want code 2 mentioning %q", tc.name, code, done, errBuf.String(), tc.want)
		}
	}

	// None of the parse-time operations above should have connected to the listener.
	select {
	case c := <-accepted:
		_ = c.Close()
		t.Fatal("flag parsing or validation unexpectedly dialed the link socket")
	default:
	}

	// dialLinkSocket dials when invoked at startup.
	var dialErr bytes.Buffer
	if !dialLinkSocket(t.Context(), &rc.cfg, rc.linkSocket, "rungvx run", &dialErr) {
		t.Fatalf("dialLinkSocket failed: %s", dialErr.String())
	}
	if rc.cfg.LinkConn == nil {
		t.Fatal("LinkConn = nil after dialLinkSocket")
	}
	_ = rc.cfg.LinkConn.Close()
	if peer := <-accepted; peer != nil {
		_ = peer.Close()
	}

	// Missing socket fails at startup with exit code 1.
	missingArg := "link,layer=l3,socket=" + filepath.Join(filepath.Dir(sock), "missing.sock")
	ctrlSock := filepath.Join(shortSocketDir(t), "ctrl.sock")
	var runErr bytes.Buffer
	if code := runSubcommand(t.Context(), []string{"-S", ctrlSock, "-net=" + missingArg, "-image=x"}, nil, io.Discard, &runErr); code != 1 || !strings.Contains(runErr.String(), "dial link socket:") {
		t.Errorf("runSubcommand missing socket = (code=%d, stderr=%q), want code 1 with dial link socket error", code, runErr.String())
	}
	if _, err := os.Stat(ctrlSock); !os.IsNotExist(err) {
		t.Errorf("control socket %q still exists after link dial failure (stat err=%v)", ctrlSock, err)
	}
	var restoreRunErr bytes.Buffer
	if code := restoreSubcommand(t.Context(), []string{"-S", ctrlSock, "-checkpoint-dir", ckptDir, "-net=" + missingArg}, nil, io.Discard, &restoreRunErr); code != 1 || !strings.Contains(restoreRunErr.String(), "dial link socket:") {
		t.Errorf("restoreSubcommand missing socket = (code=%d, stderr=%q), want code 1 with dial link socket error", code, restoreRunErr.String())
	}
	if _, err := os.Stat(ctrlSock); !os.IsNotExist(err) {
		t.Errorf("control socket %q still exists after restore link dial failure (stat err=%v)", ctrlSock, err)
	}

	// When restore fails after dialing LinkConn (empty checkpoint dir), LinkConn is closed cleanly.
	var failRestoreErr bytes.Buffer
	if code := restoreSubcommand(t.Context(), []string{"-checkpoint-dir", ckptDir, "-net=" + netArg}, nil, io.Discard, &failRestoreErr); code == 0 {
		t.Fatalf("restoreSubcommand with empty checkpoint dir succeeded unexpectedly")
	}
	select {
	case peer := <-accepted:
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		if _, err := peer.Read(buf[:]); err != io.EOF {
			t.Errorf("peer Read after failed restore = %v, want io.EOF", err)
		}
		_ = peer.Close()
	case <-time.After(2 * time.Second):
		t.Error("timed out waiting for peer connection on restoreSubcommand")
	}

	// Canceled context fails dialLinkSocket cleanly.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	var cancelErr bytes.Buffer
	var cancelCfg gvx.Config
	if dialLinkSocket(canceledCtx, &cancelCfg, sock, "rungvx run", &cancelErr) {
		if cancelCfg.LinkConn != nil {
			_ = cancelCfg.LinkConn.Close()
		}
		t.Error("dialLinkSocket with canceled context succeeded, want failure")
	} else if !strings.Contains(cancelErr.String(), "rungvx run: dial link socket:") {
		t.Errorf("dialLinkSocket canceled stderr = %q, want rungvx run: dial link socket:", cancelErr.String())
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

func TestAndroidDevicesFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", []string{"-image=x"}, false},
		{"single dash", []string{"-android-devices", "-image=x"}, true},
		{"double dash", []string{"--android-devices", "-image=x"}, true},
		{"explicit false", []string{"--android-devices=false", "-image=x"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.AndroidDevices != tc.want {
				t.Errorf("AndroidDevices = %v, want %v", rc.cfg.AndroidDevices, tc.want)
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

func TestRunFlagsIOUringIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", []string{"-image=x"}, false},
		{"single dash", []string{"-io-uring", "-image=x"}, true},
		{"double dash", []string{"--io-uring", "-image=x"}, true},
		{"explicit false", []string{"--io-uring=false", "-image=x"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, tc.args...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.cfg.IOUring.Enabled != tc.want {
				t.Errorf("IOUring.Enabled = %v, want %v", rc.cfg.IOUring.Enabled, tc.want)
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

// A run whose published port is in use keeps the capture of an earlier run. That run can still write it.
func TestCaptureStaysAfterFailedStart(t *testing.T) {
	if runtime.GOOS == "darwin" { // the other systems have systrap
		hvtest.Require(t)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	elf, err := testelf.BuildGuestELF64(runtime.GOARCH, 0, "hello\n")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin, file := filepath.Join(dir, "hello"), filepath.Join(dir, "a.pcap")
	const old = "an earlier capture"
	if err := errors.Join(os.WriteFile(bin, elf, 0o700), os.WriteFile(file, []byte(old), 0o600)); err != nil {
		t.Fatal(err)
	}
	res := runCLIArgs(t, nil, "run", "--allow-unconfined-systrap", "-lockdown=false", "-net=nat,capture="+file, "-p", ln.Addr().String()+":80", "-bin", bin)
	if res.code == 0 || !strings.Contains(res.stderr, "bind tcp "+ln.Addr().String()) {
		t.Fatalf("the run gives the code %d and %q, want the port in use", res.code, res.stderr)
	}
	if got, err := os.ReadFile(file); string(got) != old || err != nil {
		t.Errorf("after the failed start, the capture file has %q, %v", got, err)
	}
}
