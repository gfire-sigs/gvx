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
package rungvx

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

func TestParseRunArgsPrivilegedDefaultAndOverrides(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		args                           []string
		netRaw, packetWrite, allowSUID bool
	}{
		{"default is privileged", nil, true, true, true},
		{"privileged false turns all off", []string{"--privileged=false"}, false, false, false},
		{"explicit flag wins over privileged false", []string{"--privileged=false", "--allow-suid"}, false, false, true},
		{"explicit flag wins over the default", []string{"--allow-suid=false"}, true, true, false},
		{"no raw sockets means no packet writes", []string{"--net-raw=false"}, false, false, true},
		{"one dash form", []string{"-privileged=false", "-net-raw"}, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, append(tc.args, "-image=x")...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			cfg := rc.cfg
			if cfg.NetRaw != tc.netRaw || cfg.AllowPacketSocketWrite != tc.packetWrite || cfg.AllowSUID != tc.allowSUID {
				t.Errorf("NetRaw=%v AllowPacketSocketWrite=%v AllowSUID=%v, want %v %v %v",
					cfg.NetRaw, cfg.AllowPacketSocketWrite, cfg.AllowSUID, tc.netRaw, tc.packetWrite, tc.allowSUID)
			}
		})
	}
}

func TestParseRunArgsNFTablesConflicts(t *testing.T) {
	for _, arg := range []string{"--privileged=false", "--net-raw=false", "--checkpoint-dir=checkpoint"} {
		_, code, done, stderr := parse(t, "--nftables", arg, "alpine")
		if !done || code != 2 || !strings.Contains(stderr, "--nftables") {
			t.Errorf("run --nftables %s: exit %d, done=%v, stderr=%q; want usage error", arg, code, done, stderr)
		}
	}
}

func TestParseRunArgsNFTablesCheckpointCapabilities(t *testing.T) {
	normal := []string{control.CapCheckpointLocal, control.CapCheckpointStream, control.CapPing}
	for _, tc := range []struct {
		name     string
		args     []string
		nftables bool
		wantCaps []string
	}{
		{"omitted", []string{"--checkpoint-dir=checkpoint"}, false, normal},
		{"disabled", []string{"--nftables=false", "--checkpoint-dir=checkpoint", "--net-raw=false"}, false, normal},
		{"enabled", []string{"--nftables"}, true, []string{control.CapPing}},
		{"raw override", []string{"--privileged=false", "--net-raw", "--nftables"}, true, []string{control.CapPing}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, _, done, stderr := parse(t, append(tc.args, "--control-disable=exec", "alpine")...)
			if done {
				t.Fatalf("parseRunArgs ended the command: %s", stderr)
			}
			if rc.nftables != tc.nftables {
				t.Errorf("nftables activation = %v, want %v", rc.nftables, tc.nftables)
			}
			available := []string{control.CapCheckpointLocal, control.CapCheckpointStream, control.CapExec, control.CapPing}
			if got := control.FilterCapabilities(available, rc.cfg.ControlPolicy, rc.cfg.ControlDisable); !slices.Equal(got, tc.wantCaps) {
				t.Errorf("eligible control capabilities = %v, want %v", got, tc.wantCaps)
			}
		})
	}
}

func TestParseRestoreArgsRejectsNFTables(t *testing.T) {
	var stderr bytes.Buffer
	_, code, done := parseRestoreArgs([]string{"--checkpoint-dir=checkpoint", "--nftables"}, nil, io.Discard, &stderr)
	if !done || code != 2 || !strings.Contains(stderr.String(), "nftables") {
		t.Fatalf("restore --nftables: (code=%d, done=%v, stderr=%q), want exit 2 for unknown flag", code, done, stderr.String())
	}
}

func TestParseRunArgsPublishRangesAndSockets(t *testing.T) {
	rc, _, done, stderr := parse(t,
		"-p", "8000-8002:9000-9002",
		"-p", "unix:/tmp/d.sock:2375",
		"-p", "unix:/tmp/g.sock:unix:/var/run/docker.sock",
		"-p", "127.0.0.1:2375:unix:/var/run/docker.sock",
		"-image=x",
	)
	if done {
		t.Fatalf("parseRunArgs ended the command: %s", stderr)
	}
	pfs := rc.cfg.PortForwards
	if len(pfs) != 6 {
		t.Fatalf("PortForwards = %+v, want 6 entries", pfs)
	}
	if pfs[2].HostPort != 8002 || pfs[2].GuestPort != 9002 {
		t.Errorf("PortForwards[2] = %+v, want 8002 -> 9002", pfs[2])
	}
	if pfs[3].HostSocket != "/tmp/d.sock" || pfs[3].GuestPort != 2375 {
		t.Errorf("PortForwards[3] = %+v, want unix:/tmp/d.sock -> 2375", pfs[3])
	}
	if pfs[4].Protocol != "unix" || pfs[4].HostSocket != "/tmp/g.sock" || pfs[4].GuestSocket != "/var/run/docker.sock" {
		t.Errorf("PortForwards[4] = %+v, want unix:/tmp/g.sock -> unix:/var/run/docker.sock", pfs[4])
	}
	if pfs[5].Protocol != "unix" || pfs[5].BindAddress != "127.0.0.1" || pfs[5].HostPort != 2375 || pfs[5].GuestSocket != "/var/run/docker.sock" {
		t.Errorf("PortForwards[5] = %+v, want 127.0.0.1:2375 -> unix:/var/run/docker.sock", pfs[5])
	}

	info := control.PortRuleInfo{
		Proto:       "unix",
		HostSocket:  "/tmp/g.sock",
		GuestSocket: "/var/run/docker.sock",
		Source:      "static",
	}
	if got := formatPortGuestColumn(info); got != "unix:/var/run/docker.sock" {
		t.Errorf("formatPortGuestColumn = %q, want unix:/var/run/docker.sock", got)
	}
	if got := formatPortGuestSummary(info); got != "unix:/var/run/docker.sock" {
		t.Errorf("formatPortGuestSummary = %q, want unix:/var/run/docker.sock", got)
	}
}
