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
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseExtraLinkNICFlagRunAndRestore(t *testing.T) {
	sock1 := filepath.Join(t.TempDir(), "a.sock")
	sock2 := filepath.Join(t.TempDir(), "b.sock")
	rc, code, done, stderr := parse(t,
		"--link-nic", "name=gvx0,socket="+sock1+",mtu=60000",
		"--link-nic", "name=gvx1,socket="+sock2,
		"-image=x",
	)
	if done || code != 0 {
		t.Fatalf("parseRunArgs = (done %v, code %d, %q), want success", done, code, stderr)
	}
	if len(rc.extraLinks) != 2 || len(rc.cfg.ExtraLinks) != 0 {
		t.Fatalf("parsed extraLinks=%+v cfg.ExtraLinks=%+v", rc.extraLinks, rc.cfg.ExtraLinks)
	}
	if rc.extraLinks[0].name != "gvx0" || rc.extraLinks[0].mtu != 60000 || rc.extraLinks[1].name != "gvx1" || rc.extraLinks[1].mtu != 0 {
		t.Fatalf("unexpected specs: %+v", rc.extraLinks)
	}

	var rOut, rErr bytes.Buffer
	rrc, code, done := parseRestoreArgs([]string{
		"-checkpoint-dir", t.TempDir(),
		"--link-nic", "name=gvx0,socket=" + sock1 + ",mtu=9000",
	}, nil, &rOut, &rErr)
	if done || code != 0 {
		t.Fatalf("parseRestoreArgs = (done %v, code %d, %q), want success", done, code, rErr.String())
	}
	if len(rrc.extraLinks) != 1 || rrc.extraLinks[0].mtu != 9000 || len(rrc.cfg.ExtraLinks) != 0 {
		t.Fatalf("restore extraLinks=%+v cfg.ExtraLinks=%+v", rrc.extraLinks, rrc.cfg.ExtraLinks)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"non-NAT", []string{"-net=none", "--link-nic", "name=gvx0,socket=" + sock1, "-image=x"}},
		{"unknown key", []string{"--link-nic", "name=gvx0,socket=" + sock1 + ",foo=bar", "-image=x"}},
		{"missing name", []string{"--link-nic", "socket=" + sock1, "-image=x"}},
		{"missing socket", []string{"--link-nic", "name=gvx0", "-image=x"}},
		{"reserved eth0", []string{"--link-nic", "name=eth0,socket=" + sock1, "-image=x"}},
		{"duplicate name", []string{"--link-nic", "name=gvx0,socket=" + sock1, "--link-nic", "name=gvx0,socket=" + sock2, "-image=x"}},
		{"bad mtu", []string{"--link-nic", "name=gvx0,socket=" + sock1 + ",mtu=67", "-image=x"}},
		{"dup key", []string{"--link-nic", "name=gvx0,name=gvx1,socket=" + sock1, "-image=x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, code, done, stderr := parse(t, tc.args...)
			if !done || code != 2 || !strings.Contains(stderr, "--link-nic") {
				t.Fatalf("parse(%v) = (done %v, code %d, %q), want exit 2 naming --link-nic", tc.args, done, code, stderr)
			}
		})
	}
}

func TestDialExtraLinkSocketsPartialFailureClosesPrior(t *testing.T) {
	dir := shortSocketDir(t)
	goodSock := filepath.Join(dir, "good.sock")
	ln, err := net.Listen("unix", goodSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			accepted <- c
		}
	}()

	cfg, code, done, stderr := parse(t, "--link-nic", "name=gvx0,socket="+goodSock, "--link-nic", "name=gvx1,socket="+filepath.Join(dir, "missing.sock"), "-image=x")
	if done || code != 0 {
		t.Fatalf("parse failed: (done %v, code %d, %q)", done, code, stderr)
	}
	var stderrBuf bytes.Buffer
	if dialExtraLinkSockets(t.Context(), &cfg.cfg, cfg.extraLinks, "rungvx run", &stderrBuf) {
		t.Fatal("dialExtraLinkSockets succeeded with missing second socket")
	}
	if len(cfg.cfg.ExtraLinks) != 0 {
		t.Fatalf("cfg.ExtraLinks not empty after failure: %+v", cfg.cfg.ExtraLinks)
	}
	if !strings.Contains(stderrBuf.String(), "gvx1") {
		t.Fatalf("stderr = %q, want gvx1", stderrBuf.String())
	}
	peer := <-accepted
	defer peer.Close()
	var buf [1]byte
	if _, err := peer.Read(buf[:]); err == nil {
		t.Fatal("accepted peer socket was not closed after partial dial failure")
	}
}
