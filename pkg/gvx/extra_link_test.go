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
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/netbackend"
)

func TestConfigNormalizeExtraLinksValidation(t *testing.T) {
	u1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u1.Close()
	u2, err := net.DialUDP("udp4", nil, u1.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer u2.Close()

	c1, c2 := net.Pipe()
	c3, c4 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer c3.Close()
	defer c4.Close()

	tooMany := make([]LinkNIC, netbackend.MaxExtraLinks+1)
	for i := range tooMany {
		a, b := net.Pipe()
		t.Cleanup(func() {
			_ = a.Close()
			_ = b.Close()
		})
		tooMany[i] = LinkNIC{Name: "gvx" + string(rune('a'+i)), Conn: a}
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{"non-NAT none", Config{NetworkMode: NetModeNone, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1}}}},
		{"non-NAT link", Config{NetworkMode: NetModeLink, LinkConn: c3, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1}}}},
		{"reserved eth0", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "eth0", Conn: c1}}}},
		{"duplicate names", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1}, {Name: "gvx0", Conn: c3}}}},
		{"duplicate conn", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1}, {Name: "gvx1", Conn: c1}}}},
		{"nil conn", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0"}}}},
		{"UDP conn", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: u2}}}},
		{"MTU too small", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1, MTU: 67}}}},
		{"MTU too large", Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1, MTU: 65536}}}},
		{"over limit", Config{NetworkMode: NetModeNAT, ExtraLinks: tooMany}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() = %v, want ErrInvalidConfig", err)
			}
		})
	}

	valid := Config{NetworkMode: NetModeNAT, ExtraLinks: []LinkNIC{{Name: "gvx0", Conn: c1, MTU: 60000}}}
	if err := valid.normalize(); err != nil {
		t.Fatalf("valid normalize() = %v", err)
	}
}

func TestNewAndRestoreCloseExtraLinkConnsOnceOnFailure(t *testing.T) {
	t.Run("New normalize failure closes each conn once", func(t *testing.T) {
		a1, b1 := net.Pipe()
		a2, b2 := net.Pipe()
		defer b1.Close()
		defer b2.Close()
		cc1 := &closeCountingConn{Conn: a1}
		cc2 := &closeCountingConn{Conn: a2}
		_, err := New(t.Context(), Config{
			NetworkMode: NetModeNone,
			ExtraLinks: []LinkNIC{
				{Name: "gvx0", Conn: cc1},
				{Name: "gvx1", Conn: cc2},
			},
		})
		if err == nil {
			t.Fatal("New succeeded unexpectedly")
		}
		if cc1.closes.Load() != 1 || cc2.closes.Load() != 1 {
			t.Fatalf("close counts = (%d, %d), want (1, 1)", cc1.closes.Load(), cc2.closes.Load())
		}
	})

	t.Run("New duplicate conn closes once", func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		cc := &closeCountingConn{Conn: a}
		_, err := New(t.Context(), Config{
			NetworkMode: NetModeNAT,
			ExtraLinks: []LinkNIC{
				{Name: "gvx0", Conn: cc},
				{Name: "gvx1", Conn: cc},
			},
		})
		if err == nil {
			t.Fatal("New succeeded unexpectedly")
		}
		if got := cc.closes.Load(); got != 1 {
			t.Fatalf("duplicate conn close count = %d, want 1", got)
		}
	})

	t.Run("New LinkConn alias closes once", func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		cc := &closeCountingConn{Conn: a}
		_, err := New(t.Context(), Config{
			NetworkMode: NetModeLink,
			LinkConn:    cc,
			ExtraLinks:  []LinkNIC{{Name: "gvx0", Conn: cc}},
		})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("New = %v, want ErrInvalidConfig", err)
		}
		if got := cc.closes.Load(); got != 1 {
			t.Fatalf("aliased LinkConn close count = %d, want 1", got)
		}
	})

	t.Run("New dynamically non-comparable conn fails cleanly without panic", func(t *testing.T) {
		type innerNonComp struct {
			net.Conn
			tag []byte
		}
		type wrapperConn struct {
			net.Conn
		}
		a, b := net.Pipe()
		defer b.Close()
		cc := &closeCountingConn{Conn: a}
		nc := wrapperConn{Conn: innerNonComp{Conn: cc, tag: []byte("x")}}
		_, err := New(t.Context(), Config{
			NetworkMode: NetModeNAT,
			ExtraLinks:  []LinkNIC{{Name: "gvx0", Conn: nc}},
		})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("New = %v, want ErrInvalidConfig", err)
		}
		if got := cc.closes.Load(); got != 1 {
			t.Fatalf("non-comparable conn close count = %d, want 1", got)
		}
	})

	t.Run("Restore early failure closes each conn once", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		defer b.Close()
		cc := &closeCountingConn{Conn: a}
		_, err := Restore(t.Context(), Config{
			NetworkMode: NetModeNAT,
			ExtraLinks:  []LinkNIC{{Name: "gvx0", Conn: cc}},
		}, RestoreOptions{Dir: dir})
		if err == nil {
			t.Fatal("Restore succeeded unexpectedly")
		}
		if got := cc.closes.Load(); got != 1 {
			t.Fatalf("close count = %d, want 1", got)
		}
	})
}
