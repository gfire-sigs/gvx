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
	"errors"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestHostsWithEntriesAppendsMissingNames(t *testing.T) {
	got := string(hostsWithEntries([]byte("127.0.0.1 localhost localhost.localdomain\n::1 localhost ip6-localhost # loopback"), "box"))
	for _, want := range []string{
		"127.0.0.1 localhost localhost.localdomain\n",
		"::1 localhost ip6-localhost # loopback\n",
		netbackend.DefaultGuestIPv4 + "\tbox\n",
		netbackend.HostGatewayIPv4 + "\thost.docker.internal\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("hosts file lacks %q:\n%s", want, got)
		}
	}
}

func TestHostsWithEntriesKeepsAFileThatAlreadyNamesThem(t *testing.T) {
	in := netbackend.DefaultGuestIPv4 + " BOX\n" + netbackend.HostGatewayIPv4 + " host.docker.internal\n"
	if got := string(hostsWithEntries([]byte(in), "box")); got != in {
		t.Errorf("hostsWithEntries changed a file that names the hostname (any case) and host.docker.internal:\n%s", got)
	}
}

func TestHostsWithEntriesIgnoresNamesInComments(t *testing.T) {
	got := string(hostsWithEntries([]byte("# box host.docker.internal\n127.0.0.1 localhost\n"), "box"))
	if !strings.Contains(got, netbackend.DefaultGuestIPv4+"\tbox\n") || !strings.Contains(got, "host.docker.internal\n") {
		t.Errorf("a name in a comment counted as an entry:\n%s", got)
	}
}

func TestHostsWithEntriesOnAnEmptyFile(t *testing.T) {
	got := string(hostsWithEntries(nil, "box"))
	want := netbackend.DefaultGuestIPv4 + "\tbox\n" + netbackend.HostGatewayIPv4 + "\thost.docker.internal\n"
	if got != want {
		t.Errorf("hostsWithEntries(nil) = %q, want %q", got, want)
	}
}

func TestHostsWithEntriesAddsLowercaseAlias(t *testing.T) {
	got := string(hostsWithEntries(nil, "Platypus"))
	want := netbackend.DefaultGuestIPv4 + "\tPlatypus platypus\n" + netbackend.HostGatewayIPv4 + "\thost.docker.internal\n"
	if got != want {
		t.Errorf("hostsWithEntries(nil, Platypus) = %q, want %q", got, want)
	}
}

func TestHostIdentityUser(t *testing.T) {
	passwd := []byte("root:x:0:0:root:/root:/bin/sh\nme:x:1000:1000::/home/me:/bin/sh\n")
	tests := []struct {
		name string
		id   hostIdentity
		want execUser
	}{
		{"known uid", hostIdentity{uid: 1000, gid: 1000, groups: []uint32{1000, 27, 27, 44}}, execUser{UID: 1000, GID: 1000, Home: "/home/me", ExtraGIDs: []uint32{1000, 27, 44}}},
		{"unknown uid", hostIdentity{uid: 501, gid: 20}, execUser{UID: 501, GID: 20, Home: "/"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hostExecUser(tc.id, passwd); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("hostExecUser = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestHostPermWarning(t *testing.T) {
	for _, tc := range []struct {
		name string
		uid  uint32
		mode HostPermMode
		warn bool
	}{
		{"other user", 1234, HostPermHost, true},
		{"root", 0, HostPermHost, false},
		{"host user", 501, HostPermHost, false},
		{"virtual perms", 1234, HostPermVirtual, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			s := &Sandbox{
				cfg: Config{
					Warnings: &out,
					Mounts:   []Mount{{Kind: MountBind, HostPath: "/h", GuestPath: "/p", PermMode: tc.mode}},
				},
				hostIdent: &hostIdentity{uid: 501, gid: 20},
			}
			s.warnHostPermUser(tc.uid)
			got := out.String()
			if !tc.warn {
				if got != "" {
					t.Fatalf("warning = %q, want none", got)
				}
				return
			}
			for _, part := range []string{"mount /p", "uid 1234", "uid 501", "--user=host", "Config.HostIdentity"} {
				if !strings.Contains(got, part) {
					t.Errorf("warning %q lacks %q", got, part)
				}
			}
		})
	}
}

func TestBuildHostIdentityValidation(t *testing.T) {
	id, err := buildHostIdentity(501, 20, []int{20, 80, 12}, nil)
	if err != nil {
		t.Fatalf("buildHostIdentity valid: %v", err)
	}
	want := hostIdentity{uid: 501, gid: 20, groups: []uint32{20, 80, 12}}
	if !reflect.DeepEqual(id, want) {
		t.Fatalf("buildHostIdentity = %+v, want %+v", id, want)
	}

	if _, err := buildHostIdentity(501, 20, nil, errors.New("getgroups denied")); err == nil {
		t.Fatal("buildHostIdentity ignored getgroups error")
	}
	for _, tc := range []struct {
		name   string
		uid    int
		gid    int
		groups []int
	}{
		{"negative uid", -1, 20, nil},
		{"negative gid", 501, -1, nil},
		{"negative group", 501, 20, []int{20, -1}},
		{"NoID uid", int(auth.NoID), 20, nil},
		{"NoID gid", 501, int(auth.NoID), nil},
		{"NoID group", 501, 20, []int{int(auth.NoID)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildHostIdentity(tc.uid, tc.gid, tc.groups, nil); err == nil {
				t.Fatalf("buildHostIdentity(%d, %d, %v) succeeded, want error", tc.uid, tc.gid, tc.groups)
			}
		})
	}
}

func TestConfigNormalizeHostIdentity(t *testing.T) {
	cfgConflict := Config{
		BinaryPath:   "/bin/true",
		OCICacheDir:  t.TempDir(),
		HostIdentity: true,
		User:         "1000",
	}
	if err := cfgConflict.normalize(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("normalize(HostIdentity+User) = %v, want ErrInvalidConfig", err)
	}

	cfgSpaceConflict := Config{
		BinaryPath:   "/bin/true",
		OCICacheDir:  t.TempDir(),
		HostIdentity: true,
		User:         " 1000 ",
	}
	if err := cfgSpaceConflict.normalize(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("normalize(HostIdentity+trimmed User) = %v, want ErrInvalidConfig", err)
	}

	cfg := Config{
		BinaryPath:   "/bin/true",
		OCICacheDir:  t.TempDir(),
		HostIdentity: true,
	}
	err := cfg.normalize()
	if runtime.GOOS == "windows" {
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Windows normalize(HostIdentity) = %v, want ErrInvalidConfig", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("Unix normalize(HostIdentity) = %v, want nil", err)
	}
}

func newTestIdentityVFS(t *testing.T, passwd []byte, includeGroup bool) (gvcontext.Context, *vfs.VirtualFilesystem, *auth.Credentials, vfs.VirtualDentry) {
	t.Helper()
	sctx, vfsObj, rootCreds, _, root, mntns := newTestImageVolumeVFS(t)
	sctx = withGuestVFS(sctx, root, mntns)

	if err := vfsObj.MkdirAt(sctx, rootCreds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/etc")}, &vfs.MkdirOptions{Mode: linux.FileMode(0o755)}); err != nil {
		t.Fatalf("mkdir /etc: %v", err)
	}
	if err := vfsWriteFile(sctx, vfsObj, rootCreds, root, "/etc/passwd", passwd, 0o644); err != nil {
		t.Fatalf("write /etc/passwd: %v", err)
	}
	if includeGroup {
		if err := vfsWriteFile(sctx, vfsObj, rootCreds, root, "/etc/group", []byte("root:x:0:\nhostgrp:x:2000:host\n"), 0o644); err != nil {
			t.Fatalf("write /etc/group: %v", err)
		}
	} else {
		// Plant a symlink loop at /etc/group so any accidental readGuestFile("/etc/group")
		// fails with ELOOP instead of succeeding silently on ENOENT.
		if err := vfsObj.SymlinkAt(sctx, rootCreds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/etc/group")}, "group"); err != nil {
			t.Fatalf("symlink /etc/group loop: %v", err)
		}
	}
	return sctx, vfsObj, rootCreds, root
}

func TestCaptureHostIdentity(t *testing.T) {
	wsDir := t.TempDir()
	cases := []struct {
		name        string
		cfg         Config
		wantCapture bool
	}{
		{name: "default none", cfg: Config{}, wantCapture: false},
		{name: "HostIdentity", cfg: Config{HostIdentity: true}, wantCapture: runtime.GOOS != "windows"},
		{name: "mount perms=host", cfg: Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/shared", PermMode: HostPermHost}}}, wantCapture: runtime.GOOS != "windows"},
		{name: "workspace perms=host", cfg: Config{WorkspacePath: wsDir, WorkspacePermMode: HostPermHost}, wantCapture: runtime.GOOS != "windows"},
	}

	var wantUID, wantGID uint32
	var wantGroups []uint32
	if runtime.GOOS != "windows" {
		rawGroups, err := os.Getgroups()
		if err != nil {
			t.Fatalf("os.Getgroups: %v", err)
		}
		want, err := buildHostIdentity(os.Geteuid(), os.Getegid(), rawGroups, nil)
		if err != nil {
			t.Fatalf("buildHostIdentity(current): %v", err)
		}
		wantUID, wantGID, wantGroups = want.uid, want.gid, want.groups
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Sandbox{cfg: tc.cfg}
			if err := s.captureHostIdentity(); err != nil {
				t.Fatalf("captureHostIdentity: %v", err)
			}
			if !tc.wantCapture {
				if s.hostIdent != nil {
					t.Fatalf("hostIdent = %+v, want nil", s.hostIdent)
				}
				return
			}
			if s.hostIdent == nil {
				t.Fatal("hostIdent = nil, want captured host identity")
			}
			if s.hostIdent.uid != wantUID || s.hostIdent.gid != wantGID || !reflect.DeepEqual(s.hostIdent.groups, wantGroups) {
				t.Fatalf("hostIdent = %+v, want uid=%d gid=%d groups=%v", s.hostIdent, wantUID, wantGID, wantGroups)
			}
		})
	}
}

func TestGuestUserAndResolveExecCredentialsHostIdentity(t *testing.T) {
	passwd := []byte("root:x:0:0:root:/root:/bin/sh\nhost:x:2000:2000::/home/host:/bin/sh\nme:x:501:20::/home/me:/bin/sh\nemptyhome:x:502:20:::/bin/sh\n")
	// Plant an ELOOP symlink at /etc/group to prove host-identity paths never read /etc/group.
	sctx, vfsObj, rootCreds, root := newTestIdentityVFS(t, passwd, false)

	hostID := &hostIdentity{uid: 501, gid: 20, groups: []uint32{20, 80, 80}}
	s := &Sandbox{
		cfg:         Config{HostIdentity: true},
		resolvedImg: &oci.ResolvedImage{Config: oci.RuntimeConfig{User: "host"}},
		hostIdent:   hostID,
	}

	u, creds, err := s.guestUser(sctx, vfsObj, rootCreds, root)
	if err != nil {
		t.Fatalf("guestUser(HostIdentity): %v", err)
	}
	if u.UID != 501 || u.GID != 20 || u.Home != "/home/me" || !reflect.DeepEqual(u.ExtraGIDs, []uint32{20, 80}) {
		t.Fatalf("guestUser = %+v", u)
	}
	if creds.EffectiveKUID != 501 || creds.EffectiveKGID != 20 || creds.EffectiveCaps != 0 || creds.PermittedCaps != 0 {
		t.Fatalf("guestUser creds = uid=%d gid=%d effCaps=%#x permCaps=%#x", creds.EffectiveKUID, creds.EffectiveKGID, creds.EffectiveCaps, creds.PermittedCaps)
	}

	// Empty home field in /etc/passwd keeps fallback "/".
	sEmptyHome := &Sandbox{cfg: Config{HostIdentity: true}, hostIdent: &hostIdentity{uid: 502, gid: 20}}
	if eh, _, err := sEmptyHome.guestUser(sctx, vfsObj, rootCreds, root); err != nil || eh.Home != "/" {
		t.Fatalf("guestUser(empty home) = (%+v, %v), want Home=\"/\"", eh, err)
	}

	// Missing hostIdent must fail closed.
	sNil := &Sandbox{cfg: Config{HostIdentity: true}}
	if _, _, err := sNil.guestUser(sctx, vfsObj, rootCreds, root); err == nil {
		t.Fatal("guestUser(HostIdentity, nil hostIdent) succeeded, want error")
	}

	// Exec with "", whitespace "   ", and padded " host " must all inherit
	// HostIdentity (overriding image USER) and must never escalate whitespace to UID 0.
	for _, spec := range []string{"", "   ", "host", " host "} {
		eu, ecreds, err := s.resolveExecCredentials(sctx, vfsObj, rootCreds, root, spec, nil)
		if err != nil {
			t.Fatalf("resolveExecCredentials(%q): %v", spec, err)
		}
		if eu.UID != 501 || eu.GID != 20 || ecreds.EffectiveKUID != 501 || ecreds.EffectiveCaps != 0 {
			t.Fatalf("resolveExecCredentials(%q) = uid=%d gid=%d effCaps=%#x, want host uid=501 without caps", spec, eu.UID, eu.GID, ecreds.EffectiveCaps)
		}
	}

	// Root host identity with privileged=false must drop all capabilities.
	privFalse := false
	sRootHost := &Sandbox{cfg: Config{HostIdentity: true}, hostIdent: &hostIdentity{uid: 0, gid: 0, groups: []uint32{0}}}
	_, rcreds, err := sRootHost.resolveExecCredentials(sctx, vfsObj, rootCreds, root, "", &privFalse)
	if err != nil {
		t.Fatalf("resolveExecCredentials(root host, privileged=false): %v", err)
	}
	if rcreds.EffectiveCaps != 0 || rcreds.PermittedCaps != 0 || rcreds.BoundingCaps != 0 {
		t.Fatalf("root host privileged=false retained caps: eff=%#x perm=%#x bound=%#x", rcreds.EffectiveCaps, rcreds.PermittedCaps, rcreds.BoundingCaps)
	}

	// Requesting "host" on a sandbox without captured hostIdent must fail with
	// CodeInvalidArgument and an OS-appropriate message before touching /etc/passwd.
	sNoCapture := &Sandbox{}
	_, _, err = sNoCapture.resolveExecCredentials(sctx, vfsObj, rootCreds, root, " host ", nil)
	var rpcErr *control.ProtoError
	if !errors.As(err, &rpcErr) || rpcErr.Code != control.CodeInvalidArgument {
		t.Fatalf("resolveExecCredentials(host, nil hostIdent) = %v, want CodeInvalidArgument", err)
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(rpcErr.Message, "Windows") {
			t.Errorf("Windows error = %q, want Windows hint", rpcErr.Message)
		}
	} else if !strings.Contains(rpcErr.Message, "Config.HostIdentity") || !strings.Contains(rpcErr.Message, "perms=host") {
		t.Errorf("Unix error = %q, want Config.HostIdentity and perms=host hint", rpcErr.Message)
	}

	// VFS with readable /etc/group for non-host resolution paths.
	sctx2, vfsObj2, rootCreds2, root2 := newTestIdentityVFS(t, passwd, true)

	// Explicit non-host exec user overrides HostIdentity.
	for _, tc := range []struct {
		spec    string
		wantUID uint32
		wantGID uint32
	}{
		{"root", 0, 0},
		{"1000:1001", 1000, 1001},
		{"host:hostgrp", 2000, 2000},
	} {
		eu, ecreds, err := s.resolveExecCredentials(sctx2, vfsObj2, rootCreds2, root2, tc.spec, nil)
		if err != nil {
			t.Fatalf("resolveExecCredentials(HostIdentity override %q): %v", tc.spec, err)
		}
		if eu.UID != tc.wantUID || eu.GID != tc.wantGID || uint32(ecreds.EffectiveKUID) != tc.wantUID {
			t.Fatalf("override %q = %d:%d, want %d:%d", tc.spec, eu.UID, eu.GID, tc.wantUID, tc.wantGID)
		}
	}

	// perms=host sandbox (HostIdentity=false, hostIdent!=nil): explicit "host"
	// resolves host identity while empty "" keeps the guest default (image USER
	// or root), and image USER host still resolves guest /etc/passwd user "host".
	sPermsHost := &Sandbox{
		resolvedImg: &oci.ResolvedImage{Config: oci.RuntimeConfig{User: "host"}},
		hostIdent:   hostID,
	}
	iu, icreds, err := sPermsHost.resolveExecCredentials(sctx2, vfsObj2, rootCreds2, root2, "", nil)
	if err != nil {
		t.Fatalf("resolveExecCredentials(image USER host): %v", err)
	}
	if iu.UID != 2000 || icreds.EffectiveKUID != 2000 {
		t.Fatalf("image USER host resolved to uid=%d, want guest passwd uid=2000", iu.UID)
	}
	hu, hcreds, err := sPermsHost.resolveExecCredentials(sctx, vfsObj, rootCreds, root, "host", nil)
	if err != nil {
		t.Fatalf("resolveExecCredentials(perms=host explicit host): %v", err)
	}
	if hu.UID != 501 || hu.GID != 20 || hcreds.EffectiveKUID != 501 {
		t.Fatalf("perms=host explicit host = %d:%d, want 501:20", hu.UID, hu.GID)
	}

	// handleFSImport owner resolution: whitespace leaves ownership unoverridden;
	// "host" and " host " resolve host identity when captured and fail closed otherwise.
	for _, blank := range []string{"", "   \t "} {
		uid, gid, err := s.resolveFSImportOwner(sctx, vfsObj, rootCreds, root, blank)
		if err != nil || uid != nil || gid != nil {
			t.Fatalf("resolveFSImportOwner(%q) = (%v, %v, %v), want (nil, nil, nil)", blank, uid, gid, err)
		}
	}
	for _, hspec := range []string{"host", " host "} {
		uid, gid, err := sPermsHost.resolveFSImportOwner(sctx, vfsObj, rootCreds, root, hspec)
		if err != nil || uid == nil || gid == nil || *uid != 501 || *gid != 20 {
			t.Fatalf("resolveFSImportOwner(%q) = (%v, %v, %v), want (501, 20, nil)", hspec, uid, gid, err)
		}
		if _, _, err := sNoCapture.resolveFSImportOwner(sctx, vfsObj, rootCreds, root, hspec); !errors.As(err, &rpcErr) || rpcErr.Code != control.CodeInvalidArgument {
			t.Fatalf("resolveFSImportOwner(%q, nil hostIdent) = %v, want CodeInvalidArgument", hspec, err)
		}
	}
}
