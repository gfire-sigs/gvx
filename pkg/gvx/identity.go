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
	"fmt"
	"os"
	"runtime"
	"strings"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// maxGuestIdentityFile bounds the passwd and group files that the sandbox reads.
const maxGuestIdentityFile = 1 << 20

// guestUser resolves the user of the guest process. When Config.HostIdentity
// is set, it uses the pre-lockdown host identity and reads only /etc/passwd
// for the home directory, skipping /etc/group. Otherwise the specification is
// Config.User, then the User of the image, then root, resolved against guest
// /etc/passwd and /etc/group. It returns the kernel root credentials when the
// user is root with group 0 and no supplementary groups.
func (s *Sandbox) guestUser(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, root *auth.Credentials, rootDentry vfs.VirtualDentry) (execUser, *auth.Credentials, error) {
	spec := s.cfg.User
	if spec == "" && s.resolvedImg != nil {
		spec = s.resolvedImg.Config.User
	}
	passwd, err := readGuestFile(sctx, vfsObj, root, rootDentry, "/etc/passwd", maxGuestIdentityFile)
	if err != nil {
		return execUser{}, nil, err
	}
	var user execUser
	if s.cfg.HostIdentity {
		if s.hostIdent == nil {
			return execUser{}, nil, errors.New("gvx: the host identity was not captured")
		}
		user = hostExecUser(*s.hostIdent, passwd)
	} else {
		group, err := readGuestFile(sctx, vfsObj, root, rootDentry, "/etc/group", maxGuestIdentityFile)
		if err != nil {
			return execUser{}, nil, err
		}
		if user, err = resolveExecUser(spec, passwd, group); err != nil {
			return execUser{}, nil, fmt.Errorf("gvx: resolve user %q: %w", spec, err)
		}
	}
	if user.UID == 0 && user.GID == 0 && len(user.ExtraGIDs) == 0 {
		return user, root, nil
	}
	extra := make([]auth.KGID, len(user.ExtraGIDs))
	for i, g := range user.ExtraGIDs {
		extra[i] = auth.KGID(g)
	}
	return user, auth.NewUserCredentials(auth.KUID(user.UID), auth.KGID(user.GID), extra, nil, root.UserNamespace), nil
}

// hostIdentityUser is the user spec of an exec request that names the host
// identity. The CLI accepts it as --user=host. A guest user of that name stays
// reachable by number.
const hostIdentityUser = "host"

// hostIdentity is the identity of the host process: its effective user and
// group, and its supplementary groups. New reads it before the host lockdown,
// which does not allow getgroups. It is not part of any checkpoint, and a
// restore reads it again.
type hostIdentity struct {
	uid, gid uint32
	groups   []uint32
}

// validateHostID converts a host user or group ID to a valid guest uint32 ID,
// rejecting negative values and auth.NoID (4294967295).
func validateHostID(kind string, id int) (uint32, error) {
	if id < 0 || uint64(id) > maxGuestID {
		return 0, fmt.Errorf("host %s %d is outside valid guest ID range [0, %d]", kind, id, maxGuestID)
	}
	return uint32(id), nil
}

// buildHostIdentity validates a host process identity tuple.
func buildHostIdentity(euid, egid int, groups []int, groupsErr error) (hostIdentity, error) {
	uid, err := validateHostID("uid", euid)
	if err != nil {
		return hostIdentity{}, err
	}
	gid, err := validateHostID("gid", egid)
	if err != nil {
		return hostIdentity{}, err
	}
	if groupsErr != nil {
		return hostIdentity{}, fmt.Errorf("read host supplementary groups: %w", groupsErr)
	}
	id := hostIdentity{uid: uid, gid: gid}
	if len(groups) > 0 {
		id.groups = make([]uint32, 0, len(groups))
		for _, g := range groups {
			ug, err := validateHostID("supplementary gid", g)
			if err != nil {
				return hostIdentity{}, err
			}
			id.groups = append(id.groups, ug)
		}
	}
	return id, nil
}

// currentHostIdentity reads and validates the identity of the host process.
func currentHostIdentity() (hostIdentity, error) {
	groups, err := os.Getgroups()
	return buildHostIdentity(os.Geteuid(), os.Getegid(), groups, err)
}

// hostExecUser returns the guest user for the host identity. The home
// directory comes from the guest passwd entry of the user ID, or is "/". The
// supplementary groups are those of the host process without duplicates. The
// primary group stays in the list when the host lists it, as Linux allows.
func hostExecUser(id hostIdentity, passwd []byte) execUser {
	u := execUser{UID: id.uid, GID: id.gid, Home: "/"}
	for _, e := range parsePasswd(passwd) {
		if e.uid == id.uid {
			if e.home != "" {
				u.Home = e.home
			}
			break
		}
	}
	seen := make(map[uint32]bool, len(id.groups))
	for _, g := range id.groups {
		if !seen[g] {
			seen[g] = true
			u.ExtraGIDs = append(u.ExtraGIDs, g)
		}
	}
	return u
}

// captureHostIdentity reads the host identity when the sandbox needs it: for
// HostIdentity, and for the warning about a perms=host mount. It must run
// before the host lockdown.
func (s *Sandbox) captureHostIdentity() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if !s.cfg.HostIdentity && s.hostPermMount() == "" {
		return nil
	}
	id, err := currentHostIdentity()
	if err != nil {
		if s.cfg.HostIdentity {
			return fmt.Errorf("gvx: capture host identity: %w", err)
		}
		return nil
	}
	s.hostIdent = &id
	return nil
}

// hostPermMount returns the guest path of the first mount with
// perms=host, or "".
func (s *Sandbox) hostPermMount() string {
	for _, m := range s.cfg.mountList() {
		if m.PermMode == HostPermHost {
			return m.GuestPath
		}
	}
	return ""
}

// warnHostPermUser writes one line to Config.Warnings when a mount with
// perms=host meets a guest user that differs from the host user. Such a
// user is "other" for the files of the host user, so the Sentry denies access
// that the host would grant. Root passes every check of the Sentry, and the
// host decides.
func (s *Sandbox) warnHostPermUser(uid uint32) {
	mount := s.hostPermMount()
	if mount == "" || s.hostIdent == nil || s.cfg.Warnings == nil || uid == 0 || uid == s.hostIdent.uid {
		return
	}
	_, _ = fmt.Fprintf(s.cfg.Warnings, "gvx: mount %s uses perms=host but the guest runs as uid %d; files owned by uid %d will be treated as another user's. Use --user=host (Config.HostIdentity).\n", mount, uid, s.hostIdent.uid)
}

// writeGuestHostFiles makes /etc/hostname and /etc/hosts agree with the
// hostname of the guest, so that the guest resolves its own name. It runs
// before the root becomes read-only.
func (s *Sandbox) writeGuestHostFiles(sctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) error {
	hostname := s.hostname()
	wantHostname := []byte(hostname + "\n")
	existingHostname, err := readGuestFile(sctx, vfsObj, creds, root, "/etc/hostname", maxGuestIdentityFile)
	if err != nil {
		return err
	}
	if !bytes.Equal(existingHostname, wantHostname) {
		if err := vfsWriteFile(sctx, vfsObj, creds, root, "/etc/hostname", wantHostname, 0o644); err != nil {
			return fmt.Errorf("gvx: write /etc/hostname: %w", err)
		}
	}
	hosts, err := readGuestFile(sctx, vfsObj, creds, root, "/etc/hosts", maxGuestIdentityFile)
	if err != nil {
		return err
	}
	updated := hostsWithEntries(hosts, hostname)
	if bytes.Equal(updated, hosts) {
		return nil
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, root, "/etc/hosts", updated, 0o644); err != nil {
		return fmt.Errorf("gvx: write /etc/hosts: %w", err)
	}
	return nil
}

// hostname returns the hostname of the guest.
func (s *Sandbox) hostname() string {
	if s.cfg.Hostname != "" {
		return s.cfg.Hostname
	}
	return defaultHostname
}

// hostsWithEntries returns hosts with a line for the guest hostname and a line
// for host.docker.internal, unless a line already names them. It keeps every
// existing line. Names compare case-insensitively, as the resolver does; when
// adding a mixed-case hostname, it appends the lowercase alias on the same line
// for case-sensitive readers such as musl.
func hostsWithEntries(hosts []byte, hostname string) []byte {
	named := map[string]bool{}
	for _, line := range strings.Split(string(hosts), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		for _, name := range fields[min(1, len(fields)):] {
			named[strings.ToLower(name)] = true
		}
	}
	out := string(hosts)
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	lower := strings.ToLower(hostname)
	if !named[lower] {
		if lower != hostname {
			out += netbackend.DefaultGuestIPv4 + "\t" + hostname + " " + lower + "\n"
		} else {
			out += netbackend.DefaultGuestIPv4 + "\t" + hostname + "\n"
		}
	}
	if !named["host.docker.internal"] {
		out += netbackend.HostGatewayIPv4 + "\thost.docker.internal\n"
	}
	return []byte(out)
}
