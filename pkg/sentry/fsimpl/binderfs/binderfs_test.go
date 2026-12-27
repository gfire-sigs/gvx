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

package binderfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fixedClock is the realtime clock of the environments without a kernel.
type fixedClock struct{}

func (fixedClock) Now() ktime.Time                     { return ktime.FromNanoseconds(1_700_000_000_000_000_000) }
func (fixedClock) NewTimer(ktime.Listener) ktime.Timer { panic("fixedClock has no timers") }

// bfEnv is a mount namespace whose root is one binderfs mount. It drives the
// VFS without a task, the way the guest kernel drives it.
type bfEnv struct {
	t     *testing.T
	ctx   gvcontext.Context
	creds *auth.Credentials
	vfs   *vfs.VirtualFilesystem
	root  vfs.VirtualDentry
}

// newBFEnvErr mounts binderfs with data as the root of a new namespace. It
// returns the error of the mount.
func newBFEnvErr(t *testing.T, data string) (*bfEnv, error) {
	t.Helper()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		kernel.CtxKernel:          &kernel.Kernel{},
		ktime.CtxRealtimeClock:    fixedClock{},
		auth.CtxCredentials:       creds,
		limits.CtxLimits:          limits.NewLimitSet(),
		uniqueid.CtxInotifyCookie: uint32(1),
	})
	v := &vfs.VirtualFilesystem{}
	if err := v.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	v.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	mntns, err := v.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data}}, nil)
	if err != nil {
		return nil, err
	}
	e := &bfEnv{t: t, ctx: vfs.WithMountNamespace(ctx, mntns), creds: creds, vfs: v, root: mntns.Root(ctx)}
	t.Cleanup(func() {
		e.root.DecRef(ctx)
		mntns.DecRef(ctx)
	})
	return e, nil
}

// newBFEnv is newBFEnvErr that fails the test on an error.
func newBFEnv(t *testing.T, data string) *bfEnv {
	t.Helper()
	e, err := newBFEnvErr(t, data)
	if err != nil {
		t.Fatalf("mount binderfs with %q: %v", data, err)
	}
	return e
}

func (e *bfEnv) pop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: e.root, Start: e.root, Path: fspath.Parse(path)}
}

func (e *bfEnv) stat(path string) (linux.Statx, error) {
	return e.vfs.StatAt(e.ctx, e.creds, e.pop(path), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
}

func (e *bfEnv) mustStat(path string) linux.Statx {
	e.t.Helper()
	st, err := e.stat(path)
	if err != nil {
		e.t.Fatalf("stat %s: %v", path, err)
	}
	return st
}

func (e *bfEnv) chmod(path string, mode uint16) error {
	return e.vfs.SetStatAt(e.ctx, e.creds, e.pop(path), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: mode}})
}

func (e *bfEnv) chown(path string, uid, gid uint32) error {
	return e.vfs.SetStatAt(e.ctx, e.creds, e.pop(path), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: uid, GID: gid}})
}

func (e *bfEnv) truncate(path string) error {
	return e.vfs.SetStatAt(e.ctx, e.creds, e.pop(path), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 0}})
}

// requireMode checks the file type, the permission bits, and the owner of path.
func (e *bfEnv) requireMode(path string, typ, perm uint16, uid, gid uint32) {
	e.t.Helper()
	st := e.mustStat(path)
	if st.Mode&linux.S_IFMT != typ || st.Mode&0o7777 != perm || st.UID != uid || st.GID != gid {
		e.t.Errorf("%s: mode %#o uid %d gid %d, want type %#o perm %#o uid %d gid %d", path, st.Mode, st.UID, st.GID, typ, perm, uid, gid)
	}
}

// dirents returns the entries of the directory at path and their types,
// without "." and "..".
func (e *bfEnv) dirents(path string) map[string]uint8 {
	e.t.Helper()
	fd, err := e.vfs.OpenAt(e.ctx, e.creds, e.pop(path), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		e.t.Fatalf("open directory %s: %v", path, err)
	}
	defer fd.DecRef(e.ctx)
	out := make(map[string]uint8)
	err = fd.IterDirents(e.ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			out[d.Name] = d.Type
		}
		return nil
	}))
	if err != nil {
		e.t.Fatalf("list %s: %v", path, err)
	}
	return out
}

// requireDirents checks that the directory at path has exactly the entries of want.
func (e *bfEnv) requireDirents(path string, want map[string]uint8) {
	e.t.Helper()
	got := e.dirents(path)
	if len(got) != len(want) {
		e.t.Fatalf("list %s = %v, want %v", path, got, want)
	}
	for name, typ := range want {
		if g, ok := got[name]; !ok || g != typ {
			e.t.Fatalf("list %s = %v, want %v", path, got, want)
		}
	}
}

// read returns the first bytes of the file at path, up to 64 bytes.
func (e *bfEnv) read(path string) string {
	e.t.Helper()
	fd, err := e.vfs.OpenAt(e.ctx, e.creds, e.pop(path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		e.t.Fatalf("open %s: %v", path, err)
	}
	defer fd.DecRef(e.ctx)
	buf := make([]byte, 64)
	n, err := fd.Read(e.ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	// An empty file returns io.EOF at its end, as Linux does.
	if err != nil && !errors.Is(err, io.EOF) {
		e.t.Fatalf("read %s: %v", path, err)
	}
	return string(buf[:n])
}

func (e *bfEnv) statfsMagic(path string) uint64 {
	e.t.Helper()
	st, err := e.vfs.StatFSAt(e.ctx, e.creds, e.pop(path))
	if err != nil {
		e.t.Fatalf("statfs %s: %v", path, err)
	}
	return st.Type
}

func requireErrno(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// TestBinderfsRoot checks the entries, types, modes, owners, and device
// numbers of the root, with and without stats=global.
func TestBinderfsRoot(t *testing.T) {
	t.Run("Default", func(t *testing.T) {
		e := newBFEnv(t, "")
		e.requireDirents("/", map[string]uint8{
			"binder-control": linux.DT_CHR,
			"binder":         linux.DT_CHR,
			"hwbinder":       linux.DT_CHR,
			"vndbinder":      linux.DT_CHR,
			"features":       linux.DT_DIR,
		})
		e.requireMode("/", linux.S_IFDIR, 0o755, 0, 0)
		e.requireMode("/features", linux.S_IFDIR, 0o755, 0, 0)
		e.requireMode("/features/oneway_spam_detection", linux.S_IFREG, 0o444, 0, 0)
		e.requireMode("/features/extended_error", linux.S_IFREG, 0o444, 0, 0)
		if got := e.read("/features/oneway_spam_detection"); got != "1\n" {
			t.Errorf("oneway_spam_detection = %q, want %q", got, "1\n")
		}
		if got := e.read("/features/extended_error"); got != "1\n" {
			t.Errorf("extended_error = %q, want %q", got, "1\n")
		}

		wantMinor := map[string]uint32{"binder-control": 0, "binder": 1, "hwbinder": 2, "vndbinder": 3}
		var major uint32
		for name, minor := range wantMinor {
			st := e.mustStat("/" + name)
			e.requireMode("/"+name, linux.S_IFCHR, 0o600, 0, 0)
			if st.RdevMinor != minor {
				t.Errorf("%s minor = %d, want %d", name, st.RdevMinor, minor)
			}
			if major == 0 {
				major = st.RdevMajor
			}
			if st.RdevMajor != major {
				t.Errorf("%s major = %d, want the major %d of the other devices", name, st.RdevMajor, major)
			}
		}
		if major < 234 || major > 254 {
			t.Errorf("major = %d, want a dynamic major in 234 to 254", major)
		}
	})

	t.Run("Stats", func(t *testing.T) {
		e := newBFEnv(t, "stats=global")
		e.requireDirents("/", map[string]uint8{
			"binder-control": linux.DT_CHR,
			"binder":         linux.DT_CHR,
			"hwbinder":       linux.DT_CHR,
			"vndbinder":      linux.DT_CHR,
			"features":       linux.DT_DIR,
			"binder_logs":    linux.DT_DIR,
		})
		e.requireMode("/binder_logs", linux.S_IFDIR, 0o755, 0, 0)
		logs := []string{"stats", "state", "transactions", "transaction_log", "failed_transaction_log"}
		want := make(map[string]uint8)
		for _, name := range logs {
			want[name] = linux.DT_REG
		}
		e.requireDirents("/binder_logs", want)
		for _, name := range logs {
			e.requireMode("/binder_logs/"+name, linux.S_IFREG, 0o444, 0, 0)
			if got := e.read("/binder_logs/" + name); got != "" {
				t.Errorf("%s = %q, want an empty file", name, got)
			}
		}
	})
}

// TestBinderfsOptions checks the mount data parser, the errors of a mount, and
// the options that a mount reports.
func TestBinderfsOptions(t *testing.T) {
	const defMax = 1048576
	rows := []struct {
		name string
		data string
		want options
		err  error
	}{
		{"Empty", "", options{max: defMax}, nil},
		{"Max", "max=4", options{max: 4}, nil},
		{"MaxZero", "max=0", options{max: 0}, nil},
		{"MaxLimit", "max=1048576", options{max: defMax}, nil},
		{"MaxAboveLimit", "max=1048577", options{}, linuxerr.EINVAL},
		{"MaxNegative", "max=-1", options{}, linuxerr.EINVAL},
		{"MaxPlus", "max=+1", options{}, linuxerr.EINVAL},
		{"MaxNotNumber", "max=x", options{}, linuxerr.EINVAL},
		{"MaxEmpty", "max=", options{}, linuxerr.EINVAL},
		{"MaxOverflow", "max=4294967296", options{}, linuxerr.EINVAL},
		{"Stats", "stats=global", options{max: defMax, stats: true}, nil},
		{"StatsOther", "stats=local", options{}, linuxerr.EINVAL},
		{"StatsEmpty", "stats=", options{}, linuxerr.EINVAL},
		{"StatsNoValue", "stats", options{}, linuxerr.EINVAL},
		{"Unknown", "foo=1", options{}, linuxerr.EINVAL},
		{"UnknownNoValue", "foo", options{}, linuxerr.EINVAL},
		{"Both", "max=8,stats=global", options{max: 8, stats: true}, nil},
		{"EmptyElements", ",max=8,,stats=global,", options{max: 8, stats: true}, nil},
		{"OnlyCommas", ",,", options{max: defMax}, nil},
		{"LastMaxWins", "max=8,max=9", options{max: 9}, nil},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			got, err := parseOptions(row.data)
			if row.err != nil {
				requireErrno(t, "parseOptions error", err, row.err)
				return
			}
			if err != nil {
				t.Fatalf("parseOptions(%q) error = %v", row.data, err)
			}
			if got != row.want {
				t.Errorf("parseOptions(%q) = %+v, want %+v", row.data, got, row.want)
			}
		})
	}

	t.Run("MountBadData", func(t *testing.T) {
		_, err := newBFEnvErr(t, "foo=1")
		requireErrno(t, "mount with foo=1", err, linuxerr.EINVAL)
	})
	t.Run("MountMaxTooSmall", func(t *testing.T) {
		_, err := newBFEnvErr(t, "max=2")
		requireErrno(t, "mount with max=2", err, linuxerr.ENOSPC)
		_, err = newBFEnvErr(t, "max=0")
		requireErrno(t, "mount with max=0", err, linuxerr.ENOSPC)
	})
	t.Run("MountMaxThree", func(t *testing.T) {
		if _, err := newBFEnvErr(t, "max=3"); err != nil {
			t.Fatalf("mount with max=3: %v", err)
		}
	})
	t.Run("MountOptions", func(t *testing.T) {
		cases := []struct{ data, want string }{
			{"", ""},
			{"max=1048576", ""},
			{"max=4", "max=4"},
			{"stats=global", "stats=global"},
			{"max=4,stats=global", "max=4,stats=global"},
		}
		for _, c := range cases {
			e := newBFEnv(t, c.data)
			if got := e.root.Mount().Filesystem().Impl().MountOptions(); got != c.want {
				t.Errorf("MountOptions for %q = %q, want %q", c.data, got, c.want)
			}
		}
	})
}

// TestBinderfsReadOnlyTree checks that the directories accept no new entry, no
// rename, no rmdir, and no unlink of a fixed entry.
func TestBinderfsReadOnlyTree(t *testing.T) {
	e := newBFEnv(t, "")
	pop := e.pop
	requireErrno(t, "mkdir /newdir", e.vfs.MkdirAt(e.ctx, e.creds, pop("/newdir"), &vfs.MkdirOptions{Mode: 0o755}), linuxerr.EPERM)
	requireErrno(t, "mkdir /features/x", e.vfs.MkdirAt(e.ctx, e.creds, pop("/features/x"), &vfs.MkdirOptions{Mode: 0o755}), linuxerr.EPERM)
	requireErrno(t, "rmdir /features", e.vfs.RmdirAt(e.ctx, e.creds, pop("/features")), linuxerr.EPERM)
	requireErrno(t, "rename /binder", e.vfs.RenameAt(e.ctx, e.creds, pop("/binder"), pop("/other"), &vfs.RenameOptions{}), linuxerr.EPERM)
	requireErrno(t, "rename feature file", e.vfs.RenameAt(e.ctx, e.creds, pop("/features/extended_error"), pop("/features/x"), &vfs.RenameOptions{}), linuxerr.EPERM)
	requireErrno(t, "rename features", e.vfs.RenameAt(e.ctx, e.creds, pop("/features"), pop("/f2"), &vfs.RenameOptions{}), linuxerr.EPERM)
	requireErrno(t, "symlink /link", e.vfs.SymlinkAt(e.ctx, e.creds, pop("/link"), "x"), linuxerr.EPERM)
	requireErrno(t, "link /hard", e.vfs.LinkAt(e.ctx, e.creds, pop("/binder"), pop("/hard")), linuxerr.EPERM)
	requireErrno(t, "mknod /node", e.vfs.MknodAt(e.ctx, e.creds, pop("/node"), &vfs.MknodOptions{Mode: linux.S_IFREG | 0o644}), linuxerr.EPERM)
	_, err := e.vfs.OpenAt(e.ctx, e.creds, pop("/newfile"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
	requireErrno(t, "create /newfile", err, linuxerr.EPERM)
	requireErrno(t, "unlink feature file", e.vfs.UnlinkAt(e.ctx, e.creds, pop("/features/extended_error")), linuxerr.EPERM)
	requireErrno(t, "unlink features", e.vfs.UnlinkAt(e.ctx, e.creds, pop("/features")), linuxerr.EISDIR)

	logs := newBFEnv(t, "stats=global")
	requireErrno(t, "unlink log file", logs.vfs.UnlinkAt(logs.ctx, logs.creds, logs.pop("/binder_logs/stats")), linuxerr.EPERM)
	_, err = logs.vfs.OpenAt(logs.ctx, logs.creds, logs.pop("/binder_logs/new"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
	requireErrno(t, "create in binder_logs", err, linuxerr.EPERM)
}

// TestBinderfsSetStat checks chmod and chown on the root and on a device, the
// truncate of a device, and chmod of a fixed file.
func TestBinderfsSetStat(t *testing.T) {
	e := newBFEnv(t, "stats=global")
	if err := e.chmod("/binder", 0o666); err != nil {
		t.Fatalf("chmod /binder: %v", err)
	}
	e.requireMode("/binder", linux.S_IFCHR, 0o666, 0, 0)
	if err := e.chown("/binder", 1000, 1001); err != nil {
		t.Fatalf("chown /binder: %v", err)
	}
	e.requireMode("/binder", linux.S_IFCHR, 0o666, 1000, 1001)
	if err := e.chmod("/", 0o700); err != nil {
		t.Fatalf("chmod /: %v", err)
	}
	e.requireMode("/", linux.S_IFDIR, 0o700, 0, 0)
	if err := e.chown("/", 1002, 1003); err != nil {
		t.Fatalf("chown /: %v", err)
	}
	e.requireMode("/", linux.S_IFDIR, 0o700, 1002, 1003)

	requireErrno(t, "truncate /binder", e.truncate("/binder"), linuxerr.EINVAL)
	requireErrno(t, "chmod feature file", e.chmod("/features/oneway_spam_detection", 0o600), linuxerr.EPERM)
	requireErrno(t, "chmod log file", e.chmod("/binder_logs/stats", 0o600), linuxerr.EPERM)
}

// TestBinderfsStatFS checks that every inode reports the binderfs magic number.
func TestBinderfsStatFS(t *testing.T) {
	e := newBFEnv(t, "stats=global")
	for _, path := range []string{"/", "/binder", "/binder-control", "/features", "/features/extended_error", "/binder_logs"} {
		if got := e.statfsMagic(path); got != linux.BINDERFS_SUPER_MAGIC {
			t.Errorf("statfs %s magic = %#x, want %#x", path, got, uint64(linux.BINDERFS_SUPER_MAGIC))
		}
	}
}

// deviceNames checks the names table of parseDeviceName. TestBinderfsControl
// runs it as a subtest.
func deviceNames(t *testing.T) {
	padded := func(s string) []byte {
		b := make([]byte, 256)
		copy(b, s)
		return b
	}
	rows := []struct {
		name string
		in   []byte
		want string
		err  error
	}{
		{"Plain", padded("binder-a"), "binder-a", nil},
		{"OneByte", padded("a"), "a", nil},
		{"Max255", padded(strings.Repeat("a", 255)), strings.Repeat("a", 255), nil},
		{"Full256NoZero", []byte(strings.Repeat("a", 256)), "", linuxerr.EINVAL},
		{"Short3NoZero", []byte("abc"), "", linuxerr.EINVAL},
		{"Empty", padded(""), "", linuxerr.EINVAL},
		{"LeadingZero", padded("\x00abc"), "", linuxerr.EINVAL},
		{"Dot", padded("."), "", linuxerr.EINVAL},
		{"DotDot", padded(".."), "", linuxerr.EINVAL},
		{"Slash", padded("a/b"), "", linuxerr.EINVAL},
		{"LeadingSlash", padded("/a"), "", linuxerr.EINVAL},
		{"TrailingSlash", padded("a/"), "", linuxerr.EINVAL},
		{"TextAfterZeroIgnored", padded("abc\x00/def"), "abc", nil},
		{"DotsInside", padded("a.b..c"), "a.b..c", nil},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			got, err := parseDeviceName(row.in)
			if row.err != nil {
				requireErrno(t, "parseDeviceName error", err, row.err)
				return
			}
			if err != nil || got != row.want {
				t.Errorf("parseDeviceName = (%q, %v), want (%q, nil)", got, err, row.want)
			}
		})
	}
}

// TestBinderfsControl checks BINDER_CTL_ADD: the device it makes, its minor
// number, the limit, the name rules, and the EEXIST, EFAULT, EINVAL, and ESRCH
// errors.
func TestBinderfsControl(t *testing.T) {
	t.Run("Names", deviceNames)
	t.Run("Add", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		major, minor, err := f.ctlAdd(t, w, ctl, "dev1")
		if err != nil {
			t.Fatalf("BINDER_CTL_ADD dev1: %v", err)
		}
		if minor != 4 {
			t.Errorf("minor of dev1 = %d, want 4: the next minor after the three default devices", minor)
		}
		st := f.mustStat(t, "/m/dev1")
		if st.RdevMajor != major || st.RdevMinor != minor {
			t.Errorf("rdev of dev1 = %d:%d, want %d:%d from the call", st.RdevMajor, st.RdevMinor, major, minor)
		}
		if st.Mode&linux.S_IFMT != linux.S_IFCHR || st.Mode&0o7777 != 0o600 {
			t.Errorf("mode of dev1 = %#o, want a 0600 character device", st.Mode)
		}
		if bst := f.mustStat(t, "/m/binder"); bst.RdevMajor != major {
			t.Errorf("major of binder = %d, want %d", bst.RdevMajor, major)
		}
		fd := f.mustOpen(t, w, "/m/dev1")
		if err := w.ioctl(fd, linux.BINDER_VERSION, w.scratch); err != nil {
			t.Fatalf("BINDER_VERSION on dev1: %v", err)
		}
		if got := binary.LittleEndian.Uint32(w.get(t, w.scratch, 4)); got != linux.BINDER_CURRENT_PROTOCOL_VERSION {
			t.Errorf("BINDER_VERSION = %d, want %d", got, linux.BINDER_CURRENT_PROTOCOL_VERSION)
		}
	})

	t.Run("Exists", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "max=4")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		if _, _, err := f.ctlAdd(t, w, ctl, "dev1"); err != nil {
			t.Fatalf("BINDER_CTL_ADD dev1: %v", err)
		}
		for _, name := range []string{"dev1", "binder", "features", "binder-control"} {
			_, _, err := f.ctlAdd(t, w, ctl, name)
			requireErrno(t, "BINDER_CTL_ADD "+name, err, linuxerr.EEXIST)
		}
	})

	t.Run("Limit", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "max=4")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		if _, _, err := f.ctlAdd(t, w, ctl, "dev1"); err != nil {
			t.Fatalf("BINDER_CTL_ADD dev1 with max=4: %v", err)
		}
		_, _, err := f.ctlAdd(t, w, ctl, "dev2")
		requireErrno(t, "BINDER_CTL_ADD dev2 with max=4", err, linuxerr.ENOSPC)
		if _, err := f.stat("/m/dev2"); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("stat dev2 after ENOSPC = %v, want ENOENT", err)
		}
	})

	t.Run("BadNames", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		for _, name := range []string{"", ".", "..", "a/b"} {
			_, _, err := f.ctlAdd(t, w, ctl, name)
			requireErrno(t, fmt.Sprintf("BINDER_CTL_ADD %q", name), err, linuxerr.EINVAL)
		}
	})

	t.Run("BadInAddress", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		requireErrno(t, "BINDER_CTL_ADD at a bad address", w.ioctl(ctl, linux.BINDER_CTL_ADD, 0x10), linuxerr.EFAULT)
		_, minor, err := f.ctlAdd(t, w, ctl, "dev1")
		if err != nil || minor != 4 {
			t.Fatalf("BINDER_CTL_ADD after EFAULT = (minor %d, %v), want minor 4", minor, err)
		}
	})

	t.Run("BadOutAddress", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "max=4")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		// The page is readable but not writable, so the copy out fails.
		addr := w.mapPage(t)
		var b [bfCtlSize]byte
		copy(b[:], "bad")
		w.put(t, addr, b[:])
		var perr error
		w.run(func(task *kernel.Task) {
			perr = task.MemoryManager().MProtect(addr, uint64(hostarch.PageSize), hostarch.Read, false)
		})
		if perr != nil {
			t.Fatalf("MProtect: %v", perr)
		}
		for i := range 3 {
			requireErrno(t, "BINDER_CTL_ADD with a read-only argument", w.ioctl(ctl, linux.BINDER_CTL_ADD, addr), linuxerr.EFAULT)
			if _, err := f.stat("/m/bad"); !errors.Is(err, linuxerr.ENOENT) {
				t.Errorf("stat bad after EFAULT %d = %v, want ENOENT: no device may stay", i+1, err)
			}
		}
		// The three failed calls gave their counts back, so one good call still
		// fits max=4 with the three default devices. Their minors stay used.
		_, minor, err := f.ctlAdd(t, w, ctl, "good")
		if err != nil || minor != 7 {
			t.Fatalf("BINDER_CTL_ADD good after three EFAULT = (minor %d, %v), want minor 7", minor, err)
		}
	})

	t.Run("OtherIoctl", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		requireErrno(t, "BINDER_VERSION on binder-control", w.ioctl(ctl, linux.BINDER_VERSION, w.scratch), linuxerr.EINVAL)
	})

	t.Run("NoTask", func(t *testing.T) {
		f := newBFFixture(t)
		f.mount(t, "/m", "")
		w := f.a
		ctl := f.mustOpen(t, w, "/m/binder-control")
		_, err := ctl.Ioctl(f.sctx, nil, 0, arch.SyscallArguments{{}, {Value: uintptr(linux.BINDER_CTL_ADD)}, {Value: uintptr(w.scratch + bfOffCtl)}})
		requireErrno(t, "BINDER_CTL_ADD without a task", err, linuxerr.ESRCH)
	})
}

// TestBinderfsUnlink checks that unlink removes a device, that an open file
// keeps working, that a new device takes the freed minor and gets a new domain,
// and that binder-control cannot be removed.
func TestBinderfsUnlink(t *testing.T) {
	f := newBFFixture(t)
	f.mount(t, "/m", "")
	w := f.a
	ctl := f.mustOpen(t, w, "/m/binder-control")
	if _, minor, err := f.ctlAdd(t, w, ctl, "x"); err != nil || minor != 4 {
		t.Fatalf("BINDER_CTL_ADD x = (minor %d, %v), want minor 4", minor, err)
	}
	old := f.mustOpen(t, w, "/m/x")
	if err := w.ioctl(old, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on x: %v", err)
	}

	if err := f.vfsObj.UnlinkAt(f.sctx, f.creds, f.pop("/m/x")); err != nil {
		t.Fatalf("unlink x: %v", err)
	}
	if _, err := f.stat("/m/x"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("stat x after unlink = %v, want ENOENT", err)
	}
	if err := w.ioctl(old, linux.BINDER_VERSION, w.scratch); err != nil {
		t.Fatalf("BINDER_VERSION on the open file of the removed x: %v", err)
	}
	if got := binary.LittleEndian.Uint32(w.get(t, w.scratch, 4)); got != linux.BINDER_CURRENT_PROTOCOL_VERSION {
		t.Errorf("BINDER_VERSION on the removed x = %d, want %d", got, linux.BINDER_CURRENT_PROTOCOL_VERSION)
	}

	requireErrno(t, "unlink binder-control", f.vfsObj.UnlinkAt(f.sctx, f.creds, f.pop("/m/binder-control")), linuxerr.EPERM)

	if _, minor, err := f.ctlAdd(t, w, ctl, "x"); err != nil || minor != 4 {
		t.Fatalf("BINDER_CTL_ADD x again = (minor %d, %v), want the freed minor 4", minor, err)
	}
	if st := f.mustStat(t, "/m/x"); st.RdevMinor != 4 {
		t.Errorf("rdev minor of the new x = %d, want 4", st.RdevMinor)
	}
	fresh := f.mustOpen(t, w, "/m/x")
	if err := w.ioctl(fresh, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on the new x: %v: the new device must have a new domain", err)
	}
}

// TestBinderfsMinorReuse verifies that the minor numbers of removed devices return in
// ascending order. A new minor number is used only when no freed number is left.
func TestBinderfsMinorReuse(t *testing.T) {
	f := newBFFixture(t)
	f.mount(t, "/m", "")
	w := f.a
	ctl := f.mustOpen(t, w, "/m/binder-control")
	// The default devices take minors 1 to 3, so a, b, and c take 4, 5, and 6.
	for _, name := range []string{"a", "b", "c"} {
		if _, _, err := f.ctlAdd(t, w, ctl, name); err != nil {
			t.Fatalf("BINDER_CTL_ADD %s: %v", name, err)
		}
	}
	// Remove b, which has minor 5, and then a, which has minor 4.
	for _, name := range []string{"b", "a"} {
		if err := f.vfsObj.UnlinkAt(f.sctx, f.creds, f.pop("/m/"+name)); err != nil {
			t.Fatalf("unlink %s: %v", name, err)
		}
	}
	// The lowest freed minor comes first. After the freed minors, the next new minor follows.
	for _, tc := range []struct {
		name  string
		minor uint32
	}{{"d", 4}, {"e", 5}, {"f", 7}} {
		_, minor, err := f.ctlAdd(t, w, ctl, tc.name)
		if err != nil || minor != tc.minor {
			t.Fatalf("BINDER_CTL_ADD %s = (minor %d, %v), want minor %d", tc.name, minor, err, tc.minor)
		}
		if st := f.mustStat(t, "/m/"+tc.name); st.RdevMinor != tc.minor {
			t.Errorf("rdev minor of %s = %d, want %d", tc.name, st.RdevMinor, tc.minor)
		}
	}
}

// TestBinderfsPermission checks that a device opens only with the permission
// bits of its inode, and that chmod changes the result.
func TestBinderfsPermission(t *testing.T) {
	f := newBFFixture(t)
	f.mount(t, "/m", "")
	ctl := f.mustOpen(t, f.a, "/m/binder-control")
	if _, _, err := f.ctlAdd(t, f.a, ctl, "p"); err != nil {
		t.Fatalf("BINDER_CTL_ADD p: %v", err)
	}
	u := f.newUserWorker(t, 1000)
	_, err := f.openAs(u, "/m/p")
	requireErrno(t, "open of a 0600 device by uid 1000", err, linuxerr.EACCES)
	_, err = f.openAs(u, "/m/binder-control")
	requireErrno(t, "open of binder-control by uid 1000", err, linuxerr.EACCES)

	if err := f.vfsObj.SetStatAt(f.sctx, f.creds, f.pop("/m/p"), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o666}}); err != nil {
		t.Fatalf("chmod 0666 p: %v", err)
	}
	if _, err := f.openAs(u, "/m/p"); err != nil {
		t.Fatalf("open of p with mode 0666 by uid 1000: %v", err)
	}
}

// TestBinderfsTwoMounts checks that two mounts have their own devices and
// domains, and the same major number.
func TestBinderfsTwoMounts(t *testing.T) {
	f := newBFFixture(t)
	m1 := f.mount(t, "/m1", "")
	m2 := f.mount(t, "/m2", "")
	s1 := f.mustOpen(t, f.a, "/m1/binder")
	if err := f.a.ioctl(s1, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on the first mount: %v", err)
	}
	s2 := f.mustOpen(t, f.b, "/m2/binder")
	if err := f.b.ioctl(s2, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on the second mount: %v: the mounts share a domain", err)
	}

	st1 := f.mustStat(t, "/m1/binder")
	st2 := f.mustStat(t, "/m2/binder")
	if st1.RdevMajor != st2.RdevMajor {
		t.Errorf("major of binder = %d and %d, want one shared major", st1.RdevMajor, st2.RdevMajor)
	}
	if st1.RdevMinor != 1 || st2.RdevMinor != 1 {
		t.Errorf("minor of binder = %d and %d, want 1 in each mount", st1.RdevMinor, st2.RdevMinor)
	}
	if d1, d2 := f.device(t, bfFS(m1), "binder"), f.device(t, bfFS(m2), "binder"); d1.dev == d2.dev {
		t.Errorf("binder of both mounts is the same binder.Device")
	}
}

// TestBinderfsDomains checks that binder and hwbinder of one mount have their
// own domains.
func TestBinderfsDomains(t *testing.T) {
	f := newBFFixture(t)
	mnt := f.mount(t, "/m", "")
	b := f.mustOpen(t, f.a, "/m/binder")
	hw := f.mustOpen(t, f.b, "/m/hwbinder")
	if err := f.a.ioctl(b, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on binder: %v", err)
	}
	if err := f.b.ioctl(hw, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on hwbinder: %v: the devices share a domain", err)
	}
	requireErrno(t, "second manager of binder", f.a.ioctl(b, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EBUSY)
	requireErrno(t, "second manager of hwbinder", f.b.ioctl(hw, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EBUSY)
	if f.device(t, bfFS(mnt), "binder").dev == f.device(t, bfFS(mnt), "hwbinder").dev {
		t.Errorf("binder and hwbinder share one binder.Device")
	}
}

// bfCallMapLen is the size of the buffer of each process of TestBinderfsCall.
const bfCallMapLen = 128 << 10

// openMapped opens the device /binder/binder for the worker w, and it maps the
// buffer of w. The name who is for the error message. It returns the file and the
// address of the map.
func (f *bfFixture) openMapped(t *testing.T, w *bfWorker, who string) (*vfs.FileDescription, hostarch.Addr) {
	t.Helper()
	fd := f.mustOpen(t, w, "/binder/binder")
	base, err := w.mmap(t, fd, bfCallMapLen, hostarch.Read, true)
	if err != nil {
		t.Fatalf("mmap of the %s buffer: %v", who, err)
	}
	return fd, base
}

// bfData returns n bytes of the data of the transaction td that the worker w got.
// It fails the test unless the data lies in the map of w at base.
func bfData(t *testing.T, w *bfWorker, base hostarch.Addr, td []byte, n int) string {
	t.Helper()
	addr := hostarch.Addr(binary.LittleEndian.Uint64(td[48:]))
	if addr < base || addr+hostarch.Addr(n) > base+bfCallMapLen {
		t.Fatalf("data of %d bytes at %#x, want it in the map of %d bytes at %#x", n, addr, bfCallMapLen, base)
	}
	return string(w.get(t, addr, n))
}

// TestBinderfsCall runs a call and a reply between two processes of one mount,
// through open, mmap, and BINDER_WRITE_READ.
func TestBinderfsCall(t *testing.T) {
	f := newBFFixture(t)
	f.mount(t, "/binder", "")
	srv := f.a
	sfd, sbase := f.openMapped(t, srv, "server")
	if err := srv.ioctl(sfd, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR: %v", err)
	}
	// The device is 0600 and owned by root. Root makes it open for uid 1000.
	if err := f.vfsObj.SetStatAt(f.sctx, f.creds, f.pop("/binder/binder"), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o666}}); err != nil {
		t.Fatalf("chmod 0666 binder: %v", err)
	}
	cli := f.newUserWorker(t, 1000)
	cfd, cbase := f.openMapped(t, cli, "client")

	// The server enters the looper and blocks in the read.
	sAddr := srv.prepare(t, bfLE32(linux.BC_ENTER_LOOPER), 4096)
	errc := make(chan error, 1)
	go func() { errc <- srv.ioctl(sfd, linux.BINDER_WRITE_READ, sAddr) }()

	// The client sends 16 bytes to handle 0 and reads nothing.
	if _, err := cli.writeRead(t, cfd, cli.txn(t, linux.BC_TRANSACTION, []byte("0123456789abcdef")), 0); err != nil {
		t.Fatalf("client send: %v", err)
	}
	if err := bfWait(t, errc); err != nil {
		t.Fatalf("server read: %v", err)
	}
	sout := srv.output(t, sAddr)
	bfWantCodes(t, "server read", sout, linux.BR_NOOP, linux.BR_TRANSACTION)
	le := binary.LittleEndian
	std := sout[8:72]
	if code, size := le.Uint32(std[16:]), le.Uint64(std[32:]); code != 7 || size != 16 {
		t.Fatalf("server got code %d and %d bytes, want code 7 and 16 bytes", code, size)
	}
	if pid, euid := le.Uint32(std[24:]), le.Uint32(std[28:]); pid != uint32(cli.pid()) || euid != 1000 {
		t.Fatalf("sender = PID %d EUID %d, want PID %d EUID 1000", pid, euid, cli.pid())
	}
	if got := bfData(t, srv, sbase, std, 16); got != "0123456789abcdef" {
		t.Fatalf("server data = %q, want the 16 bytes that the client sent", got)
	}

	// The server replies with 8 bytes, and the client reads the reply.
	if _, err := srv.writeRead(t, sfd, srv.txn(t, linux.BC_REPLY, []byte("reply-8!")), 0); err != nil {
		t.Fatalf("server reply: %v", err)
	}
	cout, err := cli.writeRead(t, cfd, nil, 4096)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	bfWantCodes(t, "client read", cout, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	rtd := cout[12:76]
	if got := bfData(t, cli, cbase, rtd, 8); got != "reply-8!" {
		t.Fatalf("client reply data = %q, want %q", got, "reply-8!")
	}
	if le.Uint32(rtd[24:]) != 0 || le.Uint32(rtd[28:]) != 0 {
		t.Fatalf("reply sender = PID %d EUID %d, want PID 0 EUID 0", le.Uint32(rtd[24:]), le.Uint32(rtd[28:]))
	}
}

// TestBinderfsCache checks that the devices, the directories, and the control
// device keep their dentries, and that a manager survives a dentry churn.
func TestBinderfsCache(t *testing.T) {
	f := newBFFixture(t)
	mnt := f.mount(t, "/m", "stats=global")
	fs := bfFS(mnt)
	fs.MaxCachedDentries = 1
	w := f.a
	mgr := f.mustOpen(t, w, "/m/binder")
	if err := w.ioctl(mgr, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR: %v", err)
	}
	ctl := f.mustOpen(t, w, "/m/binder-control")
	for i := range 20 {
		if _, minor, err := f.ctlAdd(t, w, ctl, fmt.Sprintf("d%d", i)); err != nil || minor != uint32(4+i) {
			t.Fatalf("BINDER_CTL_ADD d%d = (minor %d, %v), want minor %d", i, minor, err, 4+i)
		}
	}

	// Walk every entry, so that the dentry cache sees many entries.
	for _, dir := range []string{"/m", "/m/features", "/m/binder_logs"} {
		for _, name := range f.list(t, dir) {
			if _, err := f.stat(dir + "/" + name); err != nil {
				t.Fatalf("stat %s/%s: %v", dir, name, err)
			}
		}
	}
	if st := f.mustStat(t, "/m/d19"); st.RdevMinor != 23 {
		t.Errorf("rdev minor of d19 = %d, want 23", st.RdevMinor)
	}

	// The rule of Keep: the devices and the directories stay in the dentry tree.
	if !fs.root.Keep() {
		t.Errorf("root.Keep() = false, want true")
	}
	fs.root.ForEachChild(func(name string, child kernfs.Inode) {
		switch child.(type) {
		case *deviceInode, *controlInode, *dirInode:
			if !child.Keep() {
				t.Errorf("%s.Keep() = false, want true", name)
			}
		}
	})

	again := f.mustOpen(t, w, "/m/binder")
	requireErrno(t, "manager after the dentry churn", w.ioctl(again, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EBUSY)
	if err := w.ioctl(mgr, linux.BINDER_VERSION, w.scratch); err != nil {
		t.Errorf("BINDER_VERSION on the manager after the churn: %v", err)
	}
}

// fakeArg is the argument address of the fake guest memory of the parallel
// add tests.
const fakeArg hostarch.Addr = 0x1000

// fakeMem is guest memory of one buffer that starts at fakeArg. It runs
// onCopyOut, if it is set, before each copy out.
type fakeMem struct {
	buf       []byte
	onCopyOut func()
}

// newFakeMem returns guest memory whose argument holds name.
func newFakeMem(name string) *fakeMem {
	m := &fakeMem{buf: make([]byte, bfCtlSize)}
	copy(m.buf, name)
	return m
}

// span returns the n bytes at addr, or EFAULT when they are outside the buffer.
func (m *fakeMem) span(addr hostarch.Addr, n int) ([]byte, error) {
	if addr < fakeArg || uint64(addr-fakeArg)+uint64(n) > uint64(len(m.buf)) {
		return nil, linuxerr.EFAULT
	}
	off := int(addr - fakeArg)
	return m.buf[off : off+n], nil
}

// CopyInBytes implements ctlMemory.CopyInBytes.
func (m *fakeMem) CopyInBytes(addr hostarch.Addr, dst []byte) (int, error) {
	b, err := m.span(addr, len(dst))
	if err != nil {
		return 0, err
	}
	return copy(dst, b), nil
}

// CopyOutBytes implements ctlMemory.CopyOutBytes.
func (m *fakeMem) CopyOutBytes(addr hostarch.Addr, src []byte) (int, error) {
	if m.onCopyOut != nil {
		m.onCopyOut()
	}
	b, err := m.span(addr, len(src))
	if err != nil {
		return 0, err
	}
	return copy(b, src), nil
}

// bfDevices returns the device count of fs, read under its lock.
func bfDevices(fs *filesystem) uint32 {
	fs.devMu.Lock()
	defer fs.devMu.Unlock()
	return fs.devices
}

// TestBinderfsParallelAdd runs BINDER_CTL_ADD from several goroutines at once.
// It uses fake guest memory, so the adds need no task.
func TestBinderfsParallelAdd(t *testing.T) {
	const workers = 8

	// runAdds runs one add per name at once, and it returns the results.
	runAdds := func(t *testing.T, fs *filesystem, f *bfFixture, names []string) []error {
		t.Helper()
		results := make(chan error, len(names))
		for _, name := range names {
			go func(name string) {
				results <- fs.addDevice(f.sctx, f.creds, newFakeMem(name), fakeArg)
			}(name)
		}
		errs := make([]error, 0, len(names))
		const perAdd = 10 * time.Second
		timer := time.NewTimer(perAdd)
		defer timer.Stop()
		for range names {
			timer.Reset(perAdd)
			select {
			case err := <-results:
				errs = append(errs, err)
			case <-timer.C:
				t.Fatal("parallel BINDER_CTL_ADD did not return")
			}
		}
		return errs
	}

	t.Run("SameName", func(t *testing.T) {
		f := newBFFixture(t)
		fs := bfFS(f.mount(t, "/m", ""))
		names := make([]string, workers)
		for i := range names {
			names[i] = "same"
		}
		var ok, exists int
		for _, err := range runAdds(t, fs, f, names) {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, linuxerr.EEXIST):
				exists++
			default:
				t.Errorf("BINDER_CTL_ADD same: %v", err)
			}
		}
		if ok != 1 || exists != workers-1 {
			t.Errorf("%d adds succeeded and %d got EEXIST, want 1 and %d", ok, exists, workers-1)
		}
		if got := bfDevices(fs); got != 4 {
			t.Errorf("devices = %d, want 4: three defaults and the one winner", got)
		}
		f.mustStat(t, "/m/same")
	})

	t.Run("DistinctNames", func(t *testing.T) {
		f := newBFFixture(t)
		fs := bfFS(f.mount(t, "/m", "max=8"))
		names := make([]string, workers)
		for i := range names {
			names[i] = fmt.Sprintf("d%d", i)
		}
		var ok, enospc int
		for _, err := range runAdds(t, fs, f, names) {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, linuxerr.ENOSPC):
				enospc++
			default:
				t.Errorf("BINDER_CTL_ADD of a distinct name: %v", err)
			}
		}
		// max=8 leaves room for five devices after the three defaults.
		if ok != 5 || enospc != 3 {
			t.Errorf("%d adds succeeded and %d got ENOSPC, want 5 and 3", ok, enospc)
		}
		if got := bfDevices(fs); got != 8 {
			t.Errorf("devices = %d, want max 8", got)
		}
	})

	// InsertLoses makes a parallel add of the same name insert while this add
	// copies its numbers out. This add must fail with EEXIST and give its count
	// back.
	t.Run("InsertLoses", func(t *testing.T) {
		f := newBFFixture(t)
		fs := bfFS(f.mount(t, "/m", ""))
		mem := newFakeMem("x")
		mem.onCopyOut = func() {
			if err := fs.addDevice(f.sctx, f.creds, newFakeMem("x"), fakeArg); err != nil {
				t.Errorf("winner add: %v", err)
			}
		}
		requireErrno(t, "add that loses the insert", fs.addDevice(f.sctx, f.creds, mem, fakeArg), linuxerr.EEXIST)
		if got := bfDevices(fs); got != 4 {
			t.Errorf("devices = %d, want 4: the loser must give its count back", got)
		}
	})

	// NameUnderLock checks that the name is tested under devMu. The add waits
	// for devMu, so it tests the name only after a parallel insert in that
	// window, and it must then fail without writing to the guest.
	t.Run("NameUnderLock", func(t *testing.T) {
		f := newBFFixture(t)
		fs := bfFS(f.mount(t, "/m", ""))
		mem := newFakeMem("x")
		fs.devMu.Lock()
		errc := make(chan error, 1)
		go func() { errc <- fs.addDevice(f.sctx, f.creds, mem, fakeArg) }()
		// Let the add run whatever it does before it waits for devMu.
		time.Sleep(50 * time.Millisecond)
		if err := fs.root.OrderedChildren.Insert("x", fs.newDevice(f.sctx, f.creds, 99)); err != nil {
			fs.devMu.Unlock()
			t.Fatalf("insert x: %v", err)
		}
		fs.devMu.Unlock()
		requireErrno(t, "add after the name was taken", bfWait(t, errc), linuxerr.EEXIST)
		for i, c := range mem.buf[256:264] {
			if c != 0 {
				t.Errorf("the failed add wrote byte %d of the numbers to the guest: %#x", i, c)
			}
		}
		if got := bfDevices(fs); got != 3 {
			t.Errorf("devices = %d, want 3", got)
		}
	})
}
